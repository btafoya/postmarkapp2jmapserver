//! EWS (`/EWS/Exchange.asmx`, schema versions Exchange2010_SP2 to Exchange2016; DESIGN-exchange.md section 8). A translator onto the JMAP method layer:
//! every read and write is an `Acct::call` (or `sharing::call` for a shared mailbox), so quota, sharing rights, recovery and the change log behave as they
//! do for JMAP. The wire format is `exchange_proto::ews`; this file is the SOAP entry (auth, limits, dispatch) and the helpers every operation shares.
//!
//! The account is the one the Basic app password signed in as and nothing else. Ids carry the owner account (`ids`); a foreign owner is reached only through
//! `sharing::call`, which re-reads the rights on every request, and what the caller may not see answers "not found", never "forbidden".

mod attach;
mod folder;
mod groupware;
mod ids;
mod item;
mod misc;
mod notify;
mod people;
mod sync;
#[cfg(test)]
mod tests;

use crate::{
    exchange::{gate, model::Acct},
    jmap::{Jmap, account_id},
    jmap_mail::{M, MErr},
    store::Store,
};
use axum::{
    Router,
    body::Body,
    extract::State,
    http::{HeaderValue, Method, Request, StatusCode, header},
    response::{IntoResponse, Response},
    routing::any,
};
use exchange_proto::ews::{
    EwsLimits, EwsRequest, ExchangeVersion, MessageResult, Operation, ResponseShape,
    ServerVersionInfo, Status,
    envelope::{EnvelopeWriter, XmlDecl, parse_request},
    fault::{Fault, write_fault},
    parser::ParseOutcome,
    responses::{
        ResponseMessage, ShapeA, ShapeB,
        attachment::AttachmentInfoMessage,
        folder::EmptyMessage,
        item::{ItemInfoMessage, UpdateItemMessage},
    },
    schema::ResponseCode,
    types::value::M as MNS,
};
use exchange_proto::xml::{XmlWrite, XmlWriter};
use serde_json::{Value, json};
use std::borrow::Cow;

/// Largest request body read (after sign-in): mail up to the 35 MB import ceiling, base64 inflated, plus markup.
const MAX_REQUEST: usize = 50 << 20;
const CONTENT_TYPE: &str = "text/xml; charset=utf-8";

/// An operation's failure: the EWS response code and a message for the client.
#[derive(Debug, Clone)]
pub(crate) struct Fail(pub ResponseCode, pub String);
pub(crate) type R<T> = Result<T, Fail>;

pub(crate) fn fail(code: ResponseCode, text: impl Into<String>) -> Fail {
    Fail(code, text.into())
}

pub(crate) fn no_item() -> Fail {
    fail(
        ResponseCode::ErrorItemNotFound,
        "The specified object was not found in the store.",
    )
}

pub(crate) fn no_folder() -> Fail {
    fail(
        ResponseCode::ErrorFolderNotFound,
        "The specified folder could not be found in the store.",
    )
}

/// A JMAP error (`"<type>: <description>"`, see `Acct::call`) as the EWS failure a client understands. Nothing hidden is told apart from nothing there.
pub(crate) fn from_jmap(e: &str) -> Fail {
    let ty = e.split(':').next().unwrap_or_default();
    match ty {
        "accountNotFound"
        | "notFound"
        | "forbidden"
        | "accountNotSupportedByMethod"
        | "blobNotFound" => no_item(),
        "overQuota" => fail(
            ResponseCode::ErrorQuotaExceeded,
            "The mailbox is over its quota.",
        ),
        "stateMismatch" => fail(
            ResponseCode::ErrorIrresolvableConflict,
            "The item was changed in the meantime.",
        ),
        "cannotCalculateChanges" => fail(
            ResponseCode::ErrorInvalidSyncStateData,
            "The sync state is no longer valid.",
        ),
        "invalidProperties" | "invalidArguments" | "invalidEmail" | "tooLarge" => fail(
            ResponseCode::ErrorInvalidRequest,
            format!("The server refused the change: {e}"),
        ),
        _ => {
            tracing::warn!("ews: jmap error {e}");
            fail(
                ResponseCode::ErrorInternalServerError,
                "The server could not complete the request.",
            )
        }
    }
}

/// What one request answers with.
pub(crate) enum Reply {
    Xml(Vec<u8>),
    Fault(Vec<u8>),
    /// A plain 404 (GetUserPhoto of nobody with a photo).
    NotFound,
    /// GetStreamingEvents: held open by the caller (`notify`).
    Stream(notify::StreamJob),
}

/// One request's context. `me` is the signed-in account; every JMAP call names the owner of the object it touches.
pub(crate) struct Cx<'a> {
    pub j: &'a Jmap,
    pub me: u32,
    pub ver: ServerVersionInfo,
    pub millis: bool,
    /// Folder lists by owner, read once per request and dropped when a request changes folders.
    pub folders_cache:
        std::cell::RefCell<std::collections::HashMap<u32, std::rc::Rc<Vec<folder::Fv>>>>,
}

impl<'a> Cx<'a> {
    pub fn new(j: &'a Jmap, me: u32, ver: ServerVersionInfo, millis: bool) -> Self {
        Cx {
            j,
            me,
            ver,
            millis,
            folders_cache: Default::default(),
        }
    }

    pub fn invalidate(&self) {
        self.folders_cache.borrow_mut().clear();
    }

    pub fn store(&self) -> &'a Store {
        &self.j.store
    }

    pub fn acct(&self) -> Acct<'a> {
        Acct {
            store: &self.j.store,
            id: self.me,
        }
    }

    /// One JMAP method against `owner`'s account: my own directly, anybody else's through the sharing layer, which decides what I may see.
    pub fn call(&self, owner: u32, method: &str, mut args: Value) -> R<Value> {
        let res: M = if owner == self.me {
            args["accountId"] = json!(account_id(self.me));
            crate::jmap_mail::call(self.store(), self.me, method, &args)
        } else {
            args["accountId"] = json!(account_id(owner));
            crate::sharing::call(self.store(), self.me, owner, method, &args)
        };
        res.map_err(|MErr(t, d)| from_jmap(&format!("{t}: {d}")))
    }

    /// Mine only (calendars, contacts, rules, out of office): the others' are not reachable.
    pub fn mine(&self, method: &str, args: Value) -> R<Value> {
        self.call(self.me, method, args)
    }

    pub fn env<'o>(&self, out: &'o mut Vec<u8>) -> EnvelopeWriter<'o> {
        let mut e = EnvelopeWriter::begin(out, &self.ver, XmlDecl::Emit);
        e.set_millis(self.millis);
        e
    }

    pub fn shape_a<M: ResponseMessage>(
        &self,
        op: Operation,
        messages: Vec<MessageResult<'_, M>>,
    ) -> Reply {
        let mut out = Vec::with_capacity(4096);
        self.env(&mut out).body(&ShapeA { op, messages });
        Reply::Xml(out)
    }

    pub fn shape_b<M: ResponseMessage>(
        &self,
        op: Operation,
        status: Status<'_>,
        body: Option<M>,
    ) -> Reply {
        let mut out = Vec::with_capacity(2048);
        self.env(&mut out).body(&ShapeB { op, status, body });
        Reply::Xml(out)
    }

    /// The whole request failed: the shape of the answer depends on the operation (see `write_operation_error` in Stalwart's reply.rs).
    pub fn op_error(&self, op: Operation, status: &Status<'_>) -> Reply {
        let mut out = Vec::with_capacity(1024);
        let envelope = self.env(&mut out);
        match op.shape() {
            ResponseShape::A => {
                let mut m = envelope.shape_a(op);
                match op {
                    Operation::CreateItem
                    | Operation::GetItem
                    | Operation::MoveItem
                    | Operation::CopyItem => m.empty_message::<ItemInfoMessage>(status),
                    Operation::UpdateItem => m.empty_message::<UpdateItemMessage>(status),
                    Operation::GetAttachment | Operation::CreateAttachment => {
                        m.empty_message::<AttachmentInfoMessage>(status)
                    }
                    _ => m.begin_message(status).finish(),
                }
                m.finish();
            }
            ResponseShape::C => envelope.body(&ShapeCError { op, status }),
            _ => envelope.body(&ShapeB::<EmptyMessage> {
                op,
                status: status.clone(),
                body: None,
            }),
        }
        Reply::Xml(out)
    }

    pub fn unsupported(&self, op: Operation) -> Reply {
        self.op_error(
            op,
            &Status::error(
                ResponseCode::ErrorInvalidOperation,
                "The operation is not supported by this server.",
            ),
        )
    }

    pub fn fault(&self, code: ResponseCode, text: &str) -> Reply {
        let mut out = Vec::with_capacity(1024);
        write_fault(
            &mut out,
            &self.ver,
            &Fault {
                code,
                text: Cow::Borrowed(text),
                line: None,
                message_xml: None,
            },
        );
        Reply::Fault(out)
    }
}

struct ShapeCError<'s, 'x> {
    op: Operation,
    status: &'s Status<'x>,
}

impl XmlWrite for ShapeCError<'_, '_> {
    fn write(&self, w: &mut XmlWriter<'_>) {
        let root = self.op.response_root();
        w.start(MNS, root);
        if self.op != Operation::GetUserAvailability {
            w.start(MNS, "ResponseMessage")
                .attr("ResponseClass", self.status.class.as_str());
            self.status.write_children(w);
            w.end(MNS, "ResponseMessage");
        }
        w.end(MNS, root);
    }
}

/// One result per input: a failure becomes that entry's error and the others still run.
pub(crate) fn result<M>(r: R<M>) -> MessageResult<'static, M> {
    match r {
        Ok(body) => MessageResult {
            status: Status::SUCCESS,
            body: Some(body),
        },
        Err(Fail(code, text)) => MessageResult {
            status: Status::error(code, text),
            body: None,
        },
    }
}

pub fn router(j: Jmap) -> Router {
    Router::new()
        .route("/EWS/Exchange.asmx", any(handle))
        .route("/EWS/Services.wsdl", any(wsdl))
        .with_state(j)
}

// ponytail: the full Services.wsdl of Exchange is 300 KB of schema imports; clients (exchangelib, Outlook for Mac, Thunderbird) address the endpoint directly, so this is a minimal service description.
async fn wsdl() -> Response {
    let body = r#"<?xml version="1.0" encoding="utf-8"?><wsdl:definitions xmlns:wsdl="http://schemas.xmlsoap.org/wsdl/" xmlns:soap="http://schemas.xmlsoap.org/wsdl/soap/" targetNamespace="http://schemas.microsoft.com/exchange/services/2006/messages"><wsdl:service name="ExchangeServices"><wsdl:port name="ExchangeServicePort" binding="ExchangeServiceBinding"><soap:address location="/EWS/Exchange.asmx"/></wsdl:port></wsdl:service></wsdl:definitions>"#;
    ([(header::CONTENT_TYPE, "text/xml; charset=utf-8")], body).into_response()
}

fn xml_response(status: StatusCode, body: Vec<u8>) -> Response {
    let mut r = (status, body).into_response();
    r.headers_mut()
        .insert(header::CONTENT_TYPE, HeaderValue::from_static(CONTENT_TYPE));
    r.headers_mut()
        .insert(header::CACHE_CONTROL, HeaderValue::from_static("no-store"));
    r
}

async fn handle(State(j): State<Jmap>, req: Request<Body>) -> Response {
    let (parts, body) = req.into_parts();
    // The challenge comes first: nothing is read from a client that has not signed in.
    let me = match gate(&j, &parts.headers) {
        Ok(a) => a,
        Err(r) => return r,
    };
    if parts.method != Method::POST {
        return (StatusCode::METHOD_NOT_ALLOWED, [(header::ALLOW, "POST")]).into_response();
    }
    let bytes = match axum::body::to_bytes(body, MAX_REQUEST).await {
        Ok(b) => b,
        Err(_) => return StatusCode::PAYLOAD_TOO_LARGE.into_response(),
    };
    let jj = j.clone();
    let reply = tokio::task::spawn_blocking(move || run(&jj, me, &bytes)).await;
    match reply {
        Ok(Reply::Xml(b)) => xml_response(StatusCode::OK, b),
        Ok(Reply::Fault(b)) => xml_response(StatusCode::INTERNAL_SERVER_ERROR, b),
        Ok(Reply::NotFound) => {
            (StatusCode::NOT_FOUND, [(header::CACHE_CONTROL, "no-store")]).into_response()
        }
        Ok(Reply::Stream(job)) => notify::stream_response(j, me, job),
        Err(_) => StatusCode::INTERNAL_SERVER_ERROR.into_response(),
    }
}

/// The oldest schema a client may ask for, and what the answer is clamped to.
fn version_for(
    requested: Option<&exchange_proto::ews::RequestedVersion<'_>>,
) -> Result<ServerVersionInfo, &'static str> {
    let top = ServerVersionInfo::for_version(ExchangeVersion::Exchange2016);
    match requested {
        None => Ok(top),
        Some(r) => match r.known {
            // Older known versions (Evolution asks for 2007_SP1) are answered in the 2010_SP2 schema, like a real 2016 server.
            Some(v) => Ok(top.clamped(Some(v.max(ExchangeVersion::Exchange2010Sp2)))),
            None => Err(
                "The specified server version is not supported; use Exchange2010_SP2 to Exchange2016.",
            ),
        },
    }
}

pub(crate) fn run(j: &Jmap, me: u32, body: &[u8]) -> Reply {
    let top = ServerVersionInfo::DEFAULT;
    let env = match parse_request(body, &EwsLimits::DEFAULT) {
        Ok(e) => e,
        Err(err) => {
            let cx = Cx::new(j, me, top, false);
            return match err.outcome(body) {
                ParseOutcome::Fault(f) => {
                    let mut out = Vec::new();
                    write_fault(&mut out, &top, &f);
                    Reply::Fault(out)
                }
                ParseOutcome::MessageError { op, code } => {
                    cx.op_error(op, &Status::error(code, err.description()))
                }
            };
        }
    };
    let ver = match version_for(env.header.server_version.as_ref()) {
        Ok(v) => v,
        Err(m) => {
            return Cx::new(j, me, top, false).fault(ResponseCode::ErrorInvalidServerVersion, m);
        }
    };
    let cx = Cx::new(
        j,
        me,
        ver,
        env.header.date_time_precision
            == Some(exchange_proto::ews::schema::DateTimePrecision::Milliseconds),
    );
    // ponytail: no impersonation (the account is the app password's, nothing else); delegates use mailbox shares instead.
    if env.header.impersonation.is_some() {
        return cx.fault(
            ResponseCode::ErrorImpersonateUserDenied,
            "Impersonation is not supported.",
        );
    }
    dispatch(&cx, &env.request)
}

fn dispatch(cx: &Cx, req: &EwsRequest<'_>) -> Reply {
    use EwsRequest as Q;
    match req {
        Q::GetFolder(r) => folder::get_folder(cx, r),
        Q::FindFolder(r) => folder::find_folder(cx, r),
        Q::CreateFolder(r) => folder::create_folder(cx, r),
        Q::DeleteFolder(r) => folder::delete_folder(cx, r),
        Q::EmptyFolder(r) => folder::empty_folder(cx, r),
        Q::MoveFolder(r) => folder::move_folder(cx, r),
        Q::CopyFolder(r) => folder::copy_folder(cx, r),
        Q::UpdateFolder(r) => folder::update_folder(cx, r),
        Q::SyncFolderHierarchy(r) => sync::folder_hierarchy(cx, r),
        Q::SyncFolderItems(r) => sync::folder_items(cx, r),
        Q::FindItem(r) => item::find_item(cx, r),
        Q::GetItem(r) => item::get_item(cx, r),
        Q::CreateItem(r) => item::create_item(cx, r),
        Q::UpdateItem(r) => item::update_item(cx, r),
        Q::DeleteItem(r) => item::delete_item(cx, r),
        Q::MoveItem(r) => item::move_item(cx, r, false),
        Q::CopyItem(r) => item::move_item(cx, r, true),
        Q::SendItem(r) => item::send_item(cx, r),
        Q::MarkAllItemsAsRead(r) => item::mark_all_read(cx, r),
        Q::GetAttachment(r) => attach::get_attachment(cx, r),
        Q::CreateAttachment(r) => attach::create_attachment(cx, r),
        Q::DeleteAttachment(r) => attach::delete_attachment(cx, r),
        Q::ResolveNames(r) => people::resolve_names(cx, r),
        Q::ExpandDl(r) => people::expand_dl(cx, r),
        Q::FindPeople(r) => people::find_people(cx, r),
        Q::GetPersona(r) => people::get_persona(cx, r),
        Q::GetUserPhoto(r) => people::get_user_photo(cx, r),
        Q::GetUserAvailability(r) => misc::get_user_availability(cx, r),
        Q::GetUserOofSettings(r) => misc::get_oof(cx, r),
        Q::SetUserOofSettings(r) => misc::set_oof(cx, r),
        Q::GetInboxRules(r) => misc::get_inbox_rules(cx, r),
        Q::UpdateInboxRules(r) => misc::update_inbox_rules(cx, r),
        Q::GetDelegate(r) => misc::get_delegate(cx, r),
        Q::AddDelegate(r) => misc::add_delegate(cx, r),
        Q::UpdateDelegate(r) => misc::update_delegate(cx, r),
        Q::RemoveDelegate(r) => misc::remove_delegate(cx, r),
        Q::ConvertId(r) => misc::convert_id(cx, r),
        Q::GetServerTimeZones(r) => misc::server_time_zones(cx, r),
        Q::GetRoomLists => misc::room_lists(cx),
        Q::GetRooms(_) => misc::rooms(cx),
        Q::Subscribe(r) => notify::subscribe(cx, r),
        Q::Unsubscribe(r) => notify::unsubscribe(cx, r),
        Q::GetEvents(r) => notify::get_events(cx, r),
        Q::GetStreamingEvents(r) => notify::get_streaming_events(cx, r),
        other => cx.unsupported(other.operation()),
    }
}
