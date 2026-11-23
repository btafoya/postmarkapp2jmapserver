//! GetAttachment, CreateAttachment, DeleteAttachment. An attachment is a part of a stored message, addressed `<email key>p<part id>`. Stored messages are
//! immutable, so changing a draft's attachments rebuilds the draft and replaces it (the new item id is returned as the root item, as Exchange allows).

use super::{
    Cx, R, Reply, fail,
    folder::set_destroyed,
    from_jmap,
    ids::{self, Kind},
    item::{self, MAX_MAIL, attachment_id, decode_item, fetch_mail, xbin_bytes},
    no_item, result,
};
use axum::body::Bytes;
use exchange_proto::ews::{
    Operation,
    requests::attachment::{CreateAttachment, DeleteAttachment, GetAttachment},
    responses::attachment::{AttachmentInfoMessage, DeleteAttachmentMessage},
    schema::ResponseCode,
    types::{
        ids::{AttachmentId, EwsIdStr, ItemId},
        item::attachment::{Attachment, AttachmentFields, FileAttachmentFields},
        value::XBinary,
    },
};
use mail_builder::{MessageBuilder, headers::address::Address};
use mail_parser::MessageParser;
use serde_json::{Value, json};
use std::borrow::Cow;

fn split(raw: &str) -> R<(super::ids::Id, String, String)> {
    let id = ids::decode(raw)
        .filter(|i| i.kind == Kind::Attach)
        .ok_or_else(|| {
            fail(
                ResponseCode::ErrorInvalidAttachmentId,
                "The attachment id is not valid.",
            )
        })?;
    let (email, part) = id.key.split_once('p').ok_or_else(no_item)?;
    let (email, part) = (email.to_string(), part.to_string());
    Ok((id, email, part))
}

/// The part's bytes and metadata, if the message is visible to me and has that part.
fn read(cx: &Cx, owner: u32, email: &str, part: &str) -> R<(Value, Vec<u8>)> {
    let v = fetch_mail(cx, owner, &[email.to_string()], true)?
        .into_iter()
        .next()
        .ok_or_else(no_item)?;
    let a = v["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["partId"] == part)
        .cloned()
        .ok_or_else(no_item)?;
    let blob = format!("{}-{part}", v["blobId"].as_str().unwrap_or_default());
    let s = cx.store();
    if owner != cx.me
        && !crate::sharing::may_download(s, cx.me, owner, &blob)
            .map_err(|e| from_jmap(&e.to_string()))?
    {
        return Err(no_item());
    }
    let (bytes, _) = crate::jmap::load_blob(s, owner, &blob)
        .map_err(|e| from_jmap(&e.to_string()))?
        .ok_or_else(no_item)?;
    Ok((a, bytes))
}

pub(crate) fn get_attachment(cx: &Cx, r: &GetAttachment<'_>) -> Reply {
    let msgs: Vec<_> = r
        .attachment_ids
        .iter()
        .map(|a| {
            result((|| {
                let (id, email, part) = split(a.id.as_str())?;
                let (meta, bytes) = read(cx, id.owner, &email, &part)?;
                let att = Attachment::File(
                    AttachmentFields {
                        attachment_id: Some(AttachmentId {
                            id: EwsIdStr::Parsed(Cow::Owned(attachment_id(
                                id.owner, &email, &part,
                            ))),
                            root_item_id: Some(EwsIdStr::Parsed(Cow::Owned(ids::encode(
                                id.owner,
                                Kind::Email,
                                &email,
                            )))),
                            root_item_change_key: None,
                        }),
                        name: Some(Cow::Owned(
                            meta["name"].as_str().unwrap_or("attachment").to_string(),
                        )),
                        content_type: meta["type"].as_str().map(|t| Cow::Owned(t.to_string())),
                        content_id: meta["cid"]
                            .as_str()
                            .map(|c| Cow::Owned(c.trim_matches(['<', '>']).to_string())),
                        size: Some(bytes.len() as i32),
                        is_inline: Some(meta["disposition"].as_str() == Some("inline")),
                        ..Default::default()
                    },
                    FileAttachmentFields {
                        content: Some(XBinary::Bytes(Bytes::from(bytes))),
                        ..Default::default()
                    },
                );
                Ok(AttachmentInfoMessage {
                    attachments: vec![att],
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::GetAttachment, msgs)
}

/// A message as the parts a draft is made of.
struct Draft {
    from: Option<(Option<String>, String)>,
    to: Vec<(Option<String>, String)>,
    cc: Vec<(Option<String>, String)>,
    bcc: Vec<(Option<String>, String)>,
    subject: String,
    message_id: Option<String>,
    in_reply_to: Vec<String>,
    references: Vec<String>,
    text: Option<String>,
    html: Option<String>,
    atts: Vec<(String, String, Vec<u8>, Option<String>)>,
}

fn pairs(a: Option<mail_parser::AddressList<'_>>) -> Vec<(Option<String>, String)> {
    a.into_iter()
        .flat_map(|a| a.mailboxes().collect::<Vec<_>>())
        .filter_map(|m| Some((m.name().map(String::from), m.address()?.to_string())))
        .collect()
}

fn parse(raw: &[u8]) -> R<Draft> {
    use mail_parser::PartKind;
    let m = MessageParser::default().parse(raw).ok_or_else(|| {
        fail(
            ResponseCode::ErrorMimeContentInvalid,
            "The message cannot be read.",
        )
    })?;
    let ids = |l: Option<mail_parser::TextList<'_>>| -> Vec<String> {
        l.map(|l| l.iter().map(String::from).collect())
            .unwrap_or_default()
    };
    Ok(Draft {
        from: pairs(m.from()).into_iter().next(),
        to: pairs(m.to()),
        cc: pairs(m.cc()),
        bcc: pairs(m.bcc()),
        subject: m.subject().unwrap_or_default().to_string(),
        message_id: m.message_id().map(String::from),
        in_reply_to: ids(m.in_reply_to()),
        references: ids(m.references()),
        text: m
            .text_body()
            .find(|p| p.is_text() && !matches!(p.kind(), PartKind::Html))
            .and_then(|p| p.text())
            .map(|t| t.into_owned()),
        html: m
            .html_body()
            .find(|p| matches!(p.kind(), PartKind::Html))
            .and_then(|p| p.text())
            .map(|t| t.into_owned()),
        atts: m
            .attachments()
            .map(|a| {
                (
                    a.attachment_name().unwrap_or("attachment").to_string(),
                    a.content_type()
                        .map(|c| format!("{}/{}", c.ctype(), c.subtype().unwrap_or("octet-stream")))
                        .unwrap_or_else(|| "application/octet-stream".into()),
                    a.decoded().to_vec(),
                    a.content_id()
                        .map(|c| c.trim_matches(['<', '>']).to_string()),
                )
            })
            .collect(),
    })
}

fn build(d: &Draft) -> R<Vec<u8>> {
    let addr = |a: &(Option<String>, String)| Address::new_address(a.0.clone(), a.1.clone());
    let mut b = MessageBuilder::new()
        .subject(d.subject.clone())
        .date(crate::store::now() as u64);
    if let Some(f) = &d.from {
        b = b.from(addr(f));
    }
    for (set, which) in [(&d.to, 0), (&d.cc, 1), (&d.bcc, 2)] {
        if !set.is_empty() {
            let l = Address::new_list(set.iter().map(addr).collect());
            b = match which {
                0 => b.to(l),
                1 => b.cc(l),
                _ => b.bcc(l),
            };
        }
    }
    if let Some(m) = &d.message_id {
        b = b.message_id(m.clone());
    }
    if !d.in_reply_to.is_empty() {
        b = b.in_reply_to(d.in_reply_to.clone());
    }
    if !d.references.is_empty() {
        b = b.references(d.references.clone());
    }
    if let Some(t) = &d.text {
        b = b.text_body(t.clone());
    }
    if let Some(h) = &d.html {
        b = b.html_body(h.clone());
    }
    if d.text.is_none() && d.html.is_none() {
        b = b.text_body(String::new());
    }
    for (name, ct, data, cid) in &d.atts {
        b = match cid {
            Some(c) => b.inline(ct.clone(), c.clone(), data.clone()),
            None => b.attachment(ct.clone(), name.clone(), data.clone()),
        };
    }
    let mut out = Vec::new();
    b.write_to(&mut out).map_err(|e| {
        fail(
            ResponseCode::ErrorMimeContentConversionFailed,
            e.to_string(),
        )
    })?;
    if out.len() > MAX_MAIL {
        return Err(fail(
            ResponseCode::ErrorMessageSizeExceeded,
            "The message is larger than the server accepts.",
        ));
    }
    Ok(out)
}

/// Replace a draft of mine by an edited copy; returns the new email id and the drafts mailbox it went to.
fn rewrite(
    cx: &Cx,
    item_raw: &str,
    not_draft: ResponseCode,
    edit: impl FnOnce(&mut Draft) -> R<()>,
) -> R<String> {
    let id = decode_item(item_raw)?;
    if id.kind != Kind::Email || id.owner != cx.me {
        return Err(no_item());
    }
    let v = fetch_mail(cx, cx.me, std::slice::from_ref(&id.key), false)?
        .into_iter()
        .next()
        .ok_or_else(no_item)?;
    // a received message is read-only (decided); only a draft is edited
    if v["keywords"].get("$draft").is_none() {
        return Err(fail(
            not_draft,
            "Only a draft can be changed; a received message is read-only.",
        ));
    }
    let raw = cx
        .store()
        .blob(v["blobId"].as_str().unwrap_or_default())
        .ok()
        .flatten()
        .ok_or_else(no_item)?;
    let mut d = parse(&raw)?;
    edit(&mut d)?;
    let new_raw = build(&d)?;
    let mailbox = v["mailboxIds"]
        .as_object()
        .and_then(|m| m.keys().next().cloned())
        .ok_or_else(no_item)?;
    let new = item::import(cx, &mailbox, &new_raw, &["$draft"])?;
    let del = cx.mine("Email/set", json!({"destroy": [id.key]}))?;
    set_destroyed(&del, &id.key)?;
    Ok(new)
}

pub(crate) fn create_attachment(cx: &Cx, r: &CreateAttachment<'_>) -> Reply {
    let mut parent = r.parent_item_id.id.as_str().to_string();
    let msgs: Vec<_> = r
        .attachments
        .iter()
        .map(|a| {
            result((|| {
                let Attachment::File(f, c) = a else {
                    return Err(fail(
                        ResponseCode::ErrorInvalidItemForOperationCreateItemAttachment,
                        "Only file attachments are supported.",
                    ));
                };
                let data = c
                    .content
                    .as_ref()
                    .map(xbin_bytes)
                    .transpose()?
                    .ok_or_else(|| {
                        fail(
                            ResponseCode::ErrorRequiredPropertyMissing,
                            "An attachment needs content.",
                        )
                    })?;
                let name = f.name.as_deref().unwrap_or("attachment").to_string();
                let ct = f
                    .content_type
                    .as_deref()
                    .unwrap_or("application/octet-stream")
                    .to_string();
                let cid = f
                    .content_id
                    .as_deref()
                    .filter(|_| f.is_inline == Some(true))
                    .map(String::from);
                let new = rewrite(
                    cx,
                    &parent,
                    ResponseCode::ErrorInvalidItemForOperationCreateItemAttachment,
                    |d| {
                        d.atts.push((name.clone(), ct.clone(), data, cid));
                        Ok(())
                    },
                )?;
                let part = new_part(cx, &new, &name)?;
                parent = ids::encode(cx.me, Kind::Email, &new);
                Ok(AttachmentInfoMessage {
                    attachments: vec![Attachment::File(
                        AttachmentFields {
                            attachment_id: Some(AttachmentId {
                                id: EwsIdStr::Parsed(Cow::Owned(attachment_id(cx.me, &new, &part))),
                                root_item_id: Some(EwsIdStr::Parsed(Cow::Owned(parent.clone()))),
                                root_item_change_key: None,
                            }),
                            name: Some(Cow::Owned(name)),
                            ..Default::default()
                        },
                        FileAttachmentFields::default(),
                    )],
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::CreateAttachment, msgs)
}

fn new_part(cx: &Cx, email: &str, name: &str) -> R<String> {
    let v = fetch_mail(cx, cx.me, &[email.to_string()], true)?
        .into_iter()
        .next()
        .ok_or_else(no_item)?;
    v["attachments"]
        .as_array()
        .into_iter()
        .flatten()
        .find(|a| a["name"] == name)
        .and_then(|a| a["partId"].as_str().map(String::from))
        .ok_or_else(no_item)
}

pub(crate) fn delete_attachment(cx: &Cx, r: &DeleteAttachment<'_>) -> Reply {
    let msgs: Vec<_> = r
        .attachment_ids
        .iter()
        .map(|a| {
            result((|| {
                let (id, email, part) = split(a.id.as_str())?;
                if id.owner != cx.me {
                    return Err(no_item());
                }
                let (meta, _) = read(cx, id.owner, &email, &part)?;
                let name = meta["name"].as_str().unwrap_or("attachment").to_string();
                let new = rewrite(
                    cx,
                    &ids::encode(cx.me, Kind::Email, &email),
                    ResponseCode::ErrorInvalidItemForOperationCreateItemAttachment,
                    |d| {
                        let at = d
                            .atts
                            .iter()
                            .position(|x| x.0 == name)
                            .ok_or_else(no_item)?;
                        d.atts.remove(at);
                        Ok(())
                    },
                )?;
                Ok(DeleteAttachmentMessage {
                    root_item_id: Some(ItemId {
                        id: EwsIdStr::Parsed(Cow::Owned(ids::encode(cx.me, Kind::Email, &new))),
                        change_key: None,
                    }),
                })
            })())
        })
        .collect();
    cx.shape_a(Operation::DeleteAttachment, msgs)
}

/// What a draft's content change names: the fields Outlook saves a draft with. A received message has none of these editable (decided).
pub(crate) fn is_content_change(ch: &exchange_proto::ews::types::change::ItemChange<'_>) -> bool {
    use exchange_proto::ews::{
        schema::UnindexedField as U,
        types::{change::ItemChange as C, path::Path},
    };
    matches!(
        ch,
        C::Set {
            path: Path::Field(
                U::ItemSubject
                    | U::ItemBody
                    | U::MessageToRecipients
                    | U::MessageCcRecipients
                    | U::MessageBccRecipients
            ),
            ..
        }
    )
}

/// Edit a draft of mine (subject, body, recipients) by rebuilding it; returns the new email key. Only drafts: anything else answers as a read-only message.
pub(crate) fn edit_draft(
    cx: &Cx,
    item_raw: &str,
    changes: &[&exchange_proto::ews::types::change::ItemChange<'_>],
) -> R<String> {
    use exchange_proto::ews::{
        schema::{BodyType, UnindexedField as U},
        types::{change::ItemChange as C, item::Item, path::Path},
    };
    rewrite(cx, item_raw, ResponseCode::ErrorInvalidPropertySet, |d| {
        for ch in changes {
            let C::Set {
                path: Path::Field(f),
                value: Item::Message(m),
            } = ch
            else {
                return Err(fail(
                    ResponseCode::ErrorInvalidPropertySet,
                    "That change is not supported on a draft.",
                ));
            };
            let recips = |r: &Option<exchange_proto::ews::types::address::Recipients<'_>>| -> Vec<(Option<String>, String)> {
                r.iter().flat_map(|r| r.0.iter()).filter_map(|a| Some((a.name.as_deref().map(String::from), a.email_address.as_deref()?.to_string()))).collect()
            };
            match f {
                U::ItemSubject => {
                    d.subject = m.item.subject.as_deref().unwrap_or_default().to_string()
                }
                U::ItemBody => {
                    let b = m.item.body.as_ref().ok_or_else(|| {
                        fail(
                            ResponseCode::ErrorInvalidPropertySet,
                            "A body change needs a body.",
                        )
                    })?;
                    if b.body_type == BodyType::Html {
                        d.html = Some(b.text.to_string());
                        d.text = None;
                    } else {
                        d.text = Some(b.text.to_string());
                        d.html = None;
                    }
                }
                U::MessageToRecipients => d.to = recips(&m.message.to_recipients),
                U::MessageCcRecipients => d.cc = recips(&m.message.cc_recipients),
                U::MessageBccRecipients => d.bcc = recips(&m.message.bcc_recipients),
                _ => {
                    return Err(fail(
                        ResponseCode::ErrorInvalidPropertySet,
                        "That property of a draft cannot be changed.",
                    ));
                }
            }
        }
        Ok(())
    })
}
