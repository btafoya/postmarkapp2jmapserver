// SPDX-FileCopyrightText: 2020 Stalwart Labs LLC <hello@stalw.art>
// SPDX-License-Identifier: AGPL-3.0-only

//! Ping: a long poll that answers when a folder the device watches has something to sync. Held on `store.subscribe()`, bounded by the heartbeat clamp,
//! the held-poll caps and a periodic proof that the app password still exists.

use super::{Ctx, Eas, Out, Req, Slot, encode, server_error, state, status_out, sync};
use crate::{exchange::gate, jmap::blocking};
use axum::http::HeaderMap;
use exchange_proto::eas::{
    commands::{
        MAX_PING_FOLDERS,
        ping::{PingRequest, PingResponse},
    },
    http::Command,
    status::{HttpOutcome, PingStatus},
};
use std::time::Duration;
use tokio::{sync::broadcast::error::RecvError, time::Instant};

enum Start {
    Reply(Out),
    /// Folders to watch and the heartbeat in seconds.
    Watch(Vec<String>, u32),
}

fn reply(
    c: &Ctx,
    status: PingStatus,
    folders: &[String],
    max_folders: Option<u32>,
    heartbeat: Option<u32>,
) -> Out {
    let f: Vec<&str> = folders.iter().map(String::as_str).collect();
    encode(c.r.version, |e| {
        PingResponse {
            status,
            folders: f,
            max_folders,
            heartbeat,
        }
        .encode(e)
    })
}

/// Parse and validate the request; remember what the device asked for (an empty Ping repeats it).
fn start(c: &Ctx) -> Start {
    let d = match c.r.decoder(c.lim) {
        Ok(d) => d,
        Err(o) => return Start::Reply(o),
    };
    let q = match d {
        Some(mut d) => match PingRequest::parse(&mut d, c.r.version) {
            Ok(q) => q,
            Err(e) => return Start::Reply(status_out(Command::Ping, e.status(Command::Ping))),
        },
        None => PingRequest::default(),
    };
    let (stored_hb, stored_folders) = match state::ping_settings(c.store(), c.r.acct, &c.r.device) {
        Ok(s) => s,
        Err(e) => return Start::Reply(server_error(Command::Ping, e)),
    };
    let folders: Vec<String> = match &q.folders {
        Some(f) => f.iter().map(|f| f.id.to_string()).collect(),
        None => stored_folders,
    };
    let hb = q.heartbeat.unwrap_or(stored_hb);
    if folders.is_empty() || hb == 0 {
        return Start::Reply(reply(c, PingStatus::MISSING_PARAMETERS, &[], None, None));
    }
    if folders.len() > MAX_PING_FOLDERS as usize {
        return Start::Reply(reply(
            c,
            PingStatus::TOO_MANY_FOLDERS,
            &[],
            Some(MAX_PING_FOLDERS),
            None,
        ));
    }
    let (lo, hi) = (c.lim.min_heartbeat, c.lim.max_heartbeat);
    if hb < lo || hb > hi {
        return Start::Reply(reply(
            c,
            PingStatus::INVALID_HEARTBEAT,
            &[],
            None,
            Some(hb.clamp(lo, hi)),
        ));
    }
    if q.folders.is_some() || q.heartbeat.is_some() {
        let _ = state::set_ping_settings(c.store(), c.r.acct, &c.r.device, hb, &folders);
    }
    Start::Watch(folders, hb)
}

/// The folders with something pending; Err(()) when one is unknown (the device must FolderSync).
fn changed(c: &Ctx, folders: &[String]) -> Result<Vec<String>, ()> {
    let mut out = Vec::new();
    for f in folders {
        match sync::pending(c, f) {
            Ok(Some(true)) => out.push(f.clone()),
            Ok(Some(false)) => {}
            Ok(None) => return Err(()),
            Err(e) => {
                tracing::error!("eas ping: {e}");
            }
        }
    }
    Ok(out)
}

pub async fn run(st: &Eas, req: Req, headers: HeaderMap) -> Out {
    let (j, r, l) = (st.j.clone(), req.clone(), st.lim.clone());
    let begun = blocking(move || {
        let c = Ctx::new(&j, &r, &l);
        match start(&c) {
            Start::Reply(o) => Err(o),
            Start::Watch(f, hb) => match changed(&c, &f) {
                Err(()) => Err(reply(&c, PingStatus::FOLDER_SYNC_REQUIRED, &[], None, None)),
                Ok(ch) if !ch.is_empty() => Err(reply(&c, PingStatus::CHANGES, &ch, None, None)),
                Ok(_) => Ok((f, hb)),
            },
        }
    })
    .await;
    let (folders, hb) = match begun {
        Ok(x) => x,
        Err(o) => return o,
    };
    let Some(_slot) = Slot::take(&st.held, req.acct, &st.lim) else {
        return Out::Http(HttpOutcome::ServiceUnavailable {
            retry_after: Some(30),
        });
    };
    let expired = |req: &Req, j: &crate::jmap::Jmap, l: &super::Limits| {
        let c = Ctx::new(j, req, l);
        reply(&c, PingStatus::EXPIRED, &[], None, None)
    };
    let mut rx = st.j.store.subscribe();
    let deadline = Instant::now() + Duration::from_secs(u64::from(hb));
    let mut next_check = Instant::now() + st.lim.recheck;
    loop {
        match tokio::time::timeout_at(deadline.min(next_check), rx.recv()).await {
            Ok(Ok(a)) if a != req.acct => continue,
            Ok(Err(RecvError::Closed)) => return expired(&req, &st.j, &st.lim),
            _ => {}
        }
        let now = Instant::now();
        if now >= next_check {
            next_check = now + st.lim.recheck;
            let (j, h) = (st.j.clone(), headers.clone());
            if blocking(move || gate(&j, &h)).await.is_err() {
                return Out::Http(HttpOutcome::Unauthorized);
            }
        }
        if now >= deadline {
            return expired(&req, &st.j, &st.lim);
        }
        let (j, r, l, f) = (st.j.clone(), req.clone(), st.lim.clone(), folders.clone());
        let done = blocking(move || {
            let c = Ctx::new(&j, &r, &l);
            match changed(&c, &f) {
                Err(()) => Some(reply(&c, PingStatus::FOLDER_SYNC_REQUIRED, &[], None, None)),
                Ok(ch) if !ch.is_empty() => Some(reply(&c, PingStatus::CHANGES, &ch, None, None)),
                Ok(_) => None,
            }
        })
        .await;
        if let Some(o) = done {
            return o;
        }
    }
}
