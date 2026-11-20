//! JMAP push over EventSource (RFC 8620 §7.3): a long-lived response that says which data types changed.
use crate::{
    jmap::{Jmap, account_id, auth, blocking},
    store::{
        Store, TY_ABOOK, TY_CALENDAR, TY_CALEVENT, TY_CALNOTE, TY_CONTACT, TY_DELIVERY, TY_EMAIL,
        TY_FILENODE, TY_MAILBOX, TY_SIEVE, TY_SUBM, TY_THREAD, TY_VACATION,
    },
};
use axum::{
    extract::{Query, State},
    http::{HeaderMap, StatusCode, header},
    response::{IntoResponse, Response, Sse, sse::Event},
};
use futures_util::stream;
use serde_json::{Map, Value, json};
use std::{
    collections::{HashMap, HashSet},
    convert::Infallible,
    sync::{Arc, Mutex},
    time::{Duration, Instant},
};
use tokio::sync::broadcast::error::RecvError;

/// The JMAP type names a client can subscribe to, with the changelog type that tracks each.
const TYPES: [(&str, u8); 13] = [
    ("CalendarEventNotification", TY_CALNOTE),
    ("Calendar", TY_CALENDAR),
    ("CalendarEvent", TY_CALEVENT),
    ("FileNode", TY_FILENODE),
    ("AddressBook", TY_ABOOK),
    ("ContactCard", TY_CONTACT),
    ("Email", TY_EMAIL),
    ("EmailDelivery", TY_DELIVERY),
    ("Mailbox", TY_MAILBOX),
    ("Thread", TY_THREAD),
    ("EmailSubmission", TY_SUBM),
    ("SieveScript", TY_SIEVE),
    ("VacationResponse", TY_VACATION),
];
/// A stream ends after this long; EventSource clients reconnect on their own. It bounds how long a revoked token keeps listening.
const MAX_LIFETIME: Duration = Duration::from_secs(30 * 60);
const MIN_PING: u64 = 1;
const MAX_PING: u64 = 3600;

/// Open streams in total and per account.
#[derive(Default)]
pub struct Streams {
    total: usize,
    per_account: HashMap<u32, usize>,
}

/// Holds one slot (total and the account's) for as long as the stream lives.
struct Open(Arc<Mutex<Streams>>, u32);

impl Open {
    /// None when the account or the server is at its limit.
    fn take(s: &Arc<Mutex<Streams>>, acct: u32, cap: usize, cap_account: usize) -> Option<Open> {
        let mut g = s.lock().unwrap_or_else(|e| e.into_inner());
        if g.total >= cap || g.per_account.get(&acct).is_some_and(|n| *n >= cap_account) {
            return None;
        }
        g.total += 1;
        *g.per_account.entry(acct).or_default() += 1;
        Some(Open(s.clone(), acct))
    }
}

impl Drop for Open {
    fn drop(&mut self) {
        let mut g = self.0.lock().unwrap_or_else(|e| e.into_inner());
        g.total -= 1;
        if let Some(n) = g.per_account.get_mut(&self.1) {
            *n -= 1;
            if *n == 0 {
                g.per_account.remove(&self.1);
            }
        }
    }
}

pub(crate) fn states(store: &Store, acct: u32) -> HashMap<&'static str, String> {
    TYPES
        .iter()
        .filter_map(|(name, ty)| store.state(acct, *ty).ok().map(|s| (*name, s.to_string())))
        .collect()
}

struct Conn {
    j: Jmap,
    acct: u32,
    rx: tokio::sync::broadcast::Receiver<u32>,
    wanted: Option<HashSet<String>>,
    seen: HashMap<&'static str, String>,
    ping: Option<Duration>,
    /// When the next ping is due; moved forward only when something is actually sent, so other accounts' traffic cannot starve it.
    next_ping: Option<Instant>,
    close_after_state: bool,
    done: bool,
    ends: Instant,
    _open: Open,
}

pub async fn eventsource(
    State(j): State<Jmap>,
    Query(q): Query<HashMap<String, String>>,
    h: HeaderMap,
) -> Response {
    let acct = match auth(&j, &h).await {
        Ok(a) => a,
        Err(r) => return r,
    };
    // Every open stream is a task and a socket. One account may hold only a few, so it cannot crowd out the others;
    // the server-wide cap is the backstop.
    let Some(open) = Open::take(&j.sse_open, acct, j.sse_cap, j.sse_cap_per_account) else {
        return (
            StatusCode::SERVICE_UNAVAILABLE,
            [(header::RETRY_AFTER, "30")],
            "too many open event streams",
        )
            .into_response();
    };
    let wanted = match q.get("types").map(String::as_str) {
        None | Some("*") | Some("") => None,
        Some(t) => Some(
            t.split(',')
                .map(|s| s.trim().to_string())
                .collect::<HashSet<_>>(),
        ),
    };
    let ping = q
        .get("ping")
        .and_then(|p| p.parse::<u64>().ok())
        .filter(|p| *p > 0)
        .map(|p| Duration::from_secs(p.clamp(MIN_PING, MAX_PING)));
    let store = j.store.clone();
    // Subscribe before reading the states, so a change in between is not missed.
    let rx = j.store.subscribe();
    let seen = blocking(move || states(&store, acct)).await;
    let conn = Conn {
        j,
        acct,
        rx,
        wanted,
        seen,
        ping,
        next_ping: ping.map(|p| Instant::now() + p),
        close_after_state: q.get("closeafter").map(String::as_str) == Some("state"),
        done: false,
        ends: Instant::now() + MAX_LIFETIME,
        _open: open,
    };

    let events = stream::unfold(conn, |mut c| async move {
        loop {
            if c.done || Instant::now() >= c.ends {
                return None;
            }
            let quiet = async {
                match c.next_ping {
                    Some(at) => tokio::time::sleep_until(at.into()).await,
                    None => std::future::pending().await,
                }
            };
            let left = c.ends.saturating_duration_since(Instant::now());
            tokio::select! {
                got = c.rx.recv() => match got {
                    Ok(a) if a != c.acct => continue,
                    Ok(_) | Err(RecvError::Lagged(_)) => {} // changed (or we missed some): look at the states
                    Err(RecvError::Closed) => return None,
                },
                _ = quiet => {
                    let secs = c.ping.map_or(0, |p| p.as_secs());
                    c.next_ping = c.ping.map(|p| Instant::now() + p);
                    return Some((Ok::<_, Infallible>(Event::default().event("ping").data(json!({"interval": secs}).to_string())), c));
                }
                _ = tokio::time::sleep(left) => return None,
            }
            let (store, acct) = (c.j.store.clone(), c.acct);
            let now = blocking(move || states(&store, acct)).await;
            let mut changed = Map::new();
            for (name, state) in &now {
                if c.wanted.as_ref().is_some_and(|w| !w.contains(*name))
                    || c.seen.get(name) == Some(state)
                {
                    continue;
                }
                changed.insert(name.to_string(), Value::String(state.clone()));
            }
            c.seen = now;
            if changed.is_empty() {
                continue;
            }
            c.done = c.close_after_state;
            c.next_ping = c.ping.map(|p| Instant::now() + p); // an event counts as a sign of life too
            let data = json!({"@type": "StateChange", "changed": {account_id(c.acct): changed}});
            return Some((
                Ok(Event::default().event("state").data(data.to_string())),
                c,
            ));
        }
    });
    let mut r = Sse::new(events).into_response();
    r.headers_mut()
        .insert("x-accel-buffering", "no".parse().unwrap()); // nginx-style proxies must not buffer it either
    r
}
