//! Bounded in-memory sessions and login CSRF tokens.

use std::collections::{HashMap, HashSet};
use std::sync::Mutex;
use std::time::{Duration, Instant};

use base64::Engine;
use base64::engine::general_purpose::URL_SAFE_NO_PAD;
use rand_core::{OsRng, RngCore};
use ring::digest;
use zeroize::Zeroizing;

use crate::web::accounts::Role;

/// Safe session error.
#[derive(Clone, Copy, Debug, PartialEq, Eq)]
pub enum SessionError {
    /// The service reached a bounded session limit.
    Busy,
    /// Random token generation failed.
    Random,
}

impl SessionError {
    /// Safe message.
    pub fn message(self) -> &'static str {
        match self {
            Self::Busy => "too many web sessions",
            Self::Random => "cannot generate a web session",
        }
    }
}

impl std::fmt::Display for SessionError {
    fn fmt(&self, formatter: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        formatter.write_str(self.message())
    }
}

impl std::error::Error for SessionError {}

/// Newly issued session material. The token is sent only in the cookie.
pub struct SessionToken {
    /// Cookie value.
    pub session_id: String,
    /// Per-session CSRF token.
    pub csrf: String,
}

/// Session projection returned after validation.
#[derive(Clone)]
pub struct SessionInfo {
    /// Login.
    pub username: String,
    /// Role.
    pub role: Role,
    /// Per-session CSRF token.
    pub csrf: String,
}

struct Session {
    username: String,
    role: Role,
    csrf: Zeroizing<String>,
    created: Instant,
    last_seen: Instant,
}

/// Bounded in-memory session store.
pub struct SessionStore {
    sessions: Mutex<HashMap<[u8; 32], Session>>,
    sse: Mutex<HashSet<[u8; 32]>>,
    max: usize,
    per_account: usize,
    idle: Duration,
    absolute: Duration,
}

impl SessionStore {
    /// Creates a store with explicit limits.
    pub fn new(max: usize, per_account: usize, idle: Duration, absolute: Duration) -> Self {
        Self {
            sessions: Mutex::new(HashMap::new()),
            sse: Mutex::new(HashSet::new()),
            max,
            per_account,
            idle,
            absolute,
        }
    }

    /// Adds a session, evicting the oldest session of the same account when
    /// that account's per-account limit is reached.
    pub fn create(&self, username: &str, role: Role) -> Result<SessionToken, SessionError> {
        let session_id = random_token()?;
        let csrf = random_token()?;
        let key_bytes = session_key(&session_id);
        let now = Instant::now();
        let mut sessions = self.sessions.lock().map_err(|_| SessionError::Busy)?;
        self.cleanup_locked(&mut sessions, now);
        let same_account: Vec<[u8; 32]> = sessions
            .iter()
            .filter(|(_, session)| session.username == username)
            .map(|(key, _)| *key)
            .collect();
        if same_account.len() >= self.per_account
            && let Some(oldest) = same_account
                .into_iter()
                .min_by_key(|key| sessions.get(key).map(|session| session.created))
        {
            sessions.remove(&oldest);
        }
        if sessions.len() >= self.max {
            return Err(SessionError::Busy);
        }
        sessions.insert(
            key_bytes,
            Session {
                username: username.to_owned(),
                role,
                csrf: Zeroizing::new(csrf.clone()),
                created: now,
                last_seen: now,
            },
        );
        Ok(SessionToken { session_id, csrf })
    }

    /// Returns a valid session and refreshes its idle timer.
    pub fn lookup(&self, session_id: &str) -> Option<SessionInfo> {
        let key_bytes = session_key(session_id);
        let now = Instant::now();
        let mut sessions = self.sessions.lock().ok()?;
        self.cleanup_locked(&mut sessions, now);
        let session = sessions.get_mut(&key_bytes)?;
        session.last_seen = now;
        Some(SessionInfo {
            username: session.username.clone(),
            role: session.role,
            csrf: session.csrf.to_string(),
        })
    }

    /// Checks a session without refreshing its idle timer (SSE).
    pub fn is_valid(&self, session_id: &str) -> bool {
        let key_bytes = session_key(session_id);
        let now = Instant::now();
        let Ok(mut sessions) = self.sessions.lock() else {
            return false;
        };
        self.cleanup_locked(&mut sessions, now);
        sessions.contains_key(&key_bytes)
    }

    /// Removes one session.
    pub fn revoke(&self, session_id: &str) {
        let key_bytes = session_key(session_id);
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.remove(&key_bytes);
        }
        if let Ok(mut sse) = self.sse.lock() {
            sse.remove(&key_bytes);
        }
    }

    /// Marks the session as having an open SSE stream. Returns false when one
    /// stream is already open for this session.
    pub fn begin_sse(&self, session_id: &str) -> bool {
        let key_bytes = session_key(session_id);
        self.sse
            .lock()
            .map(|mut sse| sse.insert(key_bytes))
            .unwrap_or(false)
    }

    /// Clears the SSE marker after the stream ends.
    pub fn end_sse(&self, session_id: &str) {
        let key_bytes = session_key(session_id);
        if let Ok(mut sse) = self.sse.lock() {
            sse.remove(&key_bytes);
        }
    }

    /// Removes all sessions.
    pub fn revoke_all(&self) {
        if let Ok(mut sessions) = self.sessions.lock() {
            sessions.clear();
        }
        if let Ok(mut sse) = self.sse.lock() {
            sse.clear();
        }
    }

    /// Removes all sessions of one account.
    pub fn revoke_account(&self, username: &str) {
        if let Ok(mut sessions) = self.sessions.lock() {
            let removed: Vec<[u8; 32]> = sessions
                .iter()
                .filter(|(_, session)| session.username == username)
                .map(|(key, _)| *key)
                .collect();
            for key in &removed {
                sessions.remove(key);
            }
            if let Ok(mut sse) = self.sse.lock() {
                for key in removed {
                    sse.remove(&key);
                }
            }
        }
    }

    /// Number of live sessions (diagnostics/tests).
    pub fn len(&self) -> usize {
        self.sessions
            .lock()
            .map(|sessions| sessions.len())
            .unwrap_or(0)
    }

    /// Whether there are no sessions.
    pub fn is_empty(&self) -> bool {
        self.len() == 0
    }

    fn cleanup_locked(&self, sessions: &mut HashMap<[u8; 32], Session>, now: Instant) {
        let expired: Vec<[u8; 32]> = sessions
            .iter()
            .filter(|(_, session)| {
                now.duration_since(session.last_seen) >= self.idle
                    || now.duration_since(session.created) >= self.absolute
            })
            .map(|(key, _)| *key)
            .collect();
        for key in &expired {
            sessions.remove(key);
        }
        if !expired.is_empty()
            && let Ok(mut sse) = self.sse.lock()
        {
            for key in expired {
                sse.remove(&key);
            }
        }
    }
}

/// Short-lived login CSRF tokens, bounded and time-limited.
pub struct LoginTokens {
    tokens: Mutex<HashMap<String, Instant>>,
    ttl: Duration,
    max: usize,
}

impl LoginTokens {
    /// Creates a bounded token store.
    pub fn new(ttl: Duration, max: usize) -> Self {
        Self {
            tokens: Mutex::new(HashMap::new()),
            ttl,
            max,
        }
    }

    /// Issues one token and returns it.
    pub fn issue(&self) -> Result<String, SessionError> {
        let token = random_token()?;
        let now = Instant::now();
        let mut tokens = self.tokens.lock().map_err(|_| SessionError::Busy)?;
        tokens.retain(|_, created| now.duration_since(*created) < self.ttl);
        if tokens.len() >= self.max {
            return Err(SessionError::Busy);
        }
        tokens.insert(token.clone(), now);
        Ok(token)
    }

    /// Consumes one token; returns false for unknown, expired or replayed.
    pub fn consume(&self, token: &str) -> bool {
        let now = Instant::now();
        let Ok(mut tokens) = self.tokens.lock() else {
            return false;
        };
        tokens.retain(|_, created| now.duration_since(*created) < self.ttl);
        let mut matched = None;
        for candidate in tokens.keys() {
            if constant_time_equal(candidate.as_bytes(), token.as_bytes()) {
                matched = Some(candidate.clone());
                break;
            }
        }
        matched.is_some_and(|candidate| tokens.remove(&candidate).is_some())
    }
}

fn random_token() -> Result<String, SessionError> {
    let mut bytes = [0_u8; 32];
    OsRng
        .try_fill_bytes(&mut bytes)
        .map_err(|_| SessionError::Random)?;
    Ok(URL_SAFE_NO_PAD.encode(bytes))
}

fn session_key(session_id: &str) -> [u8; 32] {
    let key = digest::digest(&digest::SHA256, session_id.as_bytes());
    let mut key_bytes = [0_u8; 32];
    key_bytes.copy_from_slice(key.as_ref());
    key_bytes
}

fn constant_time_equal(left: &[u8], right: &[u8]) -> bool {
    if left.len() != right.len() {
        return false;
    }
    let mut difference = 0_u8;
    for (left, right) in left.iter().zip(right.iter()) {
        difference |= left ^ right;
    }
    difference == 0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn role() -> Role {
        Role::Admin
    }

    #[test]
    fn session_eviction_and_revocation_are_bounded() {
        let store = SessionStore::new(2, 1, Duration::from_secs(60), Duration::from_secs(600));
        let first = store.create("alice", role()).expect("first session");
        assert!(store.lookup(&first.session_id).is_some());
        let second = store.create("alice", role()).expect("second session");
        assert!(store.lookup(&first.session_id).is_none());
        assert!(store.lookup(&second.session_id).is_some());
        let third = store.create("bob", role()).expect("third session");
        assert_eq!(store.len(), 2);
        store.revoke_account("alice");
        assert!(store.lookup(&second.session_id).is_none());
        assert!(store.lookup(&third.session_id).is_some());
        assert!(store.begin_sse(&third.session_id));
        assert!(!store.begin_sse(&third.session_id));
        store.end_sse(&third.session_id);
        assert!(store.begin_sse(&third.session_id));
        store.revoke_all();
        assert!(store.lookup(&third.session_id).is_none());
    }

    #[test]
    fn session_idle_timeout_is_enforced() {
        let store = SessionStore::new(4, 4, Duration::from_millis(20), Duration::from_secs(60));
        let token = store.create("alice", role()).expect("session");
        std::thread::sleep(Duration::from_millis(40));
        assert!(store.lookup(&token.session_id).is_none());
    }

    #[test]
    fn login_tokens_are_one_shot() {
        let tokens = LoginTokens::new(Duration::from_secs(5), 4);
        let token = tokens.issue().expect("token");
        assert!(tokens.consume(&token));
        assert!(!tokens.consume(&token));
        assert!(!tokens.consume("not-a-token"));
    }
}
