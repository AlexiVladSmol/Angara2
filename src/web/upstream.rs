//! The single upstream writer subscription and its reconnect loop.

use std::sync::Arc;
use std::time::Duration;

use crate::control_protocol::{ApiError, ErrorCode};
use crate::web::server::WebState;

const MIN_BACKOFF: Duration = Duration::from_secs(1);
const MAX_BACKOFF: Duration = Duration::from_secs(5);

/// Maintains exactly one upstream subscription for the whole web service.
pub(crate) async fn run(state: Arc<WebState>) {
    let mut backoff = MIN_BACKOFF;
    loop {
        let had_snapshot = state.hub().snapshot().is_some();
        let cursor = state.hub().latest();
        match state.control().subscribe(cursor).await {
            Ok(mut subscription) => {
                backoff = MIN_BACKOFF;
                state.hub().set_connected(true, None);
                let changed = state.hub().install_snapshot(subscription.snapshot.clone());
                if had_snapshot && !changed {
                    state.hub().resync(subscription.cursor, "writer_restarted");
                }
                loop {
                    match subscription.next().await {
                        Ok(Some(envelope)) => {
                            if let Some(event) = envelope.event {
                                state.hub().publish(event);
                            } else if let Some(cursor) = envelope.resync_cursor {
                                if state.refresh_snapshot().await.is_err() {
                                    state.hub().mark_stale();
                                }
                                state.hub().resync(cursor, "cursor_too_old");
                            }
                        }
                        Ok(None) => break,
                        Err(_) => break,
                    }
                }
                state
                    .hub()
                    .set_connected(false, Some("writer disconnected"));
                state.hub().resync(state.hub().latest(), "writer_restarted");
            }
            Err(error) => {
                state.hub().set_connected(false, Some(safe_error(&error)));
            }
        }
        tokio::time::sleep(backoff).await;
        backoff = (backoff * 2).min(MAX_BACKOFF);
    }
}

fn safe_error(error: &ApiError) -> &'static str {
    match error.code {
        ErrorCode::Busy => "writer busy",
        ErrorCode::Timeout => "writer timeout",
        ErrorCode::Unauthorized => "writer authorization failed",
        ErrorCode::Unavailable | ErrorCode::ShuttingDown => "writer unavailable",
        _ => "writer error",
    }
}
