//! Bounded client for the public M11 writer socket.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

use crate::control_protocol::{API_VERSION, ApiError, ErrorCode, EventEnvelope, Response};

const READ_TIMEOUT: Duration = Duration::from_secs(6);
const WRITE_TIMEOUT: Duration = Duration::from_secs(75);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LINE_BYTES: usize = 64 * 1024;

/// A bounded, request-per-connection writer client.
pub struct ControlClient {
    socket: PathBuf,
    permits: Arc<Semaphore>,
    next_id: AtomicU64,
}

/// One live upstream writer subscription.
pub struct Subscription {
    reader: BufReader<UnixStream>,
    /// Snapshot returned by the initial subscribe response.
    pub snapshot: Value,
    /// Event cursor at subscription start.
    pub cursor: u64,
}

impl Subscription {
    /// Reads the next event envelope, or `None` when the writer closed.
    pub async fn next(&mut self) -> Result<Option<EventEnvelope>, ApiError> {
        let Some(line) = read_line(&mut self.reader, None).await? else {
            return Ok(None);
        };
        let envelope: EventEnvelope = serde_json::from_slice(&line)
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer event is invalid"))?;
        if envelope.v != API_VERSION {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer event version is not supported",
            ));
        }
        Ok(Some(envelope))
    }
}

impl ControlClient {
    /// Creates a client with `max_concurrent` requests.
    pub fn new(socket: PathBuf, max_concurrent: usize) -> Self {
        Self {
            socket,
            permits: Arc::new(Semaphore::new(max_concurrent)),
            next_id: AtomicU64::new(1),
        }
    }

    /// Public writer socket path.
    pub fn socket(&self) -> &Path {
        &self.socket
    }

    /// Sends one typed read operation.
    pub async fn request(&self, op: &str, extra: Value) -> Result<Value, ApiError> {
        self.request_with_timeout(op, extra, READ_TIMEOUT, false)
            .await
    }

    /// Sends one typed write operation with the writer's write budget.
    pub async fn request_write(&self, op: &str, extra: Value) -> Result<Value, ApiError> {
        self.request_with_timeout(op, extra, WRITE_TIMEOUT, true)
            .await
    }

    /// Sends a write-budget operation that must not create `unknown_result`.
    ///
    /// `config.validate` is issued through the writer but does not modify any
    /// file, so a lost answer cannot have changed state.
    pub async fn request_validate(&self, op: &str, extra: Value) -> Result<Value, ApiError> {
        self.request_with_timeout(op, extra, WRITE_TIMEOUT, false)
            .await
    }

    async fn request_with_timeout(
        &self,
        op: &str,
        extra: Value,
        timeout: Duration,
        mutating: bool,
    ) -> Result<Value, ApiError> {
        let permit = Arc::clone(&self.permits)
            .try_acquire_owned()
            .map_err(|_| ApiError::new(ErrorCode::Busy, "web writer request budget is full"))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let mut request = json!({"v": API_VERSION, "id": id, "op": op});
        if let (Some(object), Value::Object(extra)) = (request.as_object_mut(), extra) {
            for (key, value) in extra {
                object.insert(key, value);
            }
        }
        let result = self.exchange(&request, timeout, mutating).await;
        drop(permit);
        result
    }

    /// Reads a snapshot.
    pub async fn snapshot(&self) -> Result<Value, ApiError> {
        self.request("snapshot", Value::Null).await
    }

    /// Reads a status projection.
    pub async fn status(&self) -> Result<Value, ApiError> {
        self.request("status", Value::Null).await
    }

    /// Opens the single long-lived writer subscription. The caller is
    /// responsible for enforcing the one-subscription budget.
    pub async fn subscribe(&self, cursor: u64) -> Result<Subscription, ApiError> {
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| ApiError::new(ErrorCode::Timeout, "writer connect timeout"))?
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer is unavailable"))?;
        let id = self.next_id.fetch_add(1, Ordering::Relaxed);
        let request = json!({
            "v": API_VERSION,
            "id": id,
            "op": "subscribe",
            "cursor": cursor,
        });
        let line = serde_json::to_string(&request)
            .map_err(|_| ApiError::new(ErrorCode::Internal, "cannot encode web request"))?;
        stream
            .write_all(line.as_bytes())
            .await
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer write failed"))?;
        stream
            .write_all(b"\n")
            .await
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer write failed"))?;
        let mut reader = BufReader::new(stream);
        let Some(response) = read_line(&mut reader, Some(READ_TIMEOUT)).await? else {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer closed the subscription",
            ));
        };
        let response: Response = serde_json::from_slice(&response)
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer response is invalid"))?;
        if response.v != API_VERSION {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer protocol version is not supported",
            ));
        }
        if !response.ok {
            return Err(response.error.unwrap_or_else(|| {
                ApiError::new(ErrorCode::Internal, "writer returned an error")
            }));
        }
        let Some(snapshot) = response.result else {
            return Err(ApiError::new(
                ErrorCode::Internal,
                "writer returned an empty snapshot",
            ));
        };
        Ok(Subscription {
            reader,
            snapshot,
            cursor: response.event_cursor,
        })
    }

    async fn exchange(
        &self,
        request: &Value,
        timeout: Duration,
        mutating: bool,
    ) -> Result<Value, ApiError> {
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| ApiError::new(ErrorCode::Timeout, "writer connect timeout"))?
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer is unavailable"))?;
        let line = serde_json::to_string(request)
            .map_err(|_| ApiError::new(ErrorCode::Internal, "cannot encode web request"))?;
        if stream.write_all(line.as_bytes()).await.is_err() {
            return Err(after_send(mutating, "writer write failed"));
        }
        if stream.write_all(b"\n").await.is_err() {
            return Err(after_send(mutating, "writer write failed"));
        }
        let mut reader = BufReader::new(stream);
        let response = match read_line(&mut reader, Some(timeout)).await {
            Ok(Some(response)) => response,
            Ok(None) => {
                return Err(after_send(mutating, "writer closed the connection"));
            }
            Err(error) => return Err(after_send_error(mutating, error)),
        };
        let response: Response = match serde_json::from_slice(&response) {
            Ok(response) => response,
            Err(_) => return Err(after_send(mutating, "writer response is invalid")),
        };
        if response.v != API_VERSION {
            return Err(after_send(
                mutating,
                "writer protocol version is not supported",
            ));
        }
        if response.ok {
            match response.result {
                Some(result) => Ok(result),
                None if mutating => Err(after_send(mutating, "writer returned an empty result")),
                None => Ok(Value::Null),
            }
        } else {
            Err(response
                .error
                .unwrap_or_else(|| ApiError::new(ErrorCode::Internal, "writer returned an error")))
        }
    }
}

/// Error after the request may have reached the writer.
fn after_send(mutating: bool, message: &str) -> ApiError {
    if mutating {
        ApiError::new(ErrorCode::UnknownResult, message)
    } else {
        ApiError::new(ErrorCode::Unavailable, message)
    }
}

fn after_send_error(mutating: bool, error: ApiError) -> ApiError {
    if mutating {
        ApiError::new(ErrorCode::UnknownResult, error.message)
    } else {
        error
    }
}

async fn read_line(
    reader: &mut BufReader<UnixStream>,
    timeout: Option<Duration>,
) -> Result<Option<Vec<u8>>, ApiError> {
    let mut line = Vec::with_capacity(1024);
    let read = async {
        loop {
            let (length, complete) = {
                let available = reader
                    .fill_buf()
                    .await
                    .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer read failed"))?;
                if available.is_empty() {
                    return Ok(None);
                }
                let newline = available.iter().position(|byte| *byte == b'\n');
                let length = newline.map_or(available.len(), |position| position + 1);
                if line.len() + length > MAX_LINE_BYTES {
                    return Err(ApiError::new(
                        ErrorCode::Unavailable,
                        "writer response is too large",
                    ));
                }
                line.extend_from_slice(&available[..length]);
                (length, newline.is_some())
            };
            reader.consume(length);
            if complete {
                return Ok(Some(()));
            }
        }
    };
    let result = match timeout {
        Some(timeout) => tokio::time::timeout(timeout, read)
            .await
            .map_err(|_| ApiError::new(ErrorCode::Timeout, "writer response timeout"))??,
        None => read.await?,
    };
    if result.is_none() {
        return if line.is_empty() {
            Ok(None)
        } else {
            Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer closed a partial line",
            ))
        };
    }
    Ok(Some(line))
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::time::{SystemTime, UNIX_EPOCH};
    use tokio::io::AsyncReadExt;
    use tokio::net::UnixListener;

    fn temp_socket() -> PathBuf {
        let nanos = SystemTime::now()
            .duration_since(UNIX_EPOCH)
            .map(|value| value.as_nanos())
            .unwrap_or(0);
        std::env::temp_dir().join(format!(
            "angara-control-{}-{nanos}.sock",
            std::process::id()
        ))
    }

    async fn delayed_writer(path: PathBuf) -> tokio::task::JoinHandle<()> {
        let listener = UnixListener::bind(&path).expect("bind test writer");
        tokio::spawn(async move {
            let Ok((mut stream, _)) = listener.accept().await else {
                return;
            };
            let mut buffer = [0_u8; 4096];
            let _ = stream.read(&mut buffer).await;
            tokio::time::sleep(Duration::from_millis(500)).await;
        })
    }

    #[tokio::test]
    async fn mutating_write_timeout_after_send_is_unknown_result() {
        let path = temp_socket();
        let writer = delayed_writer(path.clone()).await;
        let client = ControlClient::new(path.clone(), 1);
        let error = client
            .request_with_timeout(
                "block.set",
                json!({"username": "alice"}),
                Duration::from_millis(50),
                true,
            )
            .await
            .expect_err("timeout must fail");
        assert_eq!(error.code, ErrorCode::UnknownResult);
        writer.abort();
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn read_only_write_timeout_is_not_unknown_result() {
        let path = temp_socket();
        let writer = delayed_writer(path.clone()).await;
        let client = ControlClient::new(path.clone(), 1);
        let error = client
            .request_with_timeout(
                "config.validate",
                Value::Null,
                Duration::from_millis(50),
                false,
            )
            .await
            .expect_err("timeout must fail");
        assert_eq!(error.code, ErrorCode::Timeout);
        writer.abort();
        let _ = std::fs::remove_file(path);
    }

    #[tokio::test]
    async fn missing_socket_is_unavailable_before_send() {
        let path = temp_socket();
        let client = ControlClient::new(path, 1);
        let error = client
            .request_with_timeout("block.set", json!({}), Duration::from_millis(50), true)
            .await
            .expect_err("missing socket must fail");
        assert_eq!(error.code, ErrorCode::Unavailable);
    }
}
