//! Bounded client for the public M11 writer socket.

use std::path::{Path, PathBuf};
use std::sync::Arc;
use std::sync::atomic::{AtomicU64, Ordering};
use std::time::Duration;

use serde_json::{Value, json};
use tokio::io::{AsyncBufReadExt, AsyncWriteExt, BufReader};
use tokio::net::UnixStream;
use tokio::sync::Semaphore;

use crate::control_protocol::{API_VERSION, ApiError, ErrorCode, Response};

const READ_TIMEOUT: Duration = Duration::from_secs(6);
const CONNECT_TIMEOUT: Duration = Duration::from_secs(2);
const MAX_LINE_BYTES: usize = 64 * 1024;

/// A bounded, request-per-connection writer client.
pub struct ControlClient {
    socket: PathBuf,
    permits: Arc<Semaphore>,
    next_id: AtomicU64,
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
        let result = self.exchange(&request).await;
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

    async fn exchange(&self, request: &Value) -> Result<Value, ApiError> {
        let mut stream = tokio::time::timeout(CONNECT_TIMEOUT, UnixStream::connect(&self.socket))
            .await
            .map_err(|_| ApiError::new(ErrorCode::Timeout, "writer connect timeout"))?
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer is unavailable"))?;
        let line = serde_json::to_string(request)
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
        let mut response = Vec::with_capacity(1024);
        tokio::time::timeout(READ_TIMEOUT, async {
            loop {
                let (length, complete) = {
                    let available = reader
                        .fill_buf()
                        .await
                        .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer read failed"))?;
                    if available.is_empty() {
                        return Err(ApiError::new(
                            ErrorCode::Unavailable,
                            "writer closed the connection",
                        ));
                    }
                    let newline = available.iter().position(|byte| *byte == b'\n');
                    let length = newline.map_or(available.len(), |position| position + 1);
                    if response.len() + length > MAX_LINE_BYTES {
                        return Err(ApiError::new(
                            ErrorCode::Unavailable,
                            "writer response is too large",
                        ));
                    }
                    response.extend_from_slice(&available[..length]);
                    (length, newline.is_some())
                };
                reader.consume(length);
                if complete {
                    break;
                }
            }
            Ok::<(), ApiError>(())
        })
        .await
        .map_err(|_| ApiError::new(ErrorCode::Timeout, "writer response timeout"))??;
        if response.is_empty() {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer response is invalid",
            ));
        }
        let response: Response = serde_json::from_slice(&response)
            .map_err(|_| ApiError::new(ErrorCode::Unavailable, "writer response is invalid"))?;
        if response.v != API_VERSION {
            return Err(ApiError::new(
                ErrorCode::Unavailable,
                "writer protocol version is not supported",
            ));
        }
        if response.ok {
            Ok(response.result.unwrap_or(Value::Null))
        } else {
            Err(response
                .error
                .unwrap_or_else(|| ApiError::new(ErrorCode::Internal, "writer returned an error")))
        }
    }
}
