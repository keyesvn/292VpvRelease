//! The real `Transport`: shared `reqwest` client for manifest and installer.
//!
//! Kept separate from the pure logic in [`super::updater`] so the update flow
//! stays testable with a fake transport. The only thing this module adds is
//! network I/O plus the limits it must enforce while reading.

use std::io::Write;
use std::path::Path;
use std::time::Duration;

use vpn_proto::ErrorCode;

use super::updater::Transport;

/// Redirects are followed (GitHub release assets redirect to a CDN), but every
/// hop is still HTTPS and the body is capped, so an endless redirect chain or a
/// huge response cannot be used against us.
const MAX_REDIRECTS: usize = 5;

pub struct HttpTransport {
    client: reqwest::Client,
}

impl HttpTransport {
    pub fn new() -> Result<Self, ErrorCode> {
        let client = reqwest::Client::builder()
            .https_only(true)
            .redirect(reqwest::redirect::Policy::limited(MAX_REDIRECTS))
            .connect_timeout(Duration::from_secs(15))
            // No overall timeout: a 300 MB installer over a slow link is
            // legitimate. The read loop below enforces the size limit instead.
            .build()
            .map_err(|e| ErrorCode::Network(format!("tạo HTTP client: {e}")))?;
        Ok(Self { client })
    }
}

impl Default for HttpTransport {
    fn default() -> Self {
        Self::new().expect("reqwest client build")
    }
}

impl Transport for HttpTransport {
    async fn get_bytes(&self, url: &str, limit: u64) -> Result<Vec<u8>, ErrorCode> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| ErrorCode::Network(format!("GET {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(ErrorCode::Network(format!(
                "GET {url}: HTTP {}",
                response.status()
            )));
        }
        if let Some(len) = response.content_length() {
            if len > limit {
                return Err(ErrorCode::Network(format!(
                    "{url}: phản hồi {len} byte vượt giới hạn {limit}"
                )));
            }
        }

        let mut body = Vec::new();
        let mut stream = response.bytes_stream();
        use futures_util::StreamExt;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ErrorCode::Network(format!("đọc {url}: {e}")))?;
            if body.len() as u64 + chunk.len() as u64 > limit {
                return Err(ErrorCode::Network(format!(
                    "{url}: phản hồi vượt giới hạn {limit} byte"
                )));
            }
            body.extend_from_slice(&chunk);
        }
        Ok(body)
    }

    async fn download(
        &self,
        url: &str,
        dest: &Path,
        limit: u64,
        on_progress: &mut (dyn FnMut(u64) + Send),
    ) -> Result<(), ErrorCode> {
        let response = self
            .client
            .get(url)
            .send()
            .await
            .map_err(|e| ErrorCode::Network(format!("GET {url}: {e}")))?;
        if !response.status().is_success() {
            return Err(ErrorCode::Network(format!(
                "GET {url}: HTTP {}",
                response.status()
            )));
        }
        if let Some(len) = response.content_length() {
            if len > limit {
                return Err(ErrorCode::Network(format!(
                    "{url}: installer {len} byte vượt giới hạn {limit}"
                )));
            }
        }

        let mut file = std::fs::File::create(dest)
            .map_err(|e| ErrorCode::Internal(format!("tạo {}: {e}", dest.display())))?;
        let mut written = 0u64;
        let mut stream = response.bytes_stream();
        use futures_util::StreamExt;
        while let Some(chunk) = stream.next().await {
            let chunk = chunk.map_err(|e| ErrorCode::Network(format!("tải {url}: {e}")))?;
            written += chunk.len() as u64;
            if written > limit {
                return Err(ErrorCode::Network(format!(
                    "{url}: vượt giới hạn {limit} byte"
                )));
            }
            file.write_all(&chunk)
                .map_err(|e| ErrorCode::Internal(format!("ghi installer: {e}")))?;
            on_progress(written);
        }
        file.flush()
            .map_err(|e| ErrorCode::Internal(format!("flush installer: {e}")))?;
        Ok(())
    }
}
