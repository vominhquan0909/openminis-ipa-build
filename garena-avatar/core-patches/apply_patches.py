#!/usr/bin/env python3
"""Transform a fresh clone of Yakayna/Garena-Avatar-Changer (pinned
f22f41f) into our clean iOS core.

Run from the clone root. The workflow copies core-patches/{net,ffi}.rs
into src/ first; this script copies the rest of our files itself and
asserts every lock is present, failing loudly instead of silently
skipping one.

What changes:
- backend.rs  -> our clean-room GXX state machine (no sign_cos.wasm)
- crypto.rs   -> our MD5/SHA-256/XTEA
- proto.rs    -> our protobuf wire codec
- api.rs      -> our JSON/base64, captcha session TTL + cap
- net.rs      -> our hardcoded Garena host allowlist (asserted)
- ffi.rs      -> our C FFI for the SwiftUI shell
- Cargo.toml  -> drop wasmi/getrandom/serde/serde_json/base64,
                 image narrowed to jpeg/png, staticlib for iOS
- http.rs     -> reject CRLF in path/content-type (header injection)
- client.rs   -> cap upload chunk loop
"""
import pathlib
import shutil
import sys

root = pathlib.Path.cwd()
patches = root.parent / "garena-avatar" / "core-patches"


def patch(path, old, new):
    text = (root / path).read_text()
    if old not in text:
        sys.exit(f"PATCH FAILED: anchor not found in {path}:\n{old}")
    (root / path).write_text(text.replace(old, new, 1))
    print(f"patched {path}")


def copy_ours(name):
    src = patches / name
    if not src.exists():
        sys.exit(f"PATCH FAILED: our file missing: {src}")
    shutil.copyfile(src, root / "src" / name)
    print(f"installed src/{name} (ours)")


# 1. Install our modules, replacing the wasm backend and upstream api.
for name in ("backend.rs", "crypto.rs", "proto.rs", "api.rs"):
    copy_ours(name)

# 2. Assert the allowlist net.rs really is ours (workflow copies it;
#    a forgotten copy must fail the build, not silently drop the lock).
net_rs = (root / "src" / "net.rs").read_text()
if "ALLOWED_ENDPOINTS" not in net_rs or "mconnect.gxx.garenanow.com" not in net_rs:
    sys.exit("PATCH FAILED: src/net.rs is not our allowlist version")
print("allowlist net.rs present")

# 3. Register our modules; drop the wasm pin module (no wasm anymore).
patch(
    "src/lib.rs",
    "pub mod image_processing;\nmod net;",
    "pub mod image_processing;\nmod crypto;\nmod ffi;\nmod net;\nmod proto;",
)

# 4. Dependencies: no wasmi/getrandom/serde/base64, image jpeg/png only,
#    exact versions, staticlib for iOS linking.
patch(
    "Cargo.toml",
    """[dependencies]
base64 = "0.22"
getrandom = "0.2"
image = { version = "0.25.10", default-features = false, features = ["jpeg", "png", "webp", "gif", "bmp"] }
serde = { version = "1", features = ["derive"] }
serde_json = "1"
# portable-dispatch avoids the recursive tail-call executor path, which
# overflowed worker-thread stacks on a real ARM64 Android device.
wasmi = { version = "2.0.6", default-features = false, features = ["stable", "std", "validate", "portable-dispatch"] }""",
    """[dependencies]
# Our clean core: the only remaining crate is the image codec.
# Protocol, crypto, JSON and base64 are hand-written in src/.
image = { version = "=0.25.10", default-features = false, features = ["jpeg", "png"] }""",
)
patch(
    "Cargo.toml",
    'crate-type = ["cdylib", "rlib"]',
    'crate-type = ["cdylib", "rlib", "staticlib"]',
)
# Android JNI is not part of the iOS build; keep the lockfile lean.
patch(
    "Cargo.toml",
    """
[target.'cfg(target_os = "android")'.dependencies]
jni = "0.21.1"
""",
    "\n",
)

# 5. http.rs: reject CRLF in request path / content-type.
patch(
    "src/http.rs",
    """fn request(
    host: &str,
    port: u16,
    head: &[u8],""",
    """fn reject_crlf(value: &str) -> CoreResult<()> {
    if value.contains('\\r') || value.contains('\\n') {
        return Err(AvatarError::IntegrityError);
    }
    Ok(())
}

fn request(
    host: &str,
    port: u16,
    head: &[u8],""",
)
patch(
    "src/http.rs",
    """    timeout: Duration,
) -> CoreResult<HttpResponse> {
    let host_header = host_header(host, port);
    let head = format!(
        "POST {path} HTTP/1.1""",
    """    timeout: Duration,
) -> CoreResult<HttpResponse> {
    reject_crlf(path)?;
    reject_crlf(content_type)?;
    let host_header = host_header(host, port);
    let head = format!(
        "POST {path} HTTP/1.1""",
)
patch(
    "src/http.rs",
    """pub fn get(host: &str, port: u16, path: &str, timeout: Duration) -> CoreResult<HttpResponse> {
    let host_header = host_header(host, port);""",
    """pub fn get(host: &str, port: u16, path: &str, timeout: Duration) -> CoreResult<HttpResponse> {
    reject_crlf(path)?;
    let host_header = host_header(host, port);""",
)

# 6. client.rs: cap the upload chunk loop so a misbehaving peer cannot
#    keep the app uploading forever.
patch(
    "src/client.rs",
    "        while self.backend.stage()? == STAGE_UPLOAD {",
    """        let mut chunks_sent = 0usize;
        while self.backend.stage()? == STAGE_UPLOAD {
            chunks_sent += 1;
            if chunks_sent > 512 {
                return Err(AvatarError::ServerError);
            }""",
)

# 7. The closed module must not be linked anymore: backend.rs is ours
#    and must not reference the wasm bytes.
backend_rs = (root / "src" / "backend.rs").read_text()
if "sign_cos" in backend_rs or "wasmi" in backend_rs:
    sys.exit("PATCH FAILED: backend.rs still references the closed module")
print("backend.rs is clean-room, no wasm reference")

# 8. Network diagnostics: carry stage + OS error detail to the UI so a
#    live failure says where it stuck (dns/connect/send/read/upload),
#    instead of one generic network_error. No credentials in details:
#    only operation names, Garena hostnames and io::Error text.
patch(
    "src/error.rs",
    "    NetworkError,",
    "    NetworkError,\n    NetworkDetail(String),",
)
patch(
    "src/error.rs",
    '            Self::NetworkError => "network_error",',
    '            Self::NetworkError => "network_error",\n            Self::NetworkDetail(_) => "network_error",',
)
patch(
    "src/error.rs",
    """    /// Maps a status code returned by the signing backend.""",
    """    pub fn detail(&self) -> Option<&str> {
        match self {
            Self::NetworkDetail(message) => Some(message),
            Self::Internal(message) => Some(message),
            _ => None,
        }
    }

    /// Maps a status code returned by the signing backend.""",
)
patch(
    "src/gxx.rs",
    "let stream = connect_tcp(host, port, timeout).map_err(|_| AvatarError::NetworkError)?;",
    "let stream = connect_tcp(host, port, timeout)\n            .map_err(|err| AvatarError::NetworkDetail(format!(\"gxx connect: {err}\")))?;",
)
patch(
    "src/gxx.rs",
    """        self.stream
            .write_all(packet)
            .map_err(|_| AvatarError::NetworkError)""",
    """        self.stream.write_all(packet).map_err(|err| {
            AvatarError::NetworkDetail(format!("gxx send {} bytes: {err}", packet.len()))
        })""",
)
patch(
    "src/gxx.rs",
    "                Ok(0) => return Err(AvatarError::NetworkError),",
    '                Ok(0) => return Err(AvatarError::NetworkDetail(\"gxx read: server closed connection\".into())),',
)
patch(
    "src/gxx.rs",
    "                Err(_) => return Err(AvatarError::NetworkError),",
    '                Err(err) => return Err(AvatarError::NetworkDetail(format!(\"gxx read: {err}\"))),',
)

# 9. Mandatory diagnostics everywhere else: no plain NetworkError may
#    reach the UI. http.rs stages, gxx timeouts, and client round
#    context (wanted/encrypted/bytes/frames) all carry detail text.
patch(
    "src/error.rs",
    "    pub fn detail(&self) -> Option<&str> {",
    """    pub fn with_context(self, context: String) -> Self {
        match self {
            Self::NetworkDetail(message) => Self::NetworkDetail(format!("{context}: {message}")),
            Self::NetworkError => Self::NetworkDetail(context),
            other => other,
        }
    }

    pub fn detail(&self) -> Option<&str> {""",
)

def replace_all(path, old, new, minimum=1):
    text = (root / path).read_text()
    count = text.count(old)
    if count < minimum:
        sys.exit(f"PATCH FAILED: anchor x{count} in {path}:\n{old}")
    (root / path).write_text(text.replace(old, new))
    print(f"patched {path} x{count}")


# gxx.rs remaining plain errors: socket timeouts + read with buffer size.
replace_all(
    "src/gxx.rs",
    ".map_err(|_| AvatarError::NetworkError)?;",
    ".map_err(|err| AvatarError::NetworkDetail(format!(\"gxx socket option: {err}\")))?;",
    minimum=3,
)
patch(
    "src/gxx.rs",
    '                Ok(0) => return Err(AvatarError::NetworkDetail("gxx read: server closed connection".into())),',
    '                Ok(0) => return Err(AvatarError::NetworkDetail(format!("gxx read: server closed connection after {} buffered bytes", self.buffered.len()))),',
)
patch(
    "src/gxx.rs",
    '                Err(err) => return Err(AvatarError::NetworkDetail(format!("gxx read: {err}"))),',
    '                Err(err) => return Err(AvatarError::NetworkDetail(format!("gxx read ({} buffered bytes): {err}", self.buffered.len()))),',
)

# http.rs: every plain NetworkError becomes a staged detail. The
# anchors are identical map_err lines, so label them by position:
# connect, read-timeout, write-timeout, write head, write body, flush,
# read body, read line x2, chunk body, chunk crlf, read to end.
_http_labels = [
    "http connect",
    "http socket option",
    "http socket option",
    "http send head",
    "http send body",
    "http flush",
    "http read body",
    "http read line",
    "http read chunk",
    "http read chunk crlf",
    "http read to end",
]
_http_text = (root / "src/http.rs").read_text()
_http_anchor = "AvatarError::NetworkError"
if _http_text.count(_http_anchor) != len(_http_labels) + 1:
    sys.exit(
        "PATCH FAILED: http.rs plain NetworkError count "
        f"{_http_text.count(_http_anchor)} != {len(_http_labels)}"
    )
for _label in _http_labels:
    _http_text = _http_text.replace(
        ".map_err(|_| AvatarError::NetworkError)?",
        f'.map_err(|err| AvatarError::NetworkDetail(format!("{_label}: {{err}}")))?',
        1,
    )
_http_text = _http_text.replace(
    "return Err(AvatarError::NetworkError);",
    'return Err(AvatarError::NetworkDetail("http read line: server closed connection".into()));',
    1,
)
if "AvatarError::NetworkError" in _http_text:
    sys.exit("PATCH FAILED: http.rs still has plain NetworkError")
(root / "src/http.rs").write_text(_http_text)
print("patched src/http.rs diagnostics")

# client.rs: wrap send/read errors with round context so the detail
# says which login round, how many bytes were sent, frames read.
patch(
    "src/client.rs",
    """        connection.send(packet)?;

        for _ in 0..MAX_FRAMES {
            let frame = self
                .connection
                .as_mut()
                .ok_or(AvatarError::Internal("GXX connection disappeared".into()))?
                .read_frame()?;""",
    """        let wanted_name = match wanted {
            Wanted::Login => "login",
            Wanted::Update => "update",
        };
        connection.send(packet).map_err(|err| {
            err.with_context(format!(
                "gxx {wanted_name} send {} bytes encrypted={encrypted}",
                packet.len()
            ))
        })?;

        for frame_index in 0..MAX_FRAMES {
            let frame = self
                .connection
                .as_mut()
                .ok_or(AvatarError::Internal("GXX connection disappeared".into()))?
                .read_frame()
                .map_err(|err| {
                    err.with_context(format!(
                        "gxx {wanted_name} read after sending {} bytes encrypted={encrypted} frames_read={frame_index}",
                        packet.len()
                    ))
                })?;""",
)

# client.rs: upload HTTP failures must carry stage + status + a short,
# sanitised body snippet. Status -8 from the backend used to surface as
# a bare "bad response" with no way to tell header stage from chunk
# stage or see what Garena actually replied.
patch(
    "src/client.rs",
    """        let code = self
            .backend
            .upload_header(response.status, &response.body)?;
        if code != CODE_OK {
            return Err(AvatarError::from_status(code));
        }""",
    """        let code = self
            .backend
            .upload_header(response.status, &response.body)?;
        if code != CODE_OK {
            return Err(AvatarError::NetworkDetail(format!(
                "http upload header: status {} body {}",
                response.status,
                body_snippet(&response.body)
            )));
        }""",
)
patch(
    "src/client.rs",
    """            let code = self
                .backend
                .upload_chunk_reply(response.status, &response.body)?;
            if code != CODE_OK {
                return Err(AvatarError::from_status(code));
            }""",
    """            let code = self
                .backend
                .upload_chunk_reply(response.status, &response.body)?;
            if code != CODE_OK {
                return Err(AvatarError::NetworkDetail(format!(
                    "http upload chunk: status {} body {}",
                    response.status,
                    body_snippet(&response.body)
                )));
            }""",
)
patch(
    "src/client.rs",
    "/// Mirrors `extractBoundary` from the reference `lib/upload.js`.",
    """/// Short printable snippet of an HTTP error body for diagnostics.
/// Long hex runs (tokens, filenames) are masked so nothing sensitive
/// reaches a screenshot.
fn body_snippet(body: &[u8]) -> String {
    let text: String = body
        .iter()
        .take(160)
        .map(|byte| {
            if byte.is_ascii_graphic() || *byte == b' ' {
                *byte as char
            } else {
                '.'
            }
        })
        .collect();
    let mut out = String::new();
    let mut hex_run = 0usize;
    for ch in text.chars() {
        if ch.is_ascii_hexdigit() {
            hex_run += 1;
            if hex_run <= 8 {
                out.push(ch);
            } else if hex_run == 9 {
                out.push_str("...");
            }
        } else {
            hex_run = 0;
            out.push(ch);
        }
    }
    out
}

/// Mirrors `extractBoundary` from the reference `lib/upload.js`.""",
)

print("diagnostics patches applied")

print("all patches applied")
