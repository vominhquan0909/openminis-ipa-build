//! UI-facing change flow with pause/resume support for Garena captchas.
//! Written by us: JSON and base64 are hand-rolled here so the core needs
//! no serde/base64 crates (and no proc-macros) at all.

use crate::client::{AvatarClient, LoginOutcome};
use crate::error::{AvatarError, CoreResult};
use crate::http;
use std::collections::HashMap;
use std::sync::atomic::{AtomicU64, Ordering};
use std::sync::{Mutex, MutexGuard, OnceLock};
use std::time::{Duration, Instant};

const CAPTCHA_HOST: &str = "captcha.garena.com";
const CAPTCHA_PORT: u16 = 80;
const CAPTCHA_PATH_PREFIX: &str = "/image?key=";
const CAPTCHA_TIMEOUT: Duration = Duration::from_secs(15);
const MAX_MODEL_BYTES: usize = 32;
const SESSION_TTL: Duration = Duration::from_secs(10 * 60);
const MAX_SESSIONS: usize = 4;

struct Session {
    client: AvatarClient,
    image: Vec<u8>,
    model: String,
    captcha_key: String,
    created: Instant,
}

static SESSIONS: OnceLock<Mutex<HashMap<u64, Session>>> = OnceLock::new();
static NEXT_HANDLE: AtomicU64 = AtomicU64::new(1);

/// JSON returned to the iOS shell.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct ChangeResponse {
    pub ok: bool,
    pub code: String,
    pub handle: Option<u64>,
    pub captcha_image: Option<String>,
    pub detail: Option<String>,
}

impl ChangeResponse {
    fn done() -> Self {
        Self {
            ok: true,
            code: "done".to_string(),
            handle: None,
            captcha_image: None,
            detail: None,
        }
    }

    fn error(error: &AvatarError) -> Self {
        // Diagnostics are mandatory for network-shaped failures: a live
        // screenshot must always carry a detail line, never a bare code.
        let detail = error.detail().map(str::to_string).or_else(|| match error {
            AvatarError::NetworkError => {
                Some("network stage unknown (no detail from core)".to_string())
            }
            AvatarError::HttpError => Some("http stage: bad response from Garena".to_string()),
            AvatarError::CaptchaFetchError => {
                Some("captcha fetch stage: no image from captcha.garena.com".to_string())
            }
            AvatarError::ServerError => {
                Some("server stage: unexpected Garena reply".to_string())
            }
            _ => None,
        });
        Self {
            ok: false,
            code: error.code().to_string(),
            handle: None,
            captcha_image: None,
            detail,
        }
    }

    fn captcha(handle: u64, image: &[u8]) -> Self {
        Self {
            ok: false,
            code: "captcha_required".to_string(),
            handle: Some(handle),
            captcha_image: Some(base64_encode(image)),
            detail: None,
        }
    }

    pub fn to_json(&self) -> String {
        // code is always one of our static strings, captcha_image is
        // base64: neither needs JSON escaping.
        let mut out = format!(
            "{{\"ok\":{},\"code\":\"{}\"",
            if self.ok { "true" } else { "false" },
            self.code
        );
        if let Some(handle) = self.handle {
            out.push_str(&format!(",\"handle\":{handle}"));
        }
        if let Some(image) = &self.captcha_image {
            out.push_str(&format!(",\"captcha_image\":\"{image}\""));
        }
        if let Some(detail) = &self.detail {
            out.push_str(&format!(",\"detail\":\"{}\"", json_escape(detail)));
        }
        out.push('}');
        out
    }
}

fn json_escape(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for ch in value.chars() {
        match ch {
            '"' => out.push_str("\\\""),
            '\\' => out.push_str("\\\\"),
            c if (c as u32) < 0x20 => out.push_str(&format!("\\u{:04x}", c as u32)),
            c => out.push(c),
        }
    }
    out
}

fn base64_encode(data: &[u8]) -> String {
    const TABLE: &[u8; 64] = b"ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";
    let mut out = String::with_capacity(data.len().div_ceil(3) * 4);
    for chunk in data.chunks(3) {
        let b = [
            chunk[0] as u32,
            *chunk.get(1).unwrap_or(&0) as u32,
            *chunk.get(2).unwrap_or(&0) as u32,
        ];
        let n = (b[0] << 16) | (b[1] << 8) | b[2];
        out.push(TABLE[(n >> 18) as usize & 63] as char);
        out.push(TABLE[(n >> 12) as usize & 63] as char);
        out.push(if chunk.len() > 1 {
            TABLE[(n >> 6) as usize & 63] as char
        } else {
            '='
        });
        out.push(if chunk.len() > 2 {
            TABLE[n as usize & 63] as char
        } else {
            '='
        });
    }
    out
}

pub fn change_avatar(account: &str, password: &str, image: &[u8], model: &str) -> ChangeResponse {
    if account.trim().is_empty() || password.is_empty() || image.is_empty() {
        return ChangeResponse::error(&AvatarError::InvalidArgument);
    }
    let model = sanitize_model(model);
    let mut client = match AvatarClient::new() {
        Ok(client) => client,
        Err(error) => return ChangeResponse::error(&error),
    };
    match client.login(account, password) {
        Ok(LoginOutcome::LoggedIn) => finish_avatar_change(client, image, &model),
        Ok(LoginOutcome::CaptchaRequired { captcha_key }) => {
            create_captcha_session(client, image, &model, captcha_key)
        }
        Err(error) => ChangeResponse::error(&error),
    }
}

pub fn continue_captcha(handle: u64, answer: &str) -> ChangeResponse {
    let answer = answer.trim();
    if answer.is_empty() {
        return ChangeResponse::error(&AvatarError::InvalidArgument);
    }
    let Some(mut session) = take_session(handle) else {
        return ChangeResponse::error(&AvatarError::InvalidState);
    };
    match session.client.submit_captcha(&session.captcha_key, answer) {
        Ok(LoginOutcome::LoggedIn) => {
            finish_avatar_change(session.client, &session.image, &session.model)
        }
        Ok(LoginOutcome::CaptchaRequired { captcha_key }) => {
            match fetch_captcha_image(&captcha_key) {
                Ok(image) => {
                    session.captcha_key = captcha_key;
                    session.created = Instant::now();
                    store_session(handle, session);
                    ChangeResponse::captcha(handle, &image)
                }
                Err(error) => ChangeResponse::error(&error),
            }
        }
        Err(error) => ChangeResponse::error(&error),
    }
}

pub fn cancel(handle: u64) {
    let _ = take_session(handle);
}

fn finish_avatar_change(mut client: AvatarClient, image: &[u8], model: &str) -> ChangeResponse {
    match client.change_avatar(image, model) {
        Ok(()) => ChangeResponse::done(),
        Err(error) => ChangeResponse::error(&error),
    }
}

fn create_captcha_session(
    client: AvatarClient,
    image: &[u8],
    model: &str,
    captcha_key: String,
) -> ChangeResponse {
    let captcha_image = match fetch_captcha_image(&captcha_key) {
        Ok(image) => image,
        Err(error) => return ChangeResponse::error(&error),
    };
    let handle = NEXT_HANDLE.fetch_add(1, Ordering::Relaxed);
    store_session(
        handle,
        Session {
            client,
            image: image.to_vec(),
            model: model.to_string(),
            captcha_key,
            created: Instant::now(),
        },
    );
    ChangeResponse::captcha(handle, &captcha_image)
}

fn fetch_captcha_image(key: &str) -> CoreResult<Vec<u8>> {
    let path = format!("{CAPTCHA_PATH_PREFIX}{}", encode_uri_component(key));
    let response = http::get(CAPTCHA_HOST, CAPTCHA_PORT, &path, CAPTCHA_TIMEOUT).map_err(
        |error| match error.detail() {
            Some(detail) => AvatarError::NetworkDetail(format!("captcha fetch: {detail}")),
            None => AvatarError::CaptchaFetchError,
        },
    )?;
    if response.status != 200 || response.body.is_empty() {
        return Err(AvatarError::CaptchaFetchError);
    }
    Ok(response.body)
}

fn sanitize_model(model: &str) -> String {
    let mut cleaned = String::with_capacity(MAX_MODEL_BYTES);
    for ch in model.chars() {
        let replacement = if ch.is_ascii_alphanumeric() || matches!(ch, '.' | '_' | '-') {
            ch
        } else {
            '_'
        };
        if cleaned.len() + replacement.len_utf8() > MAX_MODEL_BYTES {
            break;
        }
        cleaned.push(replacement);
    }
    if cleaned.is_empty() {
        "iPhone".to_string()
    } else {
        cleaned
    }
}

fn encode_uri_component(input: &str) -> String {
    let mut output = String::with_capacity(input.len() * 3);
    for byte in input.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'_' | b'.' | b'~') {
            output.push(byte as char);
        } else {
            output.push('%');
            const HEX: &[u8; 16] = b"0123456789ABCDEF";
            output.push(HEX[(byte >> 4) as usize] as char);
            output.push(HEX[(byte & 0x0f) as usize] as char);
        }
    }
    output
}

fn sessions() -> &'static Mutex<HashMap<u64, Session>> {
    SESSIONS.get_or_init(|| Mutex::new(HashMap::new()))
}

fn lock_sessions() -> MutexGuard<'static, HashMap<u64, Session>> {
    sessions()
        .lock()
        .unwrap_or_else(|poisoned| poisoned.into_inner())
}

fn prune_sessions(map: &mut HashMap<u64, Session>) {
    map.retain(|_, session| session.created.elapsed() < SESSION_TTL);
    while map.len() >= MAX_SESSIONS {
        // Drop the oldest session so abandoned captchas cannot pile up.
        let Some(oldest) = map
            .iter()
            .min_by_key(|(_, session)| session.created)
            .map(|(handle, _)| *handle)
        else {
            break;
        };
        map.remove(&oldest);
    }
}

fn store_session(handle: u64, session: Session) {
    let mut map = lock_sessions();
    prune_sessions(&mut map);
    map.insert(handle, session);
}

fn take_session(handle: u64) -> Option<Session> {
    let mut map = lock_sessions();
    prune_sessions(&mut map);
    map.remove(&handle)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn response_json_is_stable() {
        assert_eq!(ChangeResponse::done().to_json(), r#"{"ok":true,"code":"done"}"#);
        assert_eq!(
            ChangeResponse::error(&AvatarError::LoginRejected).to_json(),
            r#"{"ok":false,"code":"login_rejected"}"#
        );
        let captcha = ChangeResponse::captcha(9, b"png");
        assert_eq!(
            captcha.to_json(),
            r#"{"ok":false,"code":"captcha_required","handle":9,"captcha_image":"cG5n"}"#
        );
    }

    #[test]
    fn base64_vectors() {
        assert_eq!(base64_encode(b""), "");
        assert_eq!(base64_encode(b"f"), "Zg==");
        assert_eq!(base64_encode(b"fo"), "Zm8=");
        assert_eq!(base64_encode(b"foo"), "Zm9v");
        assert_eq!(base64_encode(b"foobar"), "Zm9vYmFy");
    }
}
