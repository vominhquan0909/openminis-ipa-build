//! Clean-room GXX protocol state machine, written by us to replace the
//! original closed signing module. No WebAssembly, no third-party code:
//! crypto lives in `crypto.rs`, protobuf in `proto.rs`, both ours.
//!
//! Behaviour (packet layouts, stages, status codes) was recovered by
//! static analysis of the original module and is documented in
//! `bao-cao-rea-sign-cos.md`. The password is held only as its MD5 hex
//! after `start_login`; the plaintext is never stored, logged or written.

use crate::crypto;
use crate::error::CoreResult;
use crate::proto;
use std::time::{SystemTime, UNIX_EPOCH};

const GXX_HOST: &str = "mconnect.gxx.garenanow.com";
const GXX_PORT: u16 = 19000;
const UPLOAD_HOST: &str = "f.gxx.garenanow.com";
const UPLOAD_PATH: &str = "/upload";
const UPLOAD_TIMEOUT_MS: u64 = 20_000;
const CHUNK_SIZE: usize = 40_960;
const HEADER_MAGIC: u64 = 0x1100_011b;

const STAGE_IDLE: i32 = 0;
const STAGE_WAIT_256: i32 = 1;
const STAGE_WAIT_257: i32 = 2;
const STAGE_WAIT_278: i32 = 3;
const STAGE_READY_UPDATE: i32 = 4;
const STAGE_WAIT_UPLOAD_HEADER: i32 = 5;
const STAGE_UPLOADING: i32 = 6;
const STAGE_DONE: i32 = 7;
const STAGE_ERROR: i32 = 8;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadChunk {
    pub path: String,
    pub body: Vec<u8>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct UploadTarget {
    pub host: String,
    pub path: String,
    pub timeout_ms: u64,
}

fn fill_random(buf: &mut [u8]) {
    // arc4random_buf is part of libSystem on iOS/macOS, always available,
    // never fails, and is the OS CSPRNG. No crate needed.
    extern "C" {
        fn arc4random_buf(buf: *mut u8, nbytes: usize);
    }
    unsafe { arc4random_buf(buf.as_mut_ptr(), buf.len()) }
}

fn random16() -> [u8; 16] {
    let mut buf = [0u8; 16];
    fill_random(&mut buf);
    buf
}

fn random8() -> [u8; 8] {
    let mut buf = [0u8; 8];
    fill_random(&mut buf);
    buf
}

fn now_seconds() -> u64 {
    SystemTime::now()
        .duration_since(UNIX_EPOCH)
        .unwrap_or_default()
        .as_secs()
        & 0xffff_ffff
}

fn wipe(bytes: &mut [u8]) {
    for byte in bytes.iter_mut() {
        unsafe { std::ptr::write_volatile(byte, 0) }
    }
}

#[derive(Default)]
pub struct Backend {
    stage: i32,
    status: i32,
    seq: u64,
    account: Vec<u8>,
    md5hex: String,
    devicehex: String,
    k0: Option<[u8; 16]>,
    k1: Option<[u8; 16]>,
    k2: Option<[u8; 16]>,
    uid: i64,
    token: String,
    image: Vec<u8>,
    image_is_png: bool,
    filename: String,
    request_id: String,
    server_filename: String,
    chunk_index: usize,
    chunknum: usize,
    content_type: String,
    decoded_filename: Vec<u8>,
}

impl Backend {
    pub fn new() -> CoreResult<Self> {
        Ok(Self::default())
    }

    pub fn reset(&mut self) -> CoreResult<()> {
        let mut fresh = Self::default();
        std::mem::swap(self, &mut fresh);
        wipe(&mut fresh.account);
        wipe(unsafe { fresh.md5hex.as_bytes_mut() });
        Ok(())
    }

    pub fn version(&mut self) -> CoreResult<String> {
        Ok("1.0".to_string())
    }

    pub fn stage(&mut self) -> CoreResult<i32> {
        Ok(self.stage)
    }

    pub fn gxx_host(&mut self) -> CoreResult<(String, u16)> {
        Ok((GXX_HOST.to_string(), GXX_PORT))
    }

    pub fn upload_target(&mut self) -> CoreResult<UploadTarget> {
        Ok(UploadTarget {
            host: UPLOAD_HOST.to_string(),
            path: UPLOAD_PATH.to_string(),
            timeout_ms: UPLOAD_TIMEOUT_MS,
        })
    }

    pub fn upload_content_type(&mut self) -> CoreResult<String> {
        Ok(if self.content_type.is_empty() {
            "application/x-www-form-urlencoded".to_string()
        } else {
            self.content_type.clone()
        })
    }

    fn fail(&mut self, code: i32) -> (i32, Vec<u8>) {
        self.stage = STAGE_ERROR;
        self.status = code;
        (code, Vec::new())
    }

    fn build_frame(&mut self, cmd: u64, body: &[u8], encrypt_key: Option<[u8; 16]>) -> Vec<u8> {
        self.seq += 1;
        let mut header = Vec::new();
        proto::put_field_varint(&mut header, 1, HEADER_MAGIC);
        proto::put_field_varint(&mut header, 2, self.seq);
        proto::put_field_varint(&mut header, 3, 2);
        proto::put_field_varint(&mut header, 4, cmd);
        proto::put_field_varint(&mut header, 6, now_seconds());
        let mut payload = Vec::with_capacity(2 + header.len() + body.len());
        payload.extend_from_slice(&(header.len() as u16).to_be_bytes());
        payload.extend_from_slice(&header);
        payload.extend_from_slice(body);
        let payload = match encrypt_key {
            Some(key) => crypto::xtea_encrypt(&payload, &key, &random8()),
            None => payload,
        };
        let mut frame = Vec::with_capacity(4 + payload.len());
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    fn build_login_packet(&mut self, captcha: Option<(&str, &str)>) -> Vec<u8> {
        let k0 = random16();
        self.k0 = Some(k0);
        let mut inner = Vec::new();
        proto::put_field_varint(&mut inner, 1, 0);
        proto::put_field_varint(&mut inner, 2, 1);
        proto::put_field_bytes(&mut inner, 3, &self.account.clone());
        proto::put_field_varint(&mut inner, 4, 4353);
        proto::put_field_varint(&mut inner, 5, 283);
        if let Some((key, answer)) = captcha {
            proto::put_field_bytes(&mut inner, 7, key.as_bytes());
            proto::put_field_bytes(&mut inner, 8, answer.as_bytes());
        }
        let cipher = crypto::xtea_encrypt(&inner, &k0, &random8());
        let mut body = Vec::new();
        proto::put_field_bytes(&mut body, 1, &k0);
        proto::put_field_bytes(&mut body, 2, &cipher);
        self.stage = STAGE_WAIT_256;
        self.status = 0;
        self.build_frame(256, &body, None)
    }

    pub fn start_login(&mut self, account: &str, password: &str) -> CoreResult<(i32, Vec<u8>)> {
        if account.is_empty() || password.is_empty() {
            return Ok(self.fail(-5));
        }
        self.account = account.as_bytes().to_vec();
        self.md5hex = crypto::hex_lower(&crypto::md5(password.as_bytes()));
        let mut device_input = random16().to_vec();
        device_input.extend_from_slice(b"garena-avatar-device");
        self.devicehex = crypto::hex_lower(&crypto::sha256(&device_input));
        self.seq = 0;
        let packet = self.build_login_packet(None);
        Ok((0, packet))
    }

    pub fn generate_captcha_key(&mut self) -> CoreResult<String> {
        Ok(crypto::hex_lower(&random16()))
    }

    pub fn retry_with_captcha(
        &mut self,
        captcha_key: &str,
        answer: &str,
    ) -> CoreResult<(i32, Vec<u8>)> {
        if self.status != -6 || captcha_key.is_empty() || answer.is_empty() || self.account.is_empty() {
            return Ok((-2, Vec::new()));
        }
        let packet = self.build_login_packet(Some((captcha_key, answer)));
        Ok((0, packet))
    }

    pub fn handle_gxx_packet(
        &mut self,
        encrypted: bool,
        frame: &[u8],
    ) -> CoreResult<(i32, Vec<u8>)> {
        let Some((cmd, result, body)) = self.parse_frame(encrypted, frame) else {
            return Ok(match self.status {
                -4 => self.fail(-4),
                _ => self.fail(-3),
            });
        };
        match self.stage {
            STAGE_WAIT_256 => Ok(self.on_resp_256(cmd, result, &body)),
            STAGE_WAIT_257 => Ok(self.on_resp_257(cmd, result, &body)),
            STAGE_WAIT_278 => Ok(self.on_resp_278(cmd, result, &body)),
            STAGE_READY_UPDATE => Ok(self.on_resp_295(cmd, result, &body)),
            _ => Ok((1, Vec::new())),
        }
    }

    /// Returns (cmd, result, body). On parse failure sets self.status.
    fn parse_frame(&mut self, encrypted: bool, frame: &[u8]) -> Option<(u64, u64, Vec<u8>)> {
        if frame.len() < 4 {
            self.status = -3;
            return None;
        }
        let declared = u32::from_le_bytes(frame[..4].try_into().ok()?) as usize;
        let payload: Vec<u8> = if declared == frame.len() - 4 {
            frame[4..].to_vec()
        } else if declared == frame.len() {
            frame.to_vec()
        } else {
            self.status = -3;
            return None;
        };
        let payload = if encrypted {
            let Some(k2) = self.k2 else {
                self.status = -4;
                return None;
            };
            match crypto::xtea_decrypt(&payload, &k2) {
                Some(plain) => plain,
                None => {
                    self.status = -4;
                    return None;
                }
            }
        } else {
            payload
        };
        if payload.len() < 2 {
            self.status = -3;
            return None;
        }
        let header_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        if header_len + 2 > payload.len() {
            self.status = -3;
            return None;
        }
        let header = &payload[2..2 + header_len];
        let cmd = proto::find_varint(header, 4)?;
        let result = proto::find_varint(header, 5).unwrap_or(0);
        Some((cmd, result, payload[2 + header_len..].to_vec()))
    }

    fn on_resp_256(&mut self, cmd: u64, result: u64, body: &[u8]) -> (i32, Vec<u8>) {
        if cmd != 256 {
            return (1, Vec::new());
        }
        if result == 105 {
            return self.fail(-6);
        }
        if result != 0 {
            return self.fail(-7);
        }
        if self.k0.is_none() {
            return self.fail(-2);
        }
        let (Some(ksrv), Some(cipher)) =
            (proto::find_bytes(body, 1), proto::find_bytes(body, 2))
        else {
            return self.fail(-3);
        };
        if ksrv.len() != 16 {
            return self.fail(-3);
        }
        let mut ksrv_key = [0u8; 16];
        ksrv_key.copy_from_slice(ksrv);
        let Some(inner) = crypto::xtea_decrypt(cipher, &ksrv_key) else {
            return self.fail(-4);
        };
        let (Some(s1), Some(s2)) = (proto::find_bytes(&inner, 1), proto::find_bytes(&inner, 2))
        else {
            return self.fail(-3);
        };
        let (Ok(s1), Ok(s2)) = (std::str::from_utf8(s1), std::str::from_utf8(s2)) else {
            return self.fail(-3);
        };
        // K1 = SHA256(hex(SHA256(md5hex || S1)) || S2)[0..16]
        let step1 = crypto::hex_lower(&crypto::sha256(
            format!("{}{}", self.md5hex, s1).as_bytes(),
        ));
        let digest = crypto::sha256(format!("{}{}", step1, s2).as_bytes());
        let mut k1 = [0u8; 16];
        k1.copy_from_slice(&digest[..16]);
        self.k1 = Some(k1);

        let mut inner2 = Vec::new();
        proto::put_field_bytes(&mut inner2, 1, self.md5hex.as_bytes());
        proto::put_field_varint(&mut inner2, 2, 0);
        proto::put_field_bytes(&mut inner2, 3, &[0x10, 0x80, 0x24]);
        proto::put_field_bytes(&mut inner2, 4, self.devicehex.as_bytes());
        let cipher2 = crypto::xtea_encrypt(&inner2, &k1, &random8());
        let mut body2 = Vec::new();
        proto::put_field_bytes(&mut body2, 1, &cipher2);
        self.stage = STAGE_WAIT_257;
        self.status = 0;
        let packet = self.build_frame(257, &body2, None);
        (0, packet)
    }

    fn on_resp_257(&mut self, cmd: u64, result: u64, body: &[u8]) -> (i32, Vec<u8>) {
        if cmd != 257 {
            return (1, Vec::new());
        }
        if result == 105 {
            return self.fail(-6);
        }
        if result != 0 {
            return self.fail(-7);
        }
        let Some(k1) = self.k1 else {
            return self.fail(-2);
        };
        let Some(cipher) = proto::find_bytes(body, 1) else {
            return self.fail(-3);
        };
        let Some(inner) = crypto::xtea_decrypt(cipher, &k1) else {
            return self.fail(-4);
        };
        let (Some(uid), Some(k2bytes)) =
            (proto::find_varint(&inner, 1), proto::find_bytes(&inner, 2))
        else {
            return self.fail(-3);
        };
        if k2bytes.len() != 16 {
            return self.fail(-3);
        }
        self.uid = uid as i64;
        let mut k2 = [0u8; 16];
        k2.copy_from_slice(k2bytes);
        self.k2 = Some(k2);
        self.stage = STAGE_WAIT_278;
        self.status = 0;
        let packet = self.build_frame(278, &[], Some(k2));
        (0, packet)
    }

    fn on_resp_278(&mut self, cmd: u64, result: u64, body: &[u8]) -> (i32, Vec<u8>) {
        if cmd != 278 {
            return (1, Vec::new());
        }
        if result != 0 {
            return self.fail(-3);
        }
        let Some(token_bytes) = proto::find_bytes(body, 1) else {
            return self.fail(-3);
        };
        let Ok(token) = std::str::from_utf8(token_bytes) else {
            return self.fail(-3);
        };
        if token.len() != 64 || !token.bytes().all(|b| b.is_ascii_hexdigit()) {
            return self.fail(-3);
        }
        self.token = token.to_string();
        self.stage = STAGE_IDLE;
        self.status = 0;
        (0, Vec::new())
    }

    fn on_resp_295(&mut self, cmd: u64, result: u64, body: &[u8]) -> (i32, Vec<u8>) {
        if cmd != 295 {
            return (1, Vec::new());
        }
        if result != 0 {
            return self.fail(-3);
        }
        let nested = proto::find_bytes(body, 1)
            .and_then(|level1| proto::find_bytes(level1, 1))
            .and_then(|level2| proto::find_bytes(level2, 5));
        match nested {
            Some(bytes) if bytes == self.decoded_filename.as_slice() => {
                self.stage = STAGE_DONE;
                self.status = 0;
                (2, Vec::new())
            }
            _ => self.fail(-4),
        }
    }

    pub fn validate_image(&mut self, image: &[u8]) -> CoreResult<Option<(u32, u32)>> {
        Ok(validate_image_bytes(image).map(|(w, h, _)| (w, h)))
    }

    pub fn prepare_upload(&mut self, image: &[u8], model: &str) -> CoreResult<(i32, Vec<u8>)> {
        if self.token.is_empty() || self.uid == 0 {
            return Ok((-2, Vec::new()));
        }
        let Some((_, _, is_png)) = validate_image_bytes(image) else {
            return Ok(self.fail(-1));
        };
        self.image = image.to_vec();
        self.image_is_png = is_png;
        self.filename = make_filename(image);
        self.chunknum = image.len().div_ceil(CHUNK_SIZE);
        self.chunk_index = 0;
        self.server_filename.clear();
        self.request_id.clear();
        let model = sanitize_model(model);
        let fields: [(&str, String); 12] = [
            ("type", if is_png { "2".into() } else { "1".into() }),
            ("from", "3".into()),
            ("sender", self.uid.to_string()),
            ("recipient", self.uid.to_string()),
            ("token", self.token.clone()),
            ("filename", self.filename.clone()),
            ("chunksize", CHUNK_SIZE.to_string()),
            ("chunknum", self.chunknum.to_string()),
            ("app", "4".into()),
            ("os", "1".into()),
            ("version", "2.4.6.107".into()),
            ("model", model),
        ];
        let body = fields
            .iter()
            .map(|(k, v)| format!("{}={}", url_encode(k), url_encode(v)))
            .collect::<Vec<_>>()
            .join("&");
        self.content_type = "application/x-www-form-urlencoded".to_string();
        self.stage = STAGE_WAIT_UPLOAD_HEADER;
        self.status = 0;
        Ok((0, body.into_bytes()))
    }

    pub fn upload_header(&mut self, status: u16, body: &[u8]) -> CoreResult<i32> {
        if self.stage != STAGE_WAIT_UPLOAD_HEADER {
            return Ok(-2);
        }
        if status != 200 {
            self.stage = STAGE_ERROR;
            self.status = -8;
            return Ok(-8);
        }
        let text = String::from_utf8_lossy(body);
        let (Some(file_exist), Some(file_name), Some(request_id)) = (
            json_bool(&text, "FileExist"),
            json_string(&text, "FileName"),
            json_string(&text, "RequestID"),
        ) else {
            self.stage = STAGE_ERROR;
            self.status = -3;
            return Ok(-3);
        };
        if file_exist && !file_name.is_empty() {
            self.server_filename = file_name;
            self.stage = STAGE_READY_UPDATE;
            self.status = 0;
            return Ok(0);
        }
        if request_id.is_empty() {
            self.stage = STAGE_ERROR;
            self.status = -3;
            return Ok(-3);
        }
        self.request_id = request_id;
        self.chunk_index = 0;
        self.stage = STAGE_UPLOADING;
        self.status = 0;
        Ok(0)
    }

    pub fn upload_next_chunk(&mut self) -> CoreResult<Option<UploadChunk>> {
        if self.stage != STAGE_UPLOADING {
            return Ok(None);
        }
        let start = self.chunk_index * CHUNK_SIZE;
        if start >= self.image.len() {
            return Ok(None);
        }
        let end = (start + CHUNK_SIZE).min(self.image.len());
        let mut rand = [0u8; 8];
        fill_random(&mut rand);
        let boundary = format!("----garenaavatar{:016x}", u64::from_le_bytes(rand));
        let mut body = Vec::new();
        body.extend_from_slice(format!("--{boundary}\r\n").as_bytes());
        body.extend_from_slice(
            b"Content-Disposition: form-data; name=\"file\"; filename=\"file\"\r\n",
        );
        body.extend_from_slice(b"Content-Type: multipart/form-data\r\n\r\n");
        body.extend_from_slice(&self.image[start..end]);
        body.extend_from_slice(format!("\r\n--{boundary}--\r\n").as_bytes());
        let path = format!(
            "/upload?requestID={}&chunkID={}",
            url_encode(&self.request_id),
            self.chunk_index
        );
        Ok(Some(UploadChunk { path, body }))
    }

    pub fn upload_chunk_reply(&mut self, status: u16, body: &[u8]) -> CoreResult<i32> {
        if self.stage != STAGE_UPLOADING {
            return Ok(-2);
        }
        if status != 200 {
            self.stage = STAGE_ERROR;
            self.status = -8;
            return Ok(-8);
        }
        let text = String::from_utf8_lossy(body);
        let Some(file_name) = json_string(&text, "FileName") else {
            self.stage = STAGE_ERROR;
            self.status = -3;
            return Ok(-3);
        };
        if !file_name.is_empty() {
            self.server_filename = file_name;
        }
        self.chunk_index += 1;
        if self.chunk_index < self.chunknum {
            self.stage = STAGE_UPLOADING;
            self.status = 0;
            return Ok(0);
        }
        if self.server_filename.is_empty() {
            self.stage = STAGE_ERROR;
            self.status = -3;
            return Ok(-3);
        }
        self.stage = STAGE_READY_UPDATE;
        self.status = 0;
        Ok(0)
    }

    pub fn build_user_info_update(&mut self) -> CoreResult<(i32, Vec<u8>)> {
        if self.stage != STAGE_READY_UPDATE {
            return Ok((-2, Vec::new()));
        }
        let name = self.server_filename.clone();
        if name.is_empty() || name.len() > 128 {
            return Ok(self.fail(-3));
        }
        let Some(decoded) = crypto::hex_decode(&name) else {
            return Ok(self.fail(-3));
        };
        let Some(k2) = self.k2 else {
            return Ok(self.fail(-2));
        };
        self.decoded_filename = decoded;
        let mut body = Vec::new();
        proto::put_field_varint(&mut body, 1, self.uid as u64);
        proto::put_field_bytes(&mut body, 3, &self.decoded_filename.clone());
        self.status = 0;
        let packet = self.build_frame(295, &body, Some(k2));
        Ok((0, packet))
    }
}

fn make_filename(image: &[u8]) -> String {
    // Recovered from the original module by driving it in a sandbox with
    // fake data (2026-12-30): md5 hex + image length as a zero-padded
    // 16-digit hex number + 16 zeros. Example: a 1880-byte PNG gives
    // "<md5>00000000000007580000000000000000" (0x758 = 1880). The earlier
    // decimal-length form made Garena reject the upload header request
    // with a non-200 status.
    let digest = crypto::hex_lower(&crypto::md5(image));
    format!("{digest}{:016x}0000000000000000", image.len())
}

fn sanitize_model(model: &str) -> String {
    let cleaned: String = model
        .chars()
        .filter(|c| c.is_ascii_graphic() && !matches!(c, '%' | '&' | '+' | '='))
        .take(32)
        .collect();
    if cleaned.is_empty() {
        "unknown".to_string()
    } else {
        cleaned
    }
}

pub fn url_encode(text: &str) -> String {
    let mut out = String::with_capacity(text.len());
    for byte in text.bytes() {
        if byte.is_ascii_alphanumeric() || matches!(byte, b'-' | b'.' | b'_' | b'~') {
            out.push(byte as char);
        } else {
            out.push_str(&format!("%{byte:02X}"));
        }
    }
    out
}

/// Minimal JSON field extraction for the upload replies. Tolerates
/// whitespace around the colon (a deliberate, documented relaxation).
fn json_value_start<'a>(text: &'a str, key: &str) -> Option<&'a str> {
    let needle = format!("\"{key}\"");
    let at = text.find(&needle)? + needle.len();
    let rest = text[at..].trim_start();
    let rest = rest.strip_prefix(':')?;
    Some(rest.trim_start())
}

fn json_bool(text: &str, key: &str) -> Option<bool> {
    let rest = json_value_start(text, key)?;
    if rest.starts_with("true") {
        Some(true)
    } else if rest.starts_with("false") {
        Some(false)
    } else {
        None
    }
}

fn json_string(text: &str, key: &str) -> Option<String> {
    let rest = json_value_start(text, key)?;
    let rest = rest.strip_prefix('"')?;
    let mut out = String::new();
    let mut chars = rest.chars();
    loop {
        match chars.next()? {
            '"' => return Some(out),
            '\\' => match chars.next()? {
                '"' => out.push('"'),
                '\\' => out.push('\\'),
                '/' => out.push('/'),
                'n' => out.push('\n'),
                'r' => out.push('\r'),
                't' => out.push('\t'),
                'b' => out.push('\u{0008}'),
                'f' => out.push('\u{000c}'),
                'u' => {
                    let hex: String = chars.by_ref().take(4).collect();
                    if hex.len() != 4 {
                        return None;
                    }
                    let mut code = u32::from_str_radix(&hex, 16).ok()?;
                    if (0xd800..0xdc00).contains(&code) {
                        // High surrogate: expect \uXXXX low surrogate.
                        let pair: String = chars.by_ref().take(6).collect();
                        if pair.len() == 6 && pair.starts_with("\\u") {
                            let low = u32::from_str_radix(&pair[2..], 16).ok()?;
                            if (0xdc00..0xe000).contains(&low) {
                                code = 0x10000 + ((code - 0xd800) << 10) + (low - 0xdc00);
                            } else {
                                return None;
                            }
                        } else {
                            return None;
                        }
                    }
                    out.push(char::from_u32(code)?);
                }
                _ => return None,
            },
            c => out.push(c),
        }
    }
}

/// Returns (width, height, is_png). Mirrors the recovered validation:
/// 1..10MiB, PNG magic/IHDR/IEND, JPEG SOI/EOI + marker scan to SOF,
/// dimensions 16..2048.
fn validate_image_bytes(image: &[u8]) -> Option<(u32, u32, bool)> {
    if image.is_empty() || image.len() > 10 * 1024 * 1024 {
        return None;
    }
    let (w, h, is_png) = if image.starts_with(b"\x89PNG\r\n\x1a\n") {
        if image.len() < 33 || &image[12..16] != b"IHDR" {
            return None;
        }
        if !image.windows(4).any(|w| w == b"IEND") {
            return None;
        }
        let w = u32::from_be_bytes(image[16..20].try_into().ok()?);
        let h = u32::from_be_bytes(image[20..24].try_into().ok()?);
        (w, h, true)
    } else if image.starts_with(&[0xff, 0xd8]) && image.ends_with(&[0xff, 0xd9]) {
        let (w, h) = jpeg_dimensions(image)?;
        (w, h, false)
    } else {
        return None;
    };
    if !(16..=2048).contains(&w) || !(16..=2048).contains(&h) {
        return None;
    }
    Some((w, h, is_png))
}

fn jpeg_dimensions(image: &[u8]) -> Option<(u32, u32)> {
    let mut pos = 2usize;
    while pos + 4 <= image.len() {
        if image[pos] != 0xff {
            return None;
        }
        let marker = image[pos + 1];
        if marker == 0xd9 {
            return None;
        }
        if marker == 0x01 || (0xd0..=0xd8).contains(&marker) {
            pos += 2;
            continue;
        }
        let seg_len = u16::from_be_bytes([image[pos + 2], image[pos + 3]]) as usize;
        if seg_len < 2 || pos + 2 + seg_len > image.len() {
            return None;
        }
        // SOF0/SOF1/SOF2 carry dimensions.
        if matches!(marker, 0xc0 | 0xc1 | 0xc2) {
            if seg_len < 7 {
                return None;
            }
            let h = u16::from_be_bytes([image[pos + 5], image[pos + 6]]) as u32;
            let w = u16::from_be_bytes([image[pos + 7], image[pos + 8]]) as u32;
            return Some((w, h));
        }
        if marker == 0xda {
            return None; // SOS before SOF: malformed for our purposes
        }
        pos += 2 + seg_len;
    }
    None
}

#[cfg(test)]
mod tests {
    use super::*;

    fn parse_outgoing(frame: &[u8]) -> (u64, Vec<u8>) {
        let payload = &frame[4..];
        let header_len = u16::from_be_bytes([payload[0], payload[1]]) as usize;
        let header = &payload[2..2 + header_len];
        (
            proto::find_varint(header, 4).unwrap(),
            payload[2 + header_len..].to_vec(),
        )
    }

    fn server_frame(cmd: u64, result: u64, body: &[u8], encrypt_key: Option<[u8; 16]>) -> Vec<u8> {
        let mut header = Vec::new();
        proto::put_field_varint(&mut header, 1, HEADER_MAGIC);
        proto::put_field_varint(&mut header, 2, 1);
        proto::put_field_varint(&mut header, 3, 2);
        proto::put_field_varint(&mut header, 4, cmd);
        proto::put_field_varint(&mut header, 5, result);
        proto::put_field_varint(&mut header, 6, 1_700_000_000);
        let mut payload = Vec::new();
        payload.extend_from_slice(&(header.len() as u16).to_be_bytes());
        payload.extend_from_slice(&header);
        payload.extend_from_slice(body);
        let payload = match encrypt_key {
            Some(key) => crypto::xtea_encrypt(&payload, &key, &[9u8; 8]),
            None => payload,
        };
        let mut frame = Vec::new();
        frame.extend_from_slice(&(payload.len() as u32).to_le_bytes());
        frame.extend_from_slice(&payload);
        frame
    }

    #[test]
    fn packet1_inner_matches_recovered_layout() {
        let mut backend = Backend::new().unwrap();
        let (code, packet) = backend
            .start_login("fake_account_123", "fake_password_456")
            .unwrap();
        assert_eq!(code, 0);
        assert_eq!(backend.stage().unwrap(), 1);
        let (cmd, body) = parse_outgoing(&packet);
        assert_eq!(cmd, 256);
        let k0 = proto::find_bytes(&body, 1).unwrap();
        assert_eq!(k0.len(), 16);
        let cipher = proto::find_bytes(&body, 2).unwrap();
        let mut key = [0u8; 16];
        key.copy_from_slice(k0);
        let inner = crypto::xtea_decrypt(cipher, &key).unwrap();
        let mut expected = vec![0x08, 0x00, 0x10, 0x01, 0x1a, 0x10];
        expected.extend_from_slice(b"fake_account_123");
        expected.extend_from_slice(&[0x20, 0x81, 0x22, 0x28, 0x9b, 0x02]);
        assert_eq!(inner, expected);
    }

    #[test]
    fn full_login_upload_update_flow_with_fake_server() {
        let mut backend = Backend::new().unwrap();
        let (_, _p1) = backend.start_login("fake_account_123", "fake_password_456").unwrap();

        // Resp1: Ksrv + encrypted S1/S2.
        let ksrv = [5u8; 16];
        let mut inner = Vec::new();
        proto::put_field_bytes(&mut inner, 1, b"challenge-one");
        proto::put_field_bytes(&mut inner, 2, b"challenge-two");
        let mut body = Vec::new();
        proto::put_field_bytes(&mut body, 1, &ksrv);
        proto::put_field_bytes(&mut body, 2, &crypto::xtea_encrypt(&inner, &ksrv, &[1u8; 8]));
        let (code, p2) = backend
            .handle_gxx_packet(false, &server_frame(256, 0, &body, None))
            .unwrap();
        assert_eq!(code, 0);
        assert_eq!(parse_outgoing(&p2).0, 257);
        assert_eq!(backend.stage().unwrap(), 2);

        // Resp2: uid + K2 encrypted with K1 (backend derived it; read it back).
        let k1 = backend.k1.unwrap();
        let k2 = [6u8; 16];
        let mut inner2 = Vec::new();
        proto::put_field_varint(&mut inner2, 1, 123456789);
        proto::put_field_bytes(&mut inner2, 2, &k2);
        let mut body2 = Vec::new();
        proto::put_field_bytes(&mut body2, 1, &crypto::xtea_encrypt(&inner2, &k1, &[2u8; 8]));
        let (code, p3) = backend
            .handle_gxx_packet(false, &server_frame(257, 0, &body2, None))
            .unwrap();
        assert_eq!(code, 0);
        assert!(!p3.is_empty());
        assert_eq!(backend.stage().unwrap(), 3);

        // Resp3: token, encrypted with K2.
        let token = "a".repeat(64);
        let mut body3 = Vec::new();
        proto::put_field_bytes(&mut body3, 1, token.as_bytes());
        proto::put_field_varint(&mut body3, 2, 7);
        let (code, next) = backend
            .handle_gxx_packet(true, &server_frame(278, 0, &body3, Some(k2)))
            .unwrap();
        assert_eq!(code, 0);
        assert!(next.is_empty());
        assert_eq!(backend.stage().unwrap(), 0);

        // Upload a minimal valid PNG header image (512x512 IHDR + IEND).
        let mut png = Vec::new();
        png.extend_from_slice(b"\x89PNG\r\n\x1a\n");
        png.extend_from_slice(&13u32.to_be_bytes());
        png.extend_from_slice(b"IHDR");
        png.extend_from_slice(&512u32.to_be_bytes());
        png.extend_from_slice(&512u32.to_be_bytes());
        png.extend_from_slice(&[8, 6, 0, 0, 0]);
        png.extend_from_slice(&[0, 0, 0, 0]);
        png.extend_from_slice(&0u32.to_be_bytes());
        png.extend_from_slice(b"IEND");
        png.extend_from_slice(&[0, 0, 0, 0]);
        let (code, form) = backend.prepare_upload(&png, "iPhone").unwrap();
        assert_eq!(code, 0);
        let form = String::from_utf8(form).unwrap();
        assert!(form.starts_with("type=2&from=3&sender=123456789&recipient=123456789&token="));
        assert!(form.contains("&chunksize=40960&chunknum=1&app=4&os=1&version=2.4.6.107&model=iPhone"));
        assert_eq!(backend.stage().unwrap(), 5);

        let code = backend
            .upload_header(
                200,
                br#"{"FileExist":false,"FileName":"","RequestID":"req-1"}"#,
            )
            .unwrap();
        assert_eq!(code, 0);
        assert_eq!(backend.stage().unwrap(), 6);
        let chunk = backend.upload_next_chunk().unwrap().unwrap();
        assert_eq!(chunk.path, "/upload?requestID=req-1&chunkID=0");
        let server_name = "ab".repeat(32);
        let reply = format!("{{\"FileName\":\"{server_name}\"}}");
        let code = backend.upload_chunk_reply(200, reply.as_bytes()).unwrap();
        assert_eq!(code, 0);
        assert_eq!(backend.stage().unwrap(), 4);

        let (code, update) = backend.build_user_info_update().unwrap();
        assert_eq!(code, 0);
        assert!(!update.is_empty());

        // Resp295 echoes decoded filename nested f1->f1->f5.
        let decoded = crypto::hex_decode(&server_name).unwrap();
        let mut level2 = Vec::new();
        proto::put_field_bytes(&mut level2, 5, &decoded);
        let mut level1 = Vec::new();
        proto::put_field_bytes(&mut level1, 1, &level2);
        let mut body4 = Vec::new();
        proto::put_field_bytes(&mut body4, 1, &level1);
        let (code, _) = backend
            .handle_gxx_packet(true, &server_frame(295, 0, &body4, Some(k2)))
            .unwrap();
        assert_eq!(code, 2);
        assert_eq!(backend.stage().unwrap(), 7);
    }

    #[test]
    fn captcha_and_error_paths() {
        let mut backend = Backend::new().unwrap();
        backend.start_login("fake_account_123", "fake_password_456").unwrap();
        let (code, _) = backend
            .handle_gxx_packet(false, &server_frame(256, 105, &[], None))
            .unwrap();
        assert_eq!(code, -6);
        let key = backend.generate_captcha_key().unwrap();
        assert_eq!(key.len(), 32);
        let (code, packet) = backend.retry_with_captcha(&key, "abcd").unwrap();
        assert_eq!(code, 0);
        assert_eq!(parse_outgoing(&packet).0, 256);
        assert_eq!(backend.stage().unwrap(), 1);
        // Wrong-cmd packet is ignored as "other packet".
        let (code, _) = backend
            .handle_gxx_packet(false, &server_frame(999, 0, &[], None))
            .unwrap();
        assert_eq!(code, 1);
    }

    #[test]
    fn filename_shape() {
        let name = make_filename(b"hello");
        assert_eq!(name.len(), 64);
        // md5("hello") + len 5 as 16-digit hex + 16 zeros, matching the
        // original module's filename shape byte for byte.
        assert_eq!(
            name,
            "5d41402abc4b2a76b9719d911017c59200000000000000050000000000000000"
        );
    }
}
