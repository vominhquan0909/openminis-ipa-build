//! Thin C FFI for the iOS SwiftUI shell (replaces the Android JNI bridge).
//!
//! Password handling: the password arrives as a C string, is copied into a
//! Rust buffer, used for exactly one login attempt, then the buffer is
//! overwritten with zeros before being freed. It is never written to disk,
//! Keychain, or any log. All results are returned as JSON strings that the
//! caller must release with `garena_free_string`.

use crate::image_processing;
use crate::{api, CORE_VERSION};
use std::ffi::{c_char, CStr, CString};
use std::panic::{catch_unwind, AssertUnwindSafe};
use std::ptr;

fn json_string(json: String) -> *mut c_char {
    match CString::new(json) {
        Ok(value) => value.into_raw(),
        Err(_) => ptr::null_mut(),
    }
}

fn error_json(code: &str) -> *mut c_char {
    json_string(format!("{{\"ok\":false,\"code\":\"{code}\"}}"))
}

/// Reads a C string into an owned buffer. Returns None on null/invalid UTF-8.
unsafe fn read_c_string(value: *const c_char) -> Option<Vec<u8>> {
    if value.is_null() {
        return None;
    }
    let bytes = CStr::from_ptr(value).to_bytes();
    if std::str::from_utf8(bytes).is_err() {
        return None;
    }
    Some(bytes.to_vec())
}

fn wipe(buffer: &mut [u8]) {
    for byte in buffer.iter_mut() {
        // Volatile write so the compiler cannot optimise the wipe away.
        unsafe { ptr::write_volatile(byte, 0) };
    }
}

/// Starts a login + avatar-change attempt. `image` is the raw picked photo;
/// the core center-crops and resizes it to 512x512 before upload.
/// Returns a JSON string: {"ok":true,"code":"done"} or an error code, or
/// {"ok":false,"code":"captcha_required","handle":N,"captcha_image":"..."}.
#[no_mangle]
pub unsafe extern "C" fn garena_change_avatar(
    account: *const c_char,
    password: *const c_char,
    image: *const u8,
    image_len: usize,
    model: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let Some(account_bytes) = read_c_string(account) else {
            return error_json("invalid_argument");
        };
        let Some(mut password_bytes) = read_c_string(password) else {
            return error_json("invalid_argument");
        };
        let model_bytes = read_c_string(model).unwrap_or_else(|| b"iPhone".to_vec());
        if image.is_null() || image_len == 0 {
            wipe(&mut password_bytes);
            return error_json("invalid_argument");
        }
        let image_bytes = std::slice::from_raw_parts(image, image_len);

        let result = (|| {
            let prepared = match image_processing::prepare_avatar(image_bytes) {
                Ok(prepared) => prepared,
                Err(error) => return error_json(error.code()),
            };
            let account = std::str::from_utf8(&account_bytes).unwrap_or("");
            let password = std::str::from_utf8(&password_bytes).unwrap_or("");
            let model = std::str::from_utf8(&model_bytes).unwrap_or("iPhone");
            json_string(api::change_avatar(account, password, &prepared.bytes, model).to_json())
        })();

        wipe(&mut password_bytes);
        result
    }));
    outcome.unwrap_or_else(|_| error_json("internal_error"))
}

/// Resumes a session paused for Garena's captcha. Same JSON contract.
#[no_mangle]
pub unsafe extern "C" fn garena_continue_captcha(
    handle: u64,
    answer: *const c_char,
) -> *mut c_char {
    let outcome = catch_unwind(AssertUnwindSafe(|| {
        let Some(answer_bytes) = read_c_string(answer) else {
            return error_json("invalid_argument");
        };
        let answer = std::str::from_utf8(&answer_bytes).unwrap_or("");
        json_string(api::continue_captcha(handle, answer).to_json())
    }));
    outcome.unwrap_or_else(|_| error_json("internal_error"))
}

/// Drops a pending captcha session and closes its Garena connection.
#[no_mangle]
pub extern "C" fn garena_cancel(handle: u64) {
    let _ = catch_unwind(|| api::cancel(handle));
}

/// Core version string, e.g. "1.0.0". Caller frees with garena_free_string.
#[no_mangle]
pub extern "C" fn garena_core_version() -> *mut c_char {
    json_string(CORE_VERSION.to_string())
}

/// Releases a string returned by any garena_* function above.
#[no_mangle]
pub unsafe extern "C" fn garena_free_string(value: *mut c_char) {
    if !value.is_null() {
        drop(CString::from_raw(value));
    }
}
