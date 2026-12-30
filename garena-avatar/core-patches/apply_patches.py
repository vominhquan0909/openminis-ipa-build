#!/usr/bin/env python3
"""Apply our audited-build patches to a fresh clone of
Yakayna/Garena-Avatar-Changer pinned at f22f41f.

Run from the clone root after copying core-patches/{net,sha256,ffi}.rs
into src/. Every edit is anchored on exact upstream text; if upstream
changes, this script fails loudly instead of silently skipping a lock.
"""
import pathlib
import sys

root = pathlib.Path.cwd()


def patch(path, old, new):
    text = (root / path).read_text()
    if old not in text:
        sys.exit(f"PATCH FAILED: anchor not found in {path}:\n{old}")
    (root / path).write_text(text.replace(old, new, 1))
    print(f"patched {path}")


# 1. Register the new modules (sha256 pin + C FFI for iOS).
patch(
    "src/lib.rs",
    "pub mod image_processing;\nmod net;",
    "pub mod image_processing;\nmod ffi;\nmod net;\nmod sha256;",
)

# 2. Refuse to run if the closed wasm module is not the audited bytes.
patch(
    "src/backend.rs",
    """    pub fn new() -> CoreResult<Self> {
        let config = wasmi::Config::default();""",
    """    pub fn new() -> CoreResult<Self> {
        // Our build: pin the closed signing module to the audited bytes.
        // A different module must be re-audited before this pin moves.
        if !crate::sha256::sign_cos_matches_pin(SIGN_COS_WASM) {
            return Err(AvatarError::IntegrityError);
        }
        let config = wasmi::Config::default();""",
)

# 3. Build a static library for iOS linking alongside the Android cdylib.
patch(
    "Cargo.toml",
    'crate-type = ["cdylib", "rlib"]',
    'crate-type = ["cdylib", "rlib", "staticlib"]',
)

print("all patches applied")
