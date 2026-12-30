// C FFI surface of the Rust core (see core-patches/ffi.rs).
// All returned strings must be released with garena_free_string.
#ifndef GARENA_CORE_H
#define GARENA_CORE_H

#include <stddef.h>
#include <stdint.h>

char *garena_change_avatar(const char *account, const char *password,
                           const unsigned char *image, size_t image_len,
                           const char *model);
char *garena_continue_captcha(uint64_t handle, const char *answer);
void garena_cancel(uint64_t handle);
char *garena_core_version(void);
void garena_free_string(char *value);

#endif
