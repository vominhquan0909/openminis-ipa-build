# Đổi avatar Garena — bản iOS tự build

App iOS đổi avatar Garena nét 512×512, tự build từ lõi Rust của
[Yakayna/Garena-Avatar-Changer](https://github.com/Yakayna/Garena-Avatar-Changer)
(commit ghim `f22f41f`) sau khi audit, cộng thêm các khóa của mình.
Ký bằng ESign để cài.

## Khóa an toàn đã thêm so với bản gốc

- **Allowlist host cứng** (`core-patches/net.rs`): mọi kết nối TCP đều qua
  một điểm duy nhất và chỉ được phép tới đúng 3 endpoint Garena
  (`mconnect.gxx.garenanow.com:19000`, `f.gxx.garenanow.com:80`,
  `captcha.garena.com:80`). Module ký đóng có đề xuất host khác cũng bị
  hủy trước khi bất kỳ byte nào rời máy.
- **Pin hash module ký** (`core-patches/sha256.rs`): `sign_cos.wasm` phải
  khớp SHA-256 `0d5df971…4730` của bản đã audit, lệch là app không chạy.
- **Mật khẩu**: chỉ nằm trong bộ nhớ lúc đổi, buffer bị ghi đè số 0 sau
  khi dùng, không lưu đĩa/Keychain/log. Không telemetry, không tracker,
  không máy chủ trung gian — mật khẩu đi thẳng từ máy tới Garena.
- ATS chỉ mở HTTP cho đúng 2 domain Garena cần thiết (upload + captcha).

## Giới hạn nói thẳng

- Module ký `sign_cos.wasm` là binary đóng: nó thấy mật khẩu trong bộ nhớ
  để dựng gói đăng nhập (đăng nhập thì Garena đằng nào cũng nhận mật
  khẩu), nhưng nhờ allowlist nó không có đường gửi dữ liệu ra ngoài
  Garena. Nội dung gói đăng nhập không kiểm chứng từng byte được.
- Giao thức không chính thức: Garena đổi giao thức là app ngừng chạy;
  dùng công cụ ngoài có thể trái điều khoản Garena.
- Tài khoản OTP/2 lớp có thể không đăng nhập qua được.
- Upload/captcha đi HTTP thường theo giao thức gốc: ảnh lộ trên đường
  truyền, tránh mạng lạ.

## Build

GitHub Actions (`.github/workflows/build-ipa.yml`): clone upstream đúng
commit ghim → verify hash wasm → áp patch → `cargo test` → build Rust
`aarch64-apple-ios` → SwiftUI → IPA unsigned → quét strings endpoint →
release asset.
