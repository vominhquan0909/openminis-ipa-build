import PhotosUI
import SwiftUI
import UIKit

// Đổi avatar Garena — bản iOS tự build từ lõi Rust đã audit.
// Mật khẩu chỉ nằm trong bộ nhớ lúc đổi, gửi thẳng tới Garena,
// không lưu xuống máy, không qua máy chủ trung gian nào.

struct CoreResponse: Decodable {
    let ok: Bool
    let code: String
    let handle: UInt64?
    let captchaImage: String?

    enum CodingKeys: String, CodingKey {
        case ok, code, handle
        case captchaImage = "captcha_image"
    }
}

enum Core {
    static func parse(_ pointer: UnsafeMutablePointer<CChar>?) -> CoreResponse {
        guard let pointer else {
            return CoreResponse(ok: false, code: "internal_error", handle: nil, captchaImage: nil)
        }
        defer { garena_free_string(pointer) }
        let json = String(cString: pointer)
        guard let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(CoreResponse.self, from: data) else {
            return CoreResponse(ok: false, code: "internal_error", handle: nil, captchaImage: nil)
        }
        return decoded
    }

    static func changeAvatar(account: String, password: String, image: Data) -> CoreResponse {
        image.withUnsafeBytes { raw in
            guard let bytes = raw.bindMemory(to: UInt8.self).baseAddress else {
                return CoreResponse(ok: false, code: "invalid_image", handle: nil, captchaImage: nil)
            }
            return parse(garena_change_avatar(account, password, bytes, image.count, "iPhone"))
        }
    }

    static func continueCaptcha(handle: UInt64, answer: String) -> CoreResponse {
        parse(garena_continue_captcha(handle, answer))
    }

    static func cancel(handle: UInt64) {
        garena_cancel(handle)
    }
}

struct GarenaAvatarApp: App {
    var body: some Scene {
        WindowGroup { ContentView() }
    }
}

struct ContentView: View {
    @State private var pickerItem: PhotosPickerItem?
    @State private var imageData: Data?
    @State private var preview: UIImage?
    @State private var account = ""
    @State private var password = ""
    @State private var busy = false
    @State private var status = ""
    @State private var statusIsError = false
    @State private var captchaHandle: UInt64?
    @State private var captchaImage: UIImage?
    @State private var captchaAnswer = ""

    var body: some View {
        NavigationStack {
            Form {
                Section("Ảnh đại diện") {
                    HStack {
                        if let preview {
                            Image(uiImage: preview)
                                .resizable()
                                .scaledToFill()
                                .frame(width: 84, height: 84)
                                .clipShape(Circle())
                        } else {
                            Circle()
                                .fill(.quaternary)
                                .frame(width: 84, height: 84)
                                .overlay(Image(systemName: "person.fill").foregroundStyle(.secondary))
                        }
                        PhotosPicker(selection: $pickerItem, matching: .images) {
                            Text(imageData == nil ? "Chọn ảnh" : "Đổi ảnh khác")
                        }
                        .disabled(busy)
                    }
                    Text("Ảnh sẽ được cắt vuông ở giữa và đưa về 512×512 trước khi tải lên.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section("Tài khoản Garena") {
                    TextField("Tên tài khoản", text: $account)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(busy)
                    SecureField("Mật khẩu", text: $password)
                        .disabled(busy)
                    Text("Mật khẩu chỉ dùng trong bộ nhớ lúc đổi và gửi thẳng tới Garena. App không lưu mật khẩu, không có máy chủ trung gian.")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }

                Section {
                    Button {
                        startChange()
                    } label: {
                        HStack {
                            Spacer()
                            if busy { ProgressView().padding(.trailing, 8) }
                            Text(busy ? "Đang đổi…" : "Đổi avatar").bold()
                            Spacer()
                        }
                    }
                    .disabled(busy || imageData == nil || account.isEmpty || password.isEmpty)
                }

                if !status.isEmpty {
                    Section {
                        Text(status)
                            .foregroundStyle(statusIsError ? .red : .green)
                    }
                }
            }
            .navigationTitle("Đổi avatar Garena")
            .onChange(of: pickerItem) { item in
                guard let item else { return }
                Task {
                    if let data = try? await item.loadTransferable(type: Data.self) {
                        imageData = data
                        preview = UIImage(data: data)
                        status = ""
                    } else {
                        setStatus("Không đọc được ảnh này, thử ảnh khác nhé.", error: true)
                    }
                }
            }
            .sheet(isPresented: Binding(
                get: { captchaHandle != nil },
                set: { if !$0 { cancelCaptcha() } }
            )) {
                captchaSheet
            }
        }
    }

    private var captchaSheet: some View {
        NavigationStack {
            Form {
                Section("Garena yêu cầu mã xác minh") {
                    if let captchaImage {
                        Image(uiImage: captchaImage)
                            .resizable()
                            .scaledToFit()
                            .frame(maxHeight: 120)
                    }
                    TextField("Nhập mã trong ảnh", text: $captchaAnswer)
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                }
                Section {
                    Button("Xác minh và đổi avatar") { submitCaptcha() }
                        .disabled(busy || captchaAnswer.isEmpty)
                    Button("Huỷ", role: .destructive) { cancelCaptcha() }
                        .disabled(busy)
                }
            }
            .navigationTitle("Mã xác minh")
        }
        .interactiveDismissDisabled(busy)
    }

    private func setStatus(_ text: String, error: Bool) {
        status = text
        statusIsError = error
    }

    private func startChange() {
        guard let imageData else { return }
        busy = true
        status = ""
        let accountCopy = account
        let passwordCopy = password
        DispatchQueue.global(qos: .userInitiated).async {
            let response = Core.changeAvatar(account: accountCopy, password: passwordCopy, image: imageData)
            DispatchQueue.main.async {
                busy = false
                password = ""
                processResponse(response)
            }
        }
    }

    private func submitCaptcha() {
        guard let handle = captchaHandle else { return }
        busy = true
        let answer = captchaAnswer
        DispatchQueue.global(qos: .userInitiated).async {
            let response = Core.continueCaptcha(handle: handle, answer: answer)
            DispatchQueue.main.async {
                busy = false
                captchaAnswer = ""
                if response.code != "captcha_required" {
                    captchaHandle = nil
                    captchaImage = nil
                }
                processResponse(response)
            }
        }
    }

    private func cancelCaptcha() {
        if let handle = captchaHandle {
            Core.cancel(handle: handle)
        }
        captchaHandle = nil
        captchaImage = nil
        captchaAnswer = ""
    }

    private func processResponse(_ response: CoreResponse) {
        if response.ok {
            setStatus("Đã đổi avatar! Mở Garena/Liên Quân, tải lại trang cá nhân để xem ảnh mới. Có thể cần vài phút hoặc đăng nhập lại.", error: false)
            return
        }
        switch response.code {
        case "captcha_required":
            captchaHandle = response.handle
            if let base64 = response.captchaImage,
               let data = Data(base64Encoded: base64) {
                captchaImage = UIImage(data: data)
            }
            setStatus("Garena yêu cầu mã xác minh.", error: false)
        case "login_rejected":
            setStatus("Đăng nhập bị từ chối. Kiểm tra lại tài khoản/mật khẩu. Tài khoản có OTP/2 lớp có thể không dùng được cách này.", error: true)
        case "network_error", "http_error":
            setStatus("Lỗi mạng khi kết nối Garena. Kiểm tra mạng rồi thử lại.", error: true)
        case "invalid_image", "unsupported_format":
            setStatus("Ảnh không dùng được, thử ảnh JPG/PNG khác nhé.", error: true)
        case "image_too_large":
            setStatus("Ảnh quá lớn, thử ảnh nhỏ hơn nhé.", error: true)
        case "captcha_fetch_failed":
            setStatus("Không tải được ảnh mã xác minh, thử lại sau.", error: true)
        case "integrity_error":
            setStatus("Module ký không khớp bản đã kiểm chứng, app dừng để an toàn.", error: true)
        case "invalid_argument":
            setStatus("Thiếu tài khoản, mật khẩu hoặc ảnh.", error: true)
        default:
            setStatus("Đổi avatar thất bại (\(response.code)). Thử lại sau ít phút.", error: true)
        }
    }
}

// Entry point as top-level code: swiftc compiles this single file
// without -parse-as-library, so @main cannot be used.
GarenaAvatarApp.main()
