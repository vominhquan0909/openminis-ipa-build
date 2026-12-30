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
    let detail: String?

    enum CodingKeys: String, CodingKey {
        case ok, code, handle, detail
        case captchaImage = "captcha_image"
    }
}

enum Core {
    static func parse(_ pointer: UnsafeMutablePointer<CChar>?) -> CoreResponse {
        guard let pointer else {
            return CoreResponse(ok: false, code: "internal_error", handle: nil, captchaImage: nil, detail: nil)
        }
        defer { garena_free_string(pointer) }
        let json = String(cString: pointer)
        guard let data = json.data(using: .utf8),
              let decoded = try? JSONDecoder().decode(CoreResponse.self, from: data) else {
            return CoreResponse(ok: false, code: "internal_error", handle: nil, captchaImage: nil, detail: nil)
        }
        return decoded
    }

    static func changeAvatar(account: String, password: String, image: Data) -> CoreResponse {
        image.withUnsafeBytes { raw in
            guard let bytes = raw.bindMemory(to: UInt8.self).baseAddress else {
                return CoreResponse(ok: false, code: "invalid_image", handle: nil, captchaImage: nil, detail: nil)
            }
            return parse(garena_change_avatar(account, password, bytes, image.count, UIDevice.current.model))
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
    // Shown on screen so a screenshot proves which build is running.
    static let appVersion = "1.2.0 (build 8)"
    @Environment(\.scenePhase) private var scenePhase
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
                Section {
                    Text("Phiên bản \(Self.appVersion) — lõi sạch, chẩn đoán chi tiết")
                        .font(.footnote)
                        .foregroundStyle(.secondary)
                }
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
                        .textContentType(.username)
                        .privacySensitive()
                        .textInputAutocapitalization(.never)
                        .autocorrectionDisabled()
                        .disabled(busy)
                    SecureField("Mật khẩu", text: $password)
                        .textContentType(.password)
                        .disabled(busy)
                    Text("Mật khẩu chỉ dùng trong bộ nhớ lúc đổi và gửi thẳng tới Garena. App không lưu mật khẩu, không có máy chủ trung gian. Ảnh tải lên qua kết nối không mã hoá theo giao thức Garena, chỉ đổi trên mạng nhà hoặc 4G tin cậy, tránh Wi-Fi lạ.")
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
                            .textSelection(.enabled)
                    }
                }
            }
            .navigationTitle("Đổi avatar Garena")
            .overlay {
                if scenePhase != .active {
                    ZStack {
                        Rectangle().fill(.background)
                        Image(systemName: "lock.fill")
                            .font(.largeTitle)
                            .foregroundStyle(.secondary)
                    }
                    .ignoresSafeArea()
                }
            }
            .onChange(of: pickerItem) { item in
                guard let item else { return }
                Task {
                    if let data = try? await item.loadTransferable(type: Data.self),
                       data.count <= 20_000_000,
                       let prepared = Self.prepareAvatar(data) {
                        imageData = prepared
                        preview = UIImage(data: prepared)
                        status = ""
                    } else {
                        setStatus("Không đọc được ảnh này, thử ảnh JPG/PNG nhỏ hơn nhé.", error: true)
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
        guard !busy, let imageData else { return }
        let trimmedAccount = account.trimmingCharacters(in: .whitespacesAndNewlines)
        guard !trimmedAccount.contains("\0"), !password.contains("\0") else {
            setStatus("Tài khoản hoặc mật khẩu chứa ký tự không hợp lệ.", error: true)
            return
        }
        busy = true
        status = ""
        let accountCopy = trimmedAccount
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
        guard !busy, let handle = captchaHandle, !captchaAnswer.contains("\0") else { return }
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
        guard !busy else { return }
        if let handle = captchaHandle {
            Core.cancel(handle: handle)
        }
        captchaHandle = nil
        captchaImage = nil
        captchaAnswer = ""
    }

    /// Center-crop to square, resize 512x512, re-encode. Re-encoding
    /// strips EXIF/GPS metadata before anything leaves the device.
    private static func prepareAvatar(_ data: Data) -> Data? {
        guard let image = UIImage(data: data) else { return nil }
        let side = min(image.size.width, image.size.height)
        guard side > 0 else { return nil }
        let origin = CGPoint(x: (image.size.width - side) / 2, y: (image.size.height - side) / 2)
        let format = UIGraphicsImageRendererFormat()
        format.scale = 1
        let renderer = UIGraphicsImageRenderer(size: CGSize(width: 512, height: 512), format: format)
        let rendered = renderer.image { _ in
            image.draw(in: CGRect(x: -origin.x * 512 / side, y: -origin.y * 512 / side,
                                  width: image.size.width * 512 / side,
                                  height: image.size.height * 512 / side))
        }
        return rendered.jpegData(compressionQuality: 0.92)
    }

    private func processResponse(_ response: CoreResponse) {
        if response.ok {
            account = ""
            imageData = nil
            preview = nil
            pickerItem = nil
            setStatus("Đã đổi avatar! Mở Garena/Liên Quân, tải lại trang cá nhân để xem ảnh mới. Có thể cần vài phút hoặc đăng nhập lại.", error: false)
            return
        }
        switch response.code {
        case "captcha_required":
            guard let handle = response.handle,
                  let base64 = response.captchaImage,
                  let data = Data(base64Encoded: base64),
                  let image = UIImage(data: data) else {
                setStatus("Không tải được ảnh mã xác minh, thử lại sau.", error: true)
                return
            }
            captchaHandle = handle
            captchaImage = image
            setStatus("Garena yêu cầu mã xác minh.", error: false)
        case "login_rejected":
            setStatus("Đăng nhập bị từ chối. Kiểm tra lại tài khoản/mật khẩu. Tài khoản có OTP/2 lớp có thể không dùng được cách này.", error: true)
        case "network_error", "http_error":
            setStatus("Lỗi mạng khi kết nối Garena. Kiểm tra mạng rồi thử lại.\nChi tiết: " + (response.detail ?? "lõi không trả chi tiết — kiểm tra đang chạy đúng bản \(Self.appVersion)"), error: true)
        case "invalid_image", "unsupported_format":
            setStatus("Ảnh không dùng được, thử ảnh JPG/PNG khác nhé.", error: true)
        case "image_too_large":
            setStatus("Ảnh quá lớn, thử ảnh nhỏ hơn nhé.", error: true)
        case "captcha_fetch_failed":
            setStatus("Không tải được ảnh mã xác minh, thử lại sau.", error: true)
        case "integrity_error":
            setStatus("Dữ liệu Garena trả về không khớp kiểm chứng, app dừng để an toàn.", error: true)
        case "invalid_argument":
            setStatus("Thiếu tài khoản, mật khẩu hoặc ảnh.", error: true)
        default:
            setStatus("Đổi avatar thất bại. Thử lại sau ít phút.", error: true)
        }
    }
}

// Entry point as top-level code: swiftc compiles this single file
// without -parse-as-library, so @main cannot be used.
GarenaAvatarApp.main()
