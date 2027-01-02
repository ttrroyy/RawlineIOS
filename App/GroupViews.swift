import AVFoundation
import RawlineCore
import SwiftUI

/// RawlineMobile's switch of the auto-selector, with its words.
struct StallCheckSection: View {
    @Binding var on: Bool

    var body: some View {
        Section {
            Toggle("Отсеивать зависающие серверы", isOn: $on)
        } footer: {
            Text("Некоторые сети пропускают от сервера только первые килобайты, а потом соединение замирает, и проверка задержки этого не видит. Включено: автовыбор ещё загружает до 32 КБ через профили, которые может использовать, по одному, и откладывает зависшие: на 5 минут, затем на 30 минут, затем на 3 часа. Рабочий профиль проверяется снова примерно раз в 5 минут. Это тратит немного трафика.")
        }.mobileRow()
    }
}

/// Builds a chain (servers in order, traffic enters the first) or an auto-select group (the core
/// keeps the fastest member) out of stored servers.
struct GroupBuilderView: View {
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @State private var kind = "urltest"
    @State private var name = ""
    @State private var picked: [UUID] = []
    @State private var error: String?
    @State private var stallCheck = false

    private var candidates: [StoredProfile] {
        store.db.profiles.filter {
            $0.supported && $0.type != "fullconfig" && (!$0.isGroup || (kind == "chain" && $0.type == "urltest")) && (kind == "chain" || $0.type != "dpi")
        }
    }

    var body: some View {
        NavigationStack {
            Form {
                Section {
                    Picker("Тип", selection: $kind) {
                        Text("Автовыбор").tag("urltest")
                        Text("Цепочка").tag("chain")
                    }
                    .pickerStyle(.segmented)
                    .onChange(of: kind) { newKind in
                        if newKind != "chain" {
                            picked.removeAll { id in ["urltest", "dpi"].contains(store.db.profiles.first(where: { $0.id == id })?.type) }
                        }
                    }
                    TextField("Название", text: $name)
                } footer: {
                    Text(kind == "chain"
                         ? "Трафик идёт через серверы по порядку: первый — вход, последний — выход. Профиль Xray может быть только первым."
                         : "Ядро раз в 5 минут (пока туннель используется) проверяет серверы и выбирает самый быстрый.")
                }
                if kind == "urltest" { StallCheckSection(on: $stallCheck) }
                if !picked.isEmpty {
                    Section(kind == "chain" ? "Порядок" : "Выбрано") {
                        ForEach(Array(picked.enumerated()), id: \.element) { index, id in
                            if let profile = store.db.profiles.first(where: { $0.id == id }) {
                                Text("\(index + 1). \(profile.name)")
                            }
                        }
                        .onMove { picked.move(fromOffsets: $0, toOffset: $1) }
                        .onDelete { picked.remove(atOffsets: $0) }
                    }
                }
                Section("Серверы") {
                    ForEach(candidates) { profile in
                        Button {
                            if let i = picked.firstIndex(of: profile.id) { picked.remove(at: i) } else { picked.append(profile.id) }
                        } label: {
                            HStack {
                                ChoiceMark(picked.contains(profile.id), many: true)
                                Text(profile.name).foregroundStyle(.primary)
                                Spacer()
                                Text(profile.type.uppercased()).font(.caption).foregroundStyle(.secondary)
                            }
                        }
                    }
                }
                if let error {
                    Section { Text(error).foregroundStyle(.red) }
                }
            }
            .mobileForm()
            .environment(\.editMode, .constant(.active))
            .navigationTitle("Новая группа")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) { Button("Отмена") { dismiss() } }
                ToolbarItem(placement: .confirmationAction) {
                    Button("Создать") { create() }.disabled(picked.count < (kind == "chain" ? 2 : 1))
                }
            }
        }
    }

    private func create() {
        let members = picked.compactMap { id in store.db.profiles.first { $0.id == id }?.json }
        var err: NSError?
        let json = RliosNewGroupJSON(kind, name.trimmingCharacters(in: .whitespaces), "[" + members.joined(separator: ",") + "]", &err)
        if let err {
            error = err.localizedDescription
            return
        }
        do {
            try store.saveEdited(profileJSON: kind == "urltest" ? StoredProfile.groupJSON(json, stallCheck: stallCheck) : json, replacing: nil)
            dismiss()
        } catch {
            self.error = error.localizedDescription
        }
    }
}

/// Camera QR scanner for share links and subscription URLs.
struct QRScannerView: View {
    @Environment(\.dismiss) private var dismiss
    let onCode: (String) -> Void
    @State private var denied = [.denied, .restricted].contains(AVCaptureDevice.authorizationStatus(for: .video))
    /// The camera view is made only once access is granted: a session set up before the answer stays black.
    @State private var allowed = AVCaptureDevice.authorizationStatus(for: .video) == .authorized

    var body: some View {
        NavigationStack {
            ZStack {
                if denied {
                    VStack(spacing: 12) {
                        Image(systemName: "camera.fill").font(.largeTitle)
                        Text("Нет доступа к камере. Разрешите его в Настройках iOS → Rawline.")
                            .multilineTextAlignment(.center)
                    }
                    .padding()
                } else if allowed {
                    QRCameraView { code in
                        onCode(code)
                        dismiss()
                    }
                    .ignoresSafeArea()
                }
            }
            .navigationTitle("Сканировать QR")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar { ToolbarItem(placement: .cancellationAction) { Button("Закрыть") { dismiss() } } }
            .task {
                switch AVCaptureDevice.authorizationStatus(for: .video) {
                case .authorized: allowed = true
                case .notDetermined:
                    allowed = await AVCaptureDevice.requestAccess(for: .video)
                    denied = !allowed
                default: denied = true
                }
            }
        }
    }
}

private struct QRCameraView: UIViewControllerRepresentable {
    let onCode: (String) -> Void

    func makeUIViewController(context: Context) -> QRCameraController {
        let controller = QRCameraController()
        controller.onCode = onCode
        return controller
    }

    func updateUIViewController(_ controller: QRCameraController, context: Context) {}
}

final class QRCameraController: UIViewController, AVCaptureMetadataOutputObjectsDelegate {
    var onCode: ((String) -> Void)?
    private let session = AVCaptureSession()
    private var preview: AVCaptureVideoPreviewLayer?
    private var delivered = false

    override func viewDidLoad() {
        super.viewDidLoad()
        view.backgroundColor = .black
        guard let device = AVCaptureDevice.default(for: .video),
              let input = try? AVCaptureDeviceInput(device: device),
              session.canAddInput(input) else { return }
        session.addInput(input)
        let output = AVCaptureMetadataOutput()
        guard session.canAddOutput(output) else { return }
        session.addOutput(output)
        output.setMetadataObjectsDelegate(self, queue: .main)
        output.metadataObjectTypes = [.qr]
        let layer = AVCaptureVideoPreviewLayer(session: session)
        layer.videoGravity = .resizeAspectFill
        view.layer.addSublayer(layer)
        preview = layer
    }

    override func viewDidLayoutSubviews() {
        super.viewDidLayoutSubviews()
        preview?.frame = view.bounds
    }

    override func viewWillAppear(_ animated: Bool) {
        super.viewWillAppear(animated)
        let session = self.session
        DispatchQueue.global(qos: .userInitiated).async { session.startRunning() }
    }

    override func viewWillDisappear(_ animated: Bool) {
        super.viewWillDisappear(animated)
        session.stopRunning()
    }

    func metadataOutput(_ output: AVCaptureMetadataOutput, didOutput objects: [AVMetadataObject], from connection: AVCaptureConnection) {
        guard !delivered,
              let code = (objects.first as? AVMetadataMachineReadableCodeObject)?.stringValue else { return }
        delivered = true
        UINotificationFeedbackGenerator().notificationOccurred(.success)
        onCode?(code)
    }
}
