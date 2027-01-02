import RawlineCore
import SwiftUI

/// Speed test and service checks of one server (RawlineMobile's SpeedTestRunner and ServiceTestRunner), run in
/// the app process like the ping.
struct ServerTestsView: View {
    let profile: StoredProfile
    @EnvironmentObject private var store: ProfileStore
    @Environment(\.dismiss) private var dismiss
    @StateObject private var model = ServerTestsModel()

    var body: some View {
        NavigationStack {
            List {
                Section {
                    Toggle("Измерять отдачу", isOn: $model.upload)
                    Button(model.speedRunning ? "Идёт тест скорости…" : "Тест скорости") {
                        model.speed(profile, settings: store.settings.json)
                    }.disabled(model.busy)
                    if let s = model.speedResult {
                        LabeledContent("Загрузка", value: s.download.isEmpty ? "—" : s.download)
                        if model.upload { LabeledContent("Отдача", value: s.upload.isEmpty ? "—" : s.upload) }
                        if s.latency > 0 { LabeledContent("Задержка", value: "\(s.latency) мс") }
                        if !s.server.isEmpty { LabeledContent("Сервер теста", value: s.server) }
                        if !s.error.isEmpty { Text(s.error).foregroundStyle(.red).font(.footnote) }
                    }
                } header: { Text("Скорость") } footer: {
                    Text("Тест расходует трафик (десятки мегабайт).")
                }
                Section("Сервисы") {
                    Button(model.serviceRunning ? "Идёт проверка…" : "Проверить доступность сервисов") {
                        model.services(profile, settings: store.settings.json)
                    }.disabled(model.busy)
                    if let error = model.serviceError { Text(error).foregroundStyle(.red).font(.footnote) }
                    ForEach(model.checks) { check in
                        HStack {
                            ServiceIcon(mark: ServiceMark(id: check.id, name: check.name, status: check.status.lowercased()), size: 22)
                            VStack(alignment: .leading) {
                                Text(check.name)
                                if !check.note.isEmpty || !check.region.isEmpty {
                                    Text([check.region, check.note].filter { !$0.isEmpty }.joined(separator: " · "))
                                        .font(.caption).foregroundStyle(.secondary)
                                }
                            }
                        }
                    }
                    ForEach(model.ipInfo, id: \.self) { Text($0).font(.caption) }
                }
            }
            .mobileForm()
            .navigationTitle(profile.name)
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button(model.busy ? "Остановить" : "Готово") {
                        if model.busy { RliosStopURLTests() } else { dismiss() }
                    }
                }
            }
        }
    }
}

@MainActor
final class ServerTestsModel: ObservableObject {
    struct Speed { var download = "", upload = "", latency = 0, server = "", error = "" }
    struct Check: Identifiable { let id: String; let name: String; let status: String; let region: String; let note: String
        var icon: String { ["ok": "✅", "available": "✅", "blocked": "⛔", "unavailable": "⛔", "partial": "🟡"][status.lowercased()] ?? "❔" }
    }

    @Published var upload = false
    @Published var speedRunning = false
    @Published var serviceRunning = false
    @Published var speedResult: Speed?
    @Published var checks: [Check] = []
    @Published var ipInfo: [String] = []
    @Published var serviceError: String?
    private var speedCallback: SpeedCallback?
    private var serviceCallback: ServiceCallback?
    private var poll: Task<Void, Never>?

    var busy: Bool { speedRunning || serviceRunning }

    func speed(_ profile: StoredProfile, settings: String) {
        if ProfileStore.busy(profile) {
            speedResult = Speed(error: "Сессия этого сервера занята туннелем: отключите VPN для теста")
            return
        }
        speedRunning = true
        speedResult = Speed()
        let callback = SpeedCallback(
            onResult: { [weak self] value in self?.speedResult = value },
            onDone: { [weak self] in
                self?.speedRunning = false
                self?.speedCallback = nil
                self?.poll?.cancel()
            })
        speedCallback = callback
        let upload = self.upload
        // Off the main thread: a native transport takes a while to start.
        Task.detached { [weak self] in
            let server = "[" + (await VPNController.testJSON([profile])).joined() + "]"
            var error: NSError?
            guard !RliosSpeedTest(server, settings, upload, callback, &error) else { return }
            let text = error?.localizedDescription ?? ""
            await MainActor.run {
                self?.speedRunning = false
                self?.speedCallback = nil
                self?.speedResult = Speed(error: text)
            }
        }
        poll = Task { [weak self] in
            while !Task.isCancelled {
                try? await Task.sleep(nanoseconds: 700_000_000)
                // Ends with the test (or the screen), not only when the callback cancels it.
                guard let self, self.speedRunning else { return }
                guard let live = try? JSONSerialization.jsonObject(with: Data(RliosSpeedTestProgress().utf8)) as? [String: Any],
                      live["running"] as? Bool == true else { continue }
                self.speedResult?.download = live["download"] as? String ?? ""
                self.speedResult?.upload = live["upload"] as? String ?? ""
            }
        }
    }

    func services(_ profile: StoredProfile, settings: String) {
        if ProfileStore.busy(profile) {
            serviceError = "Сессия этого сервера занята туннелем: отключите VPN для теста"
            return
        }
        serviceRunning = true
        checks = []
        ipInfo = []
        serviceError = nil
        let callback = ServiceCallback(
            onResult: { [weak self] json, err in
                guard let self else { return }
                if !err.isEmpty { self.serviceError = err; return }
                guard let doc = try? JSONSerialization.jsonObject(with: Data(json.utf8)) as? [String: Any] else { return }
                self.checks = (doc["checks"] as? [[String: Any]] ?? []).map {
                    Check(id: $0["id"] as? String ?? UUID().uuidString, name: $0["name"] as? String ?? "",
                          status: $0["status"] as? String ?? "", region: $0["region"] as? String ?? "", note: $0["note"] as? String ?? "")
                }
                self.ipInfo = (doc["ip_info"] as? [[String: Any]] ?? []).compactMap { info in
                    let parts = [info["ip"], info["country_code"], info["org"], info["type"]].compactMap { $0 as? String }.filter { !$0.isEmpty }
                    return parts.isEmpty ? nil : "\(info["provider"] as? String ?? ""): " + parts.joined(separator: " · ")
                }
            },
            onDone: { [weak self] in
                self?.serviceRunning = false
                self?.serviceCallback = nil
            })
        serviceCallback = callback
        Task.detached { [weak self] in
            let server = "[" + (await VPNController.testJSON([profile])).joined() + "]"
            var error: NSError?
            guard !RliosServiceTest(server, settings, callback, &error) else { return }
            let text = error?.localizedDescription
            await MainActor.run {
                self?.serviceRunning = false
                self?.serviceCallback = nil
                self?.serviceError = text
            }
        }
    }
}

/// rlios.SpeedTestCallback.
final class SpeedCallback: NSObject, RliosSpeedTestCallbackProtocol {
    private let result: @MainActor (ServerTestsModel.Speed) -> Void
    private let done: @MainActor () -> Void
    init(onResult: @escaping @MainActor (ServerTestsModel.Speed) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }
    func onResult(_ index: Int32, download: String?, upload: String?, latencyMs: Int32, server: String?, err: String?) {
        let value = ServerTestsModel.Speed(download: download ?? "", upload: upload ?? "", latency: Int(latencyMs),
                                           server: server ?? "", error: err ?? "")
        Task { @MainActor in result(value) }
    }
    func onDone() { Task { @MainActor in done() } }
}

/// rlios.ServiceTestCallback.
final class ServiceCallback: NSObject, RliosServiceTestCallbackProtocol {
    private let result: @MainActor (String, String) -> Void
    private let done: @MainActor () -> Void
    init(onResult: @escaping @MainActor (String, String) -> Void, onDone: @escaping @MainActor () -> Void) {
        result = onResult
        done = onDone
    }
    func onResult(_ index: Int32, resultJSON: String?, err: String?) {
        let values = (resultJSON ?? "", err ?? "")
        Task { @MainActor in result(values.0, values.1) }
    }
    func onDone() { Task { @MainActor in done() } }
}
