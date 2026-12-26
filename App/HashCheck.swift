import RawlineCore
import SwiftUI

/// RawlineMobile's hash check: each VK hash of a qWDTT / WDTT Plus profile asked for TURN, with a verdict.
struct HashCheckView: View {
    let profile: StoredProfile
    @StateObject private var model = HashCheckModel()
    @Environment(\.dismiss) private var dismiss

    var body: some View {
        NavigationStack {
            List {
                ForEach(model.rows.indices, id: \.self) { i in
                    HStack {
                        Text("Хеш \(i + 1)").font(.body.monospacedDigit())
                        Spacer()
                        Text(model.rows[i].message)
                            .foregroundStyle(model.rows[i].status == "ok" ? .green : model.rows[i].finished ? .red : .secondary)
                            .font(.callout)
                    }
                }
                if let error = model.error { Text(error).foregroundStyle(.red) }
            }
            .mobileForm()
            .navigationTitle("Проверка хешей")
            .navigationBarTitleDisplayMode(.inline)
            .toolbar {
                ToolbarItem(placement: .cancellationAction) {
                    Button("Закрыть") { dismiss() }
                }
                ToolbarItem(placement: .confirmationAction) {
                    if model.running { ProgressView() } else { Button("Ещё раз") { model.start(profile) } }
                }
            }
        }
        .onAppear { model.start(profile) }
        // However it is closed, a swipe down included.
        .onDisappear { RliosStopHashCheck() }
    }
}

@MainActor
final class HashCheckModel: ObservableObject {
    struct Row { var status = ""; var message = "Ждёт"; var finished = false }
    @Published var rows: [Row] = []
    @Published var running = false
    @Published var error: String?
    private var callback: HashCallback?

    func start(_ profile: StoredProfile) {
        let hashes = RliosProfileHashes(profile.json)
        guard !hashes.isEmpty else {
            error = "В профиле нет хешей VK"
            return
        }
        rows = Array(repeating: Row(), count: hashes.split(separator: ",").count)
        error = nil
        running = true
        let callback = HashCallback(model: self)
        self.callback = callback
        RliosCheckProfileHashes(profile.json, callback)
    }

    fileprivate func update(_ index: Int, _ status: String, _ message: String, _ finished: Bool) {
        guard rows.indices.contains(index) else { return }
        rows[index] = Row(status: status, message: message, finished: finished)
    }

    fileprivate func done(_ error: String) {
        running = false
        if !error.isEmpty { self.error = error }
    }
}

private final class HashCallback: NSObject, RliosHashCheckCallbackProtocol {
    weak var model: HashCheckModel?
    init(model: HashCheckModel) { self.model = model }

    func onResult(_ index: Int32, status: String?, message: String?, finished: Bool) {
        Task { @MainActor in model?.update(Int(index), status ?? "", message ?? "", finished) }
    }

    func onDone(_ err: String?) {
        Task { @MainActor in model?.done(err ?? "") }
    }
}
