import SwiftUI

/// A movable part of the home screen; the server list stays put between them.
enum LayoutPart: String, CaseIterable, Identifiable {
    case tiles, chip, control, groupHeader
    var id: String { rawValue }

    var title: String {
        switch self {
        case .tiles: return String(localized: "Плитки")
        case .chip: return String(localized: "Строка подписки")
        case .control: return String(localized: "Управление подключением")
        case .groupHeader: return String(localized: "Заголовок списка подписки")
        }
    }
}

/// Where the home screen's parts stand (RawlineMobile's MobileHomeLayout): the same answers for the home screen
/// and its editor. iOS has no VPN/proxy mode switches, so the control is always the button.
@MainActor
final class MobileHomeLayout: ObservableObject {
    static let shared = MobileHomeLayout()
    private let store = UserDefaults.standard

    /// Once, on the first start of the version where everything but the top bar scrolls with the list by default:
    /// everybody moves to that arrangement. Where the parts stand, their sizes and what is hidden stay, and from
    /// then on the person's own choice is kept.
    private init() {
        guard !store.bool(forKey: "qmobileScrollTogether") else { return }
        store.removeObject(forKey: "qmobileScrollParts2")
        store.removeObject(forKey: "qmobileGroupHeaderJoined")
        store.set(true, forKey: "qmobileScrollTogether")
    }

    private func bool(_ key: String) -> Bool { store.bool(forKey: key) }
    private func set(_ key: String, _ value: Bool) { objectWillChange.send(); store.set(value, forKey: key) }

    var tilesBottom: Bool { get { bool("qmobileTilesBottom") } set { set("qmobileTilesBottom", newValue) } }
    /// On the control's side, between it and the list.
    var tilesNearList: Bool { get { bool("qmobileTilesNearList") } set { set("qmobileTilesNearList", newValue) } }
    /// A bar of quick tiles instead of the menu, the title and settings.
    var extendedTiles: Bool { get { bool("qmobileExtendedTiles") } set { set("qmobileExtendedTiles", newValue) } }
    var controlBottom: Bool { get { bool("qmobileControlBottom") } set { set("qmobileControlBottom", newValue) } }
    var chipBottom: Bool { get { bool("qmobileChipBottom") } set { set("qmobileChipBottom", newValue) } }
    /// The subscription picker off the screen: its buttons move beside the list's title.
    var chipHidden: Bool { get { bool("qmobileChipHidden") } set { set("qmobileChipHidden", newValue) } }
    /// Between the connection control and the servers, rather than on the control's outer side.
    var chipNearList: Bool { get { bool("qmobileChipNearList") } set { set("qmobileChipNearList", newValue) } }
    var compactControl: Bool { get { bool("qmobileCompactControl") } set { set("qmobileCompactControl", newValue) } }
    var switchControl: Bool { get { bool("qmobileSwitchControl") } set { set("qmobileSwitchControl", newValue) } }
    var compactTiles: Bool { get { bool("qmobileCompactTiles") } set { set("qmobileCompactTiles", newValue) } }
    var tutorialSeen: Bool { get { bool("qmobileLayoutTutorialSeen") } set { set("qmobileLayoutTutorialSeen", newValue) } }

    /// The quick tiles of the tile bar; the settings tile always stays.
    static let quickTiles = ["route", "groups"]
    var hiddenTiles: Set<String> {
        get { Set((store.string(forKey: "qmobileHiddenTiles") ?? "").split(separator: ",").map(String.init).filter(Self.quickTiles.contains)) }
        set { objectWillChange.send(); store.set(Self.quickTiles.filter(newValue.contains).joined(separator: ","), forKey: "qmobileHiddenTiles") }
    }

    /// Nothing chosen yet: all but the top bar. The bar joins only when it stands between the control and the list,
    /// where staying on the screen would lift it over them.
    private var defaultScrollParts: Set<String> {
        tilesNearList && !tilesBottom && !controlBottom ? ["tiles", "chip", "control"] : ["chip", "control"]
    }

    /// The parts above the list that scroll away with it (upright); the rest stay on the screen. An empty string
    /// is a choice too: every part taken apart from the list.
    var scrollParts: Set<String> {
        get {
            let stored = store.string(forKey: "qmobileScrollParts2")
                .map { Set($0.split(separator: ",").map(String.init)) } ?? defaultScrollParts
            // Joined parts lie together right above the list: the subscription between a joined control and the list
            // scrolls too, and one above a control that stays on the screen does not.
            var joined = stored
            if !chipBottom && !controlBottom {
                if stored.contains("control") { if chipNearList { joined.insert("chip") } } else if !chipNearList { joined.remove("chip") }
            }
            if chipHidden { joined.remove("chip") }
            return joined
        }
        set { objectWillChange.send(); store.set(newValue.sorted().joined(separator: ","), forKey: "qmobileScrollParts2") }
    }

    func groupHeaderJoined(wide: Bool) -> Bool {
        (store.object(forKey: "qmobileGroupHeaderJoined") as? Bool) ?? !wide
    }

    func setGroupHeaderJoined(_ joined: Bool) { objectWillChange.send(); store.set(joined, forKey: "qmobileGroupHeaderJoined") }

    func isBottom(_ part: LayoutPart) -> Bool {
        switch part {
        case .tiles: return tilesBottom
        case .chip: return chipBottom
        case .control: return controlBottom
        case .groupHeader: return false
        }
    }

    func setBottom(_ part: LayoutPart, _ bottom: Bool) {
        switch part {
        case .tiles: tilesBottom = bottom
        case .chip: chipBottom = bottom
        case .control: controlBottom = bottom
        case .groupHeader: break
        }
    }

    func visible(_ part: LayoutPart) -> Bool { part != .chip || !chipHidden }

    /// Whether a part scrolls with the server list (joined to it); lying wide, only the list's title can.
    func scrolls(_ part: LayoutPart, wide: Bool) -> Bool {
        if part == .groupHeader { return groupHeaderJoined(wide: wide) }
        return !wide && !isBottom(part) && scrollParts.contains(part.rawValue)
    }

    func setScrolls(_ part: LayoutPart, _ on: Bool) {
        if part == .groupHeader { setGroupHeaderJoined(on); return }
        var parts = scrollParts
        if on { parts.insert(part.rawValue) } else { parts.remove(part.rawValue) }
        scrollParts = parts
    }

    /// The home screen's order from the top edge: tiles, then subscription and control in either order; the same
    /// ones mirrored under the list.
    var order: [LayoutPart] {
        let tilesNear = tilesNearList && tilesBottom == controlBottom
        var out: [LayoutPart] = []
        if !tilesNear { out.append(.tiles) }
        if !chipNearList { out.append(.chip) }
        out.append(.control)
        if tilesNear { out.append(.tiles) }
        if chipNearList { out.append(.chip) }
        return out
    }

    /// Above the list, in order: those that stay on the screen, then those that scroll with it.
    func top(wide: Bool) -> (fixed: [LayoutPart], moving: [LayoutPart]) {
        let parts = order.filter { !isBottom($0) && visible($0) }
        return (parts.filter { !scrolls($0, wide: wide) }, parts.filter { scrolls($0, wide: wide) })
    }

    /// Below the list, from the list to the edge.
    var below: [LayoutPart] { order.reversed().filter { isBottom($0) && visible($0) } }

    var tile: CGFloat { compactTiles ? 50 : 62 }
    var orbSize: CGFloat { compactControl ? 190 : 240 }

    func reset() {
        for key in ["qmobileTilesBottom", "qmobileTilesNearList", "qmobileExtendedTiles", "qmobileControlBottom", "qmobileChipBottom",
                    "qmobileChipHidden", "qmobileChipNearList", "qmobileCompactControl", "qmobileSwitchControl", "qmobileCompactTiles", "qmobileHiddenTiles",
                    "qmobileScrollParts2", "qmobileGroupHeaderJoined"] {
            store.removeObject(forKey: key)
        }
        objectWillChange.send()
    }
}

/// RawlineMobile's MobileLayoutEditorActivity: a miniature of the home screen at the device's own shape, its parts
/// trembling with breathing dashed outlines as a home screen in edit mode. Hold a part to move it (above or below the
/// list, either side of the connect button), tap the top buttons twice to change their kind, pinch the top buttons or
/// the connect button to make them smaller or larger; the small buttons inside a part's outline make it scroll with
/// the list, change its kind, or take a tile or the subscription away (minus) and bring it back (plus).
struct MobileLayoutEditorView: View {
    @ObservedObject private var layout = MobileHomeLayout.shared
    @Environment(\.palette) private var palette
    @Environment(\.horizontalSizeClass) private var widthClass
    @State private var tutorial = false

    var body: some View {
        MobileScreen {
            VStack(spacing: 0) {
                LayoutMiniature(wide: widthClass == .regular, paused: tutorial)
                    .padding(.horizontal, 16).padding(.top, 8)
                    .frame(maxHeight: .infinity)
                // No instructions on the screen: one link opens the tutorial again.
                Button { tutorial = true } label: {
                    Text("Обучение").font(.geologica(15, .bold)).foregroundStyle(palette.accent)
                        .frame(maxWidth: .infinity).padding(.vertical, 14)
                }
            }
        }
        .navigationTitle("Редактировать интерфейс")
        .navigationBarTitleDisplayMode(.inline)
        .toolbar(.visible, for: .navigationBar)
        .toolbar {
            ToolbarItem(placement: .primaryAction) {
                Menu {
                    Button("Вернуть как было", role: .destructive) { withAnimation(.easeInOut(duration: 0.2)) { layout.reset() } }
                } label: { Image(systemName: "ellipsis.circle") }
            }
        }
        // Only on the first visit: seen as soon as it is shown, however it is closed (a swipe down included);
        // the "?" button brings it back on demand.
        .onAppear {
            if !layout.tutorialSeen {
                layout.tutorialSeen = true
                tutorial = true
            }
        }
        .sheet(isPresented: $tutorial) {
            MobileLayoutTutorial { layout.tutorialSeen = true; tutorial = false }.mobileThemed()
        }
    }
}

private struct PartFrames: PreferenceKey {
    static let defaultValue: [String: CGRect] = [:]
    static func reduce(value: inout [String: CGRect], nextValue: () -> [String: CGRect]) {
        value.merge(nextValue()) { $1 }
    }
}

/// The small buttons' frames, each in its own part's space: the parts tremble, and frames taken in the
/// miniature's space changed every frame, so the miniature was rebuilt under the finger and taps were lost.
private struct ButtonFrames: PreferenceKey {
    static let defaultValue: [String: CGRect] = [:]
    static func reduce(value: inout [String: CGRect], nextValue: () -> [String: CGRect]) {
        value.merge(nextValue()) { $1 }
    }
}

private extension View {
    func measured(_ key: String) -> some View {
        background(GeometryReader { box in
            Color.clear.preference(key: PartFrames.self, value: [key: box.frame(in: .named("mini"))])
        })
    }

    /// A small button's frame in its part's own space ("part.<id>").
    func buttonFrame(_ part: LayoutPart, _ key: String) -> some View {
        background(GeometryReader { box in
            Color.clear.preference(key: ButtonFrames.self, value: ["\(part.rawValue)|\(key)": box.frame(in: .named("part.\(part.rawValue)"))])
        })
    }
}

/// The whole home screen at the device's shape, scaled to the room there is; every hold and drag lands here.
struct LayoutMiniature: View {
    let wide: Bool
    var paused = false
    @ObservedObject private var layout = MobileHomeLayout.shared
    @Environment(\.palette) private var palette
    @State private var frames: [String: CGRect] = [:]
    @State private var buttonFrames: [String: CGRect] = [:]
    @State private var dragged: LayoutPart?
    @State private var fingerY: CGFloat = 0
    @State private var grabY: CGFloat = 0
    @State private var controlMidOnGrab: CGFloat = 0
    @State private var pinched: LayoutPart?
    @State private var pinch: CGFloat = 1
    @State private var risen: LayoutPart?

    private struct Badge {
        let symbol: String
        var lit = false
        var enabled = true
        let action: () -> Void
    }

    private var screen: CGSize {
        // The app's own window: in Split View it is narrower than the screen.
        let window = UIApplication.shared.connectedScenes.compactMap { $0 as? UIWindowScene }.flatMap(\.windows).first(where: \.isKeyWindow)
        let bounds = (window?.bounds ?? UIScreen.main.bounds).size
        return CGSize(width: bounds.width, height: max(bounds.height, wide ? 440 : 620))
    }

    /// What changes the arrangement: the parts slide to their new places when it does.
    private var arrangement: String {
        LayoutPart.allCases.map { "\($0.rawValue)\(layout.isBottom($0))\(layout.scrolls($0, wide: wide))" }.joined()
            + layout.order.map(\.rawValue).joined() + "\(layout.chipHidden)\(layout.extendedTiles)\(layout.compactTiles)\(layout.compactControl)\(layout.switchControl)"
            + layout.hiddenTiles.sorted().joined()
    }

    var body: some View {
        GeometryReader { box in
            let size = screen
            let scale = min(1, box.size.width / size.width, box.size.height / size.height)
            TimelineView(.animation(minimumInterval: nil, paused: paused)) { context in
                // The outlines breathe; the parts tremble slightly, each a little out of step (one cycle in 1.3 s).
                let phase = context.date.timeIntervalSinceReferenceDate.truncatingRemainder(dividingBy: 1.3) / 1.3 * 2 * Double.pi
                content(phase: phase)
                    .frame(width: size.width, height: size.height)
            }
            .background(palette.background)
            .clipShape(RoundedRectangle(cornerRadius: MobilePalette.card, style: .continuous))
            .overlay(RoundedRectangle(cornerRadius: MobilePalette.card, style: .continuous).strokeBorder(palette.outline))
            .scaleEffect(scale, anchor: .topLeading)
            .frame(width: size.width * scale, height: size.height * scale, alignment: .topLeading)
            .frame(maxWidth: .infinity, maxHeight: .infinity)
        }
    }

    // MARK: arrangement

    private func content(phase: Double) -> some View {
        let breath = (157 + 98 * sin(phase)) / 255
        return ZStack(alignment: .topLeading) {
            Group {
                if wide { lying(phase, breath) } else { upright(phase, breath) }
            }
            .padding(EdgeInsets(top: 12, leading: 16, bottom: 16, trailing: 16))
            joinedOutline(breath)
            floating
        }
        .frame(maxWidth: .infinity, maxHeight: .infinity, alignment: .topLeading)
        .coordinateSpace(name: "mini")
        .onPreferenceChange(PartFrames.self) { frames = $0 }
        .onPreferenceChange(ButtonFrames.self) { buttonFrames = $0 }
        .contentShape(Rectangle())
        // Every touch lands on the miniature, as RawlineMobile's Miniature: a tap runs the small button under it
        // (with a margin for a finger), two taps change a part's kind, a hold moves a part, a pinch sizes it.
        .gesture(SpatialTapGesture(count: 2, coordinateSpace: .named("mini")).onEnded { doubleTap($0.location) }
            .exclusively(before: SpatialTapGesture(count: 1, coordinateSpace: .named("mini")).onEnded { singleTap($0.location) }))
        .simultaneousGesture(holdAndMove)
        .animation(.easeInOut(duration: 0.18), value: arrangement)
    }

    /// As the home screen stacks them: the parts that stay on the screen, the list's title, those that scroll with
    /// the list, the list, and the parts below it mirrored.
    private func upright(_ phase: Double, _ breath: Double) -> some View {
        let top = layout.order.filter { !layout.isBottom($0) }
        let headerJoined = layout.scrolls(.groupHeader, wide: false)
        return VStack(spacing: 12) {
            ForEach(top.filter { !layout.scrolls($0, wide: false) }) { part($0, phase, breath) }
            if !headerJoined { part(.groupHeader, phase, breath) }
            ForEach(top.filter { layout.scrolls($0, wide: false) }) { part($0, phase, breath) }
            if headerJoined { part(.groupHeader, phase, breath) }
            serverList.frame(minHeight: 124, maxHeight: .infinity, alignment: .top).clipped().measured("list")
            ForEach(Array(layout.order.reversed().filter { layout.isBottom($0) })) { part($0, phase, breath) }
        }
    }

    /// As the home screen lies: the parts in a side column, the list beside it.
    private func lying(_ phase: Double, _ breath: Double) -> some View {
        HStack(alignment: .top, spacing: 12) {
            VStack(spacing: 8) {
                ForEach(layout.order.filter { !layout.isBottom($0) }) { part($0, phase, breath) }
                Spacer(minLength: 0)
                ForEach(Array(layout.order.reversed().filter { layout.isBottom($0) })) { part($0, phase, breath) }
            }
            .frame(width: 360)
            .frame(maxHeight: .infinity)
            .measured("side")
            VStack(spacing: 8) {
                part(.groupHeader, phase, breath)
                serverList.frame(maxHeight: .infinity, alignment: .top).clipped().measured("list")
            }
        }
    }

    // MARK: a part

    private func part(_ part: LayoutPart, _ phase: Double, _ breath: Double) -> some View {
        let index = Double(LayoutPart.allCases.firstIndex(of: part) ?? 0)
        let trembling = dragged == part ? 0 : 0.3 * sin(phase * 4 + index * 1.7)
        return chrome(part, breath: breath)
            .scaleEffect(pinched == part ? min(1.15, max(0.85, pinch)) : 1)
            .rotationEffect(.degrees(trembling))
            // Measured outside the trembling: the frame stays still while the part shakes.
            .measured(part.rawValue)
            .offset(y: risen == part ? -12 : 0)
            .opacity(dragged == part ? 0 : 1)
            .simultaneousGesture(part == .tiles || part == .control ? pinchGesture(part) : nil)
    }

    /// A part in its outline, with its small buttons inside the outline's grown top.
    private func chrome(_ part: LayoutPart, breath: Double) -> some View {
        let badges = self.badges(part)
        let hiddenChip = part == .chip && layout.chipHidden
        let joined = layout.scrolls(part, wide: wide)
        return partBody(part)
            .opacity(hiddenChip ? 0.3 : 1)
            .allowsHitTesting(!hiddenChip)
            .padding(EdgeInsets(top: badges.isEmpty ? 8 : 40, leading: 8, bottom: 8, trailing: 8))
            .overlay(alignment: .topTrailing) {
                HStack(spacing: 8) {
                    ForEach(Array(badges.enumerated()), id: \.offset) { index, item in badge(item).buttonFrame(part, "b\(index)") }
                }
                .padding(.top, 6).padding(.trailing, 6)
            }
            .overlay {
                // A part that scrolls with the list gives up its own outline for the one round it and the list.
                if !joined || dragged == part {
                    RoundedRectangle(cornerRadius: MobilePalette.row + 4, style: .continuous)
                        .strokeBorder(palette.text.opacity(dragged == part ? 1 : breath), style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
                }
            }
            .coordinateSpace(name: "part.\(part.rawValue)")
    }

    private func badges(_ part: LayoutPart) -> [Badge] {
        var out: [Badge] = []
        let hiddenChip = part == .chip && layout.chipHidden
        if part == .groupHeader || (!layout.isBottom(part) && !wide) {
            out.append(Badge(symbol: "arrow.up.and.down.text.horizontal", lit: layout.scrolls(part, wide: wide), enabled: !hiddenChip) { toggleScroll(part) })
        }
        switch part {
        case .tiles:
            out.append(Badge(symbol: "arrow.left.arrow.right") { withAnimation(.easeInOut(duration: 0.18)) { layout.extendedTiles.toggle() } })
        case .chip:
            out.append(Badge(symbol: hiddenChip ? "plus" : "minus") { withAnimation(.easeInOut(duration: 0.18)) { layout.chipHidden.toggle() } })
        case .control:
            out.append(Badge(symbol: "arrow.left.arrow.right", lit: layout.switchControl) { withAnimation(.easeInOut(duration: 0.18)) { layout.switchControl.toggle() } })
        default: break
        }
        return out
    }

    /// A small round button of the miniature: an icon on a disc; only a setting that is on lights up. Its
    /// action runs from the miniature's tap (actions).
    private func badge(_ badge: Badge) -> some View {
        Image(systemName: badge.symbol).font(.system(size: 12, weight: .semibold))
            .foregroundStyle(badge.lit ? palette.background : palette.text)
            .frame(width: 26, height: 26)
            .background(Circle().fill(badge.lit ? palette.accent : palette.solid))
            .overlay(Circle().strokeBorder(palette.text.opacity(60 / 255)))
            .opacity(badge.enabled ? 1 : 0.3)
            .accessibilityElement()
            .accessibilityAddTraits(.isButton)
            .accessibilityAction { if badge.enabled { badge.action() } }
    }

    /// Every small button with what it does, by its key in buttonFrames.
    private func actions() -> [String: () -> Void] {
        var out: [String: () -> Void] = [:]
        for part in LayoutPart.allCases {
            for (index, item) in badges(part).enumerated() where item.enabled {
                out["\(part.rawValue)|b\(index)"] = item.action
            }
        }
        if layout.extendedTiles {
            for id in MobileHomeLayout.quickTiles { out["tiles|t\(id)"] = { toggleTile(id) } }
        }
        return out
    }

    /// The small button under a point of the miniature, with 8 pt round it for a finger. Neighbours stand
    /// 8 pt apart, so their finger zones overlap: the button whose centre is nearest wins.
    private func actionAt(_ point: CGPoint) -> (() -> Void)? {
        var best: (distance: CGFloat, action: () -> Void)?
        for (key, action) in actions() {
            guard let partID = key.split(separator: "|").first, let part = LayoutPart(rawValue: String(partID)),
                  layout.visible(part) || part == .chip, let origin = frames[part.rawValue]?.origin,
                  let local = buttonFrames[key] else { continue }
            let frame = local.offsetBy(dx: origin.x, dy: origin.y)
            guard frame.insetBy(dx: -8, dy: -8).contains(point) else { continue }
            let distance = hypot(point.x - frame.midX, point.y - frame.midY)
            if best == nil || distance < best!.distance { best = (distance, action) }
        }
        return best?.action
    }

    private func singleTap(_ point: CGPoint) {
        guard dragged == nil else { return }
        if let action = actionAt(point) {
            UIImpactFeedbackGenerator(style: .light).impactOccurred()
            action()
            return
        }
        // The subscription taken away comes back with a tap on its place.
        if layout.chipHidden, frames[LayoutPart.chip.rawValue]?.contains(point) == true {
            withAnimation(.easeInOut(duration: 0.18)) { layout.chipHidden = false }
        }
    }

    private func doubleTap(_ point: CGPoint) {
        guard dragged == nil, actionAt(point) == nil else { return }
        switch partAt(point) {
        case .tiles: withAnimation(.easeInOut(duration: 0.18)) { layout.extendedTiles.toggle() }
        case .control: withAnimation(.easeInOut(duration: 0.18)) { layout.switchControl.toggle() }
        default: break
        }
    }

    private func toggleTile(_ id: String) {
        withAnimation(.easeInOut(duration: 0.16)) {
            var hidden = layout.hiddenTiles
            if hidden.contains(id) { hidden.remove(id) } else { hidden.insert(id) }
            layout.hiddenTiles = hidden
        }
    }

    private func toggleScroll(_ part: LayoutPart) {
        withAnimation(.easeInOut(duration: 0.18)) {
            if part == .groupHeader {
                layout.setGroupHeaderJoined(!layout.scrolls(.groupHeader, wide: wide))
                return
            }
            let scrolls = layout.scrollParts
            var next = scrolls
            if next.contains(part.rawValue) { next.remove(part.rawValue) } else { next.insert(part.rawValue) }
            // The subscription moves to where its choice holds: unjoined from under a joined control it goes up,
            // joined above a control that stays it goes down to the list.
            let chipMoves = part == .chip && !layout.controlBottom && scrolls.contains("control") == scrolls.contains("chip")
                && layout.chipNearList == scrolls.contains("chip")
            layout.scrollParts = next
            if chipMoves { layout.chipNearList.toggle() }
        }
        // The part rises a little with the list for a moment, to show that it scrolls now.
        guard layout.scrollParts.contains(part.rawValue) else { return }
        withAnimation(.easeOut(duration: 0.2)) { risen = part }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.2) { withAnimation(.easeIn(duration: 0.2)) { risen = nil } }
    }

    // MARK: gestures

    private func partAt(_ point: CGPoint) -> LayoutPart? {
        LayoutPart.allCases.first { layout.visible($0) && (frames[$0.rawValue]?.contains(point) ?? false) }
    }

    private var holdAndMove: some Gesture {
        LongPressGesture(minimumDuration: 0.4)
            .sequenced(before: DragGesture(minimumDistance: 0, coordinateSpace: .named("mini")))
            .onChanged { value in
                guard case .second(true, let drag?) = value else { return }
                if dragged == nil {
                    guard let part = partAt(drag.startLocation), part != .groupHeader, let frame = frames[part.rawValue] else { return }
                    controlMidOnGrab = frames[LayoutPart.control.rawValue]?.midY ?? 0
                    grabY = drag.startLocation.y - frame.minY
                    UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                    dragged = part
                }
                move(drag.location.y)
            }
            .onEnded { _ in
                guard dragged != nil else { return }
                withAnimation(.easeOut(duration: 0.16)) { dragged = nil }
            }
    }

    private func move(_ y: CGFloat) {
        guard let part = dragged else { return }
        fingerY = y
        // Upright the list is the divide; lying, the middle of the side column.
        let divide = (wide ? frames["side"] : frames["list"])?.midY ?? screen.height / 2
        let bottom = y > divide
        withAnimation(.easeInOut(duration: 0.18)) {
            if bottom != layout.isBottom(part) { layout.setBottom(part, bottom) }
            if part == .tiles, bottom == layout.controlBottom {
                let near = bottom ? y < controlMidOnGrab : y > controlMidOnGrab
                if near != layout.tilesNearList {
                    layout.tilesNearList = near
                    if !wide, !bottom {
                        var joined = layout.scrollParts
                        // Back at the top edge the bar stays on the screen again.
                        if near, joined.contains("control") { joined.insert("tiles") } else { joined.remove("tiles") }
                        layout.scrollParts = joined
                    }
                }
            }
            // On the control's side the finger also chooses which side of the control the subscription takes.
            if part == .chip, bottom == layout.controlBottom, let control = frames[LayoutPart.control.rawValue] {
                let near = bottom ? y < control.midY : y > control.midY
                if near != layout.chipNearList { layout.chipNearList = near }
            }
            // And the control, dragged past the subscription on its side, goes between it and the edge or the list.
            if part == .control, layout.visible(.chip), bottom == layout.chipBottom, let chip = frames[LayoutPart.chip.rawValue] {
                let near = bottom ? y > chip.midY : y < chip.midY
                if near != layout.chipNearList { layout.chipNearList = near }
            }
        }
    }

    private func pinchGesture(_ part: LayoutPart) -> some Gesture {
        MagnificationGesture()
            .onChanged { value in pinched = part; pinch = value }
            .onEnded { value in
                let compact = part == .tiles ? layout.compactTiles : layout.compactControl
                withAnimation(.easeInOut(duration: 0.2)) {
                    if value < 0.85, !compact { if part == .tiles { layout.compactTiles = true } else { layout.compactControl = true } }
                    if value > 1.15, compact { if part == .tiles { layout.compactTiles = false } else { layout.compactControl = false } }
                    pinched = nil; pinch = 1
                }
                UIImpactFeedbackGenerator(style: .light).impactOccurred()
            }
    }

    // MARK: overlays

    /// The carried part: its own see-through glass, a little larger, following the finger.
    @ViewBuilder private var floating: some View {
        if let part = dragged, let slot = frames[part.rawValue] {
            let host = (wide ? frames["side"] : nil) ?? CGRect(origin: .zero, size: screen)
            let top = min(max(fingerY - grabY, host.minY), max(host.minY, host.maxY - slot.height))
            chrome(part, breath: 1)
                .frame(width: slot.width, height: slot.height)
                .scaleEffect(1.03)
                .shadow(color: .black.opacity(0.25), radius: 8, y: 4)
                .position(x: slot.midX, y: top + slot.height / 2)
                .allowsHitTesting(false)
        }
    }

    /// The parts that scroll with the list share one dashed outline with it: one block that scrolls together.
    @ViewBuilder private func joinedOutline(_ breath: Double) -> some View {
        if let bounds = joinedBounds() {
            RoundedRectangle(cornerRadius: MobilePalette.row + 4, style: .continuous)
                .strokeBorder(palette.text.opacity(breath), style: StrokeStyle(lineWidth: 2, dash: [7, 5]))
                .frame(width: bounds.width, height: bounds.height)
                .position(x: bounds.midX, y: bounds.midY)
                .allowsHitTesting(false)
        }
    }

    /// Round the list and the parts joined to it, unless a part that stays on the screen lies across it.
    private func joinedBounds() -> CGRect? {
        let joined = LayoutPart.allCases.filter { layout.scrolls($0, wide: wide) }
        guard !joined.isEmpty, dragged == nil, var bounds = frames["list"] else { return nil }
        for part in joined { if let frame = frames[part.rawValue] { bounds = bounds.union(frame) } }
        let crossed = LayoutPart.allCases.contains { part in
            layout.visible(part) && !joined.contains(part) && (frames[part.rawValue].map { bounds.intersects($0.insetBy(dx: 1, dy: 1)) } ?? false)
        }
        return crossed ? nil : bounds
    }

    // MARK: the parts as the home screen draws them

    @ViewBuilder private func partBody(_ part: LayoutPart) -> some View {
        switch part {
        case .tiles: tiles
        case .chip: chip
        case .control: control
        case .groupHeader: groupHeader
        }
    }

    private func tile(_ symbol: String) -> some View {
        Image(systemName: symbol).font(.system(size: layout.compactTiles ? 20 : 24)).foregroundStyle(palette.text)
            .frame(width: layout.tile, height: layout.tile).glass(layout.tile / 2)
    }

    @ViewBuilder private var tiles: some View {
        if layout.extendedTiles {
            let quick = [("route", "arrow.triangle.branch"), ("groups", "list.bullet.rectangle")]
            HStack(spacing: 8) {
                tile("gearshape").frame(maxWidth: .infinity)
                ForEach(quick, id: \.0) { item in
                    let id = item.0
                    removable(tile(item.1), removed: layout.hiddenTiles.contains(id), key: "t\(id)")
                        .frame(maxWidth: .infinity)
                }
            }
        } else {
            HStack {
                tile("ellipsis")
                Spacer()
                Text("Rawline").font(.geologica(22, .bold))
                Spacer()
                tile("gearshape")
            }
        }
    }

    /// A tile with a minus (or, once taken away, a plus) inside its top corner.
    private func removable(_ view: some View, removed: Bool, key: String) -> some View {
        view
            .opacity(removed ? 0.3 : 1)
            .overlay {
                if removed {
                    RoundedRectangle(cornerRadius: layout.tile / 2, style: .continuous)
                        .strokeBorder(palette.muted, style: StrokeStyle(lineWidth: 2, dash: [5, 4]))
                }
            }
            .overlay(alignment: .topTrailing) {
                Image(systemName: removed ? "plus" : "minus").font(.system(size: 10, weight: .bold)).foregroundStyle(.white)
                    .frame(width: 20, height: 20)
                    .background(Circle().fill(removed ? palette.accent : Color(red: 220 / 255, green: 66 / 255, blue: 61 / 255)))
                    .padding(.top, 3).padding(.trailing, 3)
                    .buttonFrame(.tiles, key)
            }
    }

    private var chip: some View {
        HStack(spacing: 10) {
            HStack {
                Text("Подписка").font(.geologica(19, .bold)).lineLimit(1)
                Spacer()
                Image(systemName: "chevron.down").font(.system(size: 18))
            }
            .padding(.horizontal, 18).frame(height: layout.tile).glass(layout.tile / 2)
            tile("plus")
        }
    }

    @ViewBuilder private var control: some View {
        if layout.switchControl {
            HStack(spacing: 12) {
                FlagBadge(flag: "🇩🇪").frame(width: 24, height: 24)
                VStack(alignment: .leading, spacing: 2) {
                    Text(Locale.current.localizedString(forRegionCode: "DE") ?? "DE").font(.geologica(16, .bold)).lineLimit(1)
                    Text("Нажмите, чтобы подключиться").font(.geologica(12)).foregroundStyle(palette.muted).lineLimit(1)
                }
                Spacer()
                Capsule().fill(palette.muted.opacity(0.28)).frame(width: 50, height: 30)
                    .overlay(alignment: .leading) {
                        Circle().fill(palette.text).frame(width: 24, height: 24).padding(.leading, 3)
                    }
            }
            .padding(.horizontal, 16).padding(.vertical, 12)
            .glass(MobilePalette.row)
            .frame(maxWidth: .infinity)
        } else {
            VStack(spacing: 4) {
                OrbView(connected: false, connecting: false).frame(width: layout.orbSize, height: layout.orbSize)
                    .padding(.bottom, -layout.orbSize * 0.26)
                Text("Нажмите, чтобы подключиться").font(.geologica(16)).foregroundStyle(palette.muted)
                Text("Подписка").font(.geologica(13)).foregroundStyle(palette.muted)
                HStack(spacing: 7) {
                    FlagBadge(flag: "🇩🇪").frame(width: 20, height: 20)
                    Text(Locale.current.localizedString(forRegionCode: "DE") ?? "DE").font(.geologica(16, .medium))
                }
                Text("Проверить текущее\nподключение").font(.geologica(12)).foregroundStyle(palette.muted).padding(.top, 4)
            }
            .frame(maxWidth: .infinity)
        }
    }

    private var groupHeader: some View {
        VStack(alignment: .leading, spacing: 6) {
            HStack(spacing: 6) {
                Text("Подписка").font(.geologica(22)).lineLimit(1)
                Spacer()
                ForEach((layout.chipHidden ? ["list.bullet", "plus"] : []) + ["arrow.triangle.2.circlepath", "gauge.with.dots.needle.33percent", "ellipsis"], id: \.self) { symbol in
                    Image(systemName: symbol).font(.system(size: 16)).frame(width: 38, height: 38)
                        .overlay(RoundedRectangle(cornerRadius: 10, style: .continuous).strokeBorder(palette.outline))
                }
            }
            Text("Маршрутизация: Default").font(.geologica(12)).foregroundStyle(palette.muted)
        }
    }

    /// Stays put and only frames the rest; it takes whatever room the movable parts leave.
    private var serverList: some View {
        VStack(spacing: 6) {
            ForEach(["de", "fi", "nl", "se", "us", "jp", "gb", "ca", "fr", "pl"], id: \.self) { code in
                HStack(spacing: 12) {
                    Group {
                        if let image = CountryFlags.image(code) { Image(uiImage: image).resizable().scaledToFill() } else { Color.gray }
                    }
                    .frame(width: 30, height: 22).clipShape(RoundedRectangle(cornerRadius: 7, style: .continuous))
                    Text(Locale.current.localizedString(forRegionCode: code.uppercased()) ?? code).font(.geologica(15)).lineLimit(1)
                    Spacer()
                }
                .padding(.horizontal, 12).frame(height: 56).glass(MobilePalette.row)
            }
        }
        .allowsHitTesting(false)
        .accessibilityHidden(true)
    }
}

/// RawlineMobile's MobileLayoutTutorial: a few cards on what each part's choices do.
struct MobileLayoutTutorial: View {
    @Environment(\.palette) private var palette
    let done: () -> Void
    @State private var page = 0

    // RawlineMobile's tutorial steps (qmobile_layout_step_*); iOS has no TUN/proxy switches, so the double tap
    // step speaks of the tiles.
    private let steps: [(String, String, String)] = [
        ("hand.draw", "Перемещение", "Зажмите и тяните, чтобы переместить"),
        ("hand.tap", "Двойное нажатие", "Дважды нажмите на плитки, чтобы переключить расширенный и стандартный вид."),
        ("circle.grid.2x1", "Кнопки на блоке", "Кнопки на блоке: вид и объединение со списком"),
        ("arrow.up.left.and.arrow.down.right", "Размер", "Сведите или разведите пальцы, чтобы уменьшить или увеличить блок"),
        ("minus.circle", "Блок подписки", "Минус скрывает блок подписки. Плюс вверху возвращает его."),
        ("arrow.up.and.down.text.horizontal", "Заголовок списка", "Стрелки на заголовке присоединяют его к списку серверов или отсоединяют."),
    ]

    var body: some View {
        MobileScreen {
            VStack(spacing: 20) {
                TabView(selection: $page) {
                    ForEach(steps.indices, id: \.self) { i in
                        VStack(spacing: 18) {
                            Image(systemName: steps[i].0).font(.system(size: 54, weight: .light)).foregroundStyle(palette.accent)
                            Text(steps[i].1).font(.geologica(22, .bold))
                            Text(steps[i].2).font(.geologica(16)).foregroundStyle(palette.muted).multilineTextAlignment(.center)
                        }
                        .padding(28)
                        .frame(maxWidth: .infinity)
                        .glass(MobilePalette.card)
                        .padding(.horizontal, 20)
                        .tag(i)
                    }
                }
                .tabViewStyle(.page(indexDisplayMode: .always))
                .frame(height: 380)
                HStack {
                    Button("Пропустить", action: done).foregroundStyle(palette.muted)
                        .opacity(page == steps.count - 1 ? 0 : 1)
                    Spacer()
                    Button(page == steps.count - 1 ? "Готово" : "Далее") {
                        if page == steps.count - 1 { done() } else { withAnimation { page += 1 } }
                    }
                    .font(.geologica(17, .bold))
                    .foregroundStyle(palette.text)
                }
                .padding(.horizontal, 28)
            }
        }
        .presentationDetents([.medium, .large])
    }
}
