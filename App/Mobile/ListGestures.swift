import SwiftUI
import UIKit

// The lists' touch gestures, recognized by UIKit on the scroll view itself: a sideways swipe on a row, and a hold
// that lifts it (RawlineMobile's MobileSwipeTile and MobileReorder). SwiftUI's own DragGesture, long press and
// drag-and-drop on the rows took the touch before the list knew it was a scroll: the list then stood still under
// the finger, a sheet or a pushed screen left with a sideways swipe, and a lifted row lagged behind it.

/// When a row was last swiped or held: a tap that ends such a gesture opens and picks nothing.
enum SwipeGesture {
    private static var last = Date.distantPast
    static func moved() { last = Date() }
    static var justSwiped: Bool { Date().timeIntervalSince(last) < 0.35 }
}

/// What a row does with a sideways swipe.
struct RowSwipe {
    /// Whether a swipe that way (> 0: to the right) moves the row; one that does not stays the screen's.
    var allows: (CGFloat) -> Bool
    var changed: (CGFloat) -> Void
    /// The final translation and the finger's speed (0 when the system took the touch away).
    var ended: (CGFloat, CGFloat) -> Void
}

/// The rows of one list that can be moved: their order and what a move does. A plain object the list fills in as
/// it draws; nothing observes it.
@MainActor
final class ReorderList {
    var ids: [UUID] = []
    /// Whether the first row may stand in the second one's place (pinned with pinned).
    var compatible: (UUID, UUID) -> Bool = { _, _ in true }
    /// The first row takes the second one's place.
    var move: (UUID, UUID) -> Void = { _, _ in }
    var spacing: CGFloat = 6
    var corner: CGFloat = 28
}

/// How one row stands while another is moved: only the rows that shift redraw, never the whole list.
@MainActor
final class RowPlace: ObservableObject {
    @Published var offset: CGFloat = 0
    @Published var hidden = false
}

/// Marks a row's rectangle for the gestures; it draws nothing and takes no touch.
final class RowProbe: UIView {
    var id: UUID?
    var list: ReorderList?
    var place: RowPlace?
    var swipe: RowSwipe?
    var hold: (() -> Void)?
    private weak var hub: ListGestureHub?

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        backgroundColor = .clear
        isAccessibilityElement = false
    }

    required init?(coder: NSCoder) { nil }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        hub?.rows.remove(self)
        hub = nil
        guard window != nil else { return }
        let hub = ListGestureHub.find(for: self)
        hub.rows.add(self)
        self.hub = hub
        hub.appeared(self)
    }

    func contains(_ point: CGPoint) -> Bool { window != nil && convert(bounds, to: nil).contains(point) }
}

struct RowProbeView: UIViewRepresentable {
    var id: UUID?
    var list: ReorderList?
    var place: RowPlace?
    var swipe: RowSwipe?
    var hold: (() -> Void)?

    func makeUIView(context: Context) -> RowProbe {
        let view = RowProbe()
        update(view)
        return view
    }

    func updateUIView(_ view: RowProbe, context: Context) { update(view) }

    private func update(_ view: RowProbe) {
        view.id = id
        view.list = list
        view.place = place
        view.swipe = swipe
        view.hold = hold
    }
}

/// The swipe and the hold of one scroll view (or, for rows outside one, of the screen): one recognizer of each for
/// all its rows.
@MainActor
final class ListGestureHub: NSObject, UIGestureRecognizerDelegate {
    private static var key: UInt8 = 0

    let rows = NSHashTable<RowProbe>.weakObjects()
    private weak var host: UIView?
    private let pan = UIPanGestureRecognizer()
    private let hold = UILongPressGestureRecognizer()
    private var swiping: RowSwipe?
    private var lift: Lift?
    private var clock: CADisplayLink?

    /// The row being moved: a picture of it follows the finger, the row itself stays blank in its place.
    private struct Lift {
        let id: UUID
        let list: ReorderList
        let place: RowPlace?
        let picture: UIView
        let size: CGSize
        let from: Int
        var to: Int
        let hold: (() -> Void)?
        /// The finger above the picture's centre, and where it went down.
        let grab: CGFloat
        let start: CGPoint
        var finger: CGPoint
        var moved = false
        var dropping = false
    }

    static func find(for probe: UIView) -> ListGestureHub {
        var host: UIView = probe
        var next = probe.superview
        while let view = next, !(view is UIWindow) {
            host = view
            if view is UIScrollView { break }
            next = view.superview
        }
        if let hub = objc_getAssociatedObject(host, &key) as? ListGestureHub { return hub }
        let hub = ListGestureHub(host)
        objc_setAssociatedObject(host, &key, hub, .OBJC_ASSOCIATION_RETAIN_NONATOMIC)
        return hub
    }

    private init(_ host: UIView) {
        self.host = host
        super.init()
        pan.addTarget(self, action: #selector(panned))
        pan.maximumNumberOfTouches = 1
        hold.addTarget(self, action: #selector(held))
        hold.minimumPressDuration = 0.38
        for gesture in [pan, hold] {
            gesture.delegate = self
            host.addGestureRecognizer(gesture)
        }
    }

    private var scroll: UIScrollView? { host as? UIScrollView }

    private func row(at point: CGPoint, where fits: (RowProbe) -> Bool) -> RowProbe? {
        rows.allObjects.first { fits($0) && $0.contains(point) }
    }

    // MARK: which gesture a touch is

    func gestureRecognizer(_ gesture: UIGestureRecognizer, shouldReceive touch: UITouch) -> Bool {
        guard lift == nil else { return false }
        let point = touch.location(in: nil)
        if gesture === pan { return row(at: point) { $0.swipe != nil } != nil }
        return row(at: point) { $0.list != nil || $0.hold != nil } != nil
    }

    func gestureRecognizerShouldBegin(_ gesture: UIGestureRecognizer) -> Bool {
        guard gesture === pan else { return scroll?.isDragging != true }
        guard lift == nil, scroll?.isDragging != true else { return false }
        let speed = pan.velocity(in: nil), moved = pan.translation(in: nil), now = pan.location(in: nil)
        let x = moved.x != 0 ? moved.x : speed.x
        guard abs(speed.x) > abs(speed.y) * 1.2, x != 0 else { return false }
        let start = CGPoint(x: now.x - moved.x, y: now.y - moved.y)
        // The screen's own edge swipe (back) keeps the edge.
        if x > 0, start.x < 20 { return false }
        guard let swipe = row(at: start, where: { $0.swipe != nil })?.swipe, swipe.allows(x) else { return false }
        swiping = swipe
        return true
    }

    /// The list's scroll, a sheet's pull and the back swipe wait until this swipe has said no, which it does at the
    /// first move that is not sideways: a vertical move scrolls at once, a sideways one is the row's alone.
    func gestureRecognizer(_ gesture: UIGestureRecognizer, shouldBeRequiredToFailBy other: UIGestureRecognizer) -> Bool {
        gesture === pan && other is UIPanGestureRecognizer && !(other is UIScreenEdgePanGestureRecognizer)
            && !(other.delegate is ListGestureHub)
    }

    // MARK: swipe

    @objc private func panned() {
        switch pan.state {
        case .began:
            // From here on: the row starts under the finger instead of jumping by the first few points.
            pan.setTranslation(.zero, in: nil)
            SwipeGesture.moved()
        case .changed:
            SwipeGesture.moved()
            swiping?.changed(pan.translation(in: nil).x)
        case .ended:
            SwipeGesture.moved()
            swiping?.ended(pan.translation(in: nil).x, pan.velocity(in: nil).x)
            swiping = nil
        case .cancelled, .failed:
            swiping?.ended(pan.translation(in: nil).x, 0)
            swiping = nil
        default: break
        }
    }

    // MARK: hold and move

    @objc private func held() {
        let point = hold.location(in: nil)
        switch hold.state {
        case .began:
            SwipeGesture.moved()
            guard let row = row(at: point, where: { $0.list != nil || $0.hold != nil }) else { return }
            if !raise(row, at: point) {
                UIImpactFeedbackGenerator(style: .medium).impactOccurred()
                row.hold?()
            }
        case .changed:
            SwipeGesture.moved()
            follow(point)
        case .ended:
            SwipeGesture.moved()
            drop(commit: true)
        case .cancelled, .failed:
            drop(commit: false)
        default: break
        }
    }

    private func raise(_ row: RowProbe, at point: CGPoint) -> Bool {
        guard lift == nil, let scroll, let window = row.window, let id = row.id, let list = row.list,
              list.ids.count > 1, let from = list.ids.firstIndex(of: id) else { return false }
        let frame = row.convert(row.bounds, to: scroll)
        guard frame.width > 1, frame.height > 1,
              let shot = scroll.resizableSnapshotView(from: frame, afterScreenUpdates: false, withCapInsets: .zero) else { return false }
        UIImpactFeedbackGenerator(style: .medium).impactOccurred()
        shot.frame = CGRect(origin: .zero, size: frame.size)
        shot.layer.cornerRadius = min(list.corner, frame.height / 2)
        shot.layer.cornerCurve = .continuous
        shot.clipsToBounds = true
        let picture = UIView(frame: row.convert(row.bounds, to: window))
        picture.isUserInteractionEnabled = false
        picture.addSubview(shot)
        picture.layer.shadowColor = UIColor.black.cgColor
        picture.layer.shadowOpacity = 0.28
        picture.layer.shadowRadius = 12
        picture.layer.shadowOffset = CGSize(width: 0, height: 5)
        picture.layer.shadowPath = UIBezierPath(roundedRect: shot.frame, cornerRadius: shot.layer.cornerRadius).cgPath
        window.addSubview(picture)
        UIView.animate(withDuration: 0.12) { picture.transform = CGAffineTransform(scaleX: 1.025, y: 1.025) }
        Self.still { row.place?.hidden = true }
        lift = Lift(id: id, list: list, place: row.place, picture: picture, size: frame.size, from: from, to: from,
                    hold: row.hold, grab: point.y - picture.center.y, start: point, finger: point)
        // The list moves only by itself now, near its edges.
        scroll.panGestureRecognizer.isEnabled = false
        let clock = CADisplayLink(target: self, selector: #selector(tick))
        clock.add(to: .main, forMode: .common)
        self.clock = clock
        return true
    }

    private func follow(_ point: CGPoint) {
        guard var held = lift, !held.dropping else { return }
        held.finger = point
        if hypot(point.x - held.start.x, point.y - held.start.y) > 8 { held.moved = true }
        lift = held
        guard held.moved else { return }
        held.picture.center.y = point.y - held.grab
        settle()
    }

    /// Finds the held row's place among the others and moves them out of its way.
    private func settle() {
        guard var held = lift, let scroll, let window = scroll.window else { return }
        let ids = held.list.ids
        guard ids.indices.contains(held.from), ids[held.from] == held.id else { return }
        let centre = scroll.convert(held.picture.center, from: window).y
        let top = centre - held.size.height / 2, bottom = centre + held.size.height / 2
        var middles: [UUID: CGFloat] = [:]
        for row in others(held) { if let id = row.id { middles[id] = row.convert(row.bounds, to: scroll).midY } }
        // Rows far off the screen are not laid out: they are passed when a row beyond them is.
        var to = held.from
        var i = held.from + 1
        while i < ids.count, held.list.compatible(held.id, ids[i]) {
            if let middle = middles[ids[i]] {
                if bottom > middle { to = i } else { to = i - 1; break }
            }
            i += 1
        }
        if to == held.from {
            i = held.from - 1
            while i >= 0, held.list.compatible(held.id, ids[i]) {
                if let middle = middles[ids[i]] {
                    if top < middle { to = i } else { to = i + 1; break }
                }
                i -= 1
            }
        }
        guard to != held.to else { return }
        held.to = to
        lift = held
        UISelectionFeedbackGenerator().selectionChanged()
        withAnimation(.easeInOut(duration: 0.16)) { shift(held) }
    }

    private func others(_ held: Lift) -> [RowProbe] { rows.allObjects.filter { $0.list === held.list && $0.id != held.id } }

    private func shift(_ held: Lift) {
        for row in others(held) { place(row, held) }
    }

    private func place(_ row: RowProbe, _ held: Lift) {
        guard let id = row.id, let place = row.place, let i = held.list.ids.firstIndex(of: id) else { return }
        let step = held.size.height + held.list.spacing
        let offset = i > held.from && i <= held.to ? -step : i < held.from && i >= held.to ? step : 0
        if place.offset != offset { place.offset = offset }
    }

    /// A row the scrolling list has just laid out takes its place among the shifted ones.
    func appeared(_ row: RowProbe) {
        guard lift != nil else { return }
        DispatchQueue.main.async { [weak self, weak row] in
            guard let self, let row, let held = self.lift, row.list === held.list else { return }
            Self.still {
                if row.id == held.id { row.place?.hidden = true } else { self.place(row, held) }
            }
        }
    }

    @objc private func tick(_ clock: CADisplayLink) {
        guard let held = lift, held.moved, !held.dropping, let scroll, let window = scroll.window else { return }
        let area = scroll.convert(scroll.bounds, to: window)
        let y = held.finger.y
        let edge: CGFloat = 56
        let pull = y < area.minY + edge ? (y - area.minY - edge) / edge : y > area.maxY - edge ? (y - area.maxY + edge) / edge : 0
        guard pull != 0 else { return }
        let step = max(-1, min(1, pull)) * 760 * CGFloat(clock.targetTimestamp - clock.timestamp)
        let least = -scroll.adjustedContentInset.top
        let most = max(least, scroll.contentSize.height + scroll.adjustedContentInset.bottom - scroll.bounds.height)
        let next = max(least, min(most, scroll.contentOffset.y + step))
        guard next != scroll.contentOffset.y else { return }
        scroll.contentOffset.y = next
        settle()
    }

    private func drop(commit: Bool) {
        guard var held = lift, !held.dropping else { return }
        held.dropping = true
        if !commit { held.to = held.from }
        lift = held
        clock?.invalidate()
        clock = nil
        scroll?.panGestureRecognizer.isEnabled = true
        if !commit { withAnimation(.easeInOut(duration: 0.16)) { shift(held) } }
        // The gap the others left: under the last row passed, or in its own place.
        var target = held.picture.center.y
        if let scroll, let window = scroll.window {
            let ids = held.list.ids
            let at = ids.indices.contains(held.to) ? ids[held.to] : held.id
            if let row = rows.allObjects.first(where: { $0.list === held.list && $0.id == at }) {
                let frame = row.convert(row.bounds, to: window)
                target = held.to > held.from ? frame.maxY - held.size.height / 2 : frame.minY + held.size.height / 2
            }
        }
        UIView.animate(withDuration: held.moved ? 0.18 : 0.1, delay: 0, options: [.curveEaseOut, .beginFromCurrentState]) {
            held.picture.transform = .identity
            held.picture.center.y = target
        } completion: { _ in
            MainActor.assumeIsolated { self.land(held) }
        }
    }

    /// The order changes, the shifts go and the row shows again in one update, so nothing jumps; the picture
    /// leaves once that has been drawn.
    private func land(_ held: Lift) {
        lift = nil
        let ids = held.list.ids
        Self.still {
            for row in rows.allObjects where row.list === held.list {
                if row.place?.offset != 0 { row.place?.offset = 0 }
            }
            held.place?.hidden = false
            for row in rows.allObjects where row.list === held.list && row.id == held.id { row.place?.hidden = false }
            if held.to != held.from, ids.indices.contains(held.to), ids.indices.contains(held.from), ids[held.from] == held.id {
                held.list.move(held.id, ids[held.to])
            }
        }
        DispatchQueue.main.asyncAfter(deadline: .now() + 0.05) { held.picture.removeFromSuperview() }
        if !held.moved { held.hold?() }
    }

    private static func still(_ change: () -> Void) {
        var transaction = Transaction()
        transaction.disablesAnimations = true
        withTransaction(transaction, change)
    }
}

private struct Reorderable: ViewModifier {
    let id: UUID
    let list: ReorderList
    let hold: (() -> Void)?
    @StateObject private var place = RowPlace()

    func body(content: Content) -> some View {
        content
            .opacity(place.hidden ? 0 : 1)
            .offset(y: place.offset)
            // Outside the offset: the mark stays at the row's own place while the row gives way.
            .background(RowProbeView(id: id, list: list, place: place, hold: hold))
    }
}

extension View {
    /// A row that can be held and moved within its list; held and let go in place, it does `hold`.
    func reorderable(_ id: UUID, in list: ReorderList, hold: (() -> Void)? = nil) -> some View {
        modifier(Reorderable(id: id, list: list, hold: hold))
    }

    /// Sideways swipes and a hold on a view that is no list row (the group's title).
    func rowGestures(swipe: RowSwipe?, hold: (() -> Void)? = nil) -> some View {
        background(RowProbeView(swipe: swipe, hold: hold))
    }
}

/// A press on a disc beside a scrolling list: it is told at once, and a finger that moves off is the list's scroll.
struct DiscPress: UIViewRepresentable {
    /// The disc's radius for the view's shorter side.
    let radius: (CGFloat) -> CGFloat
    let pressed: (Bool) -> Void
    let tapped: () -> Void

    func makeUIView(context: Context) -> Pad { Pad() }

    func updateUIView(_ view: Pad, context: Context) {
        view.radius = radius
        view.pressed = pressed
        view.tapped = tapped
    }

    final class Pad: UIView, UIGestureRecognizerDelegate {
        var radius: (CGFloat) -> CGFloat = { $0 / 2 }
        var pressed: (Bool) -> Void = { _ in }
        var tapped: () -> Void = {}
        private let press = UILongPressGestureRecognizer()
        private var start = CGPoint.zero
        private var on = false

        override init(frame: CGRect) {
            super.init(frame: frame)
            backgroundColor = .clear
            isAccessibilityElement = false
            press.minimumPressDuration = 0
            press.allowableMovement = .greatestFiniteMagnitude
            press.cancelsTouchesInView = false
            press.delegate = self
            press.addTarget(self, action: #selector(changed))
            addGestureRecognizer(press)
        }

        required init?(coder: NSCoder) { nil }

        override func point(inside point: CGPoint, with event: UIEvent?) -> Bool {
            hypot(point.x - bounds.midX, point.y - bounds.midY) <= radius(min(bounds.width, bounds.height))
        }

        func gestureRecognizer(_ gesture: UIGestureRecognizer, shouldRecognizeSimultaneouslyWith other: UIGestureRecognizer) -> Bool { true }

        @objc private func changed() {
            let point = press.location(in: nil)
            switch press.state {
            case .began:
                start = point
                set(true)
            case .changed:
                if hypot(point.x - start.x, point.y - start.y) >= 12 { set(false) }
            case .ended:
                let act = on
                set(false)
                if act { tapped() }
            default:
                set(false)
            }
        }

        private func set(_ value: Bool) {
            guard on != value else { return }
            on = value
            pressed(value)
        }
    }
}
