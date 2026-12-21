import Foundation
import QuartzCore
import SwiftUI
import UIKit

/// RawlineMobile's connect button (MobileOrbArtwork): a disc whose edge is a slow wave, stronger once connected,
/// with rings travelling out of it; while connecting a bright stroke runs round the edge. Everything eases between
/// the states.
///
/// Drawn as RawlineMobile draws it: a view of its own that repaints on every screen refresh (CADisplayLink, 120 Hz
/// on ProMotion; postInvalidateOnAnimation there). Two SwiftUI ways (a Canvas fed by a display link, then a
/// TimelineView) left it still on devices: a frame came only when the state changed, and the system's Reduce
/// Motion stopped it altogether, which RawlineMobile does not do.
struct OrbView: View {
    @Environment(\.palette) private var palette
    let connected: Bool
    let connecting: Bool
    var pressed = false

    var body: some View {
        OrbCanvas(connected: connected, connecting: connecting, pressed: pressed,
                  ink: UIColor(palette.text), muted: UIColor(palette.muted), day: palette.light)
            .accessibilityHidden(true)
    }

    /// The disc's radius in a frame of `side`: RawlineMobile's 0.27 of a 190 dp button in a 240 pt one.
    static func radius(_ side: CGFloat) -> CGFloat { side * 0.27 * 190 / 240 }
}

private struct OrbCanvas: UIViewRepresentable {
    let connected: Bool
    let connecting: Bool
    let pressed: Bool
    let ink: UIColor
    let muted: UIColor
    let day: Bool

    func makeUIView(context: Context) -> OrbCanvasView { OrbCanvasView() }

    func updateUIView(_ view: OrbCanvasView, context: Context) {
        view.connected = connected
        view.connecting = connecting
        view.pressed = pressed
        view.ink = ink
        view.muted = muted
        view.day = day
    }
}

/// What the orb shows, handed from the main thread to the orb's own thread.
private struct OrbState {
    var connected = false, connecting = false, pressed = false, day = false
    var ink: UIColor = .white, muted: UIColor = .gray
    var size: CGSize = .zero, scale: CGFloat = 2
}

/// The orb's own view. Its frames are drawn on a thread of its own, on that thread's own screen-refresh link
/// (120 Hz on ProMotion), and handed to the layer from there: whatever the main thread is busy with as the
/// button is pressed (the home screen redrawing for the new state, the tunnel's preferences, the Keychain)
/// costs the orb no frame. Drawn on the main thread, those few milliseconds showed as a hitch on every press.
final class OrbCanvasView: UIView {
    var connected = false { didSet { push() } }
    var connecting = false { didSet { push() } }
    var pressed = false { didSet { push() } }
    var ink: UIColor = .white { didSet { push() } }
    var muted: UIColor = .gray { didSet { push() } }
    var day = false { didSet { push() } }
    private let surface = CALayer()
    private let shared = OrbShared()
    private var thread: OrbThread?
    private var observers: [NSObjectProtocol] = []

    override init(frame: CGRect) {
        super.init(frame: frame)
        isOpaque = false
        backgroundColor = .clear
        isUserInteractionEnabled = false
        surface.contentsGravity = .resize
        surface.actions = ["contents": NSNull(), "bounds": NSNull(), "position": NSNull()]
        layer.addSublayer(surface)
        let center = NotificationCenter.default
        // Out of focus (the app switcher, Control Center) and in the background: no frames (RawlineMobile
        // pauses without window focus).
        observers = [
            center.addObserver(forName: UIApplication.willResignActiveNotification, object: nil, queue: .main) { [weak self] _ in
                self?.stop()
            },
            center.addObserver(forName: UIApplication.didBecomeActiveNotification, object: nil, queue: .main) { [weak self] _ in
                self?.startIfShown()
            },
        ]
    }

    required init?(coder: NSCoder) { fatalError("init(coder:) is not used") }

    deinit {
        thread?.finish()
        observers.forEach(NotificationCenter.default.removeObserver)
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        surface.frame = bounds
        CATransaction.commit()
        push()
    }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        stop()
        startIfShown()
    }

    override func traitCollectionDidChange(_ previous: UITraitCollection?) {
        super.traitCollectionDidChange(previous)
        push()
    }

    private func startIfShown() {
        guard window != nil, thread == nil, UIApplication.shared.applicationState == .active else { return }
        push()
        let thread = OrbThread(surface: surface, shared: shared)
        thread.qualityOfService = .userInteractive
        thread.name = "Rawline orb"
        thread.start()
        self.thread = thread
    }

    private func stop() {
        thread?.finish()
        thread = nil
    }

    /// The state for the next frame; colours resolved here, for this view's light or dark.
    private func push() {
        let traits = traitCollection
        let scale = window?.screen.scale ?? traits.displayScale
        shared.set(OrbState(connected: connected, connecting: connecting, pressed: pressed, day: day,
                            ink: ink.resolvedColor(with: traits), muted: muted.resolvedColor(with: traits),
                            size: bounds.size, scale: max(1, scale)))
    }
}

private final class OrbShared {
    private let lock = NSLock()
    private var state = OrbState()
    func set(_ value: OrbState) { lock.lock(); state = value; lock.unlock() }
    func get() -> OrbState { lock.lock(); defer { lock.unlock() }; return state }
}

/// The orb's thread: a run loop with a display link; each tick steps the eased state, draws one frame into a
/// bitmap and gives it to the layer.
private final class OrbThread: Thread {
    private let surface: CALayer
    private let shared: OrbShared
    private let model = OrbModel()
    /// Three bitmaps in turn: the one drawn into is never the one the layer still shows, so handing a frame
    /// over copies nothing.
    private var bitmaps: [CGContext] = []
    private var next = 0
    private var bitmapSize: (Int, Int) = (0, 0)
    private let space = CGColorSpaceCreateDeviceRGB()
    private let loopLock = NSLock()
    private var loop: CFRunLoop?

    /// Stops at once: the run loop is woken rather than left to its next timeout.
    func finish() {
        cancel()
        loopLock.lock()
        if let loop { CFRunLoopStop(loop); CFRunLoopWakeUp(loop) }
        loopLock.unlock()
    }

    init(surface: CALayer, shared: OrbShared) {
        self.surface = surface
        self.shared = shared
        super.init()
    }

    override func main() {
        let link = CADisplayLink(target: Proxy(self), selector: #selector(Proxy.tick))
        link.preferredFrameRateRange = CAFrameRateRange(minimum: 60, maximum: 120, preferred: 120)
        link.add(to: .current, forMode: .default)
        loopLock.lock()
        loop = CFRunLoopGetCurrent()
        loopLock.unlock()
        while !isCancelled {
            _ = autoreleasepool { RunLoop.current.run(mode: .default, before: Date(timeIntervalSinceNow: 0.25)) }
        }
        loopLock.lock()
        loop = nil
        loopLock.unlock()
        link.invalidate()
        bitmaps = []
    }

    /// The link holds its target strongly; the proxy lets the thread go.
    private final class Proxy: NSObject {
        weak var thread: OrbThread?
        init(_ thread: OrbThread) { self.thread = thread }
        @objc func tick() { thread?.frame() }
    }

    fileprivate func frame() {
        guard !isCancelled else { return }
        let s = shared.get()
        let w = Int((s.size.width * s.scale).rounded()), h = Int((s.size.height * s.scale).rounded())
        guard w > 0, h > 0 else { return }
        if bitmaps.isEmpty || bitmapSize != (w, h) {
            bitmaps = (0..<3).compactMap { _ in
                CGContext(data: nil, width: w, height: h, bitsPerComponent: 8, bytesPerRow: 0, space: space,
                          bitmapInfo: CGImageAlphaInfo.premultipliedFirst.rawValue | CGBitmapInfo.byteOrder32Little.rawValue)
            }
            bitmapSize = (w, h)
        }
        guard !bitmaps.isEmpty else { return }
        next = (next + 1) % bitmaps.count
        let g = bitmaps[next]
        g.saveGState()
        g.clear(CGRect(x: 0, y: 0, width: w, height: h))
        // UIKit's coordinates: top left, in points.
        g.translateBy(x: 0, y: CGFloat(h))
        g.scaleBy(x: s.scale, y: -s.scale)
        draw(g, s.size, s)
        g.restoreGState()
        guard let image = g.makeImage(), !isCancelled else { return }
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        surface.contents = image
        surface.contentsScale = s.scale
        CATransaction.commit()
    }

    private func alpha(_ color: UIColor, _ a: CGFloat) -> CGColor {
        var r: CGFloat = 0, g: CGFloat = 0, b: CGFloat = 0, o: CGFloat = 0
        color.getRed(&r, green: &g, blue: &b, alpha: &o)
        return UIColor(red: r, green: g, blue: b, alpha: max(0, min(1, a * o))).cgColor
    }

    private func white(_ a: CGFloat) -> CGColor { UIColor(white: 1, alpha: max(0, min(1, a))).cgColor }

    private func radial(_ g: CGContext, _ colors: [CGColor], center: CGPoint, radius: CGFloat, clamp: Bool) {
        guard let gradient = CGGradient(colorsSpace: space, colors: colors as CFArray, locations: [0, 1]) else { return }
        g.drawRadialGradient(gradient, startCenter: center, startRadius: 0, endCenter: center, endRadius: radius,
                             options: clamp ? [.drawsAfterEndLocation] : [])
    }

    private func draw(_ g: CGContext, _ size: CGSize, _ s: OrbState) {
        let now = Date()
        model.step(now: now, connected: s.connected, connecting: s.connecting, pressed: s.pressed, animated: true)
        let m = model, ink = s.ink, muted = s.muted, day = s.day
        let cx = size.width / 2, cy = size.height / 2
        let base = OrbView.radius(min(size.width, size.height)) * CGFloat(m.press)
        let lit = CGFloat(m.lit), wave = CGFloat(m.wave), spin = CGFloat(m.spin)

        // The rings leave the edge and fade before they reach the caption.
        if lit > 0.01 {
            let cycle = 3.4
            let t = now.timeIntervalSinceReferenceDate
            g.setLineWidth(1)
            for index in 0..<3 {
                let travel = CGFloat((t.truncatingRemainder(dividingBy: cycle) / cycle + Double(index) / 3).truncatingRemainder(dividingBy: 1))
                let r = base * (1.08 + 0.5 * travel)
                g.setStrokeColor(alpha(ink, (1 - travel) * (1 - travel) * 70 / 255 * wave))
                g.strokeEllipse(in: CGRect(x: cx - r, y: cy - r, width: 2 * r, height: 2 * r))
            }
        }
        // A soft light behind the disc grows with the connection.
        if lit > 0.01 {
            radial(g, [alpha(ink, 34 / 255 * lit), alpha(ink, 0)], center: CGPoint(x: cx, y: cy), radius: base * 1.55, clamp: false)
        }
        // The wavy edge.
        let edge = CGMutablePath()
        let steps = 144
        for step in 0...steps {
            let theta = Double(step) * 2 * Double.pi / Double(steps)
            let swell = 1 + m.wave * 0.06 * sin(8 * theta + m.phase * 8) + m.wave * 0.02 * sin(3 * theta - m.phase * 3)
            let r = base * CGFloat(swell)
            let p = CGPoint(x: cx + r * CGFloat(cos(theta)), y: cy + r * CGFloat(sin(theta)))
            if step == 0 { edge.move(to: p) } else { edge.addLine(to: p) }
        }
        edge.closeSubpath()
        // The body, the glint and the caustic: one fill at one alpha, by night (127 + 128 lit) / 255.
        let body: CGFloat = day ? 1 : (127 + 128 * lit) / 255
        g.saveGState()
        g.addPath(edge)
        g.clip()
        radial(g, day ? [UIColor(white: 1, alpha: 235 / 255).cgColor, UIColor(red: 232 / 255, green: 232 / 255, blue: 240 / 255, alpha: 120 / 255).cgColor]
                      : [white(60 / 255 * body), white(16 / 255 * body)],
               center: CGPoint(x: cx, y: cy + base * 0.62), radius: base * 1.5, clamp: true)
        let light = 241.0 * Double.pi / 180
        radial(g, [white((day ? 200 : 60) / 255 * body), white(0)],
               center: CGPoint(x: cx + base * 0.7 * CGFloat(cos(light)), y: cy + base * 0.7 * CGFloat(sin(light))), radius: base * 0.8, clamp: false)
        let causticInk: UIColor = day ? .black : .white
        radial(g, [alpha(causticInk, (day ? 22 : 80) / 255 * body), alpha(causticInk, 0)],
               center: CGPoint(x: cx, y: cy + base * 1.05), radius: base * 0.85, clamp: false)
        g.restoreGState()
        // The rim.
        g.saveGState()
        g.addPath(edge)
        g.setLineWidth(1.2)
        g.replacePathWithStrokedPath()
        g.clip()
        let rimInk: UIColor = day ? .black : .white
        if let rim = CGGradient(colorsSpace: space,
                                colors: [alpha(rimInk, (day ? 34 : 190) / 255), alpha(rimInk, (day ? 16 : 46) / 255)] as CFArray, locations: [0, 1]) {
            g.drawLinearGradient(rim, start: CGPoint(x: cx, y: cy - base), end: CGPoint(x: cx, y: cy + base),
                                 options: [.drawsBeforeStartLocation, .drawsAfterEndLocation])
        }
        g.restoreGState()
        // The stroke that runs round while connecting: 225 degrees from angle * 2, brightening towards its head.
        if spin > 0.01 {
            let ring = base * 1.14
            let start = CGFloat(m.angle * 2) * .pi / 180
            let pieces = 90
            g.setLineWidth(3)
            for k in 0..<pieces {
                let from = start + CGFloat(k) / CGFloat(pieces) * 225 * .pi / 180
                let to = start + CGFloat(k + 1) / CGFloat(pieces) * 225 * .pi / 180
                let sweep = CGFloat(k + 1) / CGFloat(pieces) * 225 / 360
                g.setLineCap(k == pieces - 1 ? .round : .butt)
                g.setStrokeColor(alpha(ink, min(1, sweep / 0.62) * spin))
                // Straight on the context: no path object per piece and frame. In UIKit's flipped context
                // CG's clockwise: false is UIBezierPath's clockwise: true.
                g.addArc(center: CGPoint(x: cx, y: cy), radius: ring, startAngle: from, endAngle: to, clockwise: false)
                g.strokePath()
            }
        }
        // The power symbol.
        let glyph = base * 0.34
        g.setLineCap(.round)
        g.setLineWidth(base * 0.055)
        g.setStrokeColor(muted.blended(with: ink, fraction: m.lit).cgColor)
        // UIBezierPath's clockwise: true, as CG says it in this flipped context.
        let power = CGMutablePath()
        power.addArc(center: CGPoint(x: cx, y: cy), radius: glyph, startAngle: -55 * .pi / 180, endAngle: 235 * .pi / 180, clockwise: false)
        power.move(to: CGPoint(x: cx, y: cy - glyph * 1.3))
        power.addLine(to: CGPoint(x: cx, y: cy - glyph * 0.15))
        g.addPath(power)
        g.strokePath()
    }
}

/// The eased state of the orb, kept across frames.
final class OrbModel {
    var wave = 0.3, spin = 0.0, lit = 0.0, angle = 0.0, phase = 0.0, press = 1.0
    private var last: Date?

    private func ease(_ value: Double, _ target: Double, _ dt: Double, _ ms: Double) -> Double {
        let next = value + (target - value) * (1 - exp(-dt / ms))
        return abs(next - target) < 0.004 ? target : next
    }

    func step(now: Date, connected: Bool, connecting: Bool, pressed: Bool, animated: Bool) {
        let dt = last.map { min(100, max(1, now.timeIntervalSince($0) * 1000)) } ?? 8
        last = now
        let waveTo = connected ? 1.0 : connecting ? 0.6 : 0.3
        let spinTo = connecting ? 1.0 : 0
        let litTo = connected || connecting ? 1.0 : 0
        let pressTo = pressed ? 0.92 : 1.0
        guard animated else { wave = waveTo; spin = spinTo; lit = litTo; press = pressTo; return }
        wave = ease(wave, waveTo, dt, 320); spin = ease(spin, spinTo, dt, 240); lit = ease(lit, litTo, dt, 260)
        // Down in about 90 ms, back in about 150 ms, decelerating (RawlineMobile's press animator).
        press = ease(press, pressTo, dt, pressed ? 30 : 50)
        angle = (angle + dt * (0.14 + 0.24 * spin)).truncatingRemainder(dividingBy: 360)
        phase = (phase + dt * (0.00035 + 0.001 * spin)).truncatingRemainder(dividingBy: 2 * .pi)
    }
}

/// The connect button: the orb under the finger, without a Button around it. Down shrinks the disc, a lift
/// inside it acts, as RawlineMobile's orb press.
struct OrbButton: View {
    let connected: Bool
    let connecting: Bool
    let enabled: Bool
    let action: () -> Void
    @State private var pressed = false
    @State private var inside = false
    @State private var moved = false
    /// True only while a finger is down: a touch the system takes away (an alert, a call) ends without onEnded.
    @GestureState private var touching = false

    var body: some View {
        GeometryReader { box in
            OrbView(connected: connected, connecting: connecting, pressed: pressed)
                .contentShape(Circle())
                // Alongside the scroll view's own pan: a finger that moves off is a scroll, not a press.
                .simultaneousGesture(DragGesture(minimumDistance: 0)
                    .updating($touching) { _, state, _ in state = true }
                    .onChanged { value in
                        guard enabled else { return }
                        // Only a touch on the disc presses it (RawlineMobile: 1.35 of its radius).
                        let r = OrbView.radius(min(box.size.width, box.size.height)) * 1.35
                        let d = hypot(value.location.x - box.size.width / 2, value.location.y - box.size.height / 2)
                        if hypot(value.translation.width, value.translation.height) >= 12 { moved = true }
                        inside = d <= r && !moved
                        pressed = inside
                    }
                    .onEnded { _ in
                        let act = enabled && inside
                        pressed = false
                        inside = false
                        moved = false
                        if act { action() }
                    })
                .onChange(of: touching) { down in
                    if !down { pressed = false; moved = false }
                }
        }
        .accessibilityElement()
        .accessibilityAddTraits(.isButton)
        .accessibilityLabel(connected || connecting ? "Отключить" : "Подключить")
        .accessibilityAction { if enabled { action() } }
    }
}

extension UIColor {
    func blended(with other: UIColor, fraction: Double) -> UIColor {
        var r1: CGFloat = 0, g1: CGFloat = 0, b1: CGFloat = 0, a1: CGFloat = 0
        var r2: CGFloat = 0, g2: CGFloat = 0, b2: CGFloat = 0, a2: CGFloat = 0
        getRed(&r1, green: &g1, blue: &b1, alpha: &a1)
        other.getRed(&r2, green: &g2, blue: &b2, alpha: &a2)
        let f = CGFloat(max(0, min(1, fraction)))
        return UIColor(red: r1 + (r2 - r1) * f, green: g1 + (g2 - g1) * f, blue: b1 + (b2 - b1) * f, alpha: a1 + (a2 - a1) * f)
    }
}
