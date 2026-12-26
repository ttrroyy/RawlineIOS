import UIKit

/// The snow of Rawline Winter: a few soft dots that fall over everything in the window, sheets included. Touches and
/// VoiceOver pass through it. About 30 frames a second; still under "Reduce Motion" and in Low Power Mode, stopped while
/// the app is in the background.
final class SnowView: UIView {
    private struct Flake {
        let layer: CALayer
        /// Where it started, as parts of the size, so a turn of the screen only spreads them anew.
        let x, y: CGFloat
        let radius, speed, sway, turn, phase: CGFloat
    }

    private var flakes: [Flake] = []
    private var link: CADisplayLink?
    private var last: CFTimeInterval = 0
    private var fallen: CGFloat = 0
    private var away = false

    /// Every themed view of a window asks for the same; the window keeps one.
    static func show(_ on: Bool, in window: UIWindow) {
        let there = window.subviews.first { $0 is SnowView }
        if !on { there?.removeFromSuperview(); return }
        guard there == nil else { return }
        let snow = SnowView(frame: window.bounds)
        snow.autoresizingMask = [.flexibleWidth, .flexibleHeight]
        window.addSubview(snow)
    }

    override init(frame: CGRect) {
        super.init(frame: frame)
        isUserInteractionEnabled = false
        isOpaque = false
        backgroundColor = .clear
        accessibilityElementsHidden = true
        // Sheets come into the window after it.
        layer.zPosition = 1000
        let center = NotificationCenter.default
        center.addObserver(self, selector: #selector(left), name: UIApplication.didEnterBackgroundNotification, object: nil)
        center.addObserver(self, selector: #selector(back), name: UIApplication.willEnterForegroundNotification, object: nil)
        center.addObserver(self, selector: #selector(changed), name: UIAccessibility.reduceMotionStatusDidChangeNotification, object: nil)
        center.addObserver(self, selector: #selector(changed), name: .NSProcessInfoPowerStateDidChange, object: nil)
    }

    required init?(coder: NSCoder) { nil }

    @objc private func left() { away = true; settle() }
    @objc private func back() { away = false; settle() }
    /// The power state's notice comes on any thread.
    @objc private func changed() { DispatchQueue.main.async { [weak self] in self?.settle() } }

    override func didMoveToWindow() {
        super.didMoveToWindow()
        settle()
    }

    override func layoutSubviews() {
        super.layoutSubviews()
        let wanted = min(60, max(16, Int(bounds.width * bounds.height / 7000)))
        if flakes.count != wanted { scatter(wanted) }
        place()
    }

    private func scatter(_ count: Int) {
        flakes.forEach { $0.layer.removeFromSuperlayer() }
        flakes = (0..<count).map { _ in
            let radius = CGFloat.random(in: 0.8...1.9)
            let dot = CALayer()
            dot.bounds = CGRect(x: 0, y: 0, width: radius * 2, height: radius * 2)
            dot.cornerRadius = radius
            dot.backgroundColor = UIColor(red: 0xE1 / 255, green: 0xE8 / 255, blue: 1, alpha: .random(in: 70...180) / 255).cgColor
            layer.addSublayer(dot)
            return Flake(layer: dot, x: .random(in: 0...1), y: .random(in: 0...1), radius: radius, speed: .random(in: 9...29),
                         sway: .random(in: 6...16), turn: .random(in: 0.25...0.7), phase: .random(in: 0...(2 * .pi)))
        }
    }

    private func place() {
        CATransaction.begin()
        CATransaction.setDisableActions(true)
        for flake in flakes {
            let height = bounds.height + flake.radius * 2
            let y = (flake.y * height + flake.speed * fallen).truncatingRemainder(dividingBy: max(1, height)) - flake.radius
            flake.layer.position = CGPoint(x: flake.x * bounds.width + flake.sway * sin(flake.turn * fallen + flake.phase), y: y)
        }
        CATransaction.commit()
    }

    /// Falls only while somebody can see it and nothing asks for rest.
    private func settle() {
        let falling = window != nil && !away && !UIAccessibility.isReduceMotionEnabled && !ProcessInfo.processInfo.isLowPowerModeEnabled
        guard falling != (link != nil) else { return }
        link?.invalidate()
        link = nil
        guard falling else { return }
        last = 0
        let next = CADisplayLink(target: Ticker(self), selector: #selector(Ticker.tick))
        next.preferredFrameRateRange = CAFrameRateRange(minimum: 20, maximum: 30, preferred: 30)
        next.add(to: .main, forMode: .common)
        link = next
    }

    private func step(_ link: CADisplayLink) {
        // A pause of the main thread is no leap of the snow.
        if last > 0 { fallen += CGFloat(min(0.1, link.timestamp - last)) }
        last = link.timestamp
        place()
    }

    /// A display link keeps its target alive: this one lets the view go.
    private final class Ticker: NSObject {
        private weak var view: SnowView?
        init(_ view: SnowView) { self.view = view }

        @objc func tick(_ link: CADisplayLink) {
            guard let view else { return link.invalidate() }
            view.step(link)
        }
    }
}
