import SwiftUI

/// The one mark of a choice, as RawlineMobile draws it: a ring with a dot for one of several (mobile_radio), a rounded
/// square with a check for any of them (mobile_checkbox), beside MobileToggleStyle's switch.
struct ChoiceMark: View {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled
    let on: Bool
    var many = false
    var size: CGFloat = 22

    init(_ on: Bool, many: Bool = false, size: CGFloat = 22) {
        self.on = on
        self.many = many
        self.size = size
    }

    var body: some View {
        ZStack {
            if many {
                let box = RoundedRectangle(cornerRadius: size * 0.28, style: .continuous)
                if on {
                    box.fill(palette.accent)
                    Check().stroke(palette.solid, style: StrokeStyle(lineWidth: size * 0.1, lineCap: .round, lineJoin: .round))
                } else {
                    box.strokeBorder(palette.muted.opacity(0.7), lineWidth: 1.5)
                }
            } else {
                Circle().strokeBorder(on ? palette.accent : palette.muted.opacity(0.7), lineWidth: on ? 1.8 : 1.5)
                if on { Circle().fill(palette.accent).frame(width: size * 0.46, height: size * 0.46) }
            }
        }
        .frame(width: size, height: size)
        .opacity(enabled ? 1 : 0.4)
        .animation(.easeOut(duration: 0.15), value: on)
        .accessibilityElement()
        .accessibilityLabel(on ? Text("Выбрано") : Text(verbatim: ""))
        .accessibilityHidden(!on)
    }

    /// The check of mobile_checkbox_on, on its 24×24 canvas.
    private struct Check: Shape {
        func path(in rect: CGRect) -> Path {
            func point(_ x: CGFloat, _ y: CGFloat) -> CGPoint {
                CGPoint(x: rect.minX + rect.width * x / 24, y: rect.minY + rect.height * y / 24)
            }
            var path = Path()
            path.move(to: point(7, 12.3))
            path.addLine(to: point(10.3, 15.5))
            path.addLine(to: point(17, 8.8))
            return path
        }
    }
}

/// One of several, each with the mark: the system's menus and pickers draw a check of their own.
struct ChoiceSheet<Value: Hashable>: View {
    @Environment(\.palette) private var palette
    @Environment(\.dismiss) private var dismiss
    let title: Text
    let options: [(Text, Value)]
    let chosen: Value?
    var note: Text?
    /// A last row that opens the typing of one's own value.
    var other: (() -> Void)?
    let pick: (Value) -> Void

    var body: some View {
        FittedSheet {
            VStack(alignment: .leading, spacing: 6) {
                title.font(.geologica(20, .bold)).lineLimit(3).padding(.horizontal, 6).padding(.top, 28).padding(.bottom, 6)
                ForEach(options, id: \.1) { option in
                    Button { dismiss(); pick(option.1) } label: {
                        HStack(spacing: 12) {
                            option.0.multilineTextAlignment(.leading)
                            Spacer(minLength: 8)
                            ChoiceMark(option.1 == chosen)
                        }
                    }
                }
                if let other {
                    Button("Ввести вручную") {
                        dismiss()
                        // Its window opens once this one has gone.
                        DispatchQueue.main.asyncAfter(deadline: .now() + 0.45) { other() }
                    }
                }
                if let note { note.font(.geologica(13)).foregroundStyle(palette.muted).padding(.horizontal, 6).padding(.top, 4) }
            }
            .buttonStyle(SheetRowStyle())
            .foregroundStyle(palette.text)
            .padding(.horizontal, 14).padding(.bottom, 16)
        }
    }
}

/// Switches that used to be checked lines of a menu.
struct SwitchSheet<Content: View>: View {
    @Environment(\.palette) private var palette
    let title: Text
    @ViewBuilder let content: () -> Content

    var body: some View {
        FittedSheet {
            VStack(alignment: .leading, spacing: 18) {
                title.font(.geologica(20, .bold)).padding(.top, 28)
                content()
            }
            .foregroundStyle(palette.text)
            .padding(.horizontal, 20).padding(.bottom, 28)
        }
    }
}

/// A form row that opens a choice, its value written in the palette's own colours: the system picker's value took the
/// tint, and in some themes could not be read on the row.
struct ChoiceRow<Value: Hashable>: View {
    @Environment(\.palette) private var palette
    @Environment(\.isEnabled) private var enabled
    let title: Text
    let options: [(Text, Value)]
    @Binding var selection: Value
    /// Shown when no option is the selection.
    var fallback: Text?

    init(_ title: LocalizedStringKey, selection: Binding<Value>, options: [(Text, Value)], fallback: Text? = nil) {
        self.init(Text(title), selection: selection, options: options, fallback: fallback)
    }

    init(_ title: Text, selection: Binding<Value>, options: [(Text, Value)], fallback: Text? = nil) {
        self.title = title
        self.options = options
        self.fallback = fallback
        _selection = selection
    }

    var body: some View {
        Menu {
            ForEach(options, id: \.1) { option in
                Button {
                    selection = option.1
                } label: {
                    if option.1 == selection {
                        Label { option.0 } icon: { Image(systemName: "checkmark") }
                    } else {
                        option.0
                    }
                }
            }
        } label: {
            HStack(spacing: 8) {
                title.foregroundStyle(palette.text).multilineTextAlignment(.leading)
                Spacer(minLength: 8)
                (options.first { $0.1 == selection }?.0 ?? fallback ?? Text("Не задано"))
                    .foregroundStyle(palette.muted).multilineTextAlignment(.trailing)
                Image(systemName: "chevron.up.chevron.down").font(.system(size: 12, weight: .medium)).foregroundStyle(palette.muted)
            }
            .opacity(enabled ? 1 : 0.45)
            .contentShape(Rectangle())
        }
        .buttonStyle(.plain)
        .accessibilityElement(children: .combine)
    }
}
