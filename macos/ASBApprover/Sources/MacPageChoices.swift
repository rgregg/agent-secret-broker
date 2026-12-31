import SwiftUI
import ASBApproverKit

/// The page's other choices (approver API level 5) in an expanded request row: remember or replace a host key,
/// shorten a session's limits, approve a plan for less time, pick a proposal's entries and shorten their expiry.
/// They start at the page's most literal choice and go with Approve; the broker checks each one again. Every label
/// is the broker's, shown with `Text(verbatim:)`.
struct MacPageChoices: View {
    let choices: PageChoices
    @Binding var picks: ChoicePicks

    var body: some View {
        VStack(alignment: .leading, spacing: 6) {
            Text("Choices (these go with Approve)")
                .font(.caption.weight(.semibold))
            if let ex = choices.execHost {
                Picker(selection: $picks.execHost) {
                    ForEach(ex.options) { o in
                        Text(verbatim: o.label).tag(o.value)
                    }
                } label: {
                    Text("Host key")
                }
                .pickerStyle(.radioGroup)
                if let why = ex.notOffered, !why.isEmpty {
                    Text(verbatim: "Remembering it is not offered: \(why).")
                        .font(.caption).foregroundStyle(.secondary)
                }
            }
            if let lim = choices.sessionLimits {
                Stepper(value: Binding(get: { picks.ttlS ?? lim.ttlS.max }, set: { picks.ttlS = $0 }),
                        in: lim.ttlS.min...max(lim.ttlS.min, lim.ttlS.max), step: 60) {
                    Text(verbatim: "Open for at most \(Self.minutes(picks.ttlS ?? lim.ttlS.max))")
                }
                Stepper(value: Binding(get: { picks.maxCalls ?? lim.maxCalls.max }, set: { picks.maxCalls = $0 }),
                        in: lim.maxCalls.min...max(lim.maxCalls.min, lim.maxCalls.max)) {
                    Text(verbatim: "At most \(picks.maxCalls ?? lim.maxCalls.max) calls")
                }
            }
            if let durs = choices.planDurations, !durs.isEmpty {
                Picker(selection: Binding(get: { picks.planGrantedS ?? durs[0].seconds },
                                          set: { picks.planGrantedS = $0 })) {
                    ForEach(durs) { d in
                        Text(verbatim: d.label).tag(d.seconds)
                    }
                } label: {
                    Text("Approve for")
                }
                .fixedSize()
            }
            if let entries = choices.entries, !entries.isEmpty {
                ForEach(entries) { e in
                    Toggle(isOn: Binding(get: { picks.apply.contains(e.index) },
                                         set: { on in
                                             if on { picks.apply.insert(e.index) } else { picks.apply.remove(e.index) }
                                         })) {
                        Text(verbatim: e.label)
                            .fixedSize(horizontal: false, vertical: true)
                    }
                    .toggleStyle(.checkbox)
                }
                if picks.apply.isEmpty {
                    Text("Pick at least one entry, or deny the proposal.")
                        .font(.caption).foregroundStyle(.orange)
                }
            }
            if let expiry = choices.rulesExpiry, !expiry.isEmpty {
                Picker(selection: $picks.rulesExpiry) {
                    ForEach(expiry) { o in
                        Text(verbatim: o.label).tag(o.value)
                    }
                } label: {
                    Text("Expires")
                }
                .fixedSize()
            }
        }
        .font(.caption)
        .padding(6)
        .frame(maxWidth: .infinity, alignment: .leading)
        .background(Color.secondary.opacity(0.08))
        .clipShape(RoundedRectangle(cornerRadius: 4))
    }

    static func minutes(_ seconds: Int) -> String {
        let m = max(1, seconds / 60)
        return m >= 60 && m % 60 == 0 ? "\(m / 60) hr" : "\(m) min"
    }
}
