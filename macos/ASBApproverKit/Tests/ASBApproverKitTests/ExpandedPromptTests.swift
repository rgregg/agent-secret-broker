import XCTest
@testable import ASBApproverKit

/// The expanded notification's buttons, states and decisions (`ExpandedPrompt`).
final class ExpandedPromptTests: XCTestCase {
    private func http(_ actions: [String], defaultGrant: String? = nil, review: Review? = nil,
                      entry: URL? = nil, hold: String? = nil) -> PendingRequest {
        PendingRequest(id: "r1", mode: "http", created: 0, expires: 300, credentials: ["github-pat"],
                       client: .init(name: "laptop", id: "c1"),
                       target: "POST https://api.github.com/repos/o/r/issues", notified: true,
                       bannerActions: [.deny, .approve], actions: actions.compactMap(Decision.init(actionID:)),
                       review: review, hold: hold, entryUrl: entry,
                       grantLabels: ["ceiling": "web requests with github-pat rated medium or lower"],
                       defaultGrant: defaultGrant.flatMap(Decision.init(actionID:)), targetComplete: true)
    }

    private func exec(review: Review = Review(text: "Run on nas.lan as ryan:\nuptime", digest: "d1"),
                      grants: [Int] = [15, 60, 240]) -> PendingRequest {
        PendingRequest(id: "x1", mode: "exec", created: 0, expires: 300, credentials: ["agent-ssh"],
                       client: .init(name: "codex", id: "c2"), target: "run on nas.lan as ryan: uptime",
                       notified: true, bannerActions: [.deny],
                       actions: [.deny, .approve] + grants.map { .grant(kind: .host, minutes: $0) },
                       review: review, grantLabels: ["host": "every remote command on nas.lan as ryan"])
    }

    func testHTTPButtons() {
        let r = http(["deny", "approve", "grant:ceiling:15", "grant:ceiling:60", "grant:any:15", "always"],
                     defaultGrant: "grant:ceiling:15")
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny", "Allow 15 min", "Always approve"])
        XCTAssertEqual(a.map(\.id), ["asb.x.approve", "asb.x.deny", "asb.x.grant:ceiling:15", "asb.x.always"])
        // Everything but Deny needs the device unlocked; nothing opens the app.
        XCTAssertEqual(a.map(\.needsUnlock), [true, false, true, true])
        XCTAssertEqual(a.map(\.destructive), [false, true, false, false])
        XCTAssertFalse(a.contains(where: \.foreground))
        // Never "anything with this credential" from a notification.
        XCTAssertFalse(a.contains { $0.decision == .grant(kind: .any, minutes: 15) })
    }

    func testAlwaysOnlyWhereOffered() {
        let a = ExpandedPrompt.actions(for: http(["deny", "approve"]))
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny"])
        XCTAssertTrue(ExpandedPrompt.explanations(for: http(["deny", "approve"])).isEmpty)
    }

    func testRemoteCommandOffersHostDurations() {
        let r = exec()
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.title), ["Approve once", "Deny", "Allow this host 15 min", "Allow this host 1 hr",
                                        "Allow this host 4 hr"])
        XCTAssertEqual(a[2].decision, .grant(kind: .host, minutes: 15))
        XCTAssertTrue(a.filter { $0.decision != .deny }.allSatisfy(\.needsUnlock))
        let lines = ExpandedPrompt.explanations(for: r)
        XCTAssertEqual(lines.count, 1)
        XCTAssertTrue(lines[0].contains("every remote command on nas.lan as ryan"))
    }

    func testReviewWithAQuestionIsApprovedOnTheCard() {
        // A root command's "Run this as root?" is a yes or no: the card shows the question, and the approval (which
        // Face ID confirms first, in the extension) answers it.
        let r = exec(review: Review(text: "sudo reboot", approveLabel: "Run as root", confirm: "Run as root?",
                                    digest: "d2"), grants: [])
        XCTAssertTrue(ExpandedPrompt.approvable(r))
        XCTAssertNil(ExpandedPrompt.appReason(r))
        let a = ExpandedPrompt.actions(for: r)
        XCTAssertEqual(a.map(\.id), ["asb.x.approve", "asb.x.deny"])
        XCTAssertEqual(a.first?.title, "Run as root")
        XCTAssertTrue(a.first?.needsUnlock ?? false)
        XCTAssertTrue(ExpandedPrompt.explanations(for: r).first?.hasPrefix("Run as root? Approving answers yes") ?? false)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r, ownerConfirmed: true),
                       .send(.approve, Reviewed(digest: "d2", confirmed: true)))
        // Deny sends no review.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: r, fresh: r), .send(.deny, nil))
    }

    func testOpenInAppSaysWhy() {
        let held = http(["deny", "approve"], hold: "The host key is being checked.")
        XCTAssertEqual(ExpandedPrompt.appReason(held), "The host key is being checked.")
        let a = ExpandedPrompt.actions(for: held)
        XCTAssertEqual(a.map(\.title), ["Open in app", "Deny"])
        XCTAssertEqual(a.first?.kind, .open(enterValue: false))
        XCTAssertEqual(a.first?.id, "asb.review")
        XCTAssertTrue(a.first?.foreground ?? false)
        XCTAssertFalse(a.first?.needsUnlock ?? true)
        XCTAssertTrue(ExpandedPrompt.appReason(http(["deny"], entry: URL(string: "https://b.example/e")))?
            .contains("typed") ?? false)
        XCTAssertTrue(ExpandedPrompt.appReason(exec(), layout: .accessibility)?.contains("text size") ?? false)
        let long = exec(review: Review(text: String(repeating: "x", count: 34 * 40), digest: "d"))
        XCTAssertTrue(ExpandedPrompt.appReason(long)?.contains("40 lines") ?? false)
        XCTAssertTrue(ExpandedPrompt.appReason(exec(review: Review(text: "ls \u{202E}x", digest: "d")))?
            .contains("characters") ?? false)
        // Nothing to say for a Deny-only request, or one the card approves.
        XCTAssertNil(ExpandedPrompt.appReason(http(["deny"])))
        XCTAssertNil(ExpandedPrompt.appReason(http(["deny", "approve"])))
    }

    func testCardLayout() {
        // An iPhone 15 card (377 points), SF Mono 13 (about 7.8 points a character).
        XCTAssertEqual(CardLayout.fittingColumns(width: 377, charWidth: 7.83), 40)
        XCTAssertEqual(CardLayout.fittingColumns(width: 2000, charWidth: 8), 77)        // the card's widest
        // Not measured (no width, no font): 0 columns, too narrow, the app's.
        for (w, c) in [(0.0, 8.0), (-1, 8), (377, 0), (377, -2), (.infinity, 8), (10, 8)] {
            XCTAssertTrue(CardLayout(columns: CardLayout.fittingColumns(width: w, charWidth: c), lines: 100).tooNarrow,
                          "\(w) \(c)")
        }
        XCTAssertEqual(CardLayout.fittingColumns(width: 0, charWidth: 8), 0)
        // Never raised to a minimum: a card too narrow for 34 columns sends the request to the app.
        let narrow = CardLayout(columns: CardLayout.fittingColumns(width: 300, charWidth: 8), lines: 100)
        XCTAssertTrue(narrow.tooNarrow)
        XCTAssertFalse(ExpandedPrompt.approvable(exec(), layout: narrow))
        XCTAssertTrue(ExpandedPrompt.appReason(exec(), layout: narrow)?.contains("too narrow") ?? false)
        // A card that does not fit the screen with its buttons (the extension measures it): lines 0, the app's.
        let full = CardLayout(columns: 40, lines: 0)
        XCTAssertFalse(ExpandedPrompt.approvable(exec(), layout: full))
        // The true reason: its length, too tall for this screen even with Approve and Deny alone.
        XCTAssertEqual(ExpandedPrompt.appReason(exec(), layout: full),
                       "At 2 lines it is too tall to show whole on this screen with Approve and Deny: open the app to "
                           + "read it.")
        XCTAssertEqual(ExpandedPrompt.actions(for: exec(), layout: full).map(\.title), ["Open in app", "Deny"])
        // Not laid out yet: the app's, saying so (not a length it has not measured).
        let unmeasured = CardLayout.unmeasured()
        XCTAssertFalse(ExpandedPrompt.approvable(exec(), layout: unmeasured))
        XCTAssertEqual(ExpandedPrompt.appReason(exec(), layout: unmeasured),
                       "The card is still being laid out: open the app to decide, or wait a moment.")
        // A review the narrowest card cannot show whole fits a wider one: the remote command with its warning.
        let l = CardLayout(columns: 40, lines: CardLayout.unlimitedLines)
        let warning = "An agent asked the broker to run this on a remote host over SSH. The text shown is exactly "
            + "what will run; nothing else is sent. Approve only if you expect it."
        let review = Review(text: "Run on nas.lan as ryan (host key known):\n\nsystemctl restart nginx\n\n" + warning,
                            digest: "d")
        let r = exec(review: review)
        XCTAssertFalse(ExpandedPrompt.approvable(r))
        XCTAssertTrue(ExpandedPrompt.approvable(r, layout: l))
        XCTAssertTrue(ExpandedPrompt.approvalDisplay(r, layout: l)!.split(separator: "\n").allSatisfy { $0.count <= 40 })
        XCTAssertEqual(ExpandedPrompt.actions(for: r, layout: l).first?.decision, .approve)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r, layout: l, ownerConfirmed: true),
                       .send(.approve, Reviewed(digest: "d", confirmed: false)))
    }

    func testTrimmedCardOffersApproveAndDenyOnly() {
        // Too tall with every button: the card keeps Approve and Deny, and says the rest is in the app.
        let x = exec()
        let trimmed = CardLayout(columns: 40, lines: CardLayout.unlimitedLines, trimmed: true)
        XCTAssertTrue(ExpandedPrompt.approvable(x, layout: trimmed))
        XCTAssertEqual(ExpandedPrompt.actions(for: x, layout: trimmed).map(\.id), ["asb.x.approve", "asb.x.deny"])
        XCTAssertEqual(ExpandedPrompt.explanations(for: x, layout: trimmed),
                       ["Timed approvals of this request are in the app: the card has room for Approve and Deny only."])
        // The line names only what was left out: Always alone, or both.
        let always = http(["deny", "approve", "always"])
        XCTAssertEqual(ExpandedPrompt.explanations(for: always, layout: trimmed),
                       ["Always approvals of this request are in the app: the card has room for Approve and Deny only."])
        let both = http(["deny", "approve", "grant:ceiling:15", "always"], defaultGrant: "grant:ceiling:15")
        XCTAssertEqual(ExpandedPrompt.explanations(for: both, layout: trimmed),
                       ["Timed and Always approvals of this request are in the app: the card has room for Approve "
                           + "and Deny only."])
        XCTAssertTrue(ExpandedPrompt.hasMoreChoices(x))
        // A host grant is not a button there, so it cannot be sent from it.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:host:60", shown: x, fresh: x, layout: trimmed,
                                              ownerConfirmed: true), .changed(x))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: x, fresh: x, layout: trimmed,
                                              ownerConfirmed: true), .send(.approve, Reviewed(digest: "d1", confirmed: false)))
        // A review's question stays on the trimmed card; nothing more to say when there were no other choices.
        let q = exec(review: Review(text: "t", confirm: "Run as root?", digest: "d"), grants: [])
        XCTAssertFalse(ExpandedPrompt.hasMoreChoices(q))
        XCTAssertEqual(ExpandedPrompt.explanations(for: q, layout: trimmed).count, 1)
        XCTAssertTrue(ExpandedPrompt.explanations(for: q, layout: trimmed)[0].hasPrefix("Run as root?"))
    }

    func testNothingButDenyIsSentWithoutTheOwner() {
        // Every approval (Approve, a timed one, Always) needs the owner's Face ID or passcode first; Deny does not.
        let r = http(["deny", "approve", "grant:ceiling:15", "always"], defaultGrant: "grant:ceiling:15")
        for id in ["asb.x.approve", "asb.x.grant:ceiling:15", "asb.x.always"] {
            XCTAssertEqual(ExpandedPrompt.resolve(actionID: id, shown: r, fresh: r), .unconfirmed, id)
        }
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: r, fresh: r), .send(.deny, nil))
        let x = exec()
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:host:60", shown: x, fresh: x), .unconfirmed)
        // Only a confirmation sends; a cancel and anything the system cannot ask (fail closed) never do.
        XCTAssertNil(ExpandedPrompt.ownerRefusal(.confirmed))
        XCTAssertNotNil(ExpandedPrompt.ownerRefusal(.notConfirmed))
        XCTAssertTrue(ExpandedPrompt.ownerRefusal(.unavailable)?.contains("Open the app") ?? false)
        // Unavailable here: Open in app takes Approve's place.
        XCTAssertEqual(ExpandedPrompt.openInAppActions(for: r).map(\.id), ["asb.review", "asb.x.deny"])
        XCTAssertEqual(ExpandedPrompt.openInAppActions(for: http(["approve"])).map(\.id), ["asb.review"])
    }

    func testOwnerPromptSaysWhatIsApproved() {
        let sudo = PendingRequest(id: "s1", mode: "sudo", created: 0, expires: 300, credentials: [],
                                  client: .init(name: "laptop", id: "c1"), target: "run as root: reboot",
                                  actions: [.deny, .approve],
                                  review: Review(text: "Run as root on laptop:\n\nreboot", approveLabel: "Run as root",
                                                 confirm: "Run this command as root on laptop?", digest: "d"))
        let run = ExpandedAction(kind: .decide(.approve), title: "Run as root")
        XCTAssertEqual(ExpandedPrompt.ownerReason(sudo, run), "Run this command as root on laptop?")
        let host = ExpandedAction(kind: .decide(.grant(kind: .host, minutes: 60)), title: "Allow this host 1 hr")
        var x = exec()
        x.grantConfirm = ["host": "Approve every command on nas.lan for this long, whatever its risk?"]
        XCTAssertTrue(ExpandedPrompt.ownerReason(x, host).contains("whatever its risk"))
        let r = http(["deny", "approve", "always"])
        let always = ExpandedAction(kind: .decide(.always), title: "Always approve")
        XCTAssertTrue(ExpandedPrompt.ownerReason(r, always).hasPrefix("Always: approves this request and every later"))
        XCTAssertEqual(ExpandedPrompt.ownerReason(r, ExpandedAction(kind: .decide(.approve), title: "Approve once")),
                       "Approve once: github-pat")
        // An empty question is no question (on the card and in the prompt).
        var blank = sudo
        blank.review?.confirm = ""
        XCTAssertNil(blank.review?.question)
        XCTAssertFalse(ExpandedPrompt.explanations(for: blank).contains(""))
        XCTAssertEqual(ExpandedPrompt.ownerReason(blank, run), "Run as root: Root command (sudo)")
    }

    func testEveryReviewedKindIsApprovedWithItsQuestion() {
        // sudo, a changed host key (exec), proposals, a high-risk plan, a WebSocket setup widening: yes or no.
        for (mode, q) in [("sudo", "Run this command as root?"), ("exec", "The host key changed. Connect anyway?"),
                          ("guidance", "Apply this guidance?"), ("rules", "Apply these rules?"),
                          ("plan", "Approve this high-risk plan?"), ("credential", "Widen this WebSocket setup?")] {
            let r = PendingRequest(id: "k", mode: mode, created: 0, expires: 300, credentials: ["c"],
                                   client: .init(name: "laptop", id: "c1"), target: "x", actions: [.deny, .approve],
                                   review: Review(text: "short text", confirm: q, digest: "d-" + mode))
            XCTAssertTrue(ExpandedPrompt.approvable(r), mode)
            XCTAssertEqual(ExpandedPrompt.actions(for: r).map(\.id), ["asb.x.approve", "asb.x.deny"], mode)
            XCTAssertTrue(ExpandedPrompt.explanations(for: r).first?.hasPrefix(q) ?? false, mode)
            XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r, ownerConfirmed: true),
                           .send(.approve, Reviewed(digest: "d-" + mode, confirmed: true)), mode)
        }
        // A root command never offers a root grant or Always on the card, whatever arrives.
        let sudo = PendingRequest(id: "s", mode: "sudo", created: 0, expires: 300, credentials: [],
                                  client: .init(name: "l", id: "c"), target: "x",
                                  actions: [.deny, .approve, .grant(kind: .root, minutes: 15)],
                                  review: Review(text: "reboot", confirm: "Run as root?", digest: "d"),
                                  defaultGrant: .grant(kind: .root, minutes: 15))
        XCTAssertEqual(ExpandedPrompt.actions(for: sudo).map(\.id), ["asb.x.approve", "asb.x.deny"])
    }

    func testFailsClosedOnWhatTheCardCannotShow() {
        // No review: only a target the broker says is whole (an older broker does not say).
        var r = http(["deny", "approve"])
        r.targetComplete = nil
        XCTAssertFalse(ExpandedPrompt.approvable(r))
        XCTAssertTrue(ExpandedPrompt.appReason(r)?.contains("everything this approval covers") ?? false)
        for mode in ["store", "session", "ssh_sign"] {
            var k = r
            k.mode = mode
            XCTAssertFalse(ExpandedPrompt.approvable(k), mode)
            k.targetComplete = true
            k.details = nil
            XCTAssertTrue(ExpandedPrompt.approvable(k), mode)
        }
        // A body the broker warns about (duplicate JSON keys, unusual numbers) is the app's.
        r.targetComplete = true
        r.details = .object(["headers": .array([]), "body": .object([
            "kind": .string("text"), "text": .string("{\"a\": 1, \"a\": 2}"), "truncated": .bool(false),
            "warn": .array([.string("duplicate keys")])])])
        XCTAssertFalse(ExpandedPrompt.approvable(r))
        // A default grant the request does not offer is never a button.
        let g = http(["deny", "approve"], defaultGrant: "grant:ceiling:15")
        XCTAssertFalse(ExpandedPrompt.actions(for: g).contains { $0.decision == .grant(kind: .ceiling, minutes: 15) })
        // A review that changed in anything (its question, its label) is shown again before an approval.
        let a = exec(review: Review(text: "t", confirm: "Q1", digest: "same"))
        let b = exec(review: Review(text: "t", confirm: "Q2", digest: "same"))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: a, fresh: b, ownerConfirmed: true),
                       .changed(b))
        // A malformed targetComplete is false, never complete; an absent one is nil.
        let json = #"{"id":"r","mode":"http","created":0,"expires":1,"credentials":[],"client":{},"target_complete":"yes"}"#
        let dec = JSONDecoder()
        dec.keyDecodingStrategy = .convertFromSnakeCase
        XCTAssertEqual(try dec.decode(PendingRequest.self, from: Data(json.utf8)).targetComplete, false)
        let none = #"{"id":"r","mode":"http","created":0,"expires":1,"credentials":[],"client":{}}"#
        XCTAssertNil(try dec.decode(PendingRequest.self, from: Data(none.utf8)).targetComplete)
    }

    func testReviewTooLongIsDecidedInTheApp() {
        // The notification cannot scroll: what an approval is of must fit whole, wrapping counted.
        let cols = ExpandedPrompt.textColumns, rows = ExpandedPrompt.textMaxLines
        let fits = String(repeating: "x", count: cols * rows)
        XCTAssertTrue(ExpandedPrompt.approvable(exec(review: Review(text: fits, digest: "d"))))
        let long = String(repeating: "x", count: cols * rows + 1)
        XCTAssertFalse(ExpandedPrompt.approvable(exec(review: Review(text: long, digest: "d"))))
        let many = Array(repeating: "ls", count: rows + 1).joined(separator: "\n")
        XCTAssertFalse(ExpandedPrompt.approvable(exec(review: Review(text: many, digest: "d"))))
        XCTAssertTrue(ExpandedPrompt.approvable(exec()))
        // A long target without a review is read in the app too.
        let url = "GET https://example.com/" + String(repeating: "a", count: cols * rows)
        XCTAssertFalse(ExpandedPrompt.approvable(PendingRequest(id: "u", mode: "http", created: 0, expires: 60,
                                                                credentials: ["k"], client: .init(name: nil, id: nil),
                                                                target: url, actions: [.deny, .approve],
                                                                targetComplete: true)))
        // At the accessibility text sizes nothing is approved from the notification.
        XCTAssertFalse(ExpandedPrompt.approvable(exec(), layout: .accessibility))
        XCTAssertEqual(ExpandedPrompt.actions(for: exec(), layout: .accessibility).map(\.title), ["Open in app", "Deny"])
        // The view shows the review (it has the command and where it runs), not the target as well.
        XCTAssertEqual(ExpandedPrompt.approvalText(exec()), "Run on nas.lan as ryan:\nuptime")
        // A command line the broker may cut (env: 200 characters of the argv) is approved here only when the broker
        // says it sent all of it (`targetComplete`; an older broker does not say).
        func env(_ target: String, complete: Bool? = nil) -> PendingRequest {
            PendingRequest(id: "e1", mode: "env", created: 0, expires: 60, credentials: ["openai"],
                           client: .init(name: "laptop", id: "c1"), target: target, actions: [.deny, .approve],
                           targetComplete: complete)
        }
        XCTAssertFalse(ExpandedPrompt.approvable(env("run: python3 job.py")))
        XCTAssertTrue(ExpandedPrompt.approvable(env("run: python3 job.py", complete: true)))
        XCTAssertFalse(ExpandedPrompt.approvable(env("run: " + String(repeating: "a", count: 200), complete: false)))
        XCTAssertTrue(ExpandedPrompt.appReason(env("run: x", complete: false))?.contains("everything") ?? false)
        XCTAssertEqual(ExpandedPrompt.actions(for: env("run: " + String(repeating: "a", count: 200))).map(\.title),
                       ["Open in app", "Deny"])
        // Any kind the broker says it cut is read in the app, whatever fits.
        var cutHTTP = PendingRequest(id: "u", mode: "http", created: 0, expires: 60, credentials: ["k"],
                                     client: .init(name: nil, id: nil), target: "GET https://example.com/",
                                     actions: [.deny, .approve], targetComplete: false)
        XCTAssertFalse(ExpandedPrompt.approvable(cutHTTP))
        cutHTTP.targetComplete = true
        XCTAssertTrue(ExpandedPrompt.approvable(cutHTTP))
        // The view shows the text cut into exactly the lines counted, at most `cols` characters each, so it
        // never wraps again (a hyphen or slash cannot add a line).
        XCTAssertEqual(ExpandedPrompt.displayLines(String(repeating: "x", count: cols + 1)),
                       [String(repeating: "x", count: cols), "x"])
        let dashes = Array(repeating: "a-b/c", count: 30).joined(separator: " ")
        XCTAssertTrue(ExpandedPrompt.displayLines(dashes)!.allSatisfy { $0.count <= cols })
        XCTAssertEqual(ExpandedPrompt.displayLines(dashes)!.joined(), dashes)
        // Only printable ASCII is approved from here: other text's drawn width or order is not known.
        for odd in ["界", "é", "שלום", "\u{0645}", "🙂", "ls\t-l", "rm \u{202E}fdp.exe", "echo\u{200B}hi"] {
            XCTAssertNil(ExpandedPrompt.displayLines(odd), odd)
            XCTAssertFalse(ExpandedPrompt.approvable(exec(review: Review(text: odd, digest: "d"))), odd)
        }
        XCTAssertEqual(ExpandedPrompt.wrappedLines("a\n\nb"), 3)
        // An http body is shown under the URL and counted; one the broker cut, or binary, is read in the app.
        func http(_ body: JSONValue?) -> PendingRequest {
            PendingRequest(id: "h", mode: "http", created: 0, expires: 60, credentials: ["k"],
                           client: .init(name: nil, id: nil), target: "POST https://example.com/x",
                           details: .object(["headers": .array([]), "body": body ?? .null]),
                           actions: [.deny, .approve], targetComplete: true)
        }
        func text(_ t: String, cut: Bool = false) -> JSONValue {
            .object(["kind": .string("text"), "text": .string(t), "truncated": .bool(cut)])
        }
        XCTAssertTrue(ExpandedPrompt.approvable(http(nil)))
        XCTAssertEqual(ExpandedPrompt.approvalText(http(nil)), "POST https://example.com/x")
        XCTAssertTrue(ExpandedPrompt.approvable(http(text("{\"a\": 1}"))))
        XCTAssertEqual(ExpandedPrompt.approvalText(http(text("{\"a\": 1}"))), "POST https://example.com/x\n\n{\"a\": 1}")
        XCTAssertFalse(ExpandedPrompt.approvable(http(text(String(repeating: "b", count: cols * rows)))))
        XCTAssertFalse(ExpandedPrompt.approvable(http(text("{}", cut: true))))
        XCTAssertFalse(ExpandedPrompt.approvable(http(.object(["kind": .string("binary"), "total": .number(9)]))))
        XCTAssertFalse(ExpandedPrompt.approvable(http(.string("odd"))))
        // Details that are not the http view this version draws (not an object, an unknown key) are read in
        // the app; so is a request with nothing to show as what is approved.
        var odd = http(nil)
        for d: JSONValue in [.string("odd"), .array([]), .object(["scripts": .array([])]),
                             .object(["headers": .array([]), "extra": .string("x")])] {
            odd.details = d
            XCTAssertFalse(ExpandedPrompt.approvable(odd), "\(d)")
        }
        odd.details = .object(["headers": .array([]), "headersTotal": .number(0), "headersTruncated": .bool(false),
                               "ctype": .null, "body": .null])
        XCTAssertTrue(ExpandedPrompt.approvable(odd))
        odd.details = nil
        odd.target = nil
        XCTAssertFalse(ExpandedPrompt.approvable(odd))
        odd.target = ""
        XCTAssertFalse(ExpandedPrompt.approvable(odd))
        // Headers are shown and counted too; cut ones are read in the app.
        let auth: JSONValue = .array([.array([.string("Authorization"), .string("Bearer {{T}}")])])
        var h = http(text("{}"))
        h.details = .object(["headers": auth, "headersTruncated": .bool(false), "body": text("{}")])
        XCTAssertEqual(ExpandedPrompt.approvalText(h), "POST https://example.com/x\n\nAuthorization: Bearer {{T}}\n\n{}")
        XCTAssertTrue(ExpandedPrompt.approvable(h))
        XCTAssertEqual(ExpandedPrompt.approvalDisplay(h), ExpandedPrompt.approvalText(h))   // short lines: as is
        h.details = .object(["headers": auth, "headersTruncated": .bool(true)])
        XCTAssertFalse(ExpandedPrompt.approvable(h))
        h.details = .object(["headers": .array([.string("odd")])])
        XCTAssertFalse(ExpandedPrompt.approvable(h))
        // Every newline character ends a line.
        XCTAssertEqual(ExpandedPrompt.wrappedLines("a\u{2028}b\u{2029}c\r\nd"), 4)
    }

    func testValueEntryAndHold() {
        let entry = http(["deny"], entry: URL(string: "https://broker.example/enter"))
        XCTAssertEqual(ExpandedPrompt.actions(for: entry).map(\.title), ["Open to enter value", "Deny"])
        // It opens the entry page, as the banner's button does.
        XCTAssertEqual(ExpandedPrompt.actions(for: entry).first?.id, "asb.enter_value")
        let held = http(["deny"], hold: "Too long for the app.")
        XCTAssertEqual(ExpandedPrompt.actions(for: held).map(\.title), ["Open in app", "Deny"])
        // Deny only: no Open (nothing to approve).
        XCTAssertEqual(ExpandedPrompt.actions(for: http(["deny"])).map(\.title), ["Deny"])
    }

    func testStateFromPage() {
        let r = http(["deny", "approve"])
        let page = PendingPage(version: 3, requests: [r], settled: [SettledRequest(id: "gone", status: "denied")])
        XCTAssertEqual(ExpandedPrompt.state(requestID: "r1", page: page), .ready(r, ExpandedPrompt.actions(for: r)))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "gone", page: page), .settled(status: "denied"))
        XCTAssertEqual(ExpandedPrompt.state(requestID: "other", page: page), .settled(status: nil))
        XCTAssertTrue(ExpandedState.settled(status: nil).disablesButtons)
        // A decision under way is never reloaded over (a resend of the same notification while Face ID is asked).
        let tap = ExpandedAction(kind: .decide(.approve), title: "Approve once")
        XCTAssertTrue(ExpandedState.confirming(r, tap).decisionUnderway)
        XCTAssertTrue(ExpandedState.confirming(r, tap).disablesButtons)
        XCTAssertTrue(ExpandedState.sending(r, tap).decisionUnderway)
        XCTAssertTrue(ExpandedState.sent("Approved.").decisionUnderway)
        for idle: ExpandedState in [.loading, .ready(r, []), .settled(status: nil), .failed(r, "x"), .signedOut] {
            XCTAssertFalse(idle.decisionUnderway, "\(idle)")
        }
        XCTAssertFalse(ExpandedState.loading.disablesButtons)
        XCTAssertEqual(ExpandedPrompt.settledText("expired"), "Expired.")
        XCTAssertEqual(ExpandedPrompt.settledText("approved"), "Already approved.")
    }

    func testFailuresAreNeverSettled() {
        let r = http(["deny", "approve"])
        XCTAssertEqual(ExpandedPrompt.state(error: URLError(.notConnectedToInternet), shown: r),
                       .failed(r, "Can't reach the broker. Away from home, connect Tailscale."))
        XCTAssertEqual(ExpandedPrompt.state(error: OIDCError.signInRequired, shown: nil), .signedOut)
        if case .failed = ExpandedPrompt.state(error: APIError.http(status: 500), shown: nil) {} else {
            XCTFail("a 500 is a failure, not settled")
        }
    }

    func testResolve() {
        let r = http(["deny", "approve", "grant:ceiling:15"], defaultGrant: "grant:ceiling:15")
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: r, ownerConfirmed: true), .send(.approve, nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: r, fresh: r), .send(.deny, nil))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:ceiling:15", shown: r, fresh: r, ownerConfirmed: true),
                       .send(.grant(kind: .ceiling, minutes: 15), nil))
        // Gone since: nothing is sent.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: nil, ownerConfirmed: true), .settled)
        // No longer offered by the broker: shown again, not sent.
        let narrower = http(["deny"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: r, fresh: narrower, ownerConfirmed: true), .changed(narrower))
        // Never offered here (option 4), even if the broker offers it.
        let any = http(["deny", "approve", "grant:any:15"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:any:15", shown: any, fresh: any, ownerConfirmed: true), .changed(any))
        // The banner's own buttons and unknown ids are the app's.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "approve", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.review", shown: r, fresh: r), .forward)
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.nonsense", shown: r, fresh: r), .forward)
    }

    func testResolveRefusesWhatChangedSinceShown() {
        let shown = http(["deny", "approve", "grant:ceiling:15"], defaultGrant: "grant:ceiling:15")
        var rerated = shown
        rerated.risk = .init(level: "high", reasons: ["re-rated"])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:ceiling:15", shown: shown, fresh: rerated, ownerConfirmed: true),
                       .changed(rerated))
        var retargeted = shown
        retargeted.target = "DELETE https://api.github.com/repos/o/r"
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: retargeted, ownerConfirmed: true),
                       .changed(retargeted))
        var relabelled = shown
        relabelled.grantLabels["ceiling"] = "anything rated high or lower"
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:ceiling:15", shown: shown, fresh: relabelled, ownerConfirmed: true),
                       .changed(relabelled))
        var rebodied = shown
        rebodied.details = .object(["body": .object(["kind": .string("text"), "text": .string("{\"x\": 2}")])])
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: rebodied, ownerConfirmed: true),
                       .changed(rebodied))
        // Deny goes through whatever changed.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: shown, fresh: rerated), .send(.deny, nil))
    }

    func testNoWideDefaultGrantAndAHighRiskAlwaysWarns() {
        var r = http(["deny", "approve", "grant:any:15", "always"], defaultGrant: nil)
        r.defaultGrant = .grant(kind: .any, minutes: 15)       // never sent by the broker; refused all the same
        XCTAssertFalse(ExpandedPrompt.actions(for: r).contains { $0.decision == .grant(kind: .any, minutes: 15) })
        r.risk = .init(level: "high", reasons: [])
        XCTAssertTrue(ExpandedPrompt.explanations(for: r).contains { $0.contains("rated high") })
    }

    func testResolveSendsTheReviewThatWasShown() {
        let shown = exec()
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: shown, ownerConfirmed: true),
                       .send(.approve, Reviewed(digest: "d1", confirmed: false)))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.grant:host:60", shown: shown, fresh: shown, ownerConfirmed: true),
                       .send(.grant(kind: .host, minutes: 60), Reviewed(digest: "d1", confirmed: false)))
        // Another review now: shown again, never approved unseen.
        let changed = exec(review: Review(text: "Run on nas.lan as ryan:\nrm -rf /tmp/x", digest: "d9"))
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.approve", shown: shown, fresh: changed, ownerConfirmed: true),
                       .changed(changed))
        // Deny needs no review.
        XCTAssertEqual(ExpandedPrompt.resolve(actionID: "asb.x.deny", shown: shown, fresh: changed), .send(.deny, nil))
    }

    func testOutcome() {
        let approve = ExpandedAction(kind: .decide(.approve), title: "Approve once")
        let deny = ExpandedAction(kind: .decide(.deny), title: "Deny")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, approve).text, "Approved (Approve once).")
        XCTAssertEqual(ExpandedPrompt.outcome(.ok, deny).text, "Denied.")
        XCTAssertTrue(ExpandedPrompt.outcome(.alreadyDecided, approve).sent)
        XCTAssertFalse(ExpandedPrompt.outcome(.refused, approve).sent)
        XCTAssertFalse(ExpandedPrompt.outcome(.changed, approve).sent)
    }

    func testKindAndHost() {
        XCTAssertEqual(ExpandedPrompt.kindLabel("exec"), "Remote command (SSH)")
        XCTAssertEqual(ExpandedPrompt.kindLabel("sudo"), "Root command (sudo)")
        XCTAssertEqual(ExpandedPrompt.kindLabel("http"), "HTTP request")
        XCTAssertEqual(ExpandedPrompt.kindLabel("brand-new"), "brand-new")
        XCTAssertEqual(ExpandedPrompt.host(http(["deny"])), "api.github.com")
        XCTAssertNil(ExpandedPrompt.host(exec()))
    }
}

/// The session the iOS app shares with its extensions (`MigratingTokenStore`, `KeychainTokenStore`, the refresh
/// lease).
final class SharedSessionTests: XCTestCase {
    final class Writable: WritableTokenStore, @unchecked Sendable {
        let inner = MemoryTokenStore()
        var accepts = true
        func load() -> Tokens? { inner.load() }
        func save(_ tokens: Tokens) { _ = write(tokens) }
        func write(_ tokens: Tokens) -> Bool {
            guard accepts else { return false }
            inner.save(tokens)
            return true
        }
        func clear() { inner.clear() }
    }

    func testTheAppsSessionMovesToTheSharedStore() {
        let shared = Writable()
        let legacy = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r"))
        let store = MigratingTokenStore(shared: shared, legacy: legacy)
        XCTAssertEqual(store.load()?.refreshToken, "r")
        XCTAssertEqual(shared.load()?.refreshToken, "r")
        XCTAssertNil(legacy.load())
        store.clear()
        XCTAssertNil(store.load())
    }

    func testWithoutTheGroupTheAppKeepsItsOwn() {
        let shared = Writable()
        shared.accepts = false
        let legacy = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r"))
        let store = MigratingTokenStore(shared: shared, legacy: legacy)
        XCTAssertEqual(store.load()?.refreshToken, "r")
        XCTAssertEqual(legacy.load()?.refreshToken, "r")
        store.save(Tokens(accessToken: "b", refreshToken: "r2"))
        XCTAssertEqual(legacy.load()?.refreshToken, "r2")
        XCTAssertNil(shared.load())
    }

    #if canImport(Security)
    /// The iOS Keychain's matching rule the stores must live with: an attribute a query leaves out matches any value,
    /// so a query without an access group reaches the item in every group the app may use (a delete too).
    final class FakeKeychain: KeychainBackend, @unchecked Sendable {
        private let lock = NSLock()
        private(set) var items: [[String: Any]] = []
        static let defaultGroup = "TEAMID.com.example.app"
        private static let keys = [kSecClass as String, kSecAttrService as String, kSecAttrAccount as String,
                                   kSecAttrAccessGroup as String]

        private func matches(_ item: [String: Any], _ query: [String: Any]) -> Bool {
            Self.keys.allSatisfy { k in
                guard let want = query[k] else { return true }      // left out: any value
                return (item[k] as? String) == (want as? String) || (item[k] as AnyObject).isEqual(want)
            }
        }

        func copyData(_ query: [String: Any]) -> Data? {
            lock.lock()
            defer { lock.unlock() }
            return items.first { matches($0, query) }?[kSecValueData as String] as? Data
        }

        func update(_ query: [String: Any], _ attributes: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            var found = false
            for i in items.indices where matches(items[i], query) {
                found = true
                for (k, v) in attributes { items[i][k] = v }
            }
            return found ? errSecSuccess : errSecItemNotFound
        }

        func add(_ attributes: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            var item = attributes
            if item[kSecAttrAccessGroup as String] == nil {
                item[kSecAttrAccessGroup as String] = Self.defaultGroup
            }
            items.append(item)
            return errSecSuccess
        }

        func delete(_ query: [String: Any]) -> OSStatus {
            lock.lock()
            defer { lock.unlock() }
            let before = items.count
            items.removeAll { matches($0, query) }
            return items.count < before ? errSecSuccess : errSecItemNotFound
        }
    }

    /// The review's critical finding: moving the app's old session to the shared item, then saving a refresh, must
    /// leave the shared item in place (the old item's delete has no access group, so it must not match it).
    func testMigrationThenSaveKeepsTheSharedKeychainItem() {
        let keychain = FakeKeychain()
        let legacy = KeychainTokenStore(backend: keychain)
        legacy.save(Tokens(accessToken: "a1", refreshToken: "r1", sessionID: "s"))
        let shared = KeychainTokenStore.shared(group: "group.example", backend: keychain)
        let store = MigratingTokenStore(shared: shared, legacy: legacy)

        XCTAssertEqual(store.load()?.refreshToken, "r1")               // migrated
        XCTAssertEqual(shared.load()?.refreshToken, "r1")
        XCTAssertNil(legacy.load())
        store.save(Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s"))   // a refresh
        XCTAssertEqual(shared.load()?.refreshToken, "r2")
        XCTAssertEqual(KeychainTokenStore.shared(group: "group.example", backend: keychain).load()?.refreshToken, "r2")
        XCTAssertEqual(keychain.items.count, 1)
        // A new launch reads it back (what the extension reads too).
        XCTAssertEqual(MigratingTokenStore(shared: shared, legacy: legacy).load()?.refreshToken, "r2")
        store.clear()
        XCTAssertTrue(keychain.items.isEmpty)
    }

    func testTheOldItemsQueryCannotReachTheSharedOne() {
        let legacy = KeychainTokenStore()
        let shared = KeychainTokenStore.shared(group: "group.example")
        XCTAssertNil(legacy.query[kSecAttrAccessGroup as String])
        XCTAssertNotEqual(legacy.query[kSecAttrAccount as String] as? String,
                          shared.query[kSecAttrAccount as String] as? String)
    }
    #endif

    // MARK: - Refreshes of a shared session

    private func refresh(_ store: any TokenStore, _ lock: any RefreshLock, known: Tokens, usable: Bool = false,
                         holder: String = "me",
                         _ perform: @escaping @Sendable (String) async throws -> Tokens) async throws -> Tokens {
        try await TokenState.sharedRefresh(store: store, lock: lock, known: known, usable: { _ in usable },
                                           perform: perform, holder: holder)
    }

    func testSharedRefreshUsesTheOtherProcesssTokens() async throws {
        let mine = Tokens(accessToken: "a1", refreshToken: "r1", sessionID: "s")
        let theirs = Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s")
        let store = MemoryTokenStore(theirs)
        let used = Locked<[String]>([])
        let t = try await refresh(store, MemoryRefreshLock(), known: mine, usable: true) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "x", refreshToken: "y")
        }
        XCTAssertEqual(t, theirs)
        XCTAssertEqual(used.value, [])
        // Expiring: refreshed with their (rotated) refresh token, never the spent one, and stored at once.
        let t2 = try await refresh(store, MemoryRefreshLock(), known: mine) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "a3", refreshToken: "r3")
        }
        XCTAssertEqual(used.value, ["r2"])
        XCTAssertEqual(t2.refreshToken, "r3")
        XCTAssertEqual(t2.sessionID, "s")                   // the sign-in goes on
        XCTAssertEqual(store.load()?.refreshToken, "r3")
    }

    func testNeverAdoptsAnotherSignIn() async {
        // Signed out and in again (perhaps at another broker) since this process loaded its tokens.
        let store = MemoryTokenStore(Tokens(accessToken: "new", refreshToken: "rn", sessionID: "s2"))
        let used = Locked<[String]>([])
        do {
            _ = try await refresh(store, MemoryRefreshLock(),
                                  known: Tokens(accessToken: "old", refreshToken: "ro", sessionID: "s1"),
                                  usable: true) { rt in
                used.mutate { $0.append(rt) }
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("another sign-in's tokens were adopted")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertEqual(used.value, [])                      // its refresh token went nowhere
        XCTAssertEqual(store.load()?.accessToken, "new")    // and it is untouched
    }

    func testSharedRefreshAfterSignOutElsewhere() async {
        let store = MemoryTokenStore()
        do {
            _ = try await refresh(store, MemoryRefreshLock(),
                                  known: Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")) { _ in
                Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("signed out elsewhere: no refresh")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())
    }

    func testARefreshThatEndsAfterASignOutElsewhereIsDropped() async {
        let t = Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        do {
            _ = try await refresh(store, lock, known: t) { _ in
                try? lock.critical { store.clear() }        // the other process signs out meanwhile
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("the session ended: the refresh's result is dropped")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertNil(store.load())
        XCTAssertNil(lock.leaseHolder(now: lock.now()))     // and the lease is gone
    }

    func testARefreshThatEndsAfterANewSignInLeavesItAlone() async {
        let t = Tokens(accessToken: "a", refreshToken: "r", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        let newer = Tokens(accessToken: "n", refreshToken: "rn", sessionID: "s2")
        do {
            _ = try await refresh(store, lock, known: t) { _ in
                try? lock.critical { store.save(newer) }
                return Tokens(accessToken: "x", refreshToken: "y")
            }
            XCTFail("expected sign in again")
        } catch {
            XCTAssertEqual(error as? OIDCError, .signInRequired)
        }
        XCTAssertEqual(store.load(), newer)
    }

    func testALiveLeaseMeansWaitForTheOtherProcess() async throws {
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        try lock.critical { lock.setLease("other", until: lock.now() + 10) }
        let used = Locked<[String]>([])
        // The other process finishes a moment later: stores its result, drops its lease.
        Task {
            try? await Task.sleep(nanoseconds: 300_000_000)
            try? lock.critical {
                store.save(Tokens(accessToken: "a2", refreshToken: "r2", sessionID: "s"))
                lock.setLease(nil, until: 0)
            }
        }
        let got = try await refresh(store, lock, known: t, usable: true) { rt in
            used.mutate { $0.append(rt) }
            return Tokens(accessToken: "x", refreshToken: "y")
        }
        XCTAssertEqual(got.refreshToken, "r2")
        XCTAssertEqual(used.value, [])                      // r1 was never sent twice
    }

    func testAnExpiredLeaseIsTakenOver() async throws {
        var now: TimeInterval = 1000
        let clock = Locked<TimeInterval>(now)
        let lock = MemoryRefreshLock(clock: { clock.value })
        try lock.critical { lock.setLease("dead", until: now + 30) }
        now += 31
        clock.mutate { $0 = now }
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let got = try await refresh(store, lock, known: t) { rt in
            XCTAssertEqual(rt, "r1")
            return Tokens(accessToken: "a2", refreshToken: "r2")
        }
        XCTAssertEqual(got.refreshToken, "r2")
    }

    func testALateRefreshNeverDropsALeaseTakenOverSince() async throws {
        // This process is suspended past its lease; another takes the lease over meanwhile. When this one comes
        // back, it must leave the other's lease alone, whether its request worked or failed.
        let clock = Locked<TimeInterval>(1000)
        let lock = MemoryRefreshLock(clock: { clock.value })
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        for fails in [false, true] {
            let store = MemoryTokenStore(t)
            try lock.critical { lock.setLease(nil, until: 0) }
            _ = try? await refresh(store, lock, known: t, holder: "me") { _ in
                clock.mutate { $0 += 31 }
                try lock.critical { lock.setLease("other", until: clock.value + 30) }
                if fails { throw URLError(.timedOut) }
                return Tokens(accessToken: "a2", refreshToken: "r2")
            }
            XCTAssertEqual(try lock.critical { lock.leaseHolder(now: lock.now()) }, "other", "fails: \(fails)")
        }
    }

    func testSignInAndSignOutDropAnOldSessionsLease() async throws {
        let lock = MemoryRefreshLock()
        let store = MemoryTokenStore(Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s"))
        let state = TokenState(store: store, lock: lock)
        try lock.critical { lock.setLease("other", until: lock.now() + 30) }
        await state.signOut()
        XCTAssertNil(try lock.critical { lock.leaseHolder(now: lock.now()) })
        try lock.critical { lock.setLease("other", until: lock.now() + 30) }
        await state.signIn(Tokens(accessToken: "b", refreshToken: "n1", sessionID: "s2"))
        XCTAssertNil(try lock.critical { lock.leaseHolder(now: lock.now()) })
        XCTAssertEqual(store.load()?.sessionID, "s2")
    }

    func testTwoProcessesRefreshingAtOnceSpendTheTokenOnce() async throws {
        let t = Tokens(accessToken: "a", refreshToken: "r1", sessionID: "s")
        let store = MemoryTokenStore(t)
        let lock = MemoryRefreshLock()
        let used = Locked<[String]>([])
        let perform: @Sendable (String) async throws -> Tokens = { rt in
            used.mutate { $0.append(rt) }
            try await Task.sleep(nanoseconds: 200_000_000)
            return Tokens(accessToken: "a-" + rt, refreshToken: rt + "+")
        }
        // Their fresh tokens are usable once stored (`usable` true for anything but the spent original).
        async let a = TokenState.sharedRefresh(store: store, lock: lock, known: t, usable: { $0.refreshToken != "r1" },
                                               perform: perform, holder: "app")
        async let b = TokenState.sharedRefresh(store: store, lock: lock, known: t, usable: { $0.refreshToken != "r1" },
                                               perform: perform, holder: "extension")
        let (x, y) = try await (a, b)
        XCTAssertEqual(used.value, ["r1"])
        XCTAssertEqual(x, y)
        XCTAssertEqual(store.load()?.refreshToken, "r1+")
    }

    #if canImport(Darwin)
    func testFileLockAndLease() throws {
        let url = FileManager.default.temporaryDirectory.appendingPathComponent("asb-lock-\(UUID().uuidString)")
        defer {
            try? FileManager.default.removeItem(at: url)
            try? FileManager.default.removeItem(at: url.appendingPathExtension("lease"))
        }
        let a = FileRefreshLock(url: url)
        let b = FileRefreshLock(url: url, timeout: 0.2)
        try a.critical {
            // Another holder (another open file description, as another process has) cannot enter meanwhile.
            XCTAssertThrowsError(try b.critical { }) { XCTAssertEqual(($0 as? URLError)?.code, .timedOut) }
            a.setLease("app", until: a.now() + 10)
        }
        try b.critical {
            XCTAssertEqual(b.leaseHolder(now: b.now()), "app")
            XCTAssertNil(b.leaseHolder(now: b.now() + 11))              // ended
            b.setLease(nil, until: 0)
            XCTAssertNil(b.leaseHolder(now: b.now()))
        }
        try a.critical { a.setLease("app", until: a.now() + 10_000) }
        XCTAssertNil(try b.critical { b.leaseHolder(now: b.now()) })    // longer than any lease: from before a reboot
    }
    #endif
}

/// A value behind a lock, for closures the tests share.
final class Locked<T>: @unchecked Sendable {
    private let lock = NSLock()
    private var v: T
    init(_ v: T) { self.v = v }
    var value: T {
        lock.lock()
        defer { lock.unlock() }
        return v
    }
    func mutate(_ f: (inout T) -> Void) {
        lock.lock()
        defer { lock.unlock() }
        f(&v)
    }
}
