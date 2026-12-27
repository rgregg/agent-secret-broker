#!/usr/bin/env swift
// Makes sure the iOS app's bundle IDs exist in the Apple Developer account with the capabilities they need, through
// the App Store Connect API, so a new target (the expanded notification's Content extension) needs no visit to the
// developer portal. Idempotent: it only creates what is missing and never removes or changes anything else.
//
//   swift ios/ASBApprover/asc-ids.swift IDENTIFIER=NAME=CAP[,CAP...] ...
//   (environment: ASC_KEY_PATH, the .p8 file; ASC_KEY_ID; ASC_ISSUER_ID)
//
// e.g. com.ryangregg.asb-approver.ios.content="ASB Approver Content"=APP_GROUPS
//
// What the API cannot do: assign a particular App Group (group.com.ryangregg.asb-approver) to an App ID. It only
// turns the APP_GROUPS capability on. Xcode's automatic signing (the export, with -allowProvisioningUpdates) adds the
// group the entitlements name when it makes the profile; if it cannot, the export fails and the group has to be
// ticked once in the portal (ios/ASBApprover/README.md, Apple developer portal). The App Store profiles themselves
// are made by that export (cloud-managed signing); this script only lists the ones that exist.
//
// Never prints the key or the token: only identifiers, capability names and Apple's error replies.

import CryptoKit
import Foundation

func fail(_ message: String) -> Never {
    fflush(stdout)                      // what was printed so far comes before the error in the log
    FileHandle.standardError.write(Data("asc-ids: \(message)\n".utf8))
    exit(1)
}

let env = ProcessInfo.processInfo.environment
let specs = CommandLine.arguments.dropFirst().map { arg -> (id: String, name: String, caps: [String]) in
    let parts = arg.split(separator: "=", maxSplits: 2).map(String.init)
    guard parts.count == 3, !parts[0].isEmpty, !parts[1].isEmpty else {
        fail("usage: asc-ids.swift IDENTIFIER=NAME=CAP[,CAP...] ... (got \(arg))")
    }
    return (parts[0], parts[1], parts[2].split(separator: ",").map(String.init))
}
if specs.isEmpty {
    fail("usage: asc-ids.swift IDENTIFIER=NAME=CAP[,CAP...] ...")
}
guard let keyPath = env["ASC_KEY_PATH"], let keyID = env["ASC_KEY_ID"], let issuer = env["ASC_ISSUER_ID"],
      !keyPath.isEmpty, !keyID.isEmpty, !issuer.isEmpty else {
    fail("set ASC_KEY_PATH, ASC_KEY_ID and ASC_ISSUER_ID")
}
guard let pem = try? String(contentsOfFile: keyPath, encoding: .utf8),
      let key = try? P256.Signing.PrivateKey(pemRepresentation: pem) else {
    fail("ASC_KEY_PATH is not a readable .p8 (EC P-256) key")
}

// An App Store Connect token: ES256, issued 60 s back (a runner clock a little ahead of Apple's is still accepted),
// lasting 10 minutes from then (Apple allows at most 20).
func base64url(_ data: Data) -> String {
    data.base64EncodedString().replacingOccurrences(of: "+", with: "-").replacingOccurrences(of: "/", with: "_")
        .replacingOccurrences(of: "=", with: "")
}
func token() throws -> String {
    let now = Int(Date().timeIntervalSince1970)
    let header = try JSONSerialization.data(withJSONObject: ["alg": "ES256", "kid": keyID, "typ": "JWT"])
    let claims = try JSONSerialization.data(withJSONObject: [
        "iss": issuer, "iat": now - 60, "exp": now + 540, "aud": "appstoreconnect-v1",
    ] as [String: Any])
    let signing = base64url(header) + "." + base64url(claims)
    let signature = try key.signature(for: Data(signing.utf8)).rawRepresentation
    return signing + "." + base64url(signature)
}

let api = "https://api.appstoreconnect.apple.com"

/// `path` is under the API's root, or a whole URL the API returned (`links.next`). Any error ends the run, unless
/// `optional` (then it is printed as a warning and the reply is nil).
func call(_ method: String, _ path: String, _ body: [String: Any]? = nil) async -> [String: Any] {
    await call(method, path, body, optional: false) ?? [:]
}

func call(_ method: String, _ path: String, _ body: [String: Any]?, optional: Bool) async -> [String: Any]? {
    func failed(_ message: String) -> [String: Any]? {
        guard optional else { fail(message) }
        print("asc-ids: warning: \(message)")
        return nil
    }
    guard let url = URL(string: path.hasPrefix(api + "/") ? path : api + path), url.host == URL(string: api)?.host else {
        fail("bad path \(path)")
    }
    var req = URLRequest(url: url)
    req.httpMethod = method
    req.timeoutInterval = 30
    do {
        req.setValue("Bearer \(try token())", forHTTPHeaderField: "Authorization")
        if let body {
            req.httpBody = try JSONSerialization.data(withJSONObject: body)
            req.setValue("application/json", forHTTPHeaderField: "Content-Type")
        }
        let (data, response) = try await URLSession.shared.data(for: req)
        let status = (response as? HTTPURLResponse)?.statusCode ?? 0
        guard (200..<300).contains(status) else {
            return failed("\(method) \(path): HTTP \(status): \(String(decoding: data, as: UTF8.self))")
        }
        if data.isEmpty { return [:] }
        return (try JSONSerialization.jsonObject(with: data)) as? [String: Any] ?? [:]
    } catch {
        return failed("\(method) \(path): \(error.localizedDescription)")
    }
}

func items(_ reply: [String: Any]) -> [[String: Any]] {
    reply["data"] as? [[String: Any]] ?? []
}
/// Every page of a list (`links.next`), so nothing past the first 200 is missed.
func all(_ path: String) async -> [[String: Any]] {
    var out: [[String: Any]] = []
    var next: String? = path
    while let page = next {
        let reply = await call("GET", page)
        out += items(reply)
        next = (reply["links"] as? [String: Any])?["next"] as? String
    }
    return out
}
func attr(_ item: [String: Any], _ name: String) -> String? {
    (item["attributes"] as? [String: Any])?[name] as? String
}
func query(_ value: String) -> String {
    value.addingPercentEncoding(withAllowedCharacters: .alphanumerics.union(CharacterSet(charactersIn: "-._"))) ?? value
}

for spec in specs {
    // The filter matches more than the exact identifier (a prefix search), so the exact one is picked out here,
    // and only an iOS (or universal) one will do: a macOS-only one cannot be given iOS capabilities.
    let matches = await all("/v1/bundleIds?filter%5Bidentifier%5D=\(query(spec.id))&limit=200")
        .filter { attr($0, "identifier") == spec.id }
    let found = matches.first { ["IOS", "UNIVERSAL"].contains(attr($0, "platform") ?? "") }
    if found == nil, let other = matches.first {
        fail("\(spec.id) is registered for \(attr(other, "platform") ?? "?") only, not iOS: register the iOS one by hand")
    }
    let bundleID: String
    if let found, let id = found["id"] as? String {
        bundleID = id
        print("\(spec.id): registered (\(attr(found, "platform") ?? "?"))")
    } else {
        let created = await call("POST", "/v1/bundleIds", ["data": [
            "type": "bundleIds",
            "attributes": ["identifier": spec.id, "name": spec.name, "platform": "IOS"],
        ]])
        guard let id = (created["data"] as? [String: Any])?["id"] as? String else { fail("\(spec.id): no id in reply") }
        bundleID = id
        print("\(spec.id): created")
    }

    // A relationship list: Apple refuses `limit` on it (PARAMETER_ERROR.ILLEGAL) and returns it whole.
    var have = Set(await all("/v1/bundleIds/\(bundleID)/bundleIdCapabilities")
        .compactMap { attr($0, "capabilityType") })
    for cap in spec.caps where !have.contains(cap) {
        have.insert(cap)                // a capability named twice is enabled once
        _ = await call("POST", "/v1/bundleIdCapabilities", ["data": [
            "type": "bundleIdCapabilities",
            "attributes": ["capabilityType": cap],
            "relationships": ["bundleId": ["data": ["type": "bundleIds", "id": bundleID]]],
        ]])
        print("\(spec.id): enabled \(cap)")
    }
    print("\(spec.id): capabilities \(have.sorted().joined(separator: ", "))")

    // Only for the log (the export makes the profiles): a refusal here is a warning, not a failed run.
    guard let listed = await call("GET", "/v1/bundleIds/\(bundleID)/profiles", nil, optional: true) else { continue }
    let profiles = items(listed)
        .map { "\(attr($0, "name") ?? "?") (\(attr($0, "profileType") ?? "?"), \(attr($0, "profileState") ?? "?"))" }
    print("\(spec.id): profiles: \(profiles.isEmpty ? "none yet (the export makes the App Store one)" : profiles.joined(separator: "; "))")
}
