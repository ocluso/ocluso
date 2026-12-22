// ocluso-touch-id: the part of ocluso that talks to the Secure Enclave.
// It reads one JSON request from stdin and answers with one line of JSON.
// It never sees a Touch ID key's value: it only works out the secret that
// ocluso encrypted the value with, and only after you approved that. The
// values of Standard keys it does see: it encrypts and opens them with its own
// secret, asking nothing (seal.swift).
//
//   {"do":"status"}                        -> {"enclave":true,"person":""}
//   {"do":"status","tie":true}             -> … ,"tie":…             names this helper's own secret, see tie.swift;
//                                              no "tie": it can't tie keys to itself
//   {"do":"new"}                           -> {"blob":…,"pub":…}   asks nothing
//   {"do":"open","blob":…,"eph":…,"reason":…,"wait":60} -> {"secret":…}   asks you
//   {"do":"open","items":[{"blob":…,"eph":…},…],"reason":…} -> {"secrets":[…]}   asks once
//   {"do":"confirm","reason":…,"wait":60}  -> {"ok":true}            asks you, opens nothing
//   … with "ask":{…}                        -> … ,"for":3600          asks in ocluso's own window, see
//                                              window.swift; "for": how long you chose, 0 for this once
//   {"do":"watch"}                         -> {"event":"locked"}     when the screen locks
//   {"do":"new-signing"}                   -> {"blob":…,"pub":…}   a signing key; asks nothing
//   {"do":"sign","blob":…,"data":…,"reason":…,"wait":60} -> {"signature":…}   asks you
//   {"do":"tie","blob":…}                  -> {"blob":…}             the same key, that only this helper can load
//   {"do":"seal","service":…,"account":…,"value":…} -> {"sealed":"ocluso-enc-1:…"}   a Standard key's
//                                              value, that only this helper opens (seal.swift); asks nothing
//   {"do":"unseal","service":…,"account":…,"sealed":…} -> {"value":…}   asks nothing
//   {"do":"mac","data":…}                  -> {"mac":…}              a check value of ocluso's record of its
//                                              settings (internal/record); asks nothing, only for ocluso
//   {"do":"broker","socket":…,"id":…,"wait":60} -> {"ok":true}   asks you, for the broker (broker.swift)
//
// A signature is checked with the public key alone, so ocluso can check its
// rules at every command without asking; only signing new rules asks.
//
// The blob is the enclave's own encrypted form of a key that can't leave this
// Mac's chip. No certificate or entitlement is involved, so another program
// can load the blob too, unless it is tied to this helper (tie.swift). It still
// has to ask you.
//
// A helper signed with a Team ID answers "open", "confirm" and "sign" only for the
// program that started it, and only if that is ocluso signed by the same team
// (see callerIsOcluso). So no other program can show this window with words
// of its own. A program that loads the blob with code of its own and shows its
// own prompt is stopped only for tied keys.
// An ad-hoc signed helper (built from source, or the CLI archives today) has
// no team to compare with and answers as before.
//
// Refusing a program that isn't ocluso is written to the system log, subsystem
// dev.ocluso, category touch-id, with the program's pid and path (see
// logNotOcluso). ocluso reads it back with `log show` and raises an alert.
import CoreGraphics
import CryptoKit
import Foundation
import LocalAuthentication
import os
import Security

typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey
typealias SigningKey = SecureEnclave.P256.Signing.PrivateKey

struct Item: Decodable { var blob, eph: String }

struct Request: Decodable {
    var `do`: String
    var blob, eph, reason, data: String?
    var socket, id: String? // "broker": the broker's socket and the request it asks about
    var items: [Item]?
    var ask: Ask?
    var wait: Double?
    var quiet: Bool? // fail instead of asking (tests)
    var plain: Bool? // a key that never asks (test builds only)
    var tie: Bool?   // "status": name this helper's own secret
    var service, account, value, sealed: String? // "seal", "unseal": the keychain item, and what goes in or out
}

func answer(_ o: [String: Any]) -> Never {
    let d = (try? JSONSerialization.data(withJSONObject: o)) ?? Data("{\"error\":\"failed\"}".utf8)
    FileHandle.standardOutput.write(d + Data("\n".utf8))
    exit(0)
}

/// Why there is nobody to ask, or "". A prompt behind a locked screen or at an
/// empty desk would only hang.
func missingPerson() -> String {
    guard let s = CGSessionCopyCurrentDictionary() as? [String: Any], s["kCGSSessionOnConsoleKey"] as? Bool == true else { return "no-screen" }
    if s["CGSSessionScreenIsLocked"] as? Bool == true { return "locked" }
    let any = CGEventType(rawValue: ~0)!
    return CGEventSource.secondsSinceLastEventType(.combinedSessionState, eventType: any) > 600 ? "away" : ""
}

/// The Team ID this helper is signed with, or nil when it has none (ad hoc).
func ownTeam() -> String? {
    var me: SecCode?
    var code: SecStaticCode?
    var info: CFDictionary?
    guard SecCodeCopySelf([], &me) == errSecSuccess, let me,
          SecCodeCopyStaticCode(me, [], &code) == errSecSuccess, let code,
          SecCodeCopySigningInformation(code, SecCSFlags(rawValue: kSecCSSigningInformation), &info) == errSecSuccess,
          let team = (info as? [String: Any])?[kSecCodeInfoTeamIdentifier as String] as? String else { return nil }
    // Apple's Team IDs are ten letters and digits; anything else isn't one.
    return team.count == 10 && team.allSatisfy({ $0.isASCII && ($0.isUppercase || $0.isNumber) }) ? team : nil
}

/// Whether the program that started this one is ocluso, signed by `team`.
/// The CLI runs the helper itself, so that is the parent; so does the key
/// holder in the app (dev.ocluso.holder), to ask before a held key moves. If the parent ends
/// while this looks, the helper is handed to launchd and getppid changes, so a
/// new program that got the same number can't pass for it.
func callerIsOcluso(team: String) -> Bool {
    let parent = getppid()
    guard parent > 1 else { return false }
    var code: SecCode?
    var req: SecRequirement?
    let rule = "anchor apple generic and certificate leaf[subject.OU] = \"\(team)\" and (identifier \"dev.ocluso.cli\" or identifier \"dev.ocluso.holder\")"
    guard SecCodeCopyGuestWithAttributes(nil, [kSecGuestAttributePid: parent] as CFDictionary, [], &code) == errSecSuccess, let code,
          SecRequirementCreateWithString(rule as CFString, [], &req) == errSecSuccess, let req,
          SecCodeCheckValidity(code, [], req) == errSecSuccess else { return false }
    return getppid() == parent
}

/// Writes the refusal of a program that isn't ocluso to the system log. The
/// line's format is read by ocluso (internal/cli/sweep.go): keep them together.
/// The path is last, as it may hold spaces. Error level, so it is kept on disk.
func logNotOcluso() {
    let pid = getppid()
    var buf = [CChar](repeating: 0, count: 4 * Int(MAXPATHLEN)) // PROC_PIDPATHINFO_MAXSIZE
    let path = pid > 1 && proc_pidpath(pid, &buf, UInt32(buf.count)) > 0 ? String(cString: buf) : ""
    Logger(subsystem: "dev.ocluso", category: "touch-id").error("refused not-ocluso pid=\(pid, privacy: .public) path=\(path, privacy: .public)")
}

func secret(_ key: EnclaveKey, _ eph: Data) throws -> String {
    let shared = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: eph))
    return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: eph, sharedInfo: Data("ocluso-touch-id-1".utf8), outputByteCount: 32)
        .withUnsafeBytes { Data($0).base64EncodedString() }
}

guard let r = try? JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile()) else { answer(["error": "bad request"]) }
switch r.do {
case "status":
    var says: [String: Any] = ["enclave": SecureEnclave.isAvailable, "person": missingPerson()]
    if r.tie == true, let s = try? Tie.secret(create: true) {
        says["tie"] = Tie.name(s)
        says["seal"] = 1 // the newest format of sealed values it opens (seal.swift)
    }
    answer(says)
case "tie":
    // Of no use to another program: what comes out opens nowhere else.
    guard let blob = Data(base64Encoded: r.blob ?? ""), !blob.isEmpty else { answer(["error": "bad request"]) }
    do {
        let tied = try Tie.tie(blob)
        guard try Tie.untie(tied) == Tie.untie(blob) else { throw Tie.Failure.damaged }
        answer(["blob": tied.base64EncodedString()])
    } catch { answer(Tie.answered(error)) }
case "mac":
    // A check value that no other program can make: with this helper's own secret
    // (tie.swift), and only for ocluso signed by the same team. An ad-hoc helper has
    // no secret of its own, and says so.
    var team = ownTeam()
    #if TESTS
    if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TEAM"], !t.isEmpty { team = t }
    #endif
    guard let team else { answer(["error": "tied"]) }
    if !callerIsOcluso(team: team) {
        logNotOcluso()
        answer(["error": "not-ocluso"])
    }
    guard let data = Data(base64Encoded: r.data ?? "") else { answer(["error": "bad request"]) }
    do {
        let s = try Tie.secret(create: true)
        // Its own key, so that a check value is never also something the secret seals.
        let key = HKDF<SHA256>.deriveKey(inputKeyMaterial: s, info: Data("ocluso-record-1".utf8), outputByteCount: 32)
        answer(["mac": Data(HMAC<SHA256>.authenticationCode(for: data, using: key)).base64EncodedString()])
    } catch { answer(Tie.answered(error)) }
case "new":
    guard SecureEnclave.isAvailable else { answer(["error": "no-enclave"]) }
    do {
        var key: EnclaveKey
        // userPresence: Touch ID or the login password. Unlike a rule about
        // fingerprints, it survives adding or removing one.
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else { answer(["error": "failed"]) }
        key = try EnclaveKey(accessControl: ac)
        #if TESTS
        if r.plain == true { key = try EnclaveKey() }
        #endif
        answer(["blob": key.dataRepresentation.base64EncodedString(), "pub": key.publicKey.x963Representation.base64EncodedString()])
    } catch { answer(["error": "failed", "detail": "\(error)"]) }
case "open", "confirm":
    var team = ownTeam()
    #if TESTS
    if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TEAM"], !t.isEmpty { team = t } // acts as if signed by t
    #endif
    if let team, !callerIsOcluso(team: team) {
        logNotOcluso()
        answer(["error": "not-ocluso"])
    }
    var pairs: [(Data, Data)] = []
    if r.do == "open" {
        for i in r.items ?? [Item(blob: r.blob ?? "", eph: r.eph ?? "")] {
            guard let blob = Data(base64Encoded: i.blob), let eph = Data(base64Encoded: i.eph), !blob.isEmpty else { answer(["error": "bad request"]) }
            do { pairs.append((try Tie.untie(blob), eph)) } catch { answer(Tie.answered(error)) } // before anyone is asked
        }
        if pairs.isEmpty { answer(["error": "bad request"]) }
    }
    let reason = r.reason ?? "use a key"
    let context = LAContext()
    context.localizedReason = reason
    context.touchIDAuthenticationAllowableReuseDuration = 0 // unlocking the Mac a moment ago doesn't count
    if r.quiet == true {
        context.interactionNotAllowed = true
    } else {
        let who = missingPerson()
        if !who.isEmpty { answer(["error": "nobody", "detail": who]) }
    }
    DispatchQueue.global().asyncAfter(deadline: .now() + (r.wait ?? 60)) {
        context.invalidate() // takes the window away
        answer(["error": "timeout"])
    }
    // The enclave reports "no" and "can't" with codes that differ between
    // macOS versions, so ocluso treats everything here as "not opened".
    func failed(_ error: Error) -> Never {
        let e = error as NSError
        let no = [LAError.userCancel, .systemCancel, .appCancel, .authenticationFailed, .userFallback, .biometryLockout].map(\.rawValue)
        let codes = [e] + e.underlyingErrors.map { $0 as NSError }
        if codes.contains(where: { $0.domain == LAError.errorDomain && no.contains($0.code) || $0.code == Int(errSecUserCanceled) }) { answer(["error": "cancelled"]) }
        answer(["error": "refused", "detail": "\(e.domain) \(e.code)"])
    }
    func finish(_ context: LAContext, _ lasts: Double) -> Never {
        if r.do == "confirm" { answer(["ok": true, "for": lasts]) }
        var secrets: [String] = []
        for (blob, eph) in pairs {
            let key: EnclaveKey
            do { key = try EnclaveKey(dataRepresentation: blob, authenticationContext: context) } catch { answer(["error": "other-mac", "detail": "\(error)"]) }
            do { secrets.append(try secret(key, eph)) } catch { failed(error) }
        }
        if r.items == nil { answer(["secret": secrets[0], "for": lasts]) }
        answer(["secrets": secrets, "for": lasts])
    }
    /// One question. The keys then use this context and ask no more. With `password`,
    /// the text of the system's window, it asks for the login password and nothing else.
    func evaluate(_ c: LAContext, _ password: String?, _ reply: @escaping (Error?) -> Void) {
        let said = { (ok: Bool, e: Error?) in reply(ok ? nil : e ?? NSError(domain: LAError.errorDomain, code: LAError.authenticationFailed.rawValue)) }
        if let password, let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .devicePasscode], nil) {
            c.evaluateAccessControl(ac, operation: .useKeyKeyExchange, localizedReason: password, reply: said)
        } else if r.do == "open", let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) {
            c.evaluateAccessControl(ac, operation: .useKeyKeyExchange, localizedReason: reason, reply: said)
        } else {
            c.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason, reply: said)
        }
    }
    if let ask = r.ask, r.quiet != true {
        for (blob, _) in pairs where (try? EnclaveKey(dataRepresentation: blob)) == nil { answer(["error": "other-mac", "detail": "unknown key"]) } // before anyone is asked
        askInWindow(ask, reason: reason, evaluate: evaluate) { c, lasts, e in
            if let e { failed(e) }
            finish(c, lasts)
        }
    }
    if r.do == "confirm" || pairs.count > 1 {
        let done = DispatchSemaphore(value: 0)
        var err: Error?
        evaluate(context, nil) { err = $0; done.signal() }
        done.wait()
        if let e = err { failed(e) }
    }
    finish(context, 0)
case "watch":
    // Says when the screen locks, then ends. Whoever started it forgets what
    // it was holding, also when this ends for any other reason.
    let center = DistributedNotificationCenter.default()
    for name in ["com.apple.screenIsLocked", "com.apple.screensaver.didstart"] {
        center.addObserver(forName: Notification.Name(name), object: nil, queue: .main) { _ in answer(["event": "locked"]) }
    }
    if ["locked", "no-screen"].contains(missingPerson()) { answer(["event": "locked"]) }
    FileHandle.standardOutput.write(Data("{\"event\":\"watching\"}\n".utf8))
    RunLoop.main.run()
    answer(["event": "ended"])
case "new-signing":
    guard SecureEnclave.isAvailable else { answer(["error": "no-enclave"]) }
    do {
        guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else { answer(["error": "failed"]) }
        let key = try SigningKey(accessControl: ac)
        answer(["blob": key.dataRepresentation.base64EncodedString(), "pub": key.publicKey.x963Representation.base64EncodedString()])
    } catch { answer(["error": "failed", "detail": "\(error)"]) }
case "sign":
    // It asks, like "open": only for ocluso signed by this helper's team.
    var team = ownTeam()
    #if TESTS
    if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TEAM"], !t.isEmpty { team = t }
    #endif
    if let team, !callerIsOcluso(team: team) {
        logNotOcluso() // as for "open": a program asking to sign rules is news too
        answer(["error": "not-ocluso"])
    }
    guard let given = Data(base64Encoded: r.blob ?? ""), !given.isEmpty, let data = Data(base64Encoded: r.data ?? "") else { answer(["error": "bad request"]) }
    let blob: Data
    do { blob = try Tie.untie(given) } catch { answer(Tie.answered(error)) }
    let who = missingPerson()
    if !who.isEmpty { answer(["error": "nobody", "detail": who]) }
    let context = LAContext()
    context.touchIDAuthenticationAllowableReuseDuration = 0
    DispatchQueue.global().asyncAfter(deadline: .now() + (r.wait ?? 60)) {
        context.invalidate()
        answer(["error": "timeout"])
    }
    guard let ac = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil) else { answer(["error": "failed"]) }
    context.evaluateAccessControl(ac, operation: .useKeySign, localizedReason: r.reason ?? "sign ocluso's rules") { ok, error in
        if !ok {
            let e = (error ?? NSError(domain: LAError.errorDomain, code: LAError.authenticationFailed.rawValue)) as NSError
            let no = [LAError.userCancel, .systemCancel, .appCancel, .authenticationFailed, .userFallback, .biometryLockout].map(\.rawValue)
            answer(["error": e.domain == LAError.errorDomain && no.contains(e.code) ? "cancelled" : "refused", "detail": "\(e.domain) \(e.code)"])
        }
        do {
            let key = try SigningKey(dataRepresentation: blob, authenticationContext: context)
            answer(["signature": try key.signature(for: data).derRepresentation.base64EncodedString()])
        } catch { answer(["error": "other-mac", "detail": "\(error)"]) }
    }
    RunLoop.main.run()
case "seal", "unseal":
    // Only for ocluso signed by this helper's team, as for "open": what "unseal" gives
    // out is a key. A helper without a team has no secret either (Tie.on).
    var team = ownTeam()
    #if TESTS
    if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TEAM"], !t.isEmpty { team = t }
    #endif
    if let team, !callerIsOcluso(team: team) {
        logNotOcluso()
        answer(["error": "not-ocluso"])
    }
    Seal.respond(r)
case "broker":
    // As for "open": only for ocluso signed by this helper's team. The words
    // come from the broker either way (broker.swift).
    var team = ownTeam()
    #if TESTS
    if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TEAM"], !t.isEmpty { team = t }
    #endif
    if let team, !callerIsOcluso(team: team) {
        logNotOcluso()
        answer(["error": "not-ocluso"])
    }
    brokerPresence(r)
default:
    answer(["error": "bad request"])
}
