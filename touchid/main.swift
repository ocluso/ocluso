// ocluso-touch-id: the part of ocluso that talks to the Secure Enclave.
// It reads one JSON request from stdin and answers with one line of JSON.
// It never sees a key's value: it only works out the secret that ocluso
// encrypted the value with, and only after you approved that.
//
//   {"do":"status"}                        -> {"enclave":true,"person":""}
//   {"do":"new"}                           -> {"blob":…,"pub":…}   asks nothing
//   {"do":"open","blob":…,"eph":…,"reason":…,"wait":60} -> {"secret":…}   asks you
//   {"do":"open","items":[{"blob":…,"eph":…},…],"reason":…} -> {"secrets":[…]}   asks once
//   {"do":"confirm","reason":…,"wait":60}  -> {"ok":true}            asks you, opens nothing
//   … with "ask":{…}                        -> … ,"for":3600          asks in ocluso's own window, see
//                                              window.swift; "for": how long you chose, 0 for this once
//   {"do":"watch"}                         -> {"event":"locked"}     when the screen locks
//   {"do":"new-signing"}                   -> {"blob":…,"pub":…}   a signing key; asks nothing
//   {"do":"sign","blob":…,"data":…,"reason":…,"wait":60} -> {"signature":…}   asks you
//
// A signature is checked with the public key alone, so ocluso can check its
// rules at every command without asking; only signing new rules asks.
//
// The blob is the enclave's own encrypted form of a key that can't leave this
// Mac's chip. No certificate or entitlement is involved, so another program
// can load the blob too. It still has to ask you.
import CoreGraphics
import CryptoKit
import Foundation
import LocalAuthentication

typealias EnclaveKey = SecureEnclave.P256.KeyAgreement.PrivateKey
typealias SigningKey = SecureEnclave.P256.Signing.PrivateKey

struct Item: Decodable { var blob, eph: String }

struct Request: Decodable {
    var `do`: String
    var blob, eph, reason, data: String?
    var items: [Item]?
    var ask: Ask?
    var wait: Double?
    var quiet: Bool? // fail instead of asking (tests)
    var plain: Bool? // a key that never asks (test builds only)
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

func secret(_ key: EnclaveKey, _ eph: Data) throws -> String {
    let shared = try key.sharedSecretFromKeyAgreement(with: P256.KeyAgreement.PublicKey(x963Representation: eph))
    return shared.hkdfDerivedSymmetricKey(using: SHA256.self, salt: eph, sharedInfo: Data("ocluso-touch-id-1".utf8), outputByteCount: 32)
        .withUnsafeBytes { Data($0).base64EncodedString() }
}

guard let r = try? JSONDecoder().decode(Request.self, from: FileHandle.standardInput.readDataToEndOfFile()) else { answer(["error": "bad request"]) }
switch r.do {
case "status":
    answer(["enclave": SecureEnclave.isAvailable, "person": missingPerson()])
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
    var pairs: [(Data, Data)] = []
    if r.do == "open" {
        for i in r.items ?? [Item(blob: r.blob ?? "", eph: r.eph ?? "")] {
            guard let blob = Data(base64Encoded: i.blob), let eph = Data(base64Encoded: i.eph), !blob.isEmpty else { answer(["error": "bad request"]) }
            pairs.append((blob, eph))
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
    guard let blob = Data(base64Encoded: r.blob ?? ""), !blob.isEmpty, let data = Data(base64Encoded: r.data ?? "") else { answer(["error": "bad request"]) }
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
default:
    answer(["error": "bad request"])
}
