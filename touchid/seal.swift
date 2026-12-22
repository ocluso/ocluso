// Seals the values of Standard keys with this helper's own secret (tie.swift). A
// Standard key is a login keychain item that /usr/bin/security reads, so any program
// running as the user can read it the same way. Sealed, the item holds bytes that open
// only here, and only for ocluso signed by this helper's team (callerIsOcluso): a
// program that wants the key has to ask ocluso, which logs it and applies its rules.
//
// Each item has a key of its own, derived from the secret over the item's service and
// account, so a sealed value copied into another item doesn't open there. No Touch ID,
// no prompt. internal/touchid/seal.go has the same format in Go, for the tests.
import CryptoKit
import Foundation

enum Seal {
    /// What a sealed value starts with. "ocluso-enc-" with another number: a newer one.
    /// People read it as "encrypted": ocluso's Sealed level is the key holder, another thing.
    static let mark = "ocluso-enc-1:"

    enum Failure: Error { case damaged }

    private static func key(_ secret: SymmetricKey, _ service: String, _ account: String) -> SymmetricKey {
        HKDF<SHA256>.deriveKey(inputKeyMaterial: secret, salt: Data("ocluso-enc-1".utf8),
                               info: Data("\(service.utf8.count):\(service)\(account)".utf8), outputByteCount: 32) // "a" + "bc" is not "ab" + "c"
    }

    static func seal(_ value: Data, service: String, account: String) throws -> String {
        let k = key(try Tie.secret(create: true), service, account)
        guard let box = try AES.GCM.seal(value, using: k, authenticating: Data(mark.utf8)).combined else { throw Failure.damaged }
        return mark + box.base64EncodedString()
    }

    static func unseal(_ sealed: String, service: String, account: String) throws -> Data {
        guard sealed.hasPrefix(mark), let raw = Data(base64Encoded: String(sealed.dropFirst(mark.count))) else { throw Failure.damaged }
        let k = key(try Tie.secret(create: false), service, account)
        guard let box = try? AES.GCM.SealedBox(combined: raw), let v = try? AES.GCM.open(box, using: k, authenticating: Data(mark.utf8)) else { throw Failure.damaged }
        return v
    }

    /// Answers "seal" and "unseal". The caller has been checked already.
    static func respond(_ r: Request) -> Never {
        guard let service = r.service, let account = r.account, !service.isEmpty, !account.isEmpty else { answer(["error": "bad request"]) }
        do {
            if r.do == "seal" {
                guard let value = Data(base64Encoded: r.value ?? "") else { answer(["error": "bad request"]) }
                let s = try seal(value, service: service, account: account)
                guard try unseal(s, service: service, account: account) == value else { throw Failure.damaged }
                answer(["sealed": s])
            }
            answer(["value": try unseal(r.sealed ?? "", service: service, account: account).base64EncodedString()])
        } catch Failure.damaged {
            answer(["error": "sealed-damaged"])
        } catch {
            answer(Tie.answered(error))
        }
    }
}
