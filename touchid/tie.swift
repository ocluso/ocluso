// Ties the enclave's keys to this helper. An enclave key comes out of the chip as a
// blob that any program can load, which could then ask for Touch ID under a name of its
// choosing. So a signed helper gives ocluso the blob encrypted with a secret of its own.
// The secret is in the login keychain, in an item that trusts only this program: macOS
// compares the signature (identifier and team), so an update can read it and another
// program can't, unless the person allows it in macOS's own dialog.
//
// An ad-hoc signed helper has no signature that outlives a rebuild, so it ties nothing
// and can't open what a signed one tied.
import CryptoKit
import Foundation
import Security

enum Tie {
    /// What a tied blob starts with. An enclave blob never does: it is a DER sequence.
    static let mark = Data("ocluso-tied-1:".utf8)
    static let service = "ocluso-touch-id-helper", account = "tie"

    enum Failure: Error {
        case unsigned   // this helper is ad hoc
        case secret(OSStatus) // the secret is missing or not readable
        case damaged
    }

    static var on: Bool {
        #if TESTS
        if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_TIE"], !t.isEmpty { return true }
        #endif
        return ownTeam() != nil
    }

    /// The login keychain, by the user database: $HOME is whatever the caller made it.
    private static func keychain() throws -> SecKeychain {
        var path = ""
        if let pw = getpwuid(getuid()), let dir = pw.pointee.pw_dir { path = String(cString: dir) + "/Library/Keychains/login.keychain-db" }
        #if TESTS
        if let t = ProcessInfo.processInfo.environment["OCLUSO_TEST_KEYCHAIN"], !t.isEmpty { path = t }
        #endif
        var kc: SecKeychain?
        let st = SecKeychainOpen(path, &kc)
        guard st == errSecSuccess, let kc else { throw Failure.secret(st) }
        return kc
    }

    private static func read(_ kc: SecKeychain) throws -> SymmetricKey {
        var len: UInt32 = 0
        var data: UnsafeMutableRawPointer?
        let st = SecKeychainFindGenericPassword(kc, UInt32(service.utf8.count), service, UInt32(account.utf8.count), account, &len, &data, nil)
        guard st == errSecSuccess, let data else { throw Failure.secret(st) }
        defer { SecKeychainItemFreeContent(nil, data) }
        guard len == 32 else { throw Failure.damaged }
        return SymmetricKey(data: Data(bytes: data, count: 32))
    }

    private static func add(_ kc: SecKeychain) throws {
        var bytes = [UInt8](repeating: 0, count: 32)
        guard SecRandomCopyBytes(kSecRandomDefault, bytes.count, &bytes) == errSecSuccess else { throw Failure.damaged }
        var me: SecTrustedApplication?
        var st = SecTrustedApplicationCreateFromPath(nil, &me)
        guard st == errSecSuccess, let me else { throw Failure.secret(st) }
        let label = "ocluso Touch ID helper (never allow another program)"
        var access: SecAccess?
        st = SecAccessCreate(label as CFString, [me] as CFArray, &access)
        guard st == errSecSuccess, let access else { throw Failure.secret(st) }
        st = service.withCString { svc in account.withCString { acct in label.withCString { lbl in
            var attrs = [
                SecKeychainAttribute(tag: SecItemAttr.serviceItemAttr.rawValue, length: UInt32(strlen(svc)), data: UnsafeMutableRawPointer(mutating: svc)),
                SecKeychainAttribute(tag: SecItemAttr.accountItemAttr.rawValue, length: UInt32(strlen(acct)), data: UnsafeMutableRawPointer(mutating: acct)),
                SecKeychainAttribute(tag: SecItemAttr.labelItemAttr.rawValue, length: UInt32(strlen(lbl)), data: UnsafeMutableRawPointer(mutating: lbl)),
            ]
            return attrs.withUnsafeMutableBufferPointer { p in
                var list = SecKeychainAttributeList(count: UInt32(p.count), attr: p.baseAddress)
                return SecKeychainItemCreateFromContent(.genericPasswordItemClass, &list, UInt32(bytes.count), bytes, kc, access, nil)
            }
        }}}
        // Another helper made it at the same moment: that one counts.
        guard st == errSecSuccess || st == errSecDuplicateItem else { throw Failure.secret(st) }
    }

    /// The helper's own secret. `create` makes it if there is none; an item that is there
    /// but can't be read is never replaced, as every tied key would be lost with it.
    static func secret(create: Bool) throws -> SymmetricKey {
        guard on else { throw Failure.unsigned }
        SecKeychainSetUserInteractionAllowed(false) // an error, not a dialog that someone clicks through
        defer { SecKeychainSetUserInteractionAllowed(true) }
        let kc = try keychain()
        do { return try read(kc) } catch Failure.secret(errSecItemNotFound) where create {
            try add(kc)
            return try read(kc)
        }
    }

    /// Tells two helpers' secrets apart without giving one away.
    static func name(_ s: SymmetricKey) -> String {
        Data(HMAC<SHA256>.authenticationCode(for: Data("ocluso-tie-name".utf8), using: s)).prefix(12).base64EncodedString()
    }

    static func tie(_ blob: Data) throws -> Data {
        if blob.starts(with: mark) { return blob }
        guard let box = try AES.GCM.seal(blob, using: secret(create: true), authenticating: mark).combined else { throw Failure.damaged }
        return mark + box
    }

    /// The enclave's blob, whether tied or not.
    static func untie(_ blob: Data) throws -> Data {
        guard blob.starts(with: mark) else { return blob }
        let s = try secret(create: false)
        guard let box = try? AES.GCM.SealedBox(combined: Data(blob.dropFirst(mark.count))), let b = try? AES.GCM.open(box, using: s, authenticating: mark) else { throw Failure.damaged }
        return b
    }

    static func answered(_ e: Error) -> [String: Any] {
        switch e {
        case Failure.unsigned: return ["error": "tied"]
        case Failure.secret(let st): return ["error": "tie-secret", "detail": "\(st)"]
        default: return ["error": "tie-secret", "detail": "damaged"]
        }
    }
}
