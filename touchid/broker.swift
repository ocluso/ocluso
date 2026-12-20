// "broker": a person's Touch ID for the broker that runs as its own macOS
// user (docs/BROKER.md, "Touch ID for the broker").
//
//   {"do":"broker","socket":…,"id":…,"wait":60} -> {"ok":true}   asks you
//
// The broker can't show a prompt in your session, and it can't take the word
// of the ocluso that asked it: any program running as you could say "yes". So
// this helper connects to the broker itself. The broker checks this helper's
// signature (ocluso's team, hardened runtime) before it says anything, gives
// the words for the prompt, and gets back only whether you approved. The
// program that started the helper chooses neither the words nor the answer.
import Foundation
import LocalAuthentication

/// Lines of JSON over a connected unix socket.
struct LineConn {
    let fd: Int32
    var buf = Data()

    init?(path: String, timeout: Int) {
        fd = socket(AF_UNIX, SOCK_STREAM, 0)
        guard fd >= 0 else { return nil }
        var addr = sockaddr_un()
        addr.sun_family = sa_family_t(AF_UNIX)
        let bytes = Array(path.utf8)
        guard !bytes.isEmpty, bytes.count < MemoryLayout.size(ofValue: addr.sun_path) else { close(fd); return nil }
        withUnsafeMutableBytes(of: &addr.sun_path) { $0.copyBytes(from: bytes) }
        let fd = self.fd
        let rc = withUnsafePointer(to: &addr) {
            $0.withMemoryRebound(to: sockaddr.self, capacity: 1) { connect(fd, $0, socklen_t(MemoryLayout<sockaddr_un>.size)) }
        }
        guard rc == 0 else { close(fd); return nil }
        var tv = timeval(tv_sec: timeout, tv_usec: 0)
        setsockopt(fd, SOL_SOCKET, SO_RCVTIMEO, &tv, socklen_t(MemoryLayout<timeval>.size))
    }

    func send(_ o: [String: Any]) -> Bool {
        guard var d = try? JSONSerialization.data(withJSONObject: o) else { return false }
        d.append(0x0A)
        return d.withUnsafeBytes { write(fd, $0.baseAddress, $0.count) } == d.count
    }

    mutating func receive() -> [String: Any]? {
        while true {
            if let i = buf.firstIndex(of: 0x0A) {
                let line = buf.subdata(in: buf.startIndex..<i)
                buf = buf.subdata(in: buf.index(after: i)..<buf.endIndex)
                return (try? JSONSerialization.jsonObject(with: line)) as? [String: Any]
            }
            var chunk = [UInt8](repeating: 0, count: 4096)
            let n = read(fd, &chunk, chunk.count)
            if n <= 0 || buf.count > 1 << 16 { return nil }
            buf.append(contentsOf: chunk[0..<n])
        }
    }
}

func brokerPresence(_ r: Request) -> Never {
    guard let path = r.socket, let id = r.id, !id.isEmpty else { answer(["error": "bad request"]) }
    let wait = r.wait ?? 60
    var approveForTests: Bool? = nil
    #if TESTS
    if let a = ProcessInfo.processInfo.environment["OCLUSO_TEST_APPROVE"], !a.isEmpty { approveForTests = a == "yes" } // no finger in a test
    #endif
    let who = approveForTests == nil ? missingPerson() : ""
    if !who.isEmpty { answer(["error": "nobody", "detail": who]) }
    guard var conn = LineConn(path: path, timeout: Int(wait) + 30) else { answer(["error": "refused", "detail": "no broker answered at \(path)"]) }
    guard conn.send(["v": 2, "op": "presence", "id": id]), let first = conn.receive() else {
        answer(["error": "refused", "detail": "the broker did not answer"])
    }
    if let e = first["error"] as? String { answer(["error": "refused", "detail": e]) }
    guard let reason = first["reason"] as? String, !reason.isEmpty else { answer(["error": "refused", "detail": "the broker said nothing to ask"]) }

    var ok = false
    if let a = approveForTests {
        ok = a
    } else {
        let context = LAContext()
        context.touchIDAuthenticationAllowableReuseDuration = 0 // unlocking the Mac a moment ago doesn't count
        DispatchQueue.global().asyncAfter(deadline: .now() + wait) { context.invalidate() } // takes the window away: a no
        let done = DispatchSemaphore(value: 0)
        context.evaluatePolicy(.deviceOwnerAuthentication, localizedReason: reason) { o, _ in ok = o; done.signal() }
        done.wait()
    }

    _ = conn.send(["v": 2, "op": "presence", "id": id, "ok": ok])
    let last = conn.receive()
    if !ok { answer(["error": "cancelled"]) }
    if let e = last?["error"] as? String { answer(["error": "refused", "detail": e]) }
    answer(["ok": true])
}
