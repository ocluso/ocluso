// Decodes real `ocluso list --json` and `ocluso log --json` output with
// the GUI's model types. Run: gui/check-contract.sh
import Foundation
let args = CommandLine.arguments
let data = FileHandle.standardInput.readDataToEndOfFile()
do {
    if args.count > 1 && args[1] == "log" {
        let resp = try Fmt.decoder().decode(LogResponse.self, from: data)
        for e in resp.entries.suffix(5) { print(e.event, e.actor, e.via ?? "-", (e.tokens ?? []).joined(separator: ","), e.result ?? "") }
        print("decoded \(resp.entries.count) audit entries")
        // Reading only what is new must give what reading everything gives, wherever the last look was.
        let all = resp.entries, whole = AuditEntry.joined(all)
        for i in stride(from: 0, to: all.count, by: max(1, all.count / 20)) {
            let since = all[i].time.addingTimeInterval(-LogDay.overlap)
            let new = all.filter { $0.time >= since.addingTimeInterval(-30) }
            guard AuditEntry.joined(LogDay.join(Array(all[...i]), new, at: since)) == whole else { print("LOG JOIN FAILED at \(i)"); exit(1) }
        }
    } else if args.count > 1 {
        let d = Fmt.decoder()
        switch args[1] {
        case "where": print("decoded where:", try d.decode(WhereResponse.self, from: data).tokens.count, "keys")
        case "integrations": print("decoded integrations:", try d.decode(IntegrationsResponse.self, from: data).tools.count, "tools")
        case "sources": print("decoded sources:", try d.decode(SourcesResponse.self, from: data).sources.count)
        case "logins": print("decoded logins:", try d.decode(LoginsResponse.self, from: data).logins.count)
        case "alerts": print("decoded alerts:", try d.decode(AlertsResponse.self, from: data).alerts.count)
        case "decoys": print("decoded decoy list:", try d.decode(DecoyList.self, from: data).planted, "planted")
        case "decoy-plan": print("decoded decoy plan:", try d.decode(DecoyPlan.self, from: data).steps.count, "steps")
        case "protect": print("decoded protect:", try d.decode(ProtectResponse.self, from: data).keys.count)
        case "plain":
            let r = try d.decode(PlainResponse.self, from: data)
            guard let w = r.watch, (try? NSRegularExpression(pattern: w.pattern)) != nil else { print("plain: nothing to watch"); exit(1) }
            print("decoded plain:", w.files.count, "files to watch")
        case "hacked": print("decoded hacked:", try d.decode(HackedResponse.self, from: data).keys.count)
        case "doctor": print("decoded doctor:", try d.decode(DoctorResponse.self, from: data).checks.count, "checks")
        case "keep": print("decoded keep:", try d.decode(FoundResponse.self, from: data).files.count, "files")
        case "start": print("decoded start:", try d.decode(StartPlan.self, from: data).keys.count, "keys")
        case "log-to": print("decoded log --to:", try d.decode(LogToResponse.self, from: data).on)
        case "policy": print("decoded policy:", try d.decode(PolicyResponse.self, from: data).status)
        case "detect": _ = try d.decode(DetectResponse.self, from: data); print("decoded detect")
        case "asks": print("decoded asks:", try d.decode(AsksResponse.self, from: data).asks.count)
        case "lockdown": print("decoded lockdown:", try d.decode(LockdownReport.self, from: data).agents.map { "\($0.agent)=\($0.state)" }.joined(separator: " "))
        case "lockdown-plan": print("decoded lockdown plan:", try d.decode(LockdownPlan.self, from: data).changes.count, "changes")
        case "providers":
            let r = try d.decode(ProvidersResponse.self, from: data)
            guard r.providers.contains(where: { $0.check != nil }) else { print("providers: no capabilities"); exit(1) }
            print("decoded providers:", r.providers.count)
        case "view": let r = try d.decode(FileShown.self, from: data); print("decoded view:", r.lines.count, "lines,", r.changes?.count ?? 0, "changes")
        case "impact": let r = try d.decode(ImpactResponse.self, from: data); print("decoded impact:", r.name, r.places.count, "places,", r.steps.count, "steps")
        default: print("unknown report \(args[1])"); exit(2)
        }
    } else {
        let resp = try Fmt.decoder().decode(ListResponse.self, from: data)
        for t in resp.tokens { print(t.name, t.provider ?? "-", Fmt.date(t.expires_at), t.health.status) }
        print("decoded \(resp.tokens.count) tokens; attention=\(resp.tokens.filter(\.needsAttention).count)")
    }
} catch {
    print("DECODE FAILED: \(error)"); exit(1)
}
