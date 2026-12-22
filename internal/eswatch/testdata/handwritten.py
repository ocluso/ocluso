# Writes handwritten.jsonl: python3 -I handwritten.py > handwritten.jsonl
#
# HAND-WRITTEN, NOT CAPTURED. No eslogger could be run while this was written
# (it needs root and Full Disk Access). The shape follows Apple's documented
# es_message_t (EndpointSecurity/ESMessage.h in the macOS SDK) and the jq example
# in eslogger(1): .process.audit_token.pid, .process.executable.path,
# .event.exec.target.executable.path, .event.exec.args. A real capture may differ:
# compare one before relying on this.
import json, sys
seq = [0]
UID = 501
t0 = [0]
def tok(pid, uid=UID, pv=1):
    return {"pid": pid, "pidversion": pv, "ruid": uid, "euid": uid, "rgid": 20, "egid": 20, "auid": uid, "asid": 100001}
def proc(pid, ppid, exe, sid=None, team=None, flags=0x22000001, platform=False, uid=UID):
    return {"audit_token": tok(pid, uid), "parent_audit_token": tok(ppid, uid), "responsible_audit_token": tok(ppid, uid),
            "ppid": ppid, "original_ppid": ppid, "group_id": pid, "session_id": 300,
            "codesigning_flags": flags, "is_platform_binary": platform, "is_es_client": False,
            "cdhash": "0000000000000000000000000000000000000000", "signing_id": sid, "team_id": team,
            "executable": {"path": exe, "path_truncated": False, "stat": {"st_mode": 33261, "st_uid": 0}},
            "tty": None, "start_time": "2026-12-21T09:00:00.000000Z"}
types = {"exec": 9, "fork": 11, "exit": 14, "open": 10}
def msg(kind, process, event, schema=1, skip=0, drop=()):
    seq[0] += 1 + skip
    t0[0] += 1
    m = {"schema_version": schema, "version": 8, "mach_time": 1000000 + seq[0], "event_type": types[kind],
         "thread": {"thread_id": 7000 + seq[0]}, "seq_num": seq[0], "global_seq_num": seq[0], "action_type": 1,
         "action": {"result": {"result_type": 0, "result": {"auth": 0}}},
         "time": "2026-12-21T10:%02d:%02d.000000000Z" % (t0[0] // 60, t0[0] % 60),
         "process": process, "event": {kind: event}}
    for k in drop:
        m.pop(k, None)
    return m
out = []
def fork(parent, child_pid):
    child = dict(parent); child = json.loads(json.dumps(parent))
    child["audit_token"] = tok(child_pid, parent["audit_token"]["ruid"])
    child["ppid"] = child["original_ppid"] = parent["audit_token"]["pid"]
    out.append(msg("fork", parent, {"child": child}))
    return child
def exec_(p, target, args, cwd="/Users/jane", **kw):
    ev = {"target": target, "dyld_exec_path": target["executable"]["path"], "script": None, "cwd": {"path": cwd, "path_truncated": False},
          "last_fd": 2, "image_cputype": 16777228, "image_cpusubtype": 2, "args": args, "env": [], "fds": []}
    if args is None:
        ev.pop("args")
    out.append(msg("exec", p, ev, **kw))
    t = json.loads(json.dumps(target)); return t
def exit_(p):
    out.append(msg("exit", p, {"stat": 0}))

SEC = ("/usr/bin/security", "com.apple.security", None, 0x26000001, True)
def sec(pid, ppid):
    return proc(pid, ppid, SEC[0], SEC[1], None, SEC[3], True)

term = proc(200, 1, "/System/Applications/Utilities/Terminal.app/Contents/MacOS/Terminal", "com.apple.Terminal", None, 0x26000001, True)
c = fork(term, 300)
zsh = exec_(c, proc(300, 200, "/bin/zsh", "com.apple.zsh", None, 0x26000001, True), ["-zsh"])

# 1. python -c calling security find-generic-password -w
c = fork(zsh, 301)
py = exec_(c, proc(301, 300, "/usr/bin/python3", "com.apple.python3", None, 0x26000001, True),
           ["python3", "-c", "import subprocess; subprocess.run(['security','find-generic-password','-s','OPENAI_API_KEY','-w'])"], cwd="/Users/jane/shop")
c = fork(py, 302)
exec_(c, sec(302, 301), ["security", "find-generic-password", "-s", "OPENAI_API_KEY", "-w"], cwd="/Users/jane/shop")
exit_(sec(302, 301))
# 2. security dump-keychain -d
c = fork(zsh, 303); exec_(c, sec(303, 300), ["security", "dump-keychain", "-d"])
# 3. op read
c = fork(zsh, 304); exec_(c, proc(304, 300, "/opt/homebrew/bin/op", "com.1password.op", "2BUA8C4S2C"), ["op", "read", "op://Private/Stripe/credential"])
# 4. secret-tool lookup
c = fork(zsh, 305); exec_(c, proc(305, 300, "/opt/homebrew/bin/secret-tool", None, None, 0x2), ["secret-tool", "lookup", "service", "deploy", "account", "ci"])
# benign: find-generic-password without -w: no value shown
c = fork(zsh, 306); exec_(c, sec(306, 300), ["security", "find-generic-password", "-s", "OPENAI_API_KEY"])
# ocluso, Developer ID signed, reads its own key: left out
oc = fork(zsh, 307)
oc = exec_(oc, proc(307, 300, "/opt/homebrew/bin/ocluso", "dev.ocluso.cli", "ABCDE12345", 0x22010301), ["ocluso", "run", "-t", "GITHUB_TOKEN", "--", "gh", "pr", "list"])
c = fork(oc, 308); exec_(c, sec(308, 307), ["security", "find-generic-password", "-s", "ocluso", "-a", "GITHUB_TOKEN", "-w"])
# 5. ocluso run asked to run security: the person's command, not ocluso's read
oc = fork(zsh, 309)
oc = exec_(oc, proc(309, 300, "/opt/homebrew/bin/ocluso", "dev.ocluso.cli", "ABCDE12345", 0x22010301),
           ["ocluso", "run", "-t", "X", "--", "security", "find-generic-password", "-s", "ocluso", "-a", "OTHER_KEY", "-w"])
c = fork(oc, 310); exec_(c, sec(310, 309), ["security", "find-generic-password", "-s", "ocluso", "-a", "OTHER_KEY", "-w"])
# ocluso, a developer's unsigned build, trusted by its exact path: left out
oc = fork(zsh, 311)
oc = exec_(oc, proc(311, 300, "/Users/jane/go/bin/ocluso", "a.out", None, 0x20002), ["ocluso", "list"])
c = fork(oc, 312); exec_(c, sec(312, 311), ["security", "find-generic-password", "-s", "ocluso", "-a", "NPM_TOKEN", "-w"])
# 6. a program that calls itself dev.ocluso.cli, signed ad hoc, somewhere else
oc = fork(zsh, 313)
oc = exec_(oc, proc(313, 300, "/tmp/x/ocluso", "dev.ocluso.cli", None, 0x20002), ["ocluso", "list"])
c = fork(oc, 314); exec_(c, sec(314, 313), ["security", "find-generic-password", "-s", "ocluso", "-a", "NPM_TOKEN", "-w"])
# 7. the real ocluso, but reading another app's item (OCLUSO_SERVICE pointed elsewhere)
oc = fork(zsh, 315)
oc = exec_(oc, proc(315, 300, "/opt/homebrew/bin/ocluso", "dev.ocluso.cli", "ABCDE12345", 0x22010301), ["ocluso", "check", "Chrome"])
c = fork(oc, 316); exec_(c, sec(316, 315), ["security", "find-generic-password", "-s", "Chrome Safe Storage", "-a", "Chrome", "-w"])
# 8. Claude Code reads its own login: quiet; the second time within the hour it is left out
cl = fork(zsh, 317)
cl = exec_(cl, proc(317, 300, "/opt/homebrew/Caskroom/claude-code/2.1.308/claude", "com.anthropic.claude-code", "Q6L2SF6YDW", 0x22010301), ["claude"])
for pid in (318, 319):
    c = fork(cl, pid); exec_(c, sec(pid, 317), ["security", "find-generic-password", "-a", "jane", "-w", "-s", "Claude Code-credentials"])
# 9. gh through go-keyring: flags joined, -wa NAME
gh = fork(zsh, 320)
gh = exec_(gh, proc(320, 300, "/opt/homebrew/Cellar/gh/2.92.0/bin/gh", "a.out", None, 0x20002), ["gh", "auth", "status"])
c = fork(gh, 321); exec_(c, sec(321, 320), ["security", "find-generic-password", "-s", "gh:github.com", "-wa", "jane"])
# 10. security -i: what it is told on its input can't be seen
c = fork(py, 322); exec_(c, sec(322, 301), ["security", "-i"], cwd="/Users/jane/shop")
# 11. op item get --reveal, and without it (values hidden)
c = fork(zsh, 323); exec_(c, proc(323, 300, "/opt/homebrew/bin/op", "com.1password.op", "2BUA8C4S2C"), ["op", "item", "get", "Stripe", "--vault", "Private", "--reveal"])
c = fork(zsh, 324); exec_(c, proc(324, 300, "/opt/homebrew/bin/op", "com.1password.op", "2BUA8C4S2C"), ["op", "item", "get", "Stripe"])
# events the system dropped: global_seq_num jumps by 3
c = fork(zsh, 325)
out.append(msg("exit", c, {"stat": 0}, skip=3))
# an event of another kind
out.append(msg("open", zsh, {"file": {"path": "/etc/hosts"}, "fflag": 1}))
# 12. security exec'd, but its arguments are missing from the output
c = fork(zsh, 326); exec_(c, sec(326, 300), None)
# an exec without the process's audit token: a field the watch needs is missing
bad = json.loads(json.dumps(zsh)); bad.pop("audit_token")
exec_(bad, proc(327, 300, "/bin/ls", "com.apple.ls", None, 0x26000001, True), ["ls"])
# schema_version the watch doesn't know: one warning, and the fields still read
c = fork(zsh, 328)
exec_(c, proc(328, 300, "/bin/ls", "com.apple.ls", None, 0x26000001, True), ["ls", "-l"], schema=2)
c = fork(zsh, 329)
exec_(c, proc(329, 300, "/bin/ls", "com.apple.ls", None, 0x26000001, True), ["ls"], schema=2)

lines = [json.dumps(m, separators=(",", ":")) for m in out]
# malformed lines
lines.insert(5, "this is not json")
lines.insert(9, '{"schema_version":1,"event":{"exec":')
print("\n".join(lines))
