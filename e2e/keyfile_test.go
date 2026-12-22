package e2e

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"sync"
	"syscall"
	"testing"
	"time"

	"golang.org/x/crypto/ssh"
	sshagent "golang.org/x/crypto/ssh/agent"
)

// sshHost is an SSH server that lets in whoever has one of its keys.
type sshHost struct {
	addr string
	mu   sync.Mutex
	in   map[string]bool
	home string // runs commands there, and lets in who is in its authorized_keys
}

func (h *sshHost) keys() string { return filepath.Join(h.home, ".ssh", "authorized_keys") }

func (h *sshHost) allow(pub string) {
	k, _, _, _, err := ssh.ParseAuthorizedKey([]byte(pub))
	if err != nil {
		panic(err)
	}
	h.mu.Lock()
	h.in[string(k.Marshal())] = true
	h.mu.Unlock()
}

func newSSHHost(t *testing.T) *sshHost {
	_, priv, _ := ed25519.GenerateKey(rand.Reader)
	host, _ := ssh.NewSignerFromKey(priv)
	h := &sshHost{in: map[string]bool{}}
	conf := &ssh.ServerConfig{MaxAuthTries: 20, PublicKeyCallback: func(_ ssh.ConnMetadata, k ssh.PublicKey) (*ssh.Permissions, error) {
		h.mu.Lock()
		defer h.mu.Unlock()
		b, _ := os.ReadFile(h.keys())
		if h.in[string(k.Marshal())] || h.home != "" && strings.Contains(string(b), strings.Fields(string(ssh.MarshalAuthorizedKey(k)))[1]) {
			return nil, nil
		}
		return nil, fmt.Errorf("no")
	}}
	conf.AddHostKey(host)
	l, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { l.Close() })
	h.addr = l.Addr().String()
	go func() {
		for {
			c, err := l.Accept()
			if err != nil {
				return
			}
			go func() {
				_, chans, reqs, err := ssh.NewServerConn(c, conf)
				if err != nil {
					return
				}
				go ssh.DiscardRequests(reqs)
				for n := range chans {
					ch, rs, err := n.Accept()
					if err != nil {
						return
					}
					for r := range rs {
						_ = r.Reply(r.Type == "exec", nil)
						if r.Type == "exec" && h.home != "" {
							c := exec.Command("sh", "-c", string(r.Payload[4:]))
							c.Env, c.Dir = []string{"HOME=" + h.home, "PATH=/usr/bin:/bin"}, h.home
							b, err := c.CombinedOutput()
							_, _ = ch.Write(b)
							_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, map[bool]byte{true: 0, false: 1}[err == nil]})
							ch.Close()
							continue
						}
						if r.Type == "exec" {
							fmt.Fprintln(ch, "welcome")
							_, _ = ch.SendRequest("exit-status", false, []byte{0, 0, 0, 0})
							ch.Close()
						}
					}
				}
			}()
		}
	}()
	return h
}

// sshBox is a sandbox whose ocluso folder has a path short enough for a socket.
func sshBox(t *testing.T) (*sandbox, []string) {
	if _, err := exec.LookPath("ssh"); err != nil {
		t.Skip("no ssh")
	}
	s := newSandbox(t)
	dir, err := os.MkdirTemp("/tmp", "oc")
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { os.RemoveAll(dir) })
	env := []string{"OCLUSO_HOME=" + dir}
	t.Cleanup(func() {
		s.tw("", env, "ssh", "off", "--yes")
		exec.Command("pkill", "-f", s.home+"/.local/bin/ocluso _ssh-agent").Run()
	})
	os.MkdirAll(filepath.Join(s.home, ".ssh"), 0o700)
	return s, env
}

// ssh signs in with the key file id. ssh takes ~ from the user database, not
// from $HOME, so without -F and a key file it would look at the developer's own.
func (s *sandbox) ssh(h *sshHost, env []string, id string, more ...string) (string, int) {
	more = append(more, "-o", "IdentityFile="+id)
	host, port, _ := net.SplitHostPort(h.addr)
	args := append([]string{"-F", filepath.Join(s.home, ".ssh", "config"), "-o", "BatchMode=yes", "-o", "StrictHostKeyChecking=no", "-o", "UserKnownHostsFile=/dev/null", "-o", "LogLevel=ERROR", "-p", port}, more...)
	out, errb, code := s.run(s.home, "", s.env(env...), "ssh", append(args, "me@"+host, "hello")...)
	return out + errb, code
}

func keygen(t *testing.T, path, kind, pass string) (pub string) {
	args := []string{"-q", "-t", kind, "-N", pass, "-C", "", "-f", path}
	if kind == "rsa" {
		args = append(args, "-b", "4096")
	}
	if out, err := exec.Command("ssh-keygen", args...).CombinedOutput(); err != nil {
		t.Fatalf("ssh-keygen: %v %s", err, out)
	}
	b, _ := os.ReadFile(path + ".pub")
	return strings.TrimSpace(string(b))
}

func TestSSHKeyIsHeld(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	conf := filepath.Join(s.home, ".ssh", "config")
	before := "Host old\n  User me\n"
	os.WriteFile(conf, []byte(before), 0o644)
	for _, kind := range []string{"ed25519", "ecdsa", "rsa"} { // the RSA key is larger than a keychain's tool takes
		path := filepath.Join(s.home, ".ssh", "id_"+kind)
		pub := keygen(t, path, kind, "")
		h.allow(pub)
		secret, _ := os.ReadFile(path)
		os.WriteFile(path+" copy", secret, 0o600)
		out, errb, code := s.tw("", env, "keep", path, "--yes")
		must(t, code == 0, "keep %s: %s%s", kind, out, errb)
		_, err := os.Stat(path + " copy")
		left, _ := os.ReadFile(path)
		must(t, os.IsNotExist(err) && strings.TrimSpace(string(left)) == pub, "left on disk: %v %s", err, left)
		out, code = s.ssh(h, env, path, "-o", "IdentitiesOnly=yes")
		must(t, code == 0 && strings.Contains(out, "welcome"), "ssh with %s: %d %s", kind, code, out)
		// A public key repeats parts of the file, so look for the kind of file.
		for _, dir := range []string{s.home, strings.TrimPrefix(env[0], "OCLUSO_HOME=")} {
			if out, _ := exec.Command("grep", "-rl", "PRIVATE KEY", dir).Output(); len(out) > 0 {
				t.Fatalf("a private key is still on disk: %s", out)
			}
		}
		h.mu.Lock()
		h.in = map[string]bool{}
		h.mu.Unlock()
	}
	b, _ := os.ReadFile(conf)
	must(t, strings.HasPrefix(string(b), before) && strings.Count(string(b), ">>> ocluso") == 1, "config: %s", b)
	fi, _ := os.Stat(conf)
	must(t, fi.Mode().Perm() == 0o644, "mode changed to %v", fi.Mode())
	// Only the key a host is set up for is offered, so ssh signs in as before.
	h.allow(strings.TrimSpace(readAll(t, filepath.Join(s.home, ".ssh", "id_rsa"))))
	out, code := s.ssh(h, env, filepath.Join(s.home, ".ssh", "id_ed25519"))
	must(t, code != 0, "ssh was offered a key of another host: %s", out)
	log, _, _ := s.tw("", env, "log", "--json", "-n", "50")
	must(t, strings.Contains(log, `"via":"ssh"`) || strings.Contains(log, `"via": "ssh"`), "no entry for ssh: %s", log)

	// Nothing hands out the key.
	for _, c := range [][]string{{"run", "-t", "ssh-ed25519", "--", "env"}, {"send", "ssh-ed25519", "--by-hand", "x"}, {"rotate", "ssh-ed25519", "--stdin"}} {
		_, _, code := s.tw("x\n", env, c...)
		must(t, code != 0 || c[0] == "send", "%v was allowed", c)
	}
	// off refuses while there are keys, and leaves the file as it was.
	_, errb, code := s.tw("", env, "ssh", "off")
	must(t, code != 0 && strings.Contains(errb, "keep --back"), "off: %s", errb)
	_, _, code = s.tw("", env, "ssh", "off", "--yes")
	b, _ = os.ReadFile(conf)
	must(t, code == 0 && string(b) == before, "after off: %q", b)
}

// A key that ocluso makes: never a plain file, put on a server next to the old
// one, tried alone, and only then the old one goes.
func TestSSHNewKey(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	h.home = filepath.Join(s.root, "server")
	os.MkdirAll(filepath.Join(h.home, ".ssh"), 0o700)
	dir := filepath.Join(s.home, ".ssh")
	old, other := filepath.Join(dir, "id_rsa"), filepath.Join(dir, "other")
	oldPub, otherPub := keygen(t, old, "rsa", ""), keygen(t, other, "ed25519", "")
	os.WriteFile(h.keys(), []byte("# mine\n"+oldPub+"\n"+strings.TrimSpace(otherPub)), 0o600) // no newline at the end
	ip, port, _ := net.SplitHostPort(h.addr)
	conf := filepath.Join(dir, "config")
	was := "Host web\n  HostName " + ip + "\n  User me\n  Port " + port + "\n  IdentityFile " + old + "\n  IdentitiesOnly yes\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n\nHost *\n  ServerAliveInterval 60\n"
	os.WriteFile(conf, []byte(was), 0o600)
	do := func(args ...string) string {
		t.Helper()
		out, errb, code := s.tw("", env, append([]string{"ssh"}, args...)...)
		must(t, code == 0, "%v: %s%s", args, out, errb)
		return out
	}

	_, errb, code := s.tw("", append(env, "CLAUDECODE=1"), "ssh", "new", "web")
	must(t, code != 0 && strings.Contains(errb, "AI agents"), "agent: %s", errb)
	out := do("new", "web", "--json")
	pub := filepath.Join(dir, "ocluso-web.pub")
	must(t, strings.Contains(out, "ssh-ed25519 ") && strings.Contains(readAll(t, pub), "ssh-ed25519 "), "new: %s", out)
	found, _ := exec.Command("grep", "-rlE", "PRIVATE KEY", dir, strings.TrimPrefix(env[0], "OCLUSO_HOME=")).Output()
	must(t, strings.TrimSpace(strings.ReplaceAll(strings.ReplaceAll(string(found), old+"\n", ""), other+"\n", "")) == "", "a private key on disk: %s", found)
	must(t, strings.Contains(do("new", "web", "--json"), `"web-2"`), "a second one gets its own name")

	// Not there yet, and the old key is no way in.
	out = do("test", "web", "web", "--json")
	must(t, strings.Contains(out, `"ok": false`) && strings.Contains(out, "doesn't accept"), "too early: %s", out)
	do("add", "web", "web", "--batch")
	do("add", "web", "web", "--batch")
	list := readAll(t, h.keys())
	must(t, strings.Count(list, "ocluso-web\n") == 1 && strings.Contains(list, oldPub) && strings.Contains(list, otherPub+"\n") && strings.HasPrefix(list, "# mine\n"), "authorized_keys: %s", list)
	must(t, strings.Contains(do("test", "web", "web", "--json"), `"ok": true`), "test")

	out = do("use", "web", "web", "--instead-of", old, "--dry-run")
	must(t, strings.Contains(out, "+   IdentityFile ~/.ssh/ocluso-web\n") && strings.Contains(out, "-   IdentityFile "+old) && strings.HasPrefix(readAll(t, conf), was), "plan: %s", out)
	do("use", "web", "web", "--instead-of", old, "--yes")
	got := readAll(t, conf)
	must(t, strings.HasPrefix(got, strings.Replace(was, old, "~/.ssh/ocluso-web", 1)) && strings.Count(got, ">>> ocluso") == 1, "config: %s", got)

	// Removing the old key leaves the others alone, and never locks anybody out.
	_, errb, code = s.tw("", env, "ssh", "unadd", "web-2", "web", "--key", old, "--yes")
	must(t, code != 0 && strings.Contains(readAll(t, h.keys()), oldPub), "unadd with a key the server doesn't know: %s", errb)
	do("unadd", "web", "web", "--key", old, "--yes")
	list = readAll(t, h.keys())
	must(t, !strings.Contains(list, oldPub) && strings.Contains(list, otherPub) && strings.Contains(list, "ocluso-web\n"), "after unadd: %s", list)
	left, _ := os.ReadDir(filepath.Join(h.home, ".ssh"))
	must(t, len(left) == 1, "files left on the server: %v", left)

	// A host without a part of its own, and settings before the first part.
	os.WriteFile(conf, []byte("AddKeysToAgent no\nHost *.other\n  User x\n"), 0o600)
	do("use", "web", "me@new.example:2222", "--yes")
	got = readAll(t, conf)
	must(t, strings.HasPrefix(got, "AddKeysToAgent no\nHost new.example\n  User me\n  Port 2222\n  IdentityFile ~/.ssh/ocluso-web\n\nHost *.other\n"), "new part: %s", got)
	for _, bad := range []string{"-oProxyCommand=x", "a b", "me@-x", "x;y", ""} {
		_, _, code = s.tw("", env, "ssh", "test", "web", bad)
		must(t, code != 0, "accepted %q", bad)
	}

	// Commits. Git's other settings are shown before they change.
	git := func(a ...string) string {
		o, e, code := s.run(s.home, "", s.env(env...), "git", a...)
		must(t, code == 0, "git %v: %s%s", a, o, e)
		return o
	}
	git("config", "--global", "gpg.format", "openpgp")
	git("config", "--global", "user.signingkey", "ABCD1234")
	must(t, strings.Contains(do("sign", "web", "--dry-run"), "- gpg.format = openpgp") && strings.TrimSpace(git("config", "--global", "gpg.format")) == "openpgp", "a preview changed git")
	do("sign", "web", "--yes")
	git("init", "-q", "r")
	git("-C", "r", "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--allow-empty", "-m", "x")
	must(t, strings.Contains(git("-C", "r", "cat-file", "commit", "HEAD"), "BEGIN SSH SIGNATURE"), "not signed")

	out, errb, code = s.tw("", env, "rm", "web", "--yes")
	_, err := os.Stat(pub)
	must(t, code == 0 && os.IsNotExist(err), "rm leaves the public half: %s%s", out, errb)
	git("-C", "r", "-c", "user.name=x", "-c", "user.email=x@x", "commit", "-q", "--allow-empty", "-m", "still works")
	must(t, strings.TrimSpace(git("config", "--global", "gpg.format")) == "openpgp" && strings.TrimSpace(git("config", "--global", "user.signingkey")) == "ABCD1234", "git's settings from before must come back")
}

// Found by review: each of these locked somebody out, or said so when it hadn't.
func TestSSHNewKeyLocksNobodyOut(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	h.home = filepath.Join(s.root, "server")
	os.MkdirAll(filepath.Join(h.home, ".ssh"), 0o700)
	dir := filepath.Join(s.home, ".ssh")
	conf, old := filepath.Join(dir, "config"), filepath.Join(dir, "old")
	oldPub := keygen(t, old, "ed25519", "")
	os.WriteFile(h.keys(), []byte(oldPub+"\n"), 0o600)
	ip, port, _ := net.SplitHostPort(h.addr)
	way := "  HostName " + ip + "\n  User me\n  Port " + port + "\n  StrictHostKeyChecking no\n  UserKnownHostsFile /dev/null\n"
	set := func(text string) { os.WriteFile(conf, []byte(text), 0o600) }
	cli := func(args ...string) (string, bool) {
		out, errb, code := s.tw("", env, append([]string{"ssh"}, args...)...)
		return out + errb, code == 0
	}
	in := func(host string) bool {
		c := filepath.Join(s.root, "config") // ssh takes ~ from the user database
		os.WriteFile(c, []byte(strings.ReplaceAll(readAll(t, conf), "~/.ssh/", dir+"/")), 0o600)
		_, _, code := s.run(s.home, "", s.env(env...), "ssh", "-F", c, "-o", "BatchMode=yes", host, "true")
		return code == 0
	}
	set("")
	out, ok := cli("new", "n")
	must(t, ok, "new: %s", out)

	// Two hosts in one part: only the one asked for changes.
	both := "Host db\n  User you\n\nHost web db\n" + way + "  IdentityFile " + old + "\n  IdentitiesOnly yes\n"
	set(both)
	out, ok = cli("add", "n", "web", "--batch")
	must(t, ok, "add: %s", out)
	out, ok = cli("use", "n", "web", "--instead-of", old, "--yes")
	list := readAll(t, h.keys())
	os.WriteFile(h.keys(), []byte(oldPub+"\n"), 0o600) // a db that only knows the old key
	must(t, ok && in("db") && !in("web"), "db must go on with the old key: %s\n%s", out, readAll(t, conf))
	os.WriteFile(h.keys(), []byte(list), 0o600)
	must(t, in("web"), "web: %s", readAll(t, conf))

	// The key as a file again, without ocluso: the same settings work.
	_, errb, code := s.tw("", env, "keep", "--back", "n", "--yes")
	must(t, code == 0, "back: %s", errb)
	out, ok = cli("off", "--yes")
	os.WriteFile(h.keys(), []byte(strings.ReplaceAll(list, oldPub, "")), 0o600)
	must(t, ok && in("web"), "after ssh off: %s\n%s", out, readAll(t, conf))
	os.Remove(filepath.Join(dir, "ocluso-n"))
	os.WriteFile(h.keys(), []byte(list), 0o600)

	// Settings that would win, or a login the key was not tried for.
	for text, want := range map[string]string{
		"Host web\n" + way + "  IdentityAgent /nowhere\n": "IdentityAgent of its own",
		"IdentityFile " + old + "\nHost web\n" + way:      "tries first",
	} {
		set(text)
		out, ok = cli("use", "n", "web", "--yes")
		must(t, !ok && strings.Contains(out, want) && strings.HasPrefix(readAll(t, conf), text), "%q: %s", want, out)
	}
	set("Host web\n" + way)
	out, ok = cli("use", "n", "root@web", "--yes")
	must(t, !ok && strings.Contains(out, "logs in as me"), "another user: %s", out)
	set("Host *\n  IdentityFile " + old + " # all\n")
	out, ok = cli("use", "n", "one.example", "--instead-of", old, "--yes")
	must(t, ok && strings.Contains(out, "still tries") && strings.Contains(readAll(t, conf), "# all"), "Host *: %s", out)

	// A jump host that lets the user in says nothing about the host behind it.
	os.WriteFile(h.keys(), []byte(oldPub+"\n"), 0o600)
	set("Host web\n" + way + "  ProxyCommand sh -c 'echo \"Authenticated to jump ([1.2.3.4]:22) using \\\"publickey\\\".\" >&2; exec nc %h %p'\n")
	out, _ = cli("test", "n", "web", "--json")
	must(t, strings.Contains(out, `"ok": false`), "the jump host's word was taken: %s", out)

	// Taking the old key off says what is true.
	set("Host web\n" + way)
	newLine := list[strings.Index(list, "\n")+1:]
	os.WriteFile(h.keys(), []byte(newLine), 0o600)
	out, ok = cli("unadd", "n", "web", "--key", old, "--yes")
	must(t, !ok && strings.Contains(out, "not in ~/.ssh/authorized_keys"), "absent: %s", out)
	os.WriteFile(h.keys(), []byte(list), 0o600)
	os.Chmod(h.keys(), 0o400)
	out, ok = cli("unadd", "n", "web", "--key", old, "--yes")
	must(t, !ok && readAll(t, h.keys()) == list, "read-only: %s", out)
	os.Chmod(h.keys(), 0o600)

	// Many at once.
	set("")
	var wg sync.WaitGroup
	for i := range 8 {
		wg.Add(1)
		go func() {
			defer wg.Done()
			c := exec.Command(twBin, "ssh", "use", "n", fmt.Sprintf("h%d.example", i), "--yes")
			c.Env = s.env(env...)
			_ = c.Run()
		}()
	}
	wg.Wait()
	must(t, strings.Count(readAll(t, conf), "Host h") == 8, "lost: %s", readAll(t, conf))

	// git settings from an included file win, so nothing may depend on ours.
	inc, rc := s.put("inc", "[user]\n\tsigningkey = 0xABC\n"), s.put(".gitconfig", "[gpg]\n\tformat = openpgp\n[include]\n\tpath = inc\n")
	out, ok = cli("sign", "n", "--yes")
	format, _, _ := s.run(s.home, "", s.env(env...), "git", "config", "--global", "gpg.format")
	key, _, _ := s.run(s.home, "", s.env(env...), "git", "config", "--global", "--includes", "user.signingkey")
	must(t, (ok && strings.Contains(key, "ocluso-n.pub")) || (!ok && strings.TrimSpace(format) == "openpgp"), "sign with %s: %s\n%s", inc, out, text(rc))

	_, errb, code = s.tw("", env, "rm", "n", "--yes")
	must(t, code == 0 && !strings.Contains(readAll(t, conf), "ocluso-n"), "rm leaves a dead line: %s %s", errb, readAll(t, conf))
}

// The app sorts SSH keys by who uses them, so that old ones can go.
func TestSSHKeysInUse(t *testing.T) {
	s, env := sshBox(t)
	dir := filepath.Join(s.home, ".ssh")
	for _, n := range []string{"id_ed25519", "work", "old.pem", "codespaces.jetbrains", "signing"} {
		keygen(t, filepath.Join(dir, n), "ed25519", "")
	}
	os.Chmod(filepath.Join(dir, "old.pem"), 0o644)
	os.WriteFile(filepath.Join(dir, "config"), []byte("Include more\nHost a.example b.example !c.example\n  IdentityFile=~/.ssh/work\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "more"), []byte("host *\n\tidentityfile \"%d/.ssh/work\"\n"), 0o600)
	os.WriteFile(filepath.Join(s.home, ".gitconfig"), []byte("[user]\n\tsigningkey = ~/.ssh/signing.pub\n"), 0o600)
	out, errb, code := s.tw("", env, "keep", "--find", dir, "--json")
	var got struct {
		Files []struct {
			Path string
			Use  struct {
				Hosts, Named []string
				Auto, Loose  bool
				Tool         string
			}
		}
	}
	must(t, code == 0 && json.Unmarshal([]byte(out), &got) == nil && len(got.Files) == 5, "find: %s %s", out, errb)
	for _, f := range got.Files {
		want := map[string]string{"id_ed25519": "[] [] true false ", "work": "[a.example b.example every host] [] false false ", "old.pem": "[] [] false true ",
			"codespaces.jetbrains": "[] [] false false JetBrains", "signing": "[] [~/.gitconfig] false false "}[filepath.Base(f.Path)]
		u := f.Use
		must(t, fmt.Sprint(u.Hosts, " ", u.Named, " ", u.Auto, " ", u.Loose, " ", u.Tool) == want, "%s: %+v", f.Path, u)
	}
}

func TestSSHAgentsAndUpstream(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	path := filepath.Join(s.home, ".ssh", "id_work")
	h.allow(keygen(t, path, "ed25519", "open sesame"))
	original, _ := os.ReadFile(path)
	_, errb, code := s.tw(`{"passphrase":"wrong"}`, env, "keep", path, "--yes", "--stdin")
	must(t, code != 0 && strings.Contains(errb, "not the key's passphrase"), "wrong passphrase: %s", errb)
	_, err := os.Stat(path)
	must(t, err == nil, "the file is gone")
	out, errb, code := s.tw(`{"passphrase":"open sesame","backup":"spare spare"}`, env, "keep", path, "--yes", "--stdin", "--no-agents", "--json")
	must(t, code == 0 && strings.Contains(out, "ssh-work"), "keep: %s%s", out, errb)
	// The spare is an ordinary SSH key with a passphrase.
	if out, err := exec.Command("ssh-keygen", "-y", "-P", "spare spare", "-f", path+".ocluso-backup").CombinedOutput(); err != nil {
		t.Fatalf("spare: %v %s", err, out)
	}
	_, code = s.ssh(h, env, path)
	must(t, code == 0, "you can't use it")
	out, code = s.ssh(h, append(env, "CLAUDECODE=1"), path)
	must(t, code != 0, "an agent could use it: %s", out)
	time.Sleep(200 * time.Millisecond)
	log, _, _ := s.tw("", env, "log", "--event", "denied", "--json")
	must(t, strings.Contains(log, "ssh-work") && strings.Contains(log, "claude-code"), "not logged: %s", log)
	s.tw("", env, "edit", "ssh-work", "--agents")
	_, code = s.ssh(h, append(env, "CLAUDECODE=1"), path)
	must(t, code == 0, "an allowed agent can't use it")

	// The agent you had before is still asked.
	sock := filepath.Join(strings.TrimPrefix(env[0], "OCLUSO_HOME="), "up.sock")
	up := exec.Command("ssh-agent", "-D", "-a", sock)
	if err := up.Start(); err != nil {
		t.Skip("no ssh-agent")
	}
	defer up.Process.Kill()
	for range 50 {
		if _, err := os.Stat(sock); err == nil {
			break
		}
		time.Sleep(20 * time.Millisecond)
	}
	other := filepath.Join(s.root, "other")
	h2 := newSSHHost(t)
	h2.allow(keygen(t, other, "ed25519", ""))
	add := exec.Command("ssh-add", "-q", other)
	add.Env = append(os.Environ(), "SSH_AUTH_SOCK="+sock)
	if out, err := add.CombinedOutput(); err != nil {
		t.Fatalf("ssh-add: %s", out)
	}
	out, code = s.ssh(h2, env, "/nothing")
	must(t, code != 0, "a program without SSH_AUTH_SOCK got at the other agent")
	out, code = s.ssh(h2, append(env, "SSH_AUTH_SOCK="+sock), "/nothing")
	must(t, code == 0, "the other agent's key: %s", out)

	// Without ocluso, ssh works as before.
	b, _ := os.ReadFile(filepath.Join(s.home, ".ssh", "config"))
	os.WriteFile(filepath.Join(s.home, ".ssh", "config"), []byte(strings.ReplaceAll(string(b), "_ssh-ready", "_gone")), 0o600)
	out, code = s.ssh(h2, env, other)
	must(t, code == 0, "ssh without ocluso: %s", out)

	// Put back, it is the same key.
	_, errb, code = s.tw("", env, "keep", "--back", "ssh-work", "--yes")
	must(t, code == 0, "back: %s", errb)
	again, _ := os.ReadFile(path)
	must(t, bytes.Equal(again, original), "what came back is not the file that went in")
	found, _, _ := s.tw("", env, "keep", "--find", filepath.Join(s.home, ".ssh"), "--json")
	must(t, strings.Contains(found, `"stored": "ssh-work"`), "find: %s", found)
}

func TestKeyFileIsLent(t *testing.T) {
	s := newSandbox(t)
	dl := filepath.Join(s.home, "Downloads")
	os.MkdirAll(dl, 0o755)
	k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ := x509.MarshalPKCS8PrivateKey(k)
	p8 := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})
	path := filepath.Join(dl, "AuthKey_7QK2M4ABCD.p8")
	os.WriteFile(path, p8, 0o644)
	os.WriteFile(filepath.Join(dl, "AuthKey_7QK2M4ABCD (1).p8"), p8, 0o644)
	os.WriteFile(filepath.Join(dl, "notes.json"), []byte(`{"hello":"this is not a key, only a file that is long enough"}`), 0o644)
	end := time.Now().Add(23 * 24 * time.Hour)
	tpl := &x509.Certificate{SerialNumber: big.NewInt(1), Subject: pkix.Name{CommonName: "dev.example.com"}, NotAfter: end}
	k, _ = ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	der, _ = x509.MarshalPKCS8PrivateKey(k)
	crt, _ := x509.CreateCertificate(rand.Reader, tpl, tpl, &k.PublicKey, k)
	tls := filepath.Join(dl, "dev.pem")
	os.WriteFile(tls, append(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt}), pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der})...), 0o644)

	_, errb, code := s.tw("", []string{"CLAUDECODE=1"}, "keep", path, "--yes")
	must(t, code != 0 && strings.Contains(errb, "not available to AI agents"), "an agent could: %s", errb)
	out, _, _ := s.tw("", nil, "keep", "--find", dl, "--json")
	var found struct{ Files []map[string]any }
	must(t, json.Unmarshal([]byte(out), &found) == nil && len(found.Files) == 2, "find: %s", out)
	out, errb, code = s.tw("", nil, "keep", path, "--yes")
	must(t, code == 0 && strings.Contains(out, "APPLE_KEY_7QK2M4ABCD is in ocluso. The key and its copies are gone from disk."), "keep: %s%s", out, errb)

	line := strings.Split(string(p8), "\n")[2] // the first is the same in every such key
	probe := `test "$(head -1 "$1")" = "-----BEGIN PRIVATE KEY-----" && test "$1" = "$APPLE_KEY_7QK2M4ABCD" && ls -l "$1" && cat "$1" && echo "at $1"`
	out, errb, code = s.tw("", nil, "run", "-t", "APPLE_KEY_7QK2M4ABCD", "--", "sh", "-c", probe, "x", "{}")
	must(t, code == 0 && strings.Contains(out, "-r--------") && strings.Contains(out, "[REDACTED:APPLE_KEY_7QK2M4ABCD]"), "run: %d %s%s", code, out, errb)
	at := strings.TrimSpace(out[strings.LastIndex(out, "at ")+3:])
	_, err := os.Stat(filepath.Dir(filepath.Dir(at)))
	must(t, strings.HasSuffix(at, "AuthKey_7QK2M4ABCD.p8") && os.IsNotExist(err), "left behind: %s", at)
	_, errb, code = s.tw("", []string{"CLAUDECODE=1"}, "run", "-t", "APPLE_KEY_7QK2M4ABCD", "--", "true")
	must(t, code != 0 && strings.Contains(errb, "off-limits"), "agent: %s", errb)
	s.assertNoLeak(line)

	// A settings file that points at it keeps the file.
	os.WriteFile(filepath.Join(s.home, ".zshrc"), []byte("export CERT=~/Downloads/dev.pem\n"), 0o644)
	out, _, code = s.tw("", nil, "keep", tls, "--yes")
	_, err = os.Stat(tls)
	must(t, code == 0 && err == nil, "deleted although .zshrc needs it: %s", out)
	list, _, _ := s.tw("", nil, "list", "--json")
	must(t, strings.Contains(list, end.UTC().Format("2006-01-02")) && strings.Contains(list, `"expiry_source": "file"`), "end date: %s", list)
	_, _, code = s.tw("", nil, "rm", "DEV", "--yes")
	boxes, _ := filepath.Glob(filepath.Join(s.home, ".config", "ocluso", "keyfiles", "*"))
	must(t, code == 0 && len(boxes) == 1, "boxes: %v", boxes)

	csv := filepath.Join(dl, "me_accessKeys.csv")
	secret := randomToken("", 40)
	os.WriteFile(csv, []byte("\xef\xbb\xbfAccess key ID,Secret access key\r\nAKIA"+strings.ToUpper(randomToken("", 16))+","+secret+"\r\n"), 0o644)
	out, errb, code = s.tw("", nil, "keep", csv, "--yes")
	must(t, code == 0 && strings.Contains(out, "AWS_SECRET_ACCESS_KEY"), "csv: %s%s", out, errb)
	s.assertNoLeak(secret)
}

func readAll(t *testing.T, path string) string {
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	return string(b)
}

// What ssh does after the config was changed, for setups people have.
func TestSSHConfigsPeopleHave(t *testing.T) {
	for name, c := range map[string]struct {
		conf  string
		works bool
		host  string
		want  string // IdentityAgent of host afterwards; "" = ocluso's
	}{
		"nothing":           {"", true, "x", ""},
		"no newline":        {"Host a\n  User b", true, "a", ""},
		"crlf":              {"Host a\r\n  User b\r\n", true, "a", ""},
		"none for all":      {"Host *\n  IdentityAgent none\n", true, "x", ""},
		"another for all":   {"IdentityAgent /tmp/nobody.sock\nHost a\n  User b\n", true, "a", ""},
		"one host opts out": {"Host shady\n  IdentityAgent none\nHost *\n  IdentityAgent /tmp/nobody.sock\n", true, "shady", "none"},
	} {
		t.Run(name, func(t *testing.T) {
			s, env := sshBox(t)
			h := newSSHHost(t)
			conf := filepath.Join(s.home, ".ssh", "config")
			os.WriteFile(conf, []byte(c.conf), 0o600)
			path := filepath.Join(s.home, ".ssh", "id_x")
			h.allow(keygen(t, path, "ed25519", ""))
			out, errb, code := s.tw("", env, "keep", path, "--yes")
			must(t, code == 0, "keep: %s%s", out, errb)
			out, code = s.ssh(h, env, path)
			must(t, code == 0, "ssh: %s\n%s", out, readAll(t, conf))
			out, _, _ = s.run(s.home, "", s.env(env...), "ssh", "-F", conf, "-G", c.host)
			want := c.want
			if want == "" {
				want = strings.TrimPrefix(env[0], "OCLUSO_HOME=") + "/ssh.sock"
			}
			must(t, strings.Contains(out, "identityagent "+want+"\n"), "%s asks the wrong agent: %s", c.host, readAll(t, conf))
			s.tw("", env, "ssh", "off", "--yes")
			must(t, strings.TrimSpace(readAll(t, conf)) == strings.TrimSpace(c.conf), "not as before: %q", readAll(t, conf))
		})
	}
	// A host that uses the key with an agent of its own: the file stays.
	s, env := sshBox(t)
	path := filepath.Join(s.home, ".ssh", "id_x")
	keygen(t, path, "ed25519", "")
	conf := filepath.Join(s.home, ".ssh", "config")
	os.WriteFile(conf, []byte("Host work\n  IdentityAgent /tmp/nobody.sock\n  IdentityFile "+path+"\n"), 0o600)
	out, _, _ := s.tw("", env, "keep", path, "--yes")
	must(t, strings.Contains(out, "the host work") && strings.Contains(readAll(t, path), "PRIVATE KEY"), "deleted: %s", out)
	// Cut-up markers: the user's lines are not touched.
	cut := strings.Replace(readAll(t, conf), "# <<< ocluso <<<", "#", 1) + "Host precious\n  User me\n"
	os.WriteFile(conf, []byte(cut), 0o600)
	for range 3 {
		s.tw("", env, "ssh", "on")
	}
	must(t, readAll(t, conf) == cut, "changed: %s", readAll(t, conf))
}

func TestSSHFilesStayWhole(t *testing.T) {
	s, env := sshBox(t)
	dir := filepath.Join(s.home, ".ssh")
	keygen(t, filepath.Join(dir, "a"), "ed25519", "")
	keygen(t, filepath.Join(dir, "b"), "ed25519", "")
	two := filepath.Join(dir, "two")
	os.WriteFile(two, []byte(readAll(t, filepath.Join(dir, "a"))+readAll(t, filepath.Join(dir, "b"))), 0o600)
	_, errb, code := s.tw("", env, "keep", two, "--yes")
	must(t, code != 0 && strings.Contains(errb, "several private keys"), "two keys: %s", errb)
	// Text around the key comes back with it.
	noted := filepath.Join(dir, "noted")
	body := readAll(t, filepath.Join(dir, "a")) + "a note to myself\n"
	os.WriteFile(noted, []byte(body), 0o600)
	os.Remove(filepath.Join(dir, "a"))
	_, errb, code = s.tw("", env, "keep", noted, "--yes", "--name", "noted")
	must(t, code == 0, "noted: %s", errb)
	_, errb, code = s.tw("", env, "keep", "--back", "noted", "--yes")
	must(t, code == 0 && readAll(t, noted) == body, "back: %s", errb)
	// Again, with a rule for agents: it counts for the key ocluso has.
	s.tw("", env, "keep", noted, "--yes", "--no-agents")
	out, _, _ := s.tw("", env, "ssh")
	must(t, strings.Contains(out, "off-limits"), "--no-agents was ignored: %s", out)
	// A link, and a copy that another setting names, keep working.
	real := filepath.Join(s.home, "keys", "real")
	os.MkdirAll(filepath.Dir(real), 0o700)
	pub := keygen(t, real, "ed25519", "")
	os.Symlink(real, filepath.Join(dir, "link"))
	s.tw("", env, "keep", filepath.Join(dir, "link"), "--yes")
	must(t, strings.TrimSpace(readAll(t, filepath.Join(dir, "link"))) == pub, "the link leads nowhere")
	os.MkdirAll(filepath.Join(dir, "config.d"), 0o700)
	inc := filepath.Join(s.home, "keys", "prod")
	pub = keygen(t, inc, "ed25519", "")
	os.WriteFile(filepath.Join(dir, "config.d", "prod"), []byte("Host p\n  IdentityFile "+inc+"\n"), 0o600)
	os.WriteFile(filepath.Join(dir, "config"), []byte("Include "+dir+"/config.d/*\n"+readAll(t, filepath.Join(dir, "config"))), 0o600)
	s.tw("", env, "keep", inc, "--yes")
	must(t, strings.TrimSpace(readAll(t, inc)) == pub, "an included file names it, and nothing is left there")
	// Replacing an SSH key would lose the one that still opens the servers.
	keygen(t, filepath.Join(dir, "new"), "ed25519", "")
	_, errb, code = s.tw("", env, "keep", filepath.Join(dir, "new"), "--yes", "--replace", "noted")
	must(t, code != 0 && strings.Contains(errb, "old SSH key"), "replace: %s", errb)
	// Other commands don't put something else in its place.
	for _, c := range [][]string{{"add", "noted", "--force", "--stdin"}, {"edit", "noted", "--provider", "github"}, {"edit", "noted", "--from", "op://a/b/c", "--force"}} {
		_, _, code := s.tw("abcdefgh12345678\n", env, c...)
		must(t, code != 0, "%v was allowed", c)
	}
	out, _, _ = s.tw("", env, "teardown", "--yes")
	must(t, strings.Contains(out, "keep --back noted"), "teardown: %s", out)
}

func TestSSHAgentIsClean(t *testing.T) {
	s, env := sshBox(t)
	h := newSSHHost(t)
	path := filepath.Join(s.home, ".ssh", "id_x")
	h.allow(keygen(t, path, "ed25519", ""))
	s.tw("", env, "keep", path, "--yes")
	stop := func() {
		exec.Command("pkill", "-f", s.home+"/.local/bin/ocluso _ssh-agent").Run()
		time.Sleep(200 * time.Millisecond)
	}
	stop()
	secret := randomToken("", 30)
	_, code := s.ssh(h, append(env, "DEPLOY_TOKEN="+secret), path)
	must(t, code == 0, "ssh")
	if pid, err := exec.Command("pgrep", "-f", "_ssh-agent").Output(); err == nil {
		for _, p := range strings.Fields(string(pid)) {
			out, _ := exec.Command("ps", "eww", "-p", p).Output()
			must(t, !strings.Contains(string(out), secret), "the agent holds another command's key")
		}
	}
	// Started by somebody who can't read the keychain, it gives way.
	stop()
	s.ssh(h, append(env, "OCLUSO_TEST_KEYRING_DIR=/nowhere"), path)
	time.Sleep(200 * time.Millisecond)
	out, code := s.ssh(h, env, path)
	must(t, code == 0, "still broken for everybody: %s", out)
	// ssh -A: the server can't send ocluso's own messages.
	sock := strings.TrimPrefix(env[0], "OCLUSO_HOME=") + "/ssh.sock"
	c, err := net.Dial("unix", sock)
	must(t, err == nil, "dial: %v", err)
	defer c.Close()
	other := sshagent.NewClient(c)
	for _, m := range []string{"stop@ocluso", "ready@ocluso"} {
		_, err = other.Extension(m, []byte("{}"))
		must(t, err != nil, "%s was taken from another program", m)
	}

	// Signed commits go on working.
	if _, err := exec.LookPath("git"); err != nil {
		return
	}
	repo := filepath.Join(s.home, "repo")
	git := func(a ...string) (string, int) {
		out, errb, code := s.run(s.home, "", s.env(env...), "git", a...)
		return out + errb, code
	}
	sign := filepath.Join(s.home, ".ssh", "id_sign")
	keygen(t, sign, "ed25519", "")
	for _, kv := range [][]string{{"user.name", "Me"}, {"user.email", "me@example.com"}, {"gpg.format", "ssh"}, {"commit.gpgsign", "true"}, {"user.signingkey", sign + ".pub"}} {
		git("config", "--global", kv[0], kv[1])
	}
	out, errb, code := s.tw("", env, "keep", sign, "--yes")
	must(t, code == 0 && !strings.Contains(readAll(t, sign), "PRIVATE"), "keep: %s%s", out, errb)
	git("init", "-q", repo)
	out, code = git("-C", repo, "commit", "-q", "--allow-empty", "-m", "signed")
	must(t, code == 0, "commit: %s", out)
	out, _ = git("-C", repo, "cat-file", "commit", "HEAD")
	must(t, strings.Contains(out, "SSH SIGNATURE"), "not signed: %s", out)
}

// Two keeps that want the same name at the same moment.
func TestKeepRace(t *testing.T) {
	s := newSandbox(t)
	for round := range 8 {
		var wg sync.WaitGroup
		bodies := make([]string, 4)
		for i := range bodies {
			k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
			der, _ := x509.MarshalPKCS8PrivateKey(k)
			dir := filepath.Join(s.home, fmt.Sprint("d", round, i))
			os.MkdirAll(dir, 0o755)
			bodies[i] = string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
			os.WriteFile(filepath.Join(dir, "server.pem"), []byte(bodies[i]), 0o600)
			wg.Add(1)
			go func() {
				defer wg.Done()
				cmd := exec.Command(twBin, "keep", filepath.Join(dir, "server.pem"), "--yes")
				cmd.Env = s.env()
				_ = cmd.Run()
			}()
		}
		wg.Wait()
		list, _, _ := s.tw("", nil, "list", "--quiet")
		back := filepath.Join(s.home, fmt.Sprint("back", round))
		os.MkdirAll(back, 0o755)
		all := ""
		for i, n := range strings.Fields(list) {
			s.tw("", nil, "keep", "--back", n, filepath.Join(back, fmt.Sprint(i)), "--yes")
			b, _ := os.ReadFile(filepath.Join(back, fmt.Sprint(i)))
			all += string(b)
		}
		for i, b := range bodies {
			left, _ := os.ReadFile(filepath.Join(s.home, fmt.Sprint("d", round, i), "server.pem"))
			must(t, strings.Contains(all, b) || string(left) == b, "round %d: key %d is lost", round, i)
		}
	}
}

func TestKeyFileRules(t *testing.T) {
	s := newSandbox(t)
	p8 := func(name string) (string, string) {
		k, _ := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
		der, _ := x509.MarshalPKCS8PrivateKey(k)
		path := filepath.Join(s.home, name)
		body := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
		os.WriteFile(path, []byte(body), 0o600)
		return path, body
	}
	// A file that names a copy protects the copy.
	one, body := p8("dev.pem")
	two := filepath.Join(s.home, "prod.pem")
	os.WriteFile(two, []byte(body), 0o600)
	os.WriteFile(filepath.Join(s.home, ".zshrc"), []byte("export K=$HOME/prod.pem\n"), 0o644)
	s.tw("", nil, "keep", one, "--yes")
	_, err := os.Stat(one)
	must(t, os.IsNotExist(err) && readAll(t, two) == body, "the copy .zshrc names is gone, or the other is not")
	// Replacing keeps the file before, and wants the same kind.
	a1, first := p8("AuthKey_AAAAAAAAAA.p8")
	a2, second := p8("AuthKey_BBBBBBBBBB.p8")
	other, _ := p8("whatever.pem")
	s.tw("", nil, "keep", a1, "--yes", "--name", "APPLE")
	_, _, code := s.tw("", nil, "keep", other, "--yes", "--replace", "APPLE")
	must(t, code != 0, "another kind took its place")
	_, errb, code := s.tw("", nil, "keep", a2, "--yes", "--replace", "APPLE")
	must(t, code == 0, "replace: %s", errb)
	for _, x := range []struct {
		want string
		args []string
	}{{second, nil}, {first, []string{"--old"}}} {
		to := filepath.Join(s.home, "out"+fmt.Sprint(len(x.args)))
		s.tw("", nil, append([]string{"keep", "--back", "APPLE", to, "--yes"}, x.args...)...)
		must(t, readAll(t, to) == x.want, "%v is the wrong file", x.args)
	}
	// Its name came with a download and may end up in a shell. {} is only
	// filled in where a path can stand.
	evil, _ := p8("cert;touch pwned;.pem")
	s.tw("", nil, "keep", evil, "--yes", "--name", "EVIL")
	out, _, _ := s.tw("", nil, "run", "-t", "EVIL", "--", "echo", "--key={}", `{"a":{}}`)
	must(t, strings.Contains(out, "/cert_touch_pwned_.pem") && strings.Contains(out, `{"a":{}}`), "run: %s", out)
	// Binary files and wrapped base64 are hidden too.
	p12 := filepath.Join(s.home, "sign.p12")
	raw := make([]byte, 3000)
	rand.Read(raw)
	der := append([]byte{0x30, 0x82, byte(len(raw) >> 8), byte(len(raw) & 255)}, raw...)
	os.WriteFile(p12, der[:2000], 0o600)
	_, _, code = s.tw("", nil, "keep", p12, "--yes")
	must(t, code != 0, "half a download was taken")
	os.WriteFile(p12, der, 0o600)
	s.tw("", nil, "keep", p12, "--yes", "--name", "SIGN")
	whole := base64.StdEncoding.EncodeToString(der)
	out, _, _ = s.tw("", nil, "run", "-t", "SIGN", "--", "sh", "-c", `cat "$SIGN"; echo; base64 < "$SIGN"; echo; base64 < "$SIGN" | tr -d '\n' | fold -w 76`)
	must(t, !strings.Contains(out, string(der[200:232])) && !strings.Contains(out, whole[400:440]) && !strings.Contains(out, whole[1600:1640]), "the file is readable in the output")
	// A stopped MCP server leaves no key behind.
	tmp := t.TempDir()
	mcp := exec.Command(twBin, "mcp")
	mcp.Env = append(s.env(), "TMPDIR="+tmp)
	in, _ := mcp.StdinPipe()
	s.tw("", nil, "edit", "APPLE", "--agents")
	must(t, mcp.Start() == nil, "mcp")
	fmt.Fprintln(in, `{"jsonrpc":"2.0","id":0,"method":"initialize","params":{"protocolVersion":"2025-06-18","capabilities":{},"clientInfo":{"name":"t","version":"1"}}}`)
	fmt.Fprintln(in, `{"jsonrpc":"2.0","method":"notifications/initialized"}`)
	fmt.Fprintln(in, `{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"run_command","arguments":{"command":"sleep 5","tokens":["APPLE"]}}}`)
	lent := func() []string { l, _ := filepath.Glob(filepath.Join(tmp, "ocluso-key-*")); return l }
	for range 100 {
		if len(lent()) > 0 {
			break
		}
		time.Sleep(30 * time.Millisecond)
	}
	must(t, len(lent()) == 1, "nothing was lent")
	mcp.Process.Signal(syscall.SIGTERM)
	mcp.Wait()
	must(t, len(lent()) == 0, "left behind: %v", lent())
	// An AWS download with a password in it stays; one with several users is refused.
	csv := filepath.Join(s.home, "new_user_credentials.csv")
	os.WriteFile(csv, []byte("User name,Password,Access key ID,Secret access key,Console login link\nme,hunter22,AKIAABCDEFGHIJKLMNOP,"+randomToken("", 40)+",https://x\n"), 0o600)
	out, _, _ = s.tw("", nil, "keep", csv, "--yes")
	_, err = os.Stat(csv)
	must(t, err == nil && strings.Contains(out, "sign-in"), "csv: %s", out)
}

// A PGP private key is not kept: keep says how gpg keeps it, and leaves the
// file as it was.
func TestKeepPGPKey(t *testing.T) {
	s := newSandbox(t)
	dl := filepath.Join(s.home, "Downloads")
	os.MkdirAll(dl, 0o755)
	body := randomToken("", 64)
	files := map[string][]byte{
		"secret key.asc": []byte("-----BEGIN PGP PRIVATE KEY BLOCK-----\n\n" + body + "\n" + body + "\n=Ab3x\n-----END PGP PRIVATE KEY BLOCK-----\n"),
		"secret.gpg":     append([]byte{0x94, 0x58, 4, 0x6b, 0x29, 0xb8, 0x64, 22}, []byte(body)...),
	}
	for name, b := range files {
		path := filepath.Join(dl, name)
		os.WriteFile(path, b, 0o600)
		out, errb, code := s.tw("", nil, "keep", path, "--yes")
		must(t, code != 0 && strings.Contains(errb, "is a PGP private key") && strings.Contains(errb, "gpg --import "+shellWord(path)) &&
			strings.Contains(errb, "keytocard") && strings.Contains(errb, "--export-secret-keys"), "keep %s: %d %s%s", name, code, out, errb)
		left, _ := os.ReadFile(path)
		must(t, string(left) == string(b), "%s was changed", name)
	}
	pub := filepath.Join(dl, "public.asc")
	os.WriteFile(pub, []byte("-----BEGIN PGP PUBLIC KEY BLOCK-----\n\n"+body+"\n-----END PGP PUBLIC KEY BLOCK-----\n"), 0o644)
	_, errb, _ := s.tw("", nil, "keep", pub, "--yes")
	must(t, strings.Contains(errb, "not a key file ocluso knows"), "public key: %s", errb)
}

func shellWord(s string) string {
	if strings.ContainsAny(s, " '") {
		return "'" + strings.ReplaceAll(s, "'", `'\''`) + "'"
	}
	return s
}
