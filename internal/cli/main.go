package cli

import (
	"errors"
	"fmt"
	"os"
	"strings"

	"github.com/ocluso/ocluso/internal/keyformat"
	"github.com/ocluso/ocluso/internal/keyring"
)

// Main runs the CLI and returns the process exit code.
func Main(argv []string) int {
	keyformat.SetLoader(loadFormats) // read the first time a check needs them
	a := NewApp()
	keyring.BeforeRead = a.markOwnReads // for the keychain watch, when it is on
	return a.Run(argv)
}

// Run dispatches a command.
func (a *App) Run(argv []string) int {
	for len(argv) > 0 && (argv[0] == "--no-color" || argv[0] == "--no-colour") {
		a.plain, argv = true, argv[1:]
	}
	if len(argv) == 0 && !a.atTerminal() {
		argv = []string{"help"}
	}
	if len(argv) == 0 {
		argv = []string{"_home"}
	}
	cmd, rest := argv[0], argv[1:]
	var err error
	code := -1
	if cmd != "_ship" && cmd != "_update" && cmd != "help" && cmd != "_ssh-ready" {
		tickSender()
	}
	// Help and colour are the same for every command, and help never runs it.
	c := findCommand(cmd)
	if c != nil {
		var help, plain bool
		var extra string
		rest, help, plain, extra = preview(c, rest)
		a.plain = a.plain || plain
		if cmd = c.name; help {
			if cmd, rest = "help", []string{c.name}; c.name == "help" {
				rest = nil
			}
		} else if extra != "" {
			cmd, err = "", usagef("%s does not take%s", c.name, firstNonEmpty(typed(extra), " that"))
		} else if e := badSub(c, rest); e != nil {
			cmd, err = "", e
		}
	}
	switch cmd {
	case "": // refused above
	case "help":
		err = a.cmdHelp(rest)
	case "version":
		fmt.Fprintf(a.Stdout, "ocluso %s\n", Version)
		return exitOK
	case "add":
		err = a.cmdAdd(rest)
	case "edit":
		err = a.cmdEdit(rest)
	case "rotate":
		err = a.cmdRotate(rest)
	case "replace":
		err = a.cmdReplace(rest)
	case "rm":
		err = a.cmdRemove(rest)
	case "list":
		err = a.cmdList(rest)
	case "check":
		err = a.cmdCheck(rest)
	case "run":
		code, err = a.cmdRun(rest)
	case "shim-exec":
		code, err = a.cmdShimExec(rest)
	case "send":
		err = a.cmdSend(rest)
	case "copy":
		err = a.cmdCopy(rest)
	case "map":
		err = a.cmdMap(rest, false)
	case "unmap":
		err = a.cmdMap(rest, true)
	case "backend":
		err = a.cmdBackend(rest)
	case "move":
		err = a.cmdMove(rest)
	case "migrate":
		err = a.cmdMigrate(rest)
	case "log":
		err = a.cmdLog(rest)
	case "_asks":
		err = a.cmdAsks(rest)
	case "_ask":
		err = a.cmdAsk(rest)
	case "_detect":
		err = a.cmdDetect(rest)
	case "_plain":
		err = a.cmdPlain(rest)
	case "_plain-env":
		err = a.cmdPlainEnv(rest)
	case "_refused":
		err = a.cmdRefused(rest)
	case "_start-hint":
		return a.cmdStartHint(rest)
	case "_sweep":
		err = a.cmdSweep(rest)
	case "_keychain-watch": // a prototype: docs/KEYCHAIN_WATCH.md
		err = a.cmdKeychainWatch(rest)
	case "_audit-copy":
		err = a.cmdAuditCopy(rest)
	case "_value":
		err = a.cmdValue(rest)
	case "_ship":
		err = a.cmdShip()
	case "_clipclear":
		err = a.cmdClipClear(rest)
	case "login":
		err = a.cmdLogin(rest)
	case "keep":
		err = a.cmdKeep(rest)
	case "ssh":
		err = a.cmdSSH(rest)
	case "_ssh-ready":
		return a.cmdSSHReady(rest)
	case "_ssh-agent":
		err = a.cmdSSHAgent()
	case "_unlock":
		err = a.cmdUnlockHolder()
	case "rules":
		err = a.cmdRules(rest)
	case "lock":
		err = a.cmdLock(rest)
	case "pause":
		err = a.cmdPause(rest)
	case "decoy":
		err = a.cmdDecoy(rest)
	case "resume":
		err = a.cmdResume(rest)
	case "lockdown":
		err = a.cmdLockdown(rest)
	case "kube":
		err = a.cmdKube(rest)
	case "kube-login":
		err = a.cmdKubeLogin(rest)
	case "alerts":
		err = a.cmdAlerts(rest)
	case "logins":
		err = a.cmdLogins(rest)
	case "git-login":
		err = a.cmdGitLogin(rest)
	case "aws-login":
		err = a.cmdAWSLogin(rest)
	case "docker-login":
		err = a.cmdDockerLogin(rest)
	case "terraform-login":
		err = a.cmdTerraformLogin(rest)
	case "aws-profiles":
		err = a.cmdAWSProfiles(rest)
	case "sources":
		err = a.cmdSources(rest)
	case "guard-ai":
		a.retired("guard-ai", "ocluso run --stand-in -t KEY -- claude", rest)
		code, err = a.cmdGuardAI(rest)
	case "formats":
		err = a.cmdFormats(rest)
	case "policy":
		err = a.cmdPolicy(rest)
	case "providers":
		err = a.cmdProviders(rest)
	case "import":
		err = a.cmdImport(rest)
	case "convert":
		err = a.cmdConvert(rest)
	case "dotenv":
		if len(rest) > 0 && rest[0] == "move" {
			a.retired("dotenv move", "ocluso convert", rest)
		} else {
			a.retired("dotenv", "ocluso convert --dry-run", rest)
		}
		err = a.cmdDotenv(rest)
	case "_dotenv": // the app's
		err = a.cmdDotenv(rest)
	case "project":
		err = a.cmdProject(rest)
	case "running":
		err = a.cmdRunning(rest)
	case "seen":
		err = a.cmdSeen(rest)
	case "where":
		err = a.cmdWhere(rest)
	case "programs":
		err = a.cmdPrograms(rest)
	case "which":
		err = a.cmdWhich(rest)
	case "agents":
		err = a.cmdAgents(rest)
	case "impact":
		err = a.cmdImpact(rest)
	case "review":
		err = a.cmdReview(rest)
	case "integrations":
		err = a.cmdIntegrations(rest)
	case "doctor":
		err = a.cmdDoctor(rest)
	case "commit-check":
		err = a.cmdCommitCheck(rest)
	case "completion":
		err = a.cmdCompletion(rest)
	case "_complete":
		a.cmdComplete(rest)
	case "_home":
		err = a.cmdHome()
	case "hacked":
		err = a.cmdHacked(rest)
	case "protect":
		err = a.cmdProtect(rest)
	case "level":
		err = a.cmdLevel(rest)
	case "notify":
		err = a.cmdNotify(rest)
	case "updates":
		err = a.cmdUpdates(rest)
	case "_update":
		err = a.cmdUpdateCheck()
	case "remote":
		err = a.cmdRemote(rest)
	case "sign-in-app":
		err = a.cmdSignInApp(rest)
	case "broker":
		err = a.cmdBroker(rest)
	case "holder":
		err = a.cmdHolder(rest)
	case "report":
		err = a.cmdReport(rest)
	case "start":
		err = a.cmdStart(rest)
	case "use":
		err = a.cmdUse(rest)
	case "mcp-run":
		code, err = a.cmdMCPRun(rest)
	case "mcp-keys":
		err = a.cmdMCPKeys(rest)
	case "cleanup":
		err = a.cmdCleanup(rest)
	case "unset":
		err = a.cmdUnset(rest)
	case "trust":
		err = a.cmdTrust(rest)
	case "untrust":
		err = a.cmdUntrust(rest)
	case "shims":
		err = a.cmdShims(rest)
	case "setup":
		err = a.cmdSetup(rest, true)
	case "teardown":
		err = a.cmdSetup(rest, false)
	case "uninstall":
		err = a.cmdUninstall(rest)
	case "view":
		err = a.cmdView(rest)
	case "scan-rc":
		a.retired("scan-rc", "ocluso cleanup --dry-run", rest)
		err = a.cmdScanRC(rest)
	case "_scan-rc": // the app's
		err = a.cmdScanRC(rest)
	case "guard":
		err = a.cmdGuard(rest)
	case "changes":
		err = a.cmdChanges(rest)
	case "hook":
		err = a.cmdHook(rest)
	case "mcp":
		if len(rest) > 0 && rest[0] == "add" {
			err = a.cmdMCPAdd(rest[1:])
		} else if a.atTerminal() { // a person, who would only see it wait
			err = a.cmdHelp([]string{"mcp"})
		} else {
			err = a.cmdMCP()
		}
	case "get", "show", "reveal", "print", "export", "cat", "value", "env", "read":
		err = a.refuseReveal(cmd)
	default:
		if run := testCommands[cmd]; run != nil {
			err = run(a)
			break
		}
		err = a.unknownCommand(cmd, rest)
	}
	defer a.noteNewer(cmd, rest)
	defer a.noteUpgrade(cmd)
	a.noteRemoved(argv)
	a.settle(err)
	if err != nil {
		var ee exitError
		var ue usageError
		switch {
		case errors.As(err, &ee):
			if ee.msg != "" {
				fmt.Fprintln(a.Stderr, ee.msg)
			}
			return ee.code
		case errors.As(err, &ue):
			if strings.HasPrefix(ue.msg, "usage: ") && c != nil && len(c.usage) > 0 {
				for i, u := range c.usage {
					fmt.Fprintf(a.Stderr, "%-6s ocluso %s\n", []string{"Usage:", ""}[min(i, 1)], u)
				}
			} else {
				fmt.Fprintln(a.Stderr, "ocluso: "+ue.msg)
			}
			if try := tryLine(c, rest, strings.TrimPrefix(ue.msg, "usage: ")); try != "" {
				fmt.Fprintf(a.Stderr, "Try:   %s   (more: ocluso help %s)\n", try, c.name)
			}
			return exitUsage
		}
		fmt.Fprintln(a.Stderr, "ocluso: "+err.Error())
		if code > 0 {
			return code
		}
		return exitErr
	}
	if code >= 0 {
		return code
	}
	return exitOK
}

// testCommands is empty except in the end-to-end tests' build.
var testCommands map[string]func(*App) error

// Exit is a helper for main.
func Exit() { os.Exit(Main(os.Args[1:])) }
