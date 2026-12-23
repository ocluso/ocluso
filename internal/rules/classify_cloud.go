package rules

import (
	"strings"
)

// --- aws ----------------------------------------------------------------------
//
// aws SERVICE OPERATION: operations are AWS API calls in kebab-case, and their
// verb says most of what they do (describe-, list-, get- read; create-, put-,
// update- change). On top of that, admin, as for gh: what reads or makes a
// credential (GetSecretValue, a parameter with decryption, assume-role, a
// registry password), what changes who may do what (iam, kms, organizations,
// policies, ACLs, security group ingress), what runs commands on machines
// (ssm send-command, start-session, ecs execute-command), and deletes. A verb
// ocluso doesn't know is unknown.

// awsReadVerbs are operation prefixes that only read.
var awsReadVerbs = []string{"describe-", "list-", "get-", "head-", "search-", "lookup-", "batch-get-", "select-",
	"filter-", "query", "scan", "validate-", "estimate-", "preview-", "check-", "simulate-", "test-", "detect-", "download-", "view-",
	"wait", "tail"}

// awsWriteVerbs change something that can be changed back, or costs money.
var awsWriteVerbs = []string{"create-", "put-", "update-", "modify-", "start-", "stop-", "reboot-", "run-", "invoke", "send-",
	"publish", "tag-", "untag-", "attach-", "detach-", "associate-", "disassociate-", "register-", "deregister-", "enable-",
	"disable-", "set-", "add-", "remove-", "copy-", "import-", "export-", "upload-", "restore-", "change-", "reset-", "replace-",
	"apply-", "execute-", "batch-write-", "batch-put-", "batch-update-", "batch-execute-", "write-", "accept-", "reject-",
	"cancel-", "allocate-", "release-", "revoke-", "deploy", "package", "push", "complete-", "abort-", "rotate-", "resume-",
	"suspend-", "increase-", "decrease-", "purchase-", "promote-", "failover-", "subscribe", "unsubscribe", "confirm-",
	"move-", "merge-", "rename-", "renew-", "request-", "respond-", "schedule-", "submit-", "transfer-", "undeprecate-", "deprecate-",
	"activate-", "deactivate-", "provision-"}

// awsAdminVerbs can't be undone.
var awsAdminVerbs = []string{"delete-", "terminate-", "purge-", "batch-delete-", "destroy-", "remove-permission", "schedule-key-deletion"}

// awsAdminServices change who may do what: everything but their reads is admin.
var awsAdminServices = map[string]string{
	"iam": "changes who may do what", "kms": "changes or uses encryption keys", "organizations": "changes the organization's accounts",
	"sso-admin": "changes who may sign in", "identitystore": "changes who may sign in", "account": "changes the account",
	"sts": "makes new keys", "secretsmanager": "changes a secret", "ram": "shares resources with other accounts",
	"cloudtrail": "changes the audit trail", "acm-pca": "changes a certificate authority",
}

// awsAdminOps are single operations that are admin wherever they are, with why.
var awsAdminOps = map[string]string{
	"secretsmanager get-secret-value": "reads a secret's value", "secretsmanager batch-get-secret-value": "reads secrets' values",
	"ecr get-login-password": "prints a password for the registry", "ecr get-authorization-token": "prints a password for the registry",
	"ecr-public get-login-password": "prints a password for the registry", "ecr-public get-authorization-token": "prints a password for the registry",
	"codeartifact get-authorization-token": "prints a password for the repository", "ec2 get-password-data": "reads a machine's password",
	"rds generate-db-auth-token": "makes a password for the database", "redshift get-cluster-credentials": "makes a password for the database",
	"redshift get-cluster-credentials-with-iam": "makes a password for the database", "redshift-serverless get-credentials": "makes a password for the database",
	"sso get-role-credentials": "makes new keys", "cognito-identity get-credentials-for-identity": "makes new keys",
	"ssm send-command": "runs commands on machines", "ssm start-session": "opens a shell on a machine", "ssm start-automation-execution": "runs an automation",
	"ecs execute-command": "opens a shell in a container", "ec2-instance-connect send-ssh-public-key": "lets a key log in to a machine",
	"ec2-instance-connect send-serial-console-ssh-public-key": "lets a key log in to a machine",
	"lambda add-permission":                                   "changes who may call the function", "lambda update-function-url-config": "changes who may call the function",
	"lambda create-function-url-config":    "makes the function callable from the web",
	"ec2 authorize-security-group-ingress": "opens a port", "ec2 authorize-security-group-egress": "opens a port",
	"ec2 modify-snapshot-attribute": "can share a disk with other accounts", "ec2 modify-image-attribute": "can share an image with other accounts",
	"rds modify-db-snapshot-attribute":         "can share a database snapshot with other accounts",
	"rds modify-db-cluster-snapshot-attribute": "can share a database snapshot with other accounts",
	"s3api put-public-access-block":            "can make buckets public", "s3api delete-public-access-block": "can make buckets public",
	"s3control put-public-access-block": "can make buckets public", "s3control delete-public-access-block": "can make buckets public",
	"guardduty disable-organization-admin-account": "turns off threat detection", "config stop-configuration-recorder": "stops recording changes",
	"logs put-retention-policy": "can drop the logs",
	"sts get-session-token":     "makes new keys", "sts get-federation-token": "makes new keys",
}

// awsReadOps read, whatever their verb says.
var awsReadOps = map[string]bool{
	"logs start-query": true, "logs stop-query": true, "logs start-live-tail": true, "sts decode-authorization-message": true,
	// It reads the cluster and writes ~/.kube/config.
	"eks update-kubeconfig": true,
}

// awsNoKey need no key.
var awsNoKey = map[string]bool{"help": true, "configure": true, "history": true, "cli-dev": true}

func classifyAWS(a *Action) {
	w := awsWords(a.Args)
	if len(w) == 0 || exact(a.Args, "--version") {
		a.Class, a.Label = None, "aws"
		return
	}
	svc := w[0]
	if awsNoKey[svc] {
		a.Class, a.Label = None, "aws "+svc
		if svc == "configure" && len(w) > 1 {
			a.Label += " " + w[1]
			switch w[1] {
			case "export-credentials":
				a.Class, a.Why = Admin, "prints the key itself"
			case "sso", "sso-session":
				a.Class, a.Why = Admin, "signs in"
			}
		}
		return
	}
	if len(w) < 2 {
		a.Class, a.Label = None, "aws "+svc // aws s3 with nothing: its help
		return
	}
	op := w[1]
	a.Label = "aws " + svc + " " + op
	if op == "help" || len(w) > 2 && w[len(w)-1] == "help" {
		a.Class = None
		return
	}
	if svc == "s3" {
		classifyS3(a, op, w[2:])
	} else {
		a.Class, a.Why = awsOp(svc, op, a.Args)
	}
	if a.Class > Read && a.Class != Unknown && hasFlag(a.Args, "--dry-run", "--dryrun") && !hasFlag(a.Args, "--no-dry-run") {
		a.Class, a.Why = Read, "--dry-run only checks"
	}
}

// awsOp sorts one API operation.
func awsOp(svc, op string, args []string) (Class, string) {
	key := svc + " " + op
	if key == "ssm put-parameter" {
		if strings.EqualFold(flagValue(args, "--type"), "SecureString") {
			return Admin, "changes a secret"
		}
		return Write, ""
	}
	if why, ok := awsAdminOps[key]; ok {
		return Admin, why
	}
	if svc == "ssm" && strings.HasPrefix(op, "get-parameter") && hasFlag(args, "--with-decryption") {
		return Admin, "reads a secret's value"
	}
	if awsReadOps[key] {
		return Read, ""
	}
	verb := func(list []string) bool {
		for _, v := range list {
			if strings.HasSuffix(v, "-") && strings.HasPrefix(op, v) || op == v || strings.HasPrefix(op, v+"-") {
				return true
			}
		}
		return false
	}
	switch {
	case verb(awsAdminVerbs):
		return Admin, "can't be undone"
	case verb(awsReadVerbs):
		return Read, ""
	}
	if why, ok := awsAdminServices[svc]; ok {
		return Admin, why
	}
	if strings.HasPrefix(op, "authorize-") {
		return Admin, "opens access to it"
	}
	if !verb(awsWriteVerbs) {
		return Unknown, ""
	}
	for _, p := range []string{"-policy", "-permission", "-acl", "-grant", "-access-block", "-ownership-controls", "-sharing"} {
		if strings.Contains(op, p) {
			return Admin, "changes who may do what"
		}
	}
	return Write, ""
}

// classifyS3 sorts aws s3's own commands, which work on files.
func classifyS3(a *Action, op string, rest []string) {
	isS3 := func(s string) bool { return strings.HasPrefix(s, "s3://") || strings.HasPrefix(s, "arn:aws:s3") }
	src, dst := "", ""
	if len(rest) > 0 {
		src = rest[0]
	}
	if len(rest) > 1 {
		dst = rest[1]
	}
	switch op {
	case "ls":
		a.Class = Read
	case "presign":
		a.Class, a.Why = Admin, "makes a link anyone can use"
	case "mb", "website":
		a.Class = Write
	case "rb", "rm":
		a.Class, a.Why = Admin, "deletes from S3"
	case "cp", "mv", "sync":
		switch {
		case dst == "":
			a.Class = Unknown
		case isS3(dst) && op == "sync" && hasFlag(a.Args, "--delete"):
			a.Class, a.Why = Admin, "--delete removes what isn't on this side"
		case isS3(dst):
			a.Class, a.Why = Write, "copies to S3"
		case isS3(src) && op == "mv":
			a.Class, a.Why = Write, "removes the files from S3"
		case isS3(src):
			a.Class, a.Why = Read, "copies from S3"
		default:
			a.Class = Unknown
		}
		if a.Class == Write {
			switch strings.ToLower(flagValue(a.Args, "--acl")) {
			case "public-read", "public-read-write", "authenticated-read":
				a.Class, a.Why = Admin, "makes the files public"
			}
			if hasFlag(a.Args, "--grants") {
				a.Class, a.Why = Admin, "changes who may read them"
			}
		}
	default:
		a.Class = Unknown
	}
}

// --- kubectl ----------------------------------------------------------------------
//
// Read: get, describe, logs, top, diff, auth can-i. Write: apply, create,
// patch, scale, rollout, label. Admin: delete, drain, exec, cp, port-forward,
// proxy, attach, debug (a shell or a way in), get or change a secret, RBAC,
// tokens, certificate approvals. What `apply -f` holds isn't read: it is
// write, even when the file changes RBAC (an honest limit). A plugin
// (kubectl NAME) is unknown.

var kubeVerbs = map[string]Class{
	"get": Read, "describe": Read, "logs": Read, "top": Read, "explain": Read, "api-resources": Read, "api-versions": Read,
	"cluster-info": Read, "events": Read, "diff": Read, "wait": Read, "version": Read,
	"apply": Write, "create": Write, "edit": Write, "patch": Write, "replace": Write, "scale": Write, "autoscale": Write,
	"rollout": Write, "label": Write, "annotate": Write, "set": Write, "expose": Write, "run": Write, "cordon": Write,
	"uncordon": Write, "taint": Write,
	"delete": Admin, "drain": Admin, "exec": Admin, "cp": Admin, "port-forward": Admin, "proxy": Admin, "attach": Admin,
	"debug": Admin, "certificate": Admin, "auth": Unknown,
	"completion": None, "kustomize": None, "plugin": None, "options": None, "help": None, "config": None, "alpha": Unknown,
}

var kubeAdminWhy = map[string]string{
	"delete": "can't be undone", "drain": "moves every pod off a node", "exec": "runs commands in a container",
	"cp": "copies files in or out of a container", "port-forward": "opens a way into the cluster", "proxy": "opens the cluster's API on this Mac",
	"attach": "connects to a running container", "debug": "opens a shell in the cluster", "certificate": "approves or denies a certificate",
}

// kubeRBAC are resources that say who may do what.
var kubeRBAC = map[string]bool{"role": true, "roles": true, "clusterrole": true, "clusterroles": true, "rolebinding": true,
	"rolebindings": true, "clusterrolebinding": true, "clusterrolebindings": true,
	"role.rbac.authorization.k8s.io": true, "clusterrole.rbac.authorization.k8s.io": true,
	"rolebinding.rbac.authorization.k8s.io": true, "clusterrolebinding.rbac.authorization.k8s.io": true}

// kubeResource is the kind a word names: "deploy/web" is deploy,
// "Secrets.v1." is secrets.
func kubeResource(s string) string {
	s, _, _ = strings.Cut(strings.ToLower(s), "/")
	return strings.TrimSuffix(strings.TrimSuffix(s, "."), ".v1")
}

func isSecretKind(s string) bool {
	for _, x := range strings.Split(s, ",") {
		if k := kubeResource(x); k == "secret" || k == "secrets" || k == "secret.v1" {
			return true
		}
	}
	return false
}

func isRBACKind(s string) bool {
	for _, x := range strings.Split(s, ",") {
		if kubeRBAC[kubeResource(x)] {
			return true
		}
	}
	return false
}

func classifyKubectl(a *Action) {
	w := kubeWords(a.Args)
	if len(w) == 0 || exact(a.Args, "--help", "-h") {
		a.Class, a.Label = None, "kubectl"
		return
	}
	verb := w[0]
	c, ok := kubeVerbs[verb]
	a.Label = "kubectl " + verb
	if !ok {
		a.Class, a.Why = Unknown, "a plugin, or a command ocluso doesn't know"
		return
	}
	a.Class, a.Why = c, kubeAdminWhy[verb]
	res := ""
	if len(w) > 1 {
		res = w[1]
	}
	switch verb {
	case "get", "describe", "delete", "edit", "patch", "label", "annotate", "scale", "replace", "explain":
		if res != "" {
			a.Label += " " + kubeResource(res)
		}
	case "create", "rollout", "auth", "set", "certificate", "config", "top":
		if res != "" {
			a.Label += " " + res
		}
	}
	switch verb {
	case "version":
		if hasFlag(a.Args, "--client") {
			a.Class = None
		}
	case "config":
		if res == "view" && hasFlag(a.Args, "--raw") {
			a.Class, a.Why = Admin, "prints the logins in kubeconfig"
		}
		return
	case "rollout":
		if res == "status" || res == "history" {
			a.Class = Read
		}
	case "auth":
		switch res {
		case "can-i", "whoami":
			a.Class = Read
		case "reconcile":
			a.Class, a.Why = Admin, "changes who may do what"
		default:
			a.Class = Unknown
		}
		return
	case "get":
		if isSecretKind(res) {
			a.Class, a.Why = Admin, "reads a secret's value"
		}
	case "create":
		switch {
		case res == "":
			a.Why = "what the files hold isn't read"
		case res == "token":
			a.Class, a.Why = Admin, "makes a token"
		case res == "secret" || isRBACKind(res):
			a.Class, a.Why = Admin, map[bool]string{true: "changes a secret", false: "changes who may do what"}[res == "secret"]
		}
	case "edit", "patch", "replace", "label", "annotate", "apply", "set":
		switch {
		case isSecretKind(res):
			a.Class, a.Why = Admin, "changes a secret"
		case isRBACKind(res):
			a.Class, a.Why = Admin, "changes who may do what"
		case verb == "replace" && hasFlag(a.Args, "--force"):
			a.Class, a.Why = Admin, "--force deletes and creates again"
		case verb == "apply" && hasFlag(a.Args, "--prune"):
			a.Class, a.Why = Admin, "--prune deletes what the files don't name"
		case verb == "apply" || verb == "replace":
			a.Why = "what the files hold isn't read"
		}
	}
	if a.Class > Read && a.Class != Unknown {
		switch v := flagValue(a.Args, "--dry-run"); {
		case v == "client", v == "server", v == "" && exact(a.Args, "--dry-run"):
			a.Class, a.Why = Read, "--dry-run changes nothing"
		}
	}
}
