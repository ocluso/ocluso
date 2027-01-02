# Security policy

ocluso handles API tokens, so we treat security reports as the highest priority.

## Reporting a vulnerability

**Please don't open a public issue.** Report privately through GitHub:
**Security → Report a vulnerability** on
[github.com/ocluso/ocluso](https://github.com/ocluso/ocluso/security/advisories/new).

Include:

- the version (`ocluso version`) and OS
- steps to reproduce, or a proof of concept
- what an attacker gains: a token value, guard bypass, masking bypass, audit-log tampering…

What to expect:

- acknowledgement within **3 business days**
- an initial assessment within **10 business days**
- a fix or mitigation plan agreed with you, and coordinated disclosure, normally within
  **90 days**
- credit in the release notes and advisory, unless you'd rather stay anonymous

## Scope

Read [docs/THREAT_MODEL.md](docs/THREAT_MODEL.md) first. It lists what ocluso does
**not** protect against. Most importantly, an agent or process running as your own user can
read any token if it really tries. Those are known limits, not vulnerabilities.

**In scope**, for example:

- a token value written to disk, argv, shell history, the audit log or metadata
- a value shown unmasked in a form the threat model says is masked (raw, base64, JSON-escaped,
  URL-escaped, split across output chunks)
- a `--no-agents` token injected into a detected agent process
- `setup`/`teardown` corrupting or losing a user's config files
- a release binary that can store values outside the Keychain, Secret Service or 1Password
- command injection through `.ocluso.toml`, metadata or provider responses

**Out of scope**: the same-user attacks listed in the threat model, guard bypasses using
techniques the threat model already names (`python -c`, encoded `eval`, transformed output),
and issues in third-party tools (`op`, `security`, `secret-tool`, agents).

## Supported versions

Before 1.0, only the latest release gets security fixes. ocluso tells you when there is a newer one
(`ocluso updates`). To do so it asks GitHub at most once a day for the latest release's number, sends nothing
about you, and never installs anything itself. `ocluso updates off` or `OCLUSO_NO_UPDATE_CHECK=1` turns it off.
