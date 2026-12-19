package agent

import "regexp"

// Reading a value with the 1Password CLI. The op() shell function in
// internal/setup/templates.go refuses the same commands, and logs it as rule
// 1password-cli (`ocluso _refused`); keep them together.
//
// `op item get`, create, edit and move conceal values only in their own layout:
// --format json and OP_FORMAT=json print them without --reveal, also with
// --dry-run (seen with op 2.43). `op environment secret` hides them in every
// format. op takes its flags anywhere, also before the command, and knows
// "items" and "documents".
var opRead = func() *regexp.Regexp {
	const (
		sp   = `(?:[ \t]|\\\n)+`
		word = `\bop` + sp
		// Where a command starts. Assignments, env and -- may come before it.
		op = `(?:` + cmdPos + `|\n\s*|\b\w+=\S*\s+|\benv\s[^|;&\n]*\s|\b(?:command|nohup|time|then|do|else)\s+|\s--\s+)` + word
		// The rest of one command: a | or & inside quotes or $( ) doesn't end it.
		args = `(?:\\[\s\S]|\d*>&|"[^"]*"|'[^']*'|\$\([^()]*\)|[^|;&\n"'\\])*["']?`
		// Flags before a command word, each with or without a value.
		flags   = `(?:--?[\w-]+(?:=(?:"[^"]*"|'[^']*'|\S*))?` + sp + `(?:(?:"[^"]*"|'[^']*'|[^\s"'-]\S*)` + sp + `)?)*`
		item    = `items?` + sp
		verb    = `(?:get|show|create|edit|move|mv)\b`
		get     = flags + verb
		shows   = `--(?:fields|format|otp)\b`
		itemGet = flags + item + get
	)
	return regexp.MustCompile(op + flags + `(?:read|inject)\b` +
		`|` + op + args + `--(?:reveal|no-masking)\b` +
		`|` + op + flags + `documents?` + sp + flags + `get\b` +
		`|` + op + itemGet + args + shows +
		`|` + op + args + shows + args + sp + item + get +
		`|` + op + flags + item + flags + shows + args + sp + verb +
		// A variable counts until the end: it may be exported first.
		`|\bOP_FORMAT=["']?(?:(?i:json)|\$)[\s\S]*` + word + itemGet +
		// op 2.43 takes true, 1, yes and on.
		`|\bOP_RUN_NO_MASKING=["']?(?:(?i:t|y|on)|1|\$)[\s\S]*` + word + flags + `run\b`)
}()
