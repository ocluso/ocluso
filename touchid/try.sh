#!/bin/bash
# Try --touch-id with a made-up key. Takes two minutes and needs you at the Mac.
# Nothing real is touched: a temporary home, a file instead of your keychain.
# Only the Secure Enclave and the prompt are real.
# "touchid/try.sh timed" tries approvals that last a while (ocluso lock) instead.
set -u
cd "$(dirname "$0")/.."
T=$(mktemp -d) && T=$(cd "$T" && pwd -P)
trap 'rm -rf "$T"' EXIT
mkdir -p "$T/home/shop" "$T/keys"
echo "Building…"
go build -tags testkeyring -o "$T/ocluso" ./cmd/ocluso || exit 1
H=${TRY_HELPER:-$T/ocluso-touch-id}
[ -n "${TRY_HELPER:-}" ] || touchid/build.sh "$H" >/dev/null 2>&1 || { echo "could not build the helper (xcode-select --install)"; exit 1; }
KEY="made_up_$(uuidgen | tr -d -)"
o() { (cd "$T/home/shop" && env -i HOME="$T/home" PATH="$T:/usr/bin:/bin" TERM="${TERM:-}" OCLUSO_NO_SYSLOG=1 OCLUSO_KEYRING=testfile \
  OCLUSO_TEST_KEYRING_DIR="$T/keys" OCLUSO_TEST_IGNORE_PARENTS=1 OCLUSO_TEST_TOUCHID="$H" ${OCLUSO_HOME:+OCLUSO_HOME="$OCLUSO_HOME"} FAKE_TOUCHID_DIR="${FAKE_TOUCHID_DIR:-}" ${AGENT:+CLAUDECODE=1} "$T/ocluso" "$@"); }
bad=0
ok() { if [ "$1" = 0 ]; then echo "   PASS  $2"; else echo "   FAIL  $2"; bad=1; fi; }
step() { printf '\n%s\n' "$1"; [ -n "${TRY_HELPER:-}" ] || { printf '   Press Return when ready. '; read -r _; }; }
match='[ "$PROD_KEY" = "$1" ] && echo same'
printf %s "$KEY" | o add PROD_KEY >/dev/null
if [ -z "${TRY_HELPER:-}" ]; then # no prompt: a key that never asks, and one told to fail instead
  go test -count=1 -tags testkeyring ./internal/touchid -v >"$T/unit" 2>&1; r=$?; grep -q "^--- PASS" "$T/unit" || r=1
  ok $r "the Secure Enclave and ocluso agree"; [ $r = 0 ] || sed "s/^/   /" "$T/unit"
fi

if [ "${1:-}" = timed ]; then # two keys, one prompt, then none until `ocluso lock`
  export OCLUSO_HOME=$(mktemp -d /tmp/octry.XXXXXX) # a socket's path must be short
  trap 'o lock >/dev/null 2>&1; rm -rf "$T" "$OCLUSO_HOME"' EXIT
  printf %s "$KEY" | o add PROD_KEY >/dev/null; printf %s "$KEY" | o add PLAIN_KEY >/dev/null
  asked() { [ "$(grep -c '"event":"unlock"' "$OCLUSO_HOME/audit.log")" = "$1" ]; }
  both='[ "$PROD_KEY" = "$1" ] && [ "$PLAIN_KEY" = "$1" ] && echo same'
  step "1 of 4. Approve the prompt. It turns Touch ID on for a made-up key."
  o edit PROD_KEY --touch-id >/dev/null; ok $? "turned on"
  o lock "$T/home/shop" --every 1h >/dev/null; ok $? "the folder asks"
  step "2 of 4. Approve ONE prompt. It should name ~/shop and say: for 1 hour. If a second one appears, cancel it."
  [ "$(o run -t PROD_KEY -t PLAIN_KEY -- sh -c "$both" x "$KEY")" = same ] && asked 1; ok $? "one approval opened both keys"
  step "3 of 4. No prompt should appear now."
  [ "$(o run -t PROD_KEY -t PLAIN_KEY -- sh -c "$both" x "$KEY")" = same ] && asked 1; ok $? "used again without asking"
  o lock >/dev/null; ok $? "closed"
  step "4 of 4. A prompt should appear again. Approve it."
  [ "$(o run -t PROD_KEY -t PLAIN_KEY -- sh -c "$both" x "$KEY")" = same ] && asked 2; ok $? "asked again after ocluso lock"
  exit $bad
fi

if [ "${1:-}" = cancel ]; then # one prompt, answered with no
  step "One window will appear. Don't touch the fingerprint sensor at all. Click the Cancel button in the window with the mouse."
  [ -z "${TRY_HELPER:-}" ] || echo cancelled >"$FAKE_TOUCHID_DIR/answer"
  o edit PROD_KEY --touch-id; r=$?
  if [ $r = 0 ]; then echo "   The window was approved with a finger or the password, so this tested nothing. Run it again and click Cancel."; exit 1; fi
  grep -q . "$T/keys/ocluso/$(printf PROD_KEY | xxd -p)" 2>/dev/null; ok $? "Cancel was respected, and the key is as it was"
  exit $bad
fi

step "1 of 5. Turn it on. Approve the prompt. It should say: check that you can open PROD_KEY."
o edit PROD_KEY --touch-id; ok $? "turned on"
[ ! -s "$T/keys/ocluso/$(printf PROD_KEY | xxd -p)" ]; ok $? "the copy that didn't ask is gone"

step "2 of 5. Use it. Approve. The prompt should name the key, the command and ~/shop."
[ "$(o run -t PROD_KEY -- sh -c "$match" x "$KEY")" = same ]; ok $? "the command got the right key"

step "3 of 5. An AI agent asks. Approve. The prompt should say: the AI agent claude-code."
[ "$(AGENT=1 o run -t PROD_KEY -- sh -c "$match" x "$KEY")" = same ]; ok $? "it asked again, and worked"

step "4 of 5. An AI agent asks. This time say NO: keep your finger OFF the sensor and click Cancel with the mouse."
[ -z "${TRY_HELPER:-}" ] || echo cancelled >"$FAKE_TOUCHID_DIR/answer"
for again in 1 2 3; do
  AGENT=1 o run -t PROD_KEY -- echo "THIS MUST NOT APPEAR" >"$T/out" 2>&1; r=$?
  [ $r = 0 ] && [ $again != 3 ] && [ -z "${TRY_HELPER:-}" ] || break
  printf '   That prompt was approved, so the command ran. If you touched the sensor, press Return to try again and click Cancel.\n   If you did click Cancel, this is a bug: type bug and press Return. '
  read -r said; [ -z "$said" ] || break
done
sed 's/^/   /' "$T/out"; [ $r != 0 ] && ! grep -q "MUST NOT" "$T/out"; ok $? "refused"
AGENT=1 o run -t PROD_KEY -- true 2>&1 | grep -q "declined a moment ago"; ok $? "a second try by the agent shows no prompt"
[ -z "${TRY_HELPER:-}" ] || echo yes >"$FAKE_TOUCHID_DIR/answer"

step "5 of 5. Turn it off again. Approve."
o edit PROD_KEY --no-touch-id; ok $? "turned off"
[ "$(o run -t PROD_KEY -- sh -c "$match" x "$KEY")" = same ]; ok $? "the key still works, without a prompt"

echo
if [ $bad = 0 ]; then echo "All good. Did every prompt say what it should? That is the one thing only you can see."
else echo "Something failed. Copy everything above into the chat; there is nothing secret in it."; fi
exit $bad
