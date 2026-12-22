handwritten.jsonl is HAND-WRITTEN, not captured from a real eslogger run.

No eslogger could be run while the watch was written: it needs root and Full
Disk Access. The lines follow Apple's documented es_message_t (the
EndpointSecurity headers in the macOS SDK) and the jq example in eslogger(1).
handwritten.py writes them; change that and run it again:

    python3 -I handwritten.py > handwritten.jsonl

Before relying on the watch, capture a few real lines on a Mac where it is
allowed (sudo eslogger exec fork exit, with Full Disk Access for the terminal),
check that the fields in esMessage (watch.go) are where it expects them, and
add a captured line here, with nothing secret in it.

What is in it, in order: python -c running security find-generic-password -w;
security dump-keychain -d; op read; secret-tool lookup; a find-generic-password
without -w (shows no value); ocluso reading its own key, signed and as an
unsigned build at a trusted path (both left out); ocluso run asked to run
security (the person's command: found); a program that calls itself
dev.ocluso.cli without ocluso's team; the real ocluso reading another app's
item; Claude Code reading its own login twice (quiet, the second left out); gh
through go-keyring (-wa); security -i; op item get with and without --reveal;
a gap in global_seq_num (3 dropped); an open event; a security exec without its
arguments; an exec without an audit token; two lines with schema_version 2; and
two lines that are not JSON.
