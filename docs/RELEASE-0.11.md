# Ocluso 0.11.0

- **The Mac app is a download now**, signed and notarized by Apple: `brew install --cask ocluso/tap/ocluso-app`, or
  [Ocluso.zip](https://github.com/ocluso/ocluso/releases/latest/download/Ocluso.zip). No more building it yourself.
- **Logs you can trace.** The new level `trace` also sends who used a key, on which computer, in which AI session, where the key
  went, and a fingerprint of long random keys. So a leaked key can be matched with the log, and with GitHub's own audit log. It is off
  until you or your company switch it on: `ocluso log --to ADDRESS --level trace`. The levels `names` and `full` send what
  they did before. No level sends a key or a command's arguments.
- **More places for the log:** Splunk, Datadog, Grafana Loki, Elasticsearch and anything that takes OpenTelemetry. See
  [docs/LOGS.md](https://github.com/ocluso/ocluso/blob/main/docs/LOGS.md). Tested with stand-ins made from their documentation,
  not yet with the real products.
- **Find out what happened:** `ocluso log --leaked` takes a key you found somewhere and shows where it was used. `--session`
  shows one AI session, `--id` one use from start to end.
- The log on your computer keeps five times as much. The fingerprints are in it too, also if you send nothing.
- The check of commits and requests knows the new tokens of GitHub Apps.
- The app's Agents page shows the marks of Zed, Junie, Cline and opencode, and lists agents in alphabetical order.
