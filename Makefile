.PHONY: build touchid test test-keychain detector-compare detector-baseline logtools-test logtools-down app app-signed app-release app-publish install clean
build:
	go build -o build/ocluso ./cmd/ocluso
# The helper for --touch-id keys; macOS only. It must sit next to the CLI.
touchid:
	touchid/build.sh build/ocluso-touch-id
test:
	go test ./...
# Round-trips a throwaway item through the REAL macOS keychain / Secret Service.
test-keychain:
	OCLUSO_KEYCHAIN_IT=1 go test ./internal/keyring/ -run RealKeychain -v
# ocluso's detector over made-up files (internal/detectcompare), and Gitleaks
# too if GITLEAKS names its binary: make detector-compare GITLEAKS=/path/to/gitleaks
# The table goes to build/detector-compare.md. See docs/DETECTOR-COMPARE.md.
detector-compare:
	mkdir -p build
	GITLEAKS=$(if $(findstring /,$(GITLEAKS)),$(abspath $(GITLEAKS)),$(GITLEAKS)) DETECTOR_REPORT=$(CURDIR)/build/detector-compare.md go test ./internal/cli -run '^TestDetectorCompare$$' -count=1 -v
# Writes internal/detectcompare/baseline.txt again, with the keys ocluso finds now.
detector-baseline:
	go test ./internal/cli -run '^TestDetectorCompare$$' -count=1 -update
# Sends to real Loki, Elasticsearch, OpenTelemetry Collector and Splunk in
# Docker, and reads the lines back. Splunk is slow to start. Stop them: make logtools-down
LOGTOOLS = docker compose -f internal/shiplog/testdata/logtools/compose.yaml
logtools-test:
	$(LOGTOOLS) up -d --wait --wait-timeout 900
	go test -tags logtools -run Logtools -count=1 -v ./internal/shiplog/
logtools-down:
	$(LOGTOOLS) down -v
app: build
	gui/build-app.sh build/ocluso
# The app for other people's Macs. A release makes it by itself: pushing a v* tag
# builds, signs, notarizes and publishes it (.github/workflows/release.yml, job "app"),
# and the Homebrew tap then reads the release. These three do the same by hand, on a
# checkout of the tag, for when that workflow can't.
# In two steps: the second sends it to Apple and needs the notary key, which AI agents
# can't use.
app-signed:
	gui/release-app.sh build
app-release: app-signed
	gui/release-app.sh notarize
# Then: the zip on the GitHub release and the cask in the tap.
app-publish:
	ocluso run -t GITHUB_TOKEN -- gui/publish-app.sh
install:
	./install.sh
clean:
	rm -rf build bin
