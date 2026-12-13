.PHONY: build touchid test test-keychain logtools-test logtools-down app app-signed app-release app-publish install clean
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
# The app for other people's Macs, in two steps. The second sends it to Apple
# and needs the notary key, which AI agents can't use.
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
