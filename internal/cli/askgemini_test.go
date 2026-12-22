package cli

import (
	"context"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

// Where an administrator has Gemini policies, Gemini drops ocluso's, so it
// isn't asked at all.
func TestAskGeminiAdminPolicies(t *testing.T) {
	dir := t.TempDir()
	ran := filepath.Join(dir, "ran")
	gemini := filepath.Join(dir, "gemini")
	if err := os.WriteFile(gemini, []byte("#!/bin/sh\ntouch '"+ran+"'\nprintf '{\"response\":\"Looks expected.\"}'\n"), 0o755); err != nil {
		t.Fatal(err)
	}
	was := geminiSystemPolicies
	defer func() { geminiSystemPolicies = was }()
	geminiSystemPolicies = filepath.Join(dir, "policies")

	if answer, err := askGemini(context.Background(), gemini, "system", "{}", 100); err != nil || answer != "Looks expected." {
		t.Fatalf("no system folder: %q %v", answer, err)
	}
	os.Mkdir(geminiSystemPolicies, 0o755)
	os.WriteFile(filepath.Join(geminiSystemPolicies, "README"), nil, 0o644)
	if _, err := askGemini(context.Background(), gemini, "system", "{}", 100); err != nil {
		t.Fatalf("no policy in it: %v", err)
	}
	os.Remove(ran)
	os.WriteFile(filepath.Join(geminiSystemPolicies, "company.toml"), nil, 0o644)
	_, err := askGemini(context.Background(), gemini, "system", "{}", 100)
	if err == nil || !strings.Contains(err.Error(), "can't be kept to a web search here") {
		t.Fatalf("admin policies: %v", err)
	}
	if _, e := os.Stat(ran); e == nil {
		t.Fatal("Gemini was started")
	}
}
