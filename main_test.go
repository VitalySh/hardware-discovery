package main

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"sync/atomic"
	"testing"
)

func TestLoadConfigNormalizationAndPrecedence(t *testing.T) {
	cmdlineFile := filepath.Join(t.TempDir(), "cmdline")
	if err := os.WriteFile(cmdlineFile, []byte(`quiet discovery.mode=DIRECT discovery.url=https://cmd.example/upload discovery.method=post discovery.token=cmdtok`), 0o600); err != nil {
		t.Fatal(err)
	}

	env := map[string]string{
		"DISCOVERY_MODE":   "Local",
		"DISCOVERY_METHOD": "put",
		"DISCOVERY_TOKEN":  "envtok",
	}
	getenv := func(k string) string { return env[k] }

	// Env-only normalization
	cfg, err := loadConfigFrom(getenv, "")
	if err != nil {
		t.Fatalf("loadConfigFrom env: %v", err)
	}
	if cfg.Mode != "local" || cfg.Method != "PUT" {
		t.Fatalf("got mode=%q method=%q, want local/PUT", cfg.Mode, cfg.Method)
	}

	// cmdline overrides env
	cfg2, err := loadConfigFrom(getenv, cmdlineFile)
	if err != nil {
		t.Fatalf("loadConfigFrom cmdline: %v", err)
	}
	if cfg2.Mode != "direct" || cfg2.Method != "POST" || cfg2.Endpoint != "https://cmd.example/upload" || cfg2.Token != "cmdtok" {
		t.Fatalf("unexpected cmdline config: %+v", cfg2)
	}
}

func TestSanitizeHostIDRejectsBogusUUIDs(t *testing.T) {
	bogus := []string{
		"",
		"not settable",
		"Not Present",
		"00000000-0000-0000-0000-000000000000",
		"FFFFFFFF-FFFF-FFFF-FFFF-FFFFFFFFFFFF",
		"To Be Filled By O.E.M.",
		"Default string",
	}
	for _, u := range bogus {
		m := &Manifest{
			Hostname: "srv-01",
			System:   SystemInfo{UUID: u},
			NICs:     []NICInfo{{MAC: "aa:bb:cc:dd:ee:ff"}},
		}
		if got := sanitizeHostID(m); got != "aabbccddeeff" {
			t.Errorf("sanitizeHostID(uuid=%q) = %q, want aabbccddeeff", u, got)
		}
	}

	valid := &Manifest{
		System: SystemInfo{UUID: "550E8400-E29B-41D4-A716-446655440000"},
	}
	if got := sanitizeHostID(valid); got != "550e8400-e29b-41d4-a716-446655440000" {
		t.Errorf("valid uuid got %q", got)
	}
}

func TestSameOrigin(t *testing.T) {
	if !sameOrigin("https://reg.local/api/discover", "https://reg.local/upload/123") {
		t.Error("expected same origin")
	}
	if sameOrigin("https://reg.local/api/discover", "https://s3.amazonaws.com/bucket/key?sig=1") {
		t.Error("expected different origin for S3")
	}
	if sameOrigin("https://reg.local:8443/api", "https://reg.local:9443/upload") {
		t.Error("expected different origin for different ports")
	}
}

func TestServeHandlerAuthAndDone(t *testing.T) {
	tmpBundle := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(tmpBundle, []byte("fakegz"), 0o600); err != nil {
		t.Fatal(err)
	}

	var doneCalled atomic.Bool
	h := newServeHandler("topsecret", "host1", []byte(`{"ok":true}`), tmpBundle, "deadbeef", func() {
		doneCalled.Store(true)
	})

	// Unauthenticated requests must fail with 401
	for _, tc := range []struct{ method, path string }{
		{"GET", "/manifest.json"},
		{"GET", "/bundle.tar.gz"},
		{"GET", "/bundle.tar.gz.sha256"},
		{"POST", "/done"},
	} {
		req := httptest.NewRequest(tc.method, tc.path, nil)
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized {
			t.Fatalf("%s %s without token: got %d, want 401", tc.method, tc.path, rec.Code)
		}
	}

	// Authenticated manifest & done succeed
	req := httptest.NewRequest("GET", "/manifest.json", nil)
	req.Header.Set("Authorization", "Bearer topsecret")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)
	if rec.Code != http.StatusOK {
		t.Fatalf("GET /manifest.json with token: got %d", rec.Code)
	}

	reqDone := httptest.NewRequest("POST", "/done", nil)
	reqDone.Header.Set("Authorization", "Bearer topsecret")
	recDone := httptest.NewRecorder()
	h.ServeHTTP(recDone, reqDone)
	if recDone.Code != http.StatusOK {
		t.Fatalf("POST /done with token: got %d", recDone.Code)
	}
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

func TestRegistryUploadDoesNotLeakTokenToExternalOrigin(t *testing.T) {
	var externalAuthHeader string
	client := &http.Client{
		Transport: roundTripFunc(func(r *http.Request) (*http.Response, error) {
			rec := httptest.NewRecorder()
			switch r.URL.Host {
			case "registry.internal":
				if r.Header.Get("Authorization") != "Bearer reg-secret" {
					http.Error(rec, "unauthorized", http.StatusUnauthorized)
				} else {
					_ = json.NewEncoder(rec).Encode(DiscoverResponse{
						HostID:    "h1",
						UploadURL: "https://s3.external/presigned-key?sig=1",
					})
				}
			case "s3.external":
				externalAuthHeader = r.Header.Get("Authorization")
				rec.WriteHeader(http.StatusOK)
			default:
				http.Error(rec, "unexpected host", http.StatusBadGateway)
			}
			return rec.Result(), nil
		}),
	}

	cfg := Config{
		Mode:       "registry",
		Endpoint:   "https://registry.internal/discover",
		Token:      "reg-secret",
		MaxRetries: 1,
	}
	m := &Manifest{Hostname: "test"}
	resp, err := postManifest(context.Background(), client, cfg, m)
	if err != nil {
		t.Fatalf("postManifest: %v", err)
	}

	tmpBundle := filepath.Join(t.TempDir(), "b.tar.gz")
	if err := os.WriteFile(tmpBundle, []byte("payload"), 0o600); err != nil {
		t.Fatal(err)
	}

	uploadToken := ""
	if sameOrigin(cfg.Endpoint, resp.UploadURL) {
		uploadToken = cfg.Token
	}
	if err := putBundle(context.Background(), client, cfg, http.MethodPut, resp.UploadURL, uploadToken, tmpBundle, "abc", 7, m); err != nil {
		t.Fatalf("putBundle: %v", err)
	}
	if externalAuthHeader != "" {
		t.Fatalf("leaked Authorization header %q to external UploadURL", externalAuthHeader)
	}
}

func TestRedactSecrets(t *testing.T) {
	cmdline := []byte(`BOOT_IMAGE=/boot/vmlinuz console=ttyS0,115200n8 discovery.url=https://reg.local/api discovery.token="super secret 123" BOOTIF=01-aa-bb-cc-dd-ee-ff quiet`)
	got := string(redactSecrets(cmdline))
	want := `BOOT_IMAGE=/boot/vmlinuz console=ttyS0,115200n8 discovery.url=https://reg.local/api discovery.token=REDACTED BOOTIF=01-aa-bb-cc-dd-ee-ff quiet`
	if got != want {
		t.Fatalf("redactSecrets(cmdline) =\n%s\nwant:\n%s", got, want)
	}

	kmsg := []byte("6,0,0,-;Command line: quiet discovery.token=my-bearer-tok password=hunter2\n")
	gotKmsg := string(redactSecrets(kmsg))
	wantKmsg := "6,0,0,-;Command line: quiet discovery.token=REDACTED password=REDACTED\n"
	if gotKmsg != wantKmsg {
		t.Fatalf("redactSecrets(kmsg) =\n%q\nwant:\n%q", gotKmsg, wantKmsg)
	}
}
