package main

import (
	"archive/tar"
	"bytes"
	"compress/gzip"
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"crypto/tls"
	"crypto/x509"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math/rand/v2"
	"net"
	"net/http"
	"net/url"
	"os"
	"os/signal"
	"path/filepath"
	"regexp"
	"runtime"
	"strings"
	"syscall"
	"time"
)

func main() {
	logger := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{Level: slog.LevelInfo}))
	slog.SetDefault(logger)

	cfg, err := loadConfig()
	if err != nil {
		slog.Error("configuration error", "err", err)
		os.Exit(1)
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	manifest, artifacts := collectManifestWithArtifacts()

	bundlePath, bundleSHA256, bundleSize, err := buildBundle(&manifest, artifacts)
	if err != nil {
		slog.Error("failed to build hardware bundle", "err", err)
		os.Exit(1)
	}
	defer os.Remove(bundlePath)

	hostKey := sanitizeHostID(&manifest)
	slog.Info("hardware bundle built",
		"host_key", hostKey,
		"os", manifest.OS,
		"arch", manifest.Arch,
		"size_bytes", bundleSize,
		"sha256", bundleSHA256,
		"mode", cfg.Mode,
	)

	if cfg.OutputDir != "" {
		if err := writeLocalOutput(cfg.OutputDir, hostKey, &manifest, bundlePath, bundleSHA256); err != nil {
			slog.Error("failed to write local output", "dir", cfg.OutputDir, "err", err)
			os.Exit(1)
		}
	}

	if cfg.Endpoint != "" {
		client, err := newHTTPClient(cfg.Insecure, cfg.CACert)
		if err != nil {
			slog.Error("failed to configure HTTP client", "err", err)
			os.Exit(1)
		}
		switch cfg.Mode {
		case "direct":
			targetURL := resolveDirectURL(cfg.Endpoint, hostKey)
			if err := putBundle(ctx, client, cfg, cfg.Method, targetURL, cfg.Token, bundlePath, bundleSHA256, bundleSize, &manifest); err != nil {
				slog.Error("direct upload failed", "url", targetURL, "err", err)
				os.Exit(1)
			}
			slog.Info("direct upload complete", "url", targetURL)

		case "registry":
			resp, err := postManifest(ctx, client, cfg, &manifest)
			if err != nil {
				slog.Error("failed to upload manifest", "err", err)
				os.Exit(1)
			}
			uploadURL := resp.UploadURL
			if uploadURL == "" {
				uploadURL = strings.TrimRight(cfg.Endpoint, "/") + "/" + resp.HostID + "/bundle"
			}
			uploadToken := ""
			if sameOrigin(cfg.Endpoint, uploadURL) {
				uploadToken = cfg.Token
			}
			if err := putBundle(ctx, client, cfg, http.MethodPut, uploadURL, uploadToken, bundlePath, bundleSHA256, bundleSize, &manifest); err != nil {
				slog.Error("failed to upload hardware bundle", "err", err)
				os.Exit(1)
			}
			slog.Info("registry upload complete", "host_id", resp.HostID)
		}
	}

	if cfg.ListenAddr != "" {
		if err := serveBundle(ctx, cfg.ListenAddr, cfg.Token, hostKey, &manifest, bundlePath, bundleSHA256); err != nil {
			slog.Error("pull server error", "err", err)
			os.Exit(1)
		}
	}
}

func collectManifest() Manifest {
	m, _ := collectManifestWithArtifacts()
	return m
}

func collectManifestWithArtifacts() (Manifest, *platformArtifacts) {
	host, _ := os.Hostname()
	m := Manifest{
		SchemaVersion: "3.0",
		CollectedAt:   time.Now().UTC(),
		OS:            runtime.GOOS,
		Arch:          runtime.GOARCH,
		Hostname:      host,
	}
	artifacts := populatePlatformManifest(&m)
	normalizeManifest(&m)
	enrichAndPlan(&m)
	return m, artifacts
}

func loadConfig() (Config, error) {
	return loadConfigFrom(os.Getenv, "/proc/cmdline")
}

func loadConfigFrom(getenv func(string) string, cmdlinePath string) (Config, error) {
	envOr := func(key, def string) string {
		if v := getenv(key); v != "" {
			return v
		}
		return def
	}

	cfg := Config{
		Mode:       strings.ToLower(strings.TrimSpace(envOr("DISCOVERY_MODE", "auto"))),
		Endpoint:   strings.TrimSpace(getenv("DISCOVERY_URL")),
		Method:     strings.ToUpper(strings.TrimSpace(envOr("DISCOVERY_METHOD", http.MethodPut))),
		Token:      getenv("DISCOVERY_TOKEN"),
		CACert:     strings.TrimSpace(getenv("DISCOVERY_CA_CERT")),
		OutputDir:  strings.TrimSpace(getenv("DISCOVERY_OUTPUT")),
		ListenAddr: strings.TrimSpace(getenv("DISCOVERY_LISTEN")),
		MaxRetries: 6,
	}

	if v := getenv("DISCOVERY_INSECURE"); v == "1" || strings.EqualFold(v, "true") {
		cfg.Insecure = true
	}

	if cmdlinePath != "" {
		if data, err := os.ReadFile(cmdlinePath); err == nil {
			for _, field := range strings.Fields(string(data)) {
				k, v, ok := strings.Cut(field, "=")
				if !ok {
					continue
				}
				v = strings.Trim(v, `"'`)
				switch k {
				case "discovery.mode":
					cfg.Mode = strings.ToLower(v)
				case "discovery.url":
					cfg.Endpoint = v
				case "discovery.method":
					cfg.Method = strings.ToUpper(v)
				case "discovery.token":
					cfg.Token = v
				case "discovery.ca_cert":
					cfg.CACert = v
				case "discovery.output":
					cfg.OutputDir = v
				case "discovery.listen":
					cfg.ListenAddr = v
				case "discovery.insecure":
					cfg.Insecure = (v == "1" || strings.EqualFold(v, "true"))
				}
			}
		}
	}

	if cfg.Mode == "auto" {
		switch {
		case cfg.Endpoint != "":
			cfg.Mode = "registry"
		case cfg.ListenAddr != "":
			cfg.Mode = "serve"
		default:
			cfg.Mode = "local"
			if cfg.OutputDir == "" {
				cfg.OutputDir = filepath.Join(os.TempDir(), "hw-discovery")
			}
		}
	}

	switch cfg.Mode {
	case "registry", "direct":
		if cfg.Endpoint == "" {
			return cfg, fmt.Errorf("mode %q requires discovery.url or DISCOVERY_URL", cfg.Mode)
		}
	case "local":
		if cfg.OutputDir == "" {
			cfg.OutputDir = filepath.Join(os.TempDir(), "hw-discovery")
		}
	case "serve":
		if cfg.ListenAddr == "" {
			cfg.ListenAddr = ":8080"
		}
	default:
		return cfg, fmt.Errorf("unsupported discovery.mode %q (use registry, direct, local, or serve)", cfg.Mode)
	}

	return cfg, nil
}

func buildBundle(manifest *Manifest, artifacts *platformArtifacts) (string, string, int64, error) {
	tmpFile, err := os.CreateTemp("", "discovery-*.tar.gz")
	if err != nil {
		return "", "", 0, err
	}
	tmpPath := tmpFile.Name()

	cleanup := func(retErr error) (string, string, int64, error) {
		tmpFile.Close()
		os.Remove(tmpPath)
		return "", "", 0, retErr
	}

	hasher := sha256.New()
	gz, err := gzip.NewWriterLevel(io.MultiWriter(tmpFile, hasher), gzip.BestCompression)
	if err != nil {
		return cleanup(err)
	}
	tw := tar.NewWriter(gz)

	addBytes := func(name string, data []byte) error {
		if len(data) == 0 {
			return nil
		}
		if err := tw.WriteHeader(&tar.Header{
			Name:    name,
			Mode:    0o644,
			Size:    int64(len(data)),
			ModTime: time.Now().UTC(),
		}); err != nil {
			return err
		}
		_, err := tw.Write(data)
		return err
	}

	archivePlatformBundle(tw, addBytes, manifest, artifacts)

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return cleanup(err)
	}
	if err := addBytes("manifest.json", manifestBytes); err != nil {
		return cleanup(err)
	}

	if err := tw.Close(); err != nil {
		return cleanup(err)
	}
	if err := gz.Close(); err != nil {
		return cleanup(err)
	}
	stat, err := tmpFile.Stat()
	if err != nil {
		return cleanup(err)
	}
	if err := tmpFile.Close(); err != nil {
		os.Remove(tmpPath)
		return "", "", 0, err
	}

	return tmpPath, hex.EncodeToString(hasher.Sum(nil)), stat.Size(), nil
}

func writeLocalOutput(dir, hostKey string, manifest *Manifest, bundlePath, shaHex string) error {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}

	manifestPath := filepath.Join(dir, hostKey+"-manifest.json")
	bundleDst := filepath.Join(dir, hostKey+"-bundle.tar.gz")
	shaPath := filepath.Join(dir, hostKey+"-bundle.tar.gz.sha256")

	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}
	if err := writeFileSync(manifestPath, manifestBytes); err != nil {
		return err
	}
	if err := copyFileSync(bundlePath, bundleDst); err != nil {
		return err
	}
	shaLine := fmt.Sprintf("%s  %s\n", shaHex, filepath.Base(bundleDst))
	if err := writeFileSync(shaPath, []byte(shaLine)); err != nil {
		return err
	}

	slog.Info("local discovery artifacts written",
		"manifest", manifestPath,
		"bundle", bundleDst,
		"sha256_file", shaPath,
	)
	return nil
}

func writeFileSync(path string, data []byte) error {
	f, err := os.OpenFile(path, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		f.Close()
		return err
	}
	if err := f.Sync(); err != nil {
		f.Close()
		return err
	}
	return f.Close()
}

func copyFileSync(src, dst string) error {
	in, err := os.Open(src)
	if err != nil {
		return err
	}
	defer in.Close()

	out, err := os.OpenFile(dst, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	if err != nil {
		return err
	}
	if _, err := io.Copy(out, in); err != nil {
		out.Close()
		return err
	}
	if err := out.Sync(); err != nil {
		out.Close()
		return err
	}
	return out.Close()
}

func newHTTPClient(insecure bool, caCertPath string) (*http.Client, error) {
	tlsCfg := &tls.Config{InsecureSkipVerify: insecure}
	if caCertPath != "" {
		pemData, err := os.ReadFile(caCertPath)
		if err != nil {
			return nil, fmt.Errorf("read CA cert %q: %w", caCertPath, err)
		}
		pool, err := x509.SystemCertPool()
		if err != nil || pool == nil {
			pool = x509.NewCertPool()
		}
		if !pool.AppendCertsFromPEM(pemData) {
			return nil, fmt.Errorf("no valid PEM certificates found in %q", caCertPath)
		}
		tlsCfg.RootCAs = pool
	}
	return &http.Client{
		Timeout: 60 * time.Second,
		Transport: &http.Transport{
			TLSClientConfig: tlsCfg,
		},
	}, nil
}

func sameOrigin(a, b string) bool {
	ua, errA := url.Parse(a)
	ub, errB := url.Parse(b)
	if errA != nil || errB != nil || ua.Host == "" || ub.Host == "" {
		return false
	}
	return strings.EqualFold(ua.Scheme, ub.Scheme) && strings.EqualFold(ua.Host, ub.Host)
}

func postManifest(ctx context.Context, client *http.Client, cfg Config, m *Manifest) (*DiscoverResponse, error) {
	payload, err := json.Marshal(m)
	if err != nil {
		return nil, err
	}

	var result DiscoverResponse
	err = withRetry(ctx, cfg.MaxRetries, func() error {
		req, err := http.NewRequestWithContext(ctx, http.MethodPost, cfg.Endpoint, bytes.NewReader(payload))
		if err != nil {
			return permanentError{err}
		}
		req.Header.Set("Content-Type", "application/json")
		if cfg.Token != "" {
			req.Header.Set("Authorization", "Bearer "+cfg.Token)
		}

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return fmt.Errorf("retryable HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return permanentError{fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))}
		}
		return json.NewDecoder(resp.Body).Decode(&result)
	})
	return &result, err
}

func resolveDirectURL(baseURL, hostKey string) string {
	if strings.HasSuffix(baseURL, "/") && !strings.Contains(baseURL, "?") {
		return baseURL + hostKey + ".tar.gz"
	}
	return baseURL
}

func putBundle(ctx context.Context, client *http.Client, cfg Config, method, targetURL, token, filePath, shaHex string, size int64, m *Manifest) error {
	f, err := os.Open(filePath)
	if err != nil {
		return err
	}
	defer f.Close()

	return withRetry(ctx, cfg.MaxRetries, func() error {
		if _, err := f.Seek(0, io.SeekStart); err != nil {
			return permanentError{err}
		}
		req, err := http.NewRequestWithContext(ctx, method, targetURL, f)
		if err != nil {
			return permanentError{err}
		}
		req.ContentLength = size
		req.Header.Set("Content-Type", "application/gzip")
		req.Header.Set("X-Checksum-SHA256", shaHex)
		if m.System.UUID != "" {
			req.Header.Set("X-Host-UUID", m.System.UUID)
		}
		if m.System.Serial != "" {
			req.Header.Set("X-Host-Serial", m.System.Serial)
		}
		if token != "" {
			req.Header.Set("Authorization", "Bearer "+token)
		}

		resp, err := client.Do(req)
		if err != nil {
			return err
		}
		defer resp.Body.Close()

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			return fmt.Errorf("retryable HTTP %d", resp.StatusCode)
		}
		if resp.StatusCode < 200 || resp.StatusCode >= 300 {
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
			return permanentError{fmt.Errorf("HTTP %d: %s", resp.StatusCode, strings.TrimSpace(string(body)))}
		}
		return nil
	})
}

func newServeHandler(token, hostKey string, manifestBytes []byte, bundlePath, shaHex string, onDone func()) http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /manifest.json", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/json")
		_, _ = w.Write(manifestBytes)
	})
	mux.HandleFunc("GET /bundle.tar.gz", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "application/gzip")
		w.Header().Set("Content-Disposition", fmt.Sprintf(`attachment; filename="%s-bundle.tar.gz"`, hostKey))
		w.Header().Set("X-Checksum-SHA256", shaHex)
		http.ServeFile(w, r, bundlePath)
	})
	mux.HandleFunc("GET /bundle.tar.gz.sha256", func(w http.ResponseWriter, r *http.Request) {
		w.Header().Set("Content-Type", "text/plain; charset=utf-8")
		fmt.Fprintf(w, "%s  %s-bundle.tar.gz\n", shaHex, hostKey)
	})
	mux.HandleFunc("POST /done", func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusOK)
		_, _ = w.Write([]byte("ok\n"))
		if onDone != nil {
			go onDone()
		}
	})

	if token == "" {
		return mux
	}
	expected := "Bearer " + token
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		got := r.Header.Get("Authorization")
		if len(got) != len(expected) || subtle.ConstantTimeCompare([]byte(got), []byte(expected)) != 1 {
			w.Header().Set("WWW-Authenticate", `Bearer realm="hardware-discovery"`)
			http.Error(w, "unauthorized", http.StatusUnauthorized)
			return
		}
		mux.ServeHTTP(w, r)
	})
}

func serveBundle(ctx context.Context, addr, token, hostKey string, manifest *Manifest, bundlePath, shaHex string) error {
	manifestBytes, err := json.MarshalIndent(manifest, "", "  ")
	if err != nil {
		return err
	}

	srvCtx, cancel := context.WithCancel(ctx)
	defer cancel()

	srv := &http.Server{
		Addr:              addr,
		Handler:           newServeHandler(token, hostKey, manifestBytes, bundlePath, shaHex, cancel),
		ReadHeaderTimeout: 10 * time.Second,
	}

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return err
	}
	slog.Info("serving hardware discovery bundle", "listen", ln.Addr().String(), "endpoints", []string{
		"/manifest.json", "/bundle.tar.gz", "/bundle.tar.gz.sha256", "POST /done",
	})

	go func() {
		<-srvCtx.Done()
		shutCtx, shutCancel := context.WithTimeout(context.Background(), 5*time.Second)
		defer shutCancel()
		_ = srv.Shutdown(shutCtx)
	}()

	if err := srv.Serve(ln); err != nil && !errors.Is(err, http.ErrServerClosed) {
		return err
	}
	return nil
}

type permanentError struct{ err error }

func (p permanentError) Error() string { return p.err.Error() }
func (p permanentError) Unwrap() error { return p.err }

func withRetry(ctx context.Context, maxAttempts int, fn func() error) error {
	base := 2 * time.Second
	var lastErr error
	for attempt := 1; attempt <= maxAttempts; attempt++ {
		lastErr = fn()
		if lastErr == nil {
			return nil
		}
		var perm permanentError
		if errors.As(lastErr, &perm) {
			return perm.err
		}
		if attempt == maxAttempts {
			break
		}
		backoff := min(time.Duration(base<<(attempt-1)), 30*time.Second)
		jitter := time.Duration(rand.Int64N(int64(backoff / 2)))
		wait := backoff + jitter
		slog.Warn("request failed, retrying", "attempt", attempt, "wait", wait.String(), "err", lastErr)
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(wait):
		}
	}
	return lastErr
}

func isBogusUUID(s string) bool {
	low := strings.ToLower(strings.TrimSpace(s))
	switch low {
	case "", "not settable", "not present", "not specified", "none", "invalid",
		"default string", "system uuid", "to be filled by o.e.m.",
		"00000000-0000-0000-0000-000000000000",
		"ffffffff-ffff-ffff-ffff-ffffffffffff",
		"03000200-0400-0500-0006-000700080009":
		return true
	}
	return false
}

func sanitizeHostID(m *Manifest) string {
	raw := strings.TrimSpace(m.System.UUID)
	if isBogusUUID(raw) {
		raw = ""
		for _, n := range m.NICs {
			if n.MAC != "" {
				raw = strings.ReplaceAll(n.MAC, ":", "")
				break
			}
		}
	}
	if raw == "" {
		raw = m.Hostname
	}
	if raw == "" {
		raw = "unknown-host"
	}
	var b strings.Builder
	for _, r := range raw {
		if (r >= 'a' && r <= 'z') || (r >= 'A' && r <= 'Z') || (r >= '0' && r <= '9') || r == '-' || r == '_' {
			b.WriteRune(r)
		}
	}
	if b.Len() == 0 {
		return "unknown-host"
	}
	return strings.ToLower(b.String())
}

var secretParamRe = regexp.MustCompile(`(?i)\b(discovery\.token|token|password|secret|apikey)=("[^"]*"|'[^']*'|[^\s,]+)`)

// redactSecrets replaces values of sensitive key=value parameters (e.g. discovery.token=...)
// with REDACTED before archiving /proc/cmdline or /dev/kmsg into a hardware bundle.
func redactSecrets(raw []byte) []byte {
	if len(raw) == 0 {
		return raw
	}
	return secretParamRe.ReplaceAll(raw, []byte("$1=REDACTED"))
}

func envOrDefault(key, def string) string {
	if v := os.Getenv(key); v != "" {
		return v
	}
	return def
}
