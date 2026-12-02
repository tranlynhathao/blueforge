package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"strings"
	"testing"
)

func writeTokens(t *testing.T, body string) string {
	t.Helper()
	p := filepath.Join(t.TempDir(), "tokens")
	if err := os.WriteFile(p, []byte(body), 0o600); err != nil {
		t.Fatal(err)
	}
	return p
}

func digest(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}

func TestLoadTokensRejectsMalformedLines(t *testing.T) {
	for name, body := range map[string]string{
		"no separator":   "usr_alice" + digest("x"),
		"short digest":   "usr_alice:abcd",
		"wrong prefix":   "admin:" + digest("x"),
		"empty file":     "\n# comment only\n",
		"non-hex digest": "usr_alice:" + strings.Repeat("z", 64),
	} {
		if _, err := loadTokens(writeTokens(t, body)); err == nil {
			t.Errorf("%s: expected error", name)
		}
	}
}

func TestLookupTokenMatchesOnlyKnownToken(t *testing.T) {
	tokens, err := loadTokens(writeTokens(t, "usr_alice:"+digest("alice-secret")+"\nusr_bob:"+digest("bob-secret")+"\n"))
	if err != nil {
		t.Fatal(err)
	}
	s := &server{tokens: tokens}
	if got := s.lookupToken("alice-secret"); got != "usr_alice" {
		t.Fatalf("alice token resolved to %q", got)
	}
	if got := s.lookupToken("alice-secret "); got != "" {
		t.Fatalf("near-miss token resolved to %q", got)
	}
}

func TestFingerprintBindsEveryTransferField(t *testing.T) {
	base := transferRequest{FromAccount: "acc_a1", ToAccount: "acc_b1", AmountMinor: 200000, Memo: "rent"}
	variants := []transferRequest{
		{FromAccount: "acc_a2", ToAccount: "acc_b1", AmountMinor: 200000, Memo: "rent"},
		{FromAccount: "acc_a1", ToAccount: "acc_b2", AmountMinor: 200000, Memo: "rent"},
		{FromAccount: "acc_a1", ToAccount: "acc_b1", AmountMinor: 200001, Memo: "rent"},
		{FromAccount: "acc_a1", ToAccount: "acc_b1", AmountMinor: 200000, Memo: "rent2"},
	}
	for i, v := range variants {
		if requestFingerprint(v) == requestFingerprint(base) {
			t.Errorf("variant %d has the same fingerprint as the base request", i)
		}
	}
}

func TestRequestContextReplacesInvalidRequestID(t *testing.T) {
	var logs bytes.Buffer
	s := &server{log: slog.New(slog.NewJSONHandler(&logs, nil))}
	h := s.requestContext(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		w.WriteHeader(http.StatusTeapot)
	}))
	req := httptest.NewRequest(http.MethodGet, "/api/v1/x", nil)
	req.Header.Set("X-Request-ID", "bad id\nforged-log-line")
	rec := httptest.NewRecorder()
	h.ServeHTTP(rec, req)

	rid := rec.Header().Get("X-Request-ID")
	if !strings.HasPrefix(rid, "internal-") {
		t.Fatalf("invalid request ID was accepted: %q", rid)
	}
	var event map[string]any
	if err := json.Unmarshal(logs.Bytes(), &event); err != nil {
		t.Fatalf("access log is not one JSON object: %v", err)
	}
	if event["request_id"] != rid || event["status"] != float64(http.StatusTeapot) {
		t.Fatalf("unexpected access event: %v", event)
	}
}

func TestAuthnRejectsMissingAndUnknownTokens(t *testing.T) {
	tokens, _ := loadTokens(writeTokens(t, "usr_alice:"+digest("alice-secret")))
	var logs bytes.Buffer
	s := &server{tokens: tokens, log: slog.New(slog.NewJSONHandler(&logs, nil))}
	reached := false
	h := s.requestContext(s.authn(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) { reached = true })))
	for _, auth := range []string{"", "Bearer ", "Bearer wrong", "Basic alice-secret", "alice-secret"} {
		req := httptest.NewRequest(http.MethodGet, "/api/v1/accounts/acc_alice01", nil)
		if auth != "" {
			req.Header.Set("Authorization", auth)
		}
		rec := httptest.NewRecorder()
		h.ServeHTTP(rec, req)
		if rec.Code != http.StatusUnauthorized || reached {
			t.Fatalf("auth %q: status %d reached=%v", auth, rec.Code, reached)
		}
	}
	if strings.Contains(logs.String(), "alice-secret") || strings.Contains(logs.String(), "wrong") {
		t.Fatal("credential material written to logs")
	}
}

func TestValidTransferCountsMemoCharactersNotBytes(t *testing.T) {
	base := transferRequest{FromAccount: "acc_alice01", ToAccount: "acc_bob01", AmountMinor: 1000}
	vietnamese := strings.Repeat("ệ", 140) // 140 characters, 420 bytes in UTF-8
	cases := []struct {
		name string
		mod  func(r *transferRequest)
		ok   bool
	}{
		{"140 multi-byte characters accepted", func(r *transferRequest) { r.Memo = vietnamese }, true},
		{"141 characters rejected", func(r *transferRequest) { r.Memo = vietnamese + "a" }, false},
		{"invalid UTF-8 rejected", func(r *transferRequest) { r.Memo = "\xff\xfe" }, false},
		{"zero amount", func(r *transferRequest) { r.AmountMinor = 0 }, false},
		{"over cap", func(r *transferRequest) { r.AmountMinor = maxAmountMinor + 1 }, false},
		{"self transfer", func(r *transferRequest) { r.ToAccount = r.FromAccount }, false},
		{"bad destination id", func(r *transferRequest) { r.ToAccount = "acc_BOB" }, false},
	}
	for _, c := range cases {
		r := base
		c.mod(&r)
		if got := validTransfer(r); got != c.ok {
			t.Errorf("%s: validTransfer = %v, want %v", c.name, got, c.ok)
		}
	}
}
