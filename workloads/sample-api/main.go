// Command sample-api is BlueForge's synthetic financial-service workload.
//
// It implements docs/WORKLOAD_CONTRACT.md: internal port 8080, /healthz and
// /readyz probes, one JSON log object per line on stdout, request ID taken from
// the edge-assigned X-Request-ID header, and no credentials in logs. All data is
// synthetic.
package main

import (
	"context"
	"crypto/sha256"
	"crypto/subtle"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"os"
	"os/signal"
	"regexp"
	"strings"
	"syscall"
	"time"
	"unicode/utf8"

	"github.com/jackc/pgx/v5"
	"github.com/jackc/pgx/v5/pgconn"
	"github.com/jackc/pgx/v5/pgxpool"
)

var version = "dev"

var (
	requestIDPattern = regexp.MustCompile(`^[A-Za-z0-9._-]{8,64}$`)
	idPattern        = regexp.MustCompile(`^acc_[a-z0-9]{2,32}$`)
	idemPattern      = regexp.MustCompile(`^[A-Za-z0-9_-]{16,64}$`)
)

const (
	maxAmountMinor = 50_000_000 // 50,000,000 VND synthetic per-transfer cap
	maxMemoChars   = 140
)

type server struct {
	db     *pgxpool.Pool
	log    *slog.Logger
	tokens map[[32]byte]string // sha256(token) -> actor id
}

type ctxKey int

const keyInfo ctxKey = 0

// reqInfo is shared by all handlers of one request, so the outer access-log
// middleware sees the actor and route that inner handlers resolved.
type reqInfo struct {
	requestID string
	actor     string
	route     string
}

func main() {
	log := slog.New(slog.NewJSONHandler(os.Stdout, &slog.HandlerOptions{
		ReplaceAttr: func(_ []string, a slog.Attr) slog.Attr {
			if a.Key == slog.TimeKey {
				a.Key = "ts"
				a.Value = slog.StringValue(a.Value.Time().UTC().Format(time.RFC3339Nano))
			}
			if a.Key == slog.MessageKey {
				a.Key = "event_type"
			}
			return a
		},
	})).With("service", "sample-api", "version", version)

	if len(os.Args) > 1 && os.Args[1] == "-healthcheck" {
		os.Exit(healthcheck())
	}
	if err := run(log); err != nil {
		log.Error("service.fatal", "reason", err.Error())
		os.Exit(1)
	}
}

func run(log *slog.Logger) error {
	tokens, err := loadTokens(mustEnv("BF_TOKENS_FILE"))
	if err != nil {
		return fmt.Errorf("load tokens: %w", err)
	}
	dsn, err := buildDSN()
	if err != nil {
		return err
	}
	ctx, stop := signal.NotifyContext(context.Background(), syscall.SIGINT, syscall.SIGTERM)
	defer stop()

	cfg, err := pgxpool.ParseConfig(dsn)
	if err != nil {
		return fmt.Errorf("parse database config: %w", err)
	}
	cfg.MaxConns = 8
	pool, err := pgxpool.NewWithConfig(ctx, cfg)
	if err != nil {
		return fmt.Errorf("database pool: %w", err)
	}
	defer pool.Close()

	s := &server{db: pool, log: log, tokens: tokens}
	srv := &http.Server{
		Addr:              ":" + envOr("BF_PORT", "8080"),
		Handler:           s.routes(),
		ReadHeaderTimeout: 5 * time.Second,
		ReadTimeout:       10 * time.Second,
		WriteTimeout:      10 * time.Second,
		IdleTimeout:       60 * time.Second,
		MaxHeaderBytes:    16 << 10,
	}
	errc := make(chan error, 1)
	go func() { errc <- srv.ListenAndServe() }()
	log.Info("service.start", "port", srv.Addr, "actors", len(tokens))

	select {
	case err := <-errc:
		return err
	case <-ctx.Done():
	}
	shutdown, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	log.Info("service.stop")
	return srv.Shutdown(shutdown)
}

// healthcheck lets the container runtime probe a distroless image that has
// no shell or curl.
func healthcheck() int {
	c := http.Client{Timeout: 2 * time.Second}
	resp, err := c.Get("http://127.0.0.1:" + envOr("BF_PORT", "8080") + "/readyz")
	if err != nil {
		return 1
	}
	resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return 1
	}
	return 0
}

func (s *server) routes() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /healthz", func(w http.ResponseWriter, _ *http.Request) {
		writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
	})
	mux.HandleFunc("GET /readyz", s.ready)
	mux.Handle("GET /api/v1/accounts/{id}", s.authn(http.HandlerFunc(s.getAccount)))
	mux.Handle("GET /api/v1/accounts/{id}/transfers", s.authn(http.HandlerFunc(s.listTransfers)))
	mux.Handle("POST /api/v1/transfers", s.authn(http.HandlerFunc(s.createTransfer)))
	return s.requestContext(mux)
}

// requestContext attaches the edge-assigned request ID and writes one access
// event per request. Probe requests are not logged to keep the stream useful.
func (s *server) requestContext(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		start := time.Now()
		rid := r.Header.Get("X-Request-ID")
		if !requestIDPattern.MatchString(rid) {
			rid = "internal-" + randomHex(12)
		}
		w.Header().Set("X-Request-ID", rid)
		w.Header().Set("Cache-Control", "no-store")
		rec := &statusRecorder{ResponseWriter: w, status: http.StatusOK}
		info := &reqInfo{requestID: rid}
		ctx := context.WithValue(r.Context(), keyInfo, info)
		next.ServeHTTP(rec, r.WithContext(ctx))
		if r.URL.Path == "/healthz" || r.URL.Path == "/readyz" {
			return
		}
		s.log.Info("http.access",
			"request_id", rid,
			"actor", info.actor,
			"method", r.Method,
			"route", info.route,
			"status", rec.status,
			"latency_ms", time.Since(start).Milliseconds(),
			"client_ip", r.Header.Get("X-Real-IP"),
		)
	})
}

func (s *server) authn(next http.Handler) http.Handler {
	return http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		auth := r.Header.Get("Authorization")
		token, ok := strings.CutPrefix(auth, "Bearer ")
		actor := ""
		if ok && token != "" {
			actor = s.lookupToken(token)
		}
		if actor == "" {
			s.audit(r.Context(), "authn.failed", "authenticate", "", "deny", "invalid_or_missing_token")
			w.Header().Set("WWW-Authenticate", `Bearer realm="blueforge"`)
			writeError(w, http.StatusUnauthorized, "unauthenticated")
			return
		}
		if info, ok := r.Context().Value(keyInfo).(*reqInfo); ok {
			info.actor = actor
			info.route = r.Pattern
		}
		next.ServeHTTP(w, r)
	})
}

func (s *server) lookupToken(token string) string {
	sum := sha256.Sum256([]byte(token))
	found := ""
	for h, actor := range s.tokens {
		if subtle.ConstantTimeCompare(h[:], sum[:]) == 1 {
			found = actor
		}
	}
	return found
}

func (s *server) ready(w http.ResponseWriter, r *http.Request) {
	ctx, cancel := context.WithTimeout(r.Context(), 2*time.Second)
	defer cancel()
	if err := s.db.Ping(ctx); err != nil {
		writeJSON(w, http.StatusServiceUnavailable, map[string]string{"status": "not_ready"})
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "ready"})
}

type account struct {
	ID           string `json:"id"`
	DisplayName  string `json:"display_name"`
	BalanceMinor int64  `json:"balance_minor"`
	Currency     string `json:"currency"`
}

// ownedAccount loads an account and enforces object-level authorization. It
// returns false after writing the response when access is not allowed. A
// missing account and a foreign account return the same 404 so that account
// IDs cannot be enumerated, while the audit event keeps the real reason.
func (s *server) ownedAccount(w http.ResponseWriter, r *http.Request, id, action string) (account, bool) {
	ctx := r.Context()
	actor := actorFrom(ctx)
	if !idPattern.MatchString(id) {
		s.audit(ctx, "authz.denied", action, id, "deny", "invalid_account_id")
		writeError(w, http.StatusNotFound, "account_not_found")
		return account{}, false
	}
	var a account
	var owner string
	err := s.db.QueryRow(ctx,
		`SELECT id, owner_id, display_name, balance_minor, currency FROM accounts WHERE id = $1`, id,
	).Scan(&a.ID, &owner, &a.DisplayName, &a.BalanceMinor, &a.Currency)
	switch {
	case errors.Is(err, pgx.ErrNoRows):
		s.audit(ctx, "authz.denied", action, id, "deny", "account_not_found")
		writeError(w, http.StatusNotFound, "account_not_found")
		return account{}, false
	case err != nil:
		s.internalError(w, r, "db_query_failed", err)
		return account{}, false
	case owner != actor:
		s.audit(ctx, "authz.denied", action, id, "deny", "not_owner")
		writeError(w, http.StatusNotFound, "account_not_found")
		return account{}, false
	}
	return a, true
}

func (s *server) getAccount(w http.ResponseWriter, r *http.Request) {
	a, ok := s.ownedAccount(w, r, r.PathValue("id"), "account.read")
	if !ok {
		return
	}
	s.audit(r.Context(), "authz.allowed", "account.read", a.ID, "allow", "owner")
	writeJSON(w, http.StatusOK, a)
}

type transfer struct {
	ID          string    `json:"id"`
	FromAccount string    `json:"from_account"`
	ToAccount   string    `json:"to_account"`
	AmountMinor int64     `json:"amount_minor"`
	Memo        string    `json:"memo"`
	CreatedAt   time.Time `json:"created_at"`
}

func (s *server) listTransfers(w http.ResponseWriter, r *http.Request) {
	a, ok := s.ownedAccount(w, r, r.PathValue("id"), "transfer.list")
	if !ok {
		return
	}
	rows, err := s.db.Query(r.Context(),
		`SELECT id, from_account, to_account, amount_minor, memo, created_at
		   FROM transfers WHERE from_account = $1 OR to_account = $1
		  ORDER BY created_at DESC LIMIT 50`, a.ID)
	if err != nil {
		s.internalError(w, r, "db_query_failed", err)
		return
	}
	out, err := pgx.CollectRows(rows, func(row pgx.CollectableRow) (transfer, error) {
		var t transfer
		err := row.Scan(&t.ID, &t.FromAccount, &t.ToAccount, &t.AmountMinor, &t.Memo, &t.CreatedAt)
		return t, err
	})
	if err != nil {
		s.internalError(w, r, "db_scan_failed", err)
		return
	}
	s.audit(r.Context(), "authz.allowed", "transfer.list", a.ID, "allow", "owner")
	writeJSON(w, http.StatusOK, map[string]any{"transfers": out})
}

type transferRequest struct {
	FromAccount string `json:"from_account"`
	ToAccount   string `json:"to_account"`
	AmountMinor int64  `json:"amount_minor"`
	Memo        string `json:"memo"`
}

func (s *server) createTransfer(w http.ResponseWriter, r *http.Request) {
	ctx := r.Context()
	idem := r.Header.Get("Idempotency-Key")
	if !idemPattern.MatchString(idem) {
		writeError(w, http.StatusBadRequest, "idempotency_key_required")
		return
	}
	var req transferRequest
	dec := json.NewDecoder(http.MaxBytesReader(w, r.Body, 4<<10))
	dec.DisallowUnknownFields()
	if err := dec.Decode(&req); err != nil {
		writeError(w, http.StatusBadRequest, "invalid_body")
		return
	}
	if !validTransfer(req) {
		writeError(w, http.StatusUnprocessableEntity, "invalid_transfer")
		return
	}
	if _, ok := s.ownedAccount(w, r, req.FromAccount, "transfer.create"); !ok {
		return
	}
	fingerprint := requestFingerprint(req)

	t, replayed, err := s.executeTransfer(ctx, actorFrom(ctx), idem, fingerprint, req)
	switch {
	case errors.Is(err, errIdempotencyMismatch):
		s.audit(ctx, "transfer.rejected", "transfer.create", req.FromAccount, "deny", "idempotency_key_reused")
		writeError(w, http.StatusConflict, "idempotency_key_reused")
		return
	case errors.Is(err, errInsufficientFunds):
		s.audit(ctx, "transfer.rejected", "transfer.create", req.FromAccount, "deny", "insufficient_funds")
		writeError(w, http.StatusUnprocessableEntity, "insufficient_funds")
		return
	case errors.Is(err, errUnknownDestination):
		s.audit(ctx, "transfer.rejected", "transfer.create", req.FromAccount, "deny", "unknown_destination")
		writeError(w, http.StatusUnprocessableEntity, "invalid_transfer")
		return
	case err != nil:
		s.internalError(w, r, "transfer_failed", err)
		return
	}
	reason := "executed"
	status := http.StatusCreated
	if replayed {
		reason, status = "idempotent_replay", http.StatusOK
	}
	s.audit(ctx, "transfer.completed", "transfer.create", req.FromAccount, "allow", reason)
	writeJSON(w, status, t)
}

// validTransfer checks the request shape before any database access. The memo
// limit counts characters, matching the database CHECK (length(memo) <= 140):
// Vietnamese text with diacritics uses several bytes per character.
func validTransfer(req transferRequest) bool {
	return req.AmountMinor > 0 && req.AmountMinor <= maxAmountMinor &&
		utf8.ValidString(req.Memo) && utf8.RuneCountInString(req.Memo) <= maxMemoChars &&
		idPattern.MatchString(req.ToAccount) && req.FromAccount != req.ToAccount
}

var (
	errIdempotencyMismatch = errors.New("idempotency key reused with different payload")
	errInsufficientFunds   = errors.New("insufficient funds")
	errUnknownDestination  = errors.New("unknown destination")
)

// executeTransfer debits and credits in one transaction. Rows are locked in a
// fixed order to avoid deadlocks, and the (actor, idempotency key) unique
// constraint makes a concurrent duplicate either wait for or replay the first.
func (s *server) executeTransfer(ctx context.Context, actor, idem, fp string, req transferRequest) (transfer, bool, error) {
	tx, err := s.db.BeginTx(ctx, pgx.TxOptions{IsoLevel: pgx.ReadCommitted})
	if err != nil {
		return transfer{}, false, err
	}
	defer tx.Rollback(ctx) //nolint:errcheck // rollback after commit is a no-op

	var t transfer
	var storedFP string
	err = tx.QueryRow(ctx,
		`SELECT t.id, t.from_account, t.to_account, t.amount_minor, t.memo, t.created_at, i.fingerprint
		   FROM idempotency_keys i JOIN transfers t ON t.id = i.transfer_id
		  WHERE i.actor_id = $1 AND i.key = $2`, actor, idem,
	).Scan(&t.ID, &t.FromAccount, &t.ToAccount, &t.AmountMinor, &t.Memo, &t.CreatedAt, &storedFP)
	if err == nil {
		if storedFP != fp {
			return transfer{}, false, errIdempotencyMismatch
		}
		return t, true, nil
	}
	if !errors.Is(err, pgx.ErrNoRows) {
		return transfer{}, false, err
	}

	first, second := req.FromAccount, req.ToAccount
	if second < first {
		first, second = second, first
	}
	rows, err := tx.Query(ctx, `SELECT id, balance_minor FROM accounts WHERE id IN ($1, $2) ORDER BY id FOR UPDATE`, first, second)
	if err != nil {
		return transfer{}, false, err
	}
	balances := map[string]int64{}
	for rows.Next() {
		var id string
		var bal int64
		if err := rows.Scan(&id, &bal); err != nil {
			rows.Close()
			return transfer{}, false, err
		}
		balances[id] = bal
	}
	rows.Close()
	if _, ok := balances[req.ToAccount]; !ok {
		return transfer{}, false, errUnknownDestination
	}
	if balances[req.FromAccount] < req.AmountMinor {
		return transfer{}, false, errInsufficientFunds
	}

	t = transfer{ID: "trf_" + randomHex(10), FromAccount: req.FromAccount, ToAccount: req.ToAccount, AmountMinor: req.AmountMinor, Memo: req.Memo}
	_, err = tx.Exec(ctx, `INSERT INTO idempotency_keys (actor_id, key, fingerprint, transfer_id) VALUES ($1, $2, $3, $4)`, actor, idem, fp, t.ID)
	var pgErr *pgconn.PgError
	if errors.As(err, &pgErr) && pgErr.Code == "23505" {
		// A concurrent request with the same key committed first.
		_ = tx.Rollback(ctx)
		return s.replay(ctx, actor, idem, fp)
	}
	if err != nil {
		return transfer{}, false, err
	}
	if err := tx.QueryRow(ctx,
		`INSERT INTO transfers (id, from_account, to_account, amount_minor, memo) VALUES ($1, $2, $3, $4, $5) RETURNING created_at`,
		t.ID, t.FromAccount, t.ToAccount, t.AmountMinor, t.Memo).Scan(&t.CreatedAt); err != nil {
		return transfer{}, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET balance_minor = balance_minor - $1 WHERE id = $2`, t.AmountMinor, t.FromAccount); err != nil {
		return transfer{}, false, err
	}
	if _, err := tx.Exec(ctx, `UPDATE accounts SET balance_minor = balance_minor + $1 WHERE id = $2`, t.AmountMinor, t.ToAccount); err != nil {
		return transfer{}, false, err
	}
	return t, false, tx.Commit(ctx)
}

func (s *server) replay(ctx context.Context, actor, idem, fp string) (transfer, bool, error) {
	var t transfer
	var storedFP string
	err := s.db.QueryRow(ctx,
		`SELECT t.id, t.from_account, t.to_account, t.amount_minor, t.memo, t.created_at, i.fingerprint
		   FROM idempotency_keys i JOIN transfers t ON t.id = i.transfer_id
		  WHERE i.actor_id = $1 AND i.key = $2`, actor, idem,
	).Scan(&t.ID, &t.FromAccount, &t.ToAccount, &t.AmountMinor, &t.Memo, &t.CreatedAt, &storedFP)
	if err != nil {
		return transfer{}, false, err
	}
	if storedFP != fp {
		return transfer{}, false, errIdempotencyMismatch
	}
	return t, true, nil
}

func requestFingerprint(req transferRequest) string {
	sum := sha256.Sum256(fmt.Appendf(nil, "%s|%s|%d|%s", req.FromAccount, req.ToAccount, req.AmountMinor, req.Memo))
	return hex.EncodeToString(sum[:])
}

// audit writes a security event. The resource is an opaque synthetic account
// ID; tokens, passwords and memo text are never logged.
func (s *server) audit(ctx context.Context, eventType, action, resource, result, reason string) {
	level := slog.LevelInfo
	if result == "deny" {
		level = slog.LevelWarn
	}
	s.log.Log(ctx, level, eventType,
		"request_id", requestIDFrom(ctx),
		"actor", actorFrom(ctx),
		"action", action,
		"resource", resource,
		"result", result,
		"reason", reason,
	)
}

func (s *server) internalError(w http.ResponseWriter, r *http.Request, reason string, err error) {
	s.log.Error("service.error", "request_id", requestIDFrom(r.Context()), "reason", reason, "detail", truncate(err.Error(), 200))
	writeError(w, http.StatusInternalServerError, "internal_error")
}

func loadTokens(path string) (map[[32]byte]string, error) {
	raw, err := os.ReadFile(path)
	if err != nil {
		return nil, err
	}
	out := map[[32]byte]string{}
	for n, line := range strings.Split(string(raw), "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		actor, digest, ok := strings.Cut(line, ":")
		b, err := hex.DecodeString(digest)
		if !ok || err != nil || len(b) != 32 || !strings.HasPrefix(actor, "usr_") {
			return nil, fmt.Errorf("line %d: expected usr_<name>:<sha256 hex>", n+1)
		}
		out[[32]byte(b)] = actor
	}
	if len(out) == 0 {
		return nil, errors.New("no tokens configured")
	}
	return out, nil
}

func buildDSN() (string, error) {
	pw, err := os.ReadFile(mustEnv("BF_DB_PASSWORD_FILE"))
	if err != nil {
		return "", fmt.Errorf("read database password: %w", err)
	}
	return fmt.Sprintf("host=%s port=5432 dbname=%s user=%s password=%s sslmode=disable connect_timeout=5",
		envOr("BF_DB_HOST", "db"), envOr("BF_DB_NAME", "blueforge"), envOr("BF_DB_USER", "bf_app"),
		strings.TrimSpace(string(pw))), nil
}
