// Package fx wires the Swarf service application.
package fx

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"strings"
	"sync"
	"time"

	jsg "github.com/alanshaw/dag-json-gen"
	ucancmd "github.com/fil-forge/libforge/commands/ucan"
	"github.com/fil-forge/libforge/diddoc"
	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/swarf/pkg/api"
	"github.com/fil-forge/swarf/pkg/build"
	"github.com/fil-forge/swarf/pkg/config"
	"github.com/fil-forge/swarf/pkg/store"
	memstore "github.com/fil-forge/swarf/pkg/store/memory"
	pgstore "github.com/fil-forge/swarf/pkg/store/postgres"
	"github.com/fil-forge/swarf/pkg/store/postgres/migrations"
	"github.com/fil-forge/ucantone/binding"
	"github.com/fil-forge/ucantone/did"
	"github.com/fil-forge/ucantone/did/key"
	"github.com/fil-forge/ucantone/did/plc"
	"github.com/fil-forge/ucantone/did/resolver"
	"github.com/fil-forge/ucantone/did/web"
	edm "github.com/fil-forge/ucantone/errors/datamodel"
	"github.com/fil-forge/ucantone/execution"
	"github.com/fil-forge/ucantone/execution/dispatcher"

	// Registers the secp256k1 verifier decoder: did:plc issuers carry
	// secp256k1 verification methods.
	_ "github.com/fil-forge/ucantone/multikey/secp256k1/verifier"
	"github.com/fil-forge/ucantone/server"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/fil-forge/ucantone/ucan/invocation"
	"github.com/fil-forge/ucantone/ucan/receipt"
	"github.com/fil-forge/ucantone/validator"
	"github.com/ipfs/go-cid"
	"github.com/jackc/pgx/v5/pgxpool"
	"github.com/labstack/echo/v4"
	"github.com/labstack/echo/v4/middleware"
	"go.uber.org/fx"
	"go.uber.org/zap"
)

func AppModule(cfg *config.Config) fx.Option {
	opts := []fx.Option{
		fx.StartTimeout(startTimeout),
		fx.Supply(cfg),
		fx.Provide(newLogger, newIdentity, newUCANServer, newEchoServer),
		fx.Invoke(registerServerLifecycle, registerEviction),
	}
	switch cfg.Storage.Type {
	case config.StorageTypeMemory:
		opts = append(opts, fx.Provide(fx.Annotate(memstore.New, fx.As(new(store.RevocationStore)))))
	case config.StorageTypePostgres, "":
		opts = append(opts, fx.Provide(newPostgresStore))
	default:
		return fx.Error(fmt.Errorf("unknown storage.type %q (valid: memory, postgres)", cfg.Storage.Type))
	}
	return fx.Options(opts...)
}

// startTimeout is how long the OnStart hooks have, together, to finish. The
// Postgres store's hook runs the schema migrations, and a migration that
// rewrites a large table outlasts fx's default of 15 seconds.
//
// Until the hooks finish, /health does not answer. fil-forge/infra-central
// gives swarf a 12.5-minute start window: the ALB health check ignores the
// first 750 seconds, and the container health check fails the task after a
// 300-second start period plus ten checks 45 seconds apart. Ten minutes is
// 80% of that, so a start that cannot finish fails with its own error,
// logged, before ECS kills the process.
const startTimeout = 10 * time.Minute

func newLogger(cfg *config.Config) (*zap.Logger, error) {
	zcfg := zap.NewProductionConfig()
	if err := zcfg.Level.UnmarshalText([]byte(cfg.Log.Level)); err != nil {
		return nil, fmt.Errorf("parsing log level: %w", err)
	}
	return zcfg.Build()
}

func newIdentity(cfg *config.Config) (identity.Identity, error) {
	if cfg.Identity.KeyFile == "" {
		return identity.New("", cfg.Identity.ServiceID)
	}
	return identity.NewFromPEMFileWithDID(cfg.Identity.KeyFile, cfg.Identity.ServiceID)
}

func newPostgresStore(cfg *config.Config, lc fx.Lifecycle, logger *zap.Logger) (store.RevocationStore, error) {
	if cfg.Storage.Postgres.DSN == "" {
		return nil, errors.New("storage.postgres.dsn is required when storage.type is postgres")
	}
	poolCfg, err := pgxpool.ParseConfig(cfg.Storage.Postgres.DSN)
	if err != nil {
		return nil, fmt.Errorf("parsing postgres DSN: %w", err)
	}
	if cfg.Storage.Postgres.MaxConns > 0 {
		poolCfg.MaxConns = cfg.Storage.Postgres.MaxConns
	}
	if cfg.Storage.Postgres.MinConns > 0 {
		poolCfg.MinConns = cfg.Storage.Postgres.MinConns
	}
	pool, err := pgxpool.NewWithConfig(context.Background(), poolCfg)
	if err != nil {
		return nil, fmt.Errorf("creating postgres pool: %w", err)
	}
	lc.Append(fx.Hook{
		OnStart: func(ctx context.Context) error {
			if err := pool.Ping(ctx); err != nil {
				return fmt.Errorf("pinging postgres: %w", err)
			}
			if !cfg.Storage.Postgres.SkipMigrations {
				if err := migrations.Up(ctx, pool, logger); err != nil {
					return fmt.Errorf("running postgres migrations: %w", err)
				}
			}
			return nil
		},
		OnStop: func(context.Context) error { pool.Close(); return nil },
	})
	return pgstore.New(pool), nil
}

func newUCANServer(id identity.Identity, cfg *config.Config, revocations store.RevocationStore, logger *zap.Logger) (*server.HTTPServer, error) {
	didResolver, err := newDIDResolver(id, cfg.Server.InsecureDIDResolution, cfg.PLC.Directory)
	if err != nil {
		return nil, err
	}
	srv := server.NewHTTP(id, server.WithValidationOptions(validator.WithDIDResolver(didResolver)))
	srv.HandleRoute(revokeRoute(id, revocations, didResolver, logger))
	return srv, nil
}

func newDIDResolver(id identity.Identity, insecure bool, plcDirectory string) (resolver.ByMethod, error) {
	webOptions := []web.Option{}
	if insecure {
		webOptions = append(webOptions, web.WithInsecure(true))
	}
	webResolver, err := web.NewResolver(webOptions...)
	if err != nil {
		return nil, fmt.Errorf("creating did:web resolver: %w", err)
	}
	document, err := id.DIDDocument()
	if err != nil {
		return nil, fmt.Errorf("creating DID document: %w", err)
	}
	if plcDirectory == "" {
		plcDirectory = config.DefaultPLCDirectory
	}
	plcURL, err := url.Parse(plcDirectory)
	if err != nil {
		return nil, fmt.Errorf("parsing PLC directory URL %q: %w", plcDirectory, err)
	}
	plcResolver, err := plc.NewResolver(*plcURL)
	if err != nil {
		return nil, fmt.Errorf("creating did:plc resolver: %w", err)
	}
	return resolver.ByMethod{
		"key": key.Resolver,
		"web": resolver.Tiered{resolver.WellKnown{id.DID(): document}, webResolver},
		"plc": resolver.NewCached(plcResolver, time.Hour*3),
	}, nil
}

// revokeRoute serves /ucan/revoke with a batch handler: it validates the
// revocations of a request concurrently and stores the valid ones with a
// single store write. An invalid revocation gets its own short-lived failure
// receipt, since validation can fail for a reason that passes, such as a DID
// that did not resolve. A failed write fails every valid revocation of the
// request with a short-lived receipt too, so the caller retries, which ON
// CONFLICT DO NOTHING makes safe.
func revokeRoute(executor ucan.Issuer, revocations store.RevocationStore, didResolver did.Resolver, logger *zap.Logger) server.Route {
	return ucancmd.Revoke.BatchRoute(func(items []binding.Batch[*ucancmd.RevokeArguments, *ucancmd.RevokeOK]) error {
		paths, errs := revocationPaths(items, didResolver, logger)
		valid := make([]binding.Batch[*ucancmd.RevokeArguments, *ucancmd.RevokeOK], 0, len(items))
		batch := make([]store.Revocation, 0, len(items))
		for i, item := range items {
			if errs[i] != nil {
				if err := setTransientFailure(executor, item.Request.Invocation(), item.Response, errs[i]); err != nil {
					return err
				}
				continue
			}
			valid = append(valid, item)
			batch = append(batch, store.Revocation{Cause: item.Request.Invocation(), Path: paths[i]})
		}
		if len(batch) == 0 {
			return nil
		}
		// Every invocation of a request carries the request context.
		if err := storeRevocations(items[0].Request.Context(), revocations, batch, logger); err != nil {
			return err
		}
		for _, item := range valid {
			if err := item.Response.SetSuccess(&ucancmd.RevokeOK{}); err != nil {
				return err
			}
		}
		return nil
	})
}

// maxConcurrentValidations caps how many revocations of one request are
// validated at the same time. Validation resolves DIDs, which for did:web is
// an uncached HTTP request.
const maxConcurrentValidations = 16

// revocationPaths validates every item with [revocationPath], at most
// [maxConcurrentValidations] at a time, and returns the paths and errors in
// item order.
func revocationPaths(items []binding.Batch[*ucancmd.RevokeArguments, *ucancmd.RevokeOK], didResolver did.Resolver, logger *zap.Logger) ([][]ucan.Delegation, []error) {
	paths := make([][]ucan.Delegation, len(items))
	errs := make([]error, len(items))
	slots := make(chan struct{}, maxConcurrentValidations)
	var wg sync.WaitGroup
	for i, item := range items {
		slots <- struct{}{}
		wg.Go(func() {
			defer func() { <-slots }()
			paths[i], errs[i] = recoverRevocationPath(item.Request, didResolver, logger)
		})
	}
	wg.Wait()
	return paths, errs
}

// errValidationPanicked is the failure a revocation gets when validating it
// panicked. It says nothing about the panic, since it reaches the client; the
// value and stack go to the log.
var errValidationPanicked = errors.New("validating revocation failed")

// recoverRevocationPath runs [revocationPath], turning a panic, such as one in
// a DID resolver, into [errValidationPanicked] for that revocation alone. The
// validations run on goroutines of their own, outside the dispatcher's
// recovery boundary, so without this a panic would end the process.
func recoverRevocationPath(req *binding.Request[*ucancmd.RevokeArguments], didResolver did.Resolver, logger *zap.Logger) (path []ucan.Delegation, err error) {
	// recover() alone cannot tell a normal return from panic(nil), so the flag
	// is what says whether revocationPath returned.
	returned := false
	defer func() {
		if returned {
			return
		}
		logger.Error("panic validating revocation",
			zap.Stringer("task", req.Invocation().Task().Link()),
			zap.Any("panic", recover()),
			zap.Stack("stack"))
		path, err = nil, errValidationPanicked
	}()
	path, err = revocationPath(req, didResolver)
	returned = true
	return path, err
}

// revocationFailureTTL is how long the receipt for a revocation that failed
// validation stays valid: the dispatcher's TTL for a handler error, which is
// what these failures produced before revocations were batched.
const revocationFailureTTL = dispatcher.DefaultHandlerErrorReceiptTTL

// setTransientFailure sets a failure receipt on the response that expires
// after [revocationFailureTTL], so a client retries the revocation rather than
// caching the failure.
func setTransientFailure(executor ucan.Issuer, inv ucan.Invocation, res *binding.Response[*ucancmd.RevokeOK], cause error) error {
	failure := edm.ErrorModel{
		ErrorName: execution.HandlerExecutionErrorName,
		Message:   fmt.Sprintf("%q handler execution error: %s", inv.Command(), cause),
	}
	exp := ucan.Now() + ucan.UnixTimestamp(revocationFailureTTL.Seconds())
	rcpt, err := receipt.IssueErr(executor, inv.Task().Link(), &failure, receipt.WithExpiration(exp))
	if err != nil {
		return fmt.Errorf("issuing failure receipt: %w", err)
	}
	return res.SetReceipt(rcpt)
}

// revocationPath checks that the invocation may revoke the delegation it names
// and returns the delegation path to store with it.
func revocationPath(req *binding.Request[*ucancmd.RevokeArguments], didResolver did.Resolver) ([]ucan.Delegation, error) {
	// The stream names a revocation's subject as its authority, and the
	// checks below test the issuer, so the two must be the same principal.
	// The UCAN server already proved that the issuer may act for the subject;
	// accepting a revocation on that proof is delegated revocation, which
	// needs its own rules about what a /ucan/revoke delegation may cover.
	if req.Invocation().Subject() != req.Invocation().Issuer() {
		return nil, errors.New("delegated revocation is not supported: the revocation's subject must be its issuer")
	}
	args := req.Task().Arguments()
	witnesses := make(map[cid.Cid]ucan.Delegation)
	for _, delegation := range req.Metadata().Delegations() {
		witnesses[delegation.Link()] = delegation
	}
	revoked, ok := witnesses[args.Revoke]
	if !ok {
		return nil, errors.New("the revoked delegation must be included in request metadata")
	}
	var path []ucan.Delegation
	if len(args.Path) == 0 {
		// Direct revocation: the issuer of the revoked delegation revokes it
		// themselves. A witness path is only needed to prove authority over a
		// delegation issued by someone else further down a chain the revoker
		// is involved in.
		if revoked.Issuer() != req.Invocation().Issuer() {
			return nil, errors.New("witness path required: revocation issuer did not issue the revoked delegation")
		}
		if err := validator.ValidateToken(req.Context(), revoked, validator.WithDIDResolver(didResolver)); err != nil {
			return nil, fmt.Errorf("validating revoked delegation: %w", err)
		}
		path = []ucan.Delegation{revoked}
	} else {
		path = make([]ucan.Delegation, len(args.Path))
		for i, link := range args.Path {
			delegation, ok := witnesses[link]
			if !ok {
				return nil, fmt.Errorf("delegation %s at path index %d is not in request metadata", link, i)
			}
			path[i] = delegation
		}
		if path[len(path)-1].Link() != args.Revoke {
			return nil, errors.New("revocation path must end with the revoked delegation")
		}
		if err := validateRevocationPath(req.Context(), path, didResolver); err != nil {
			return nil, fmt.Errorf("validating revocation path: %w", err)
		}
		// TODO: support delegated revocations, which act under their subject's
		// authority rather than their issuer's (see the check above).
		// See https://github.com/ucan-wg/revocation#delegating-revocation
		issuerFound := false
		for _, delegation := range path {
			if delegation.Issuer() == req.Invocation().Issuer() {
				issuerFound = true
				break
			}
		}
		if !issuerFound {
			return nil, errors.New("revocation issuer is not an issuer in the delegation path")
		}
	}
	return path, nil
}

// storeRevocations writes the revocations of one request with a single store
// write and logs its outcome.
func storeRevocations(ctx context.Context, revocations store.RevocationStore, batch []store.Revocation, logger *zap.Logger) error {
	start := time.Now()
	err := revocations.AddBatch(ctx, batch)
	duration := time.Since(start)
	if err != nil {
		if !errors.Is(err, context.Canceled) {
			logger.Error("storing revocations failed",
				zap.Int("count", len(batch)), zap.Duration("duration", duration), zap.Error(err))
		}
		return fmt.Errorf("storing revocations: %w", err)
	}
	logger.Info("stored revocations", zap.Int("count", len(batch)), zap.Duration("duration", duration))
	return nil
}

func validateRevocationPath(ctx context.Context, path []ucan.Delegation, didResolver did.Resolver) error {
	if len(path) == 0 {
		return errors.New("revocation path must not be empty")
	}
	rootSubject := path[0].Subject()
	if rootSubject != path[0].Issuer() {
		return errors.New("root delegation subject must equal its issuer")
	}
	for i, delegation := range path {
		if err := validator.ValidateToken(ctx, delegation, validator.WithDIDResolver(didResolver)); err != nil {
			return fmt.Errorf("validating delegation at path index %d: %w", i, err)
		}
		if i == 0 {
			continue
		}
		if delegation.Subject() != rootSubject && delegation.Subject() != did.Undef {
			return fmt.Errorf("delegation at path index %d has a different subject", i)
		}
		if delegation.Issuer() != path[i-1].Audience() {
			return fmt.Errorf("delegation at path index %d issuer does not match the previous audience", i)
		}
	}
	return nil
}

func newEchoServer(id identity.Identity, ucanServer *server.HTTPServer, revocations store.RevocationStore) *echo.Echo {
	e := echo.New()
	e.HideBanner = true
	// Outermost middleware: a handler panic becomes a 500 rather than a
	// dropped connection.
	e.Use(middleware.Recover())
	e.Use(middleware.CORSWithConfig(middleware.CORSConfig{
		AllowOrigins: []string{"*"},
		AllowMethods: []string{echo.GET, echo.POST, echo.OPTIONS},
		MaxAge:       86400,
	}))
	e.GET("/", serverInfoHandler(id))
	e.GET("/health", healthHandler)
	e.GET("/.well-known/did.json", didDocumentHandler(id))
	e.GET("/revocation/:cid", revocationHandler(revocations))
	e.GET("/revocations/head", firehoseHeadHandler(revocations))
	e.GET("/revocations/after/:cursor", firehoseAfterHandler(revocations, firehoseKeepAliveInterval))
	e.POST("/", echo.WrapHandler(ucanServer))
	return e
}

// healthHandler returns health status.
func healthHandler(c echo.Context) error {
	return c.JSON(http.StatusOK, map[string]string{
		"status": "healthy",
	})
}

type serverInfo struct {
	ID    string    `json:"id"`
	Build buildInfo `json:"build"`
}

type buildInfo struct {
	Version string `json:"version"`
	Repo    string `json:"repo"`
}

func serverInfoHandler(id identity.Identity) echo.HandlerFunc {
	info := serverInfo{
		ID: id.DID().String(),
		Build: buildInfo{
			Version: build.Version,
			Repo:    "https://github.com/fil-forge/swarf",
		},
	}
	return func(c echo.Context) error {
		if strings.Contains(strings.ToLower(c.Request().Header.Get("Accept")), "application/json") {
			return c.JSON(http.StatusOK, info)
		}
		return c.String(http.StatusOK, fmt.Sprintf("😶 swarf %s\n- %s\n- %s", info.Build.Version, info.Build.Repo, info.ID))
	}
}

// didDocumentHandler serves the service identity's DID document for did:web
// resolution. Responses carry Cache-Control, ETag and Last-Modified headers,
// and conditional requests get a 304 when the document has not changed.
func didDocumentHandler(id identity.Identity) echo.HandlerFunc {
	handler, err := newDIDDocumentHandler(id)
	if err != nil {
		return func(c echo.Context) error {
			return echo.NewHTTPError(http.StatusInternalServerError, "building DID document")
		}
	}
	return echo.WrapHandler(handler)
}

func newDIDDocumentHandler(id identity.Identity) (http.Handler, error) {
	document, err := id.DIDDocument()
	if err != nil {
		return nil, err
	}
	return diddoc.NewHandler(document)
}

// firehoseHeadHandler responds with the cursor at the head of the stream, so
// a consumer can store a position to start from before any record arrives.
func firehoseHeadHandler(revocations store.RevocationStore) echo.HandlerFunc {
	return func(c echo.Context) error {
		head, err := revocations.Head(c.Request().Context())
		if err != nil {
			return fmt.Errorf("reading the revocation stream head: %w", err)
		}
		c.Response().Header().Set(echo.HeaderCacheControl, "no-store")
		return c.String(http.StatusOK, head.String())
	}
}

// firehoseAfterHandler streams the records after :cursor, which is either a
// cursor an earlier stream sent as an event's id, or "now", the head of the
// stream when the request arrives. A reconnect that sends Last-Event-ID
// resumes after that event instead, since it is the later position.
//
// Every cursor the store issues is at or before its head, so a cursor ahead
// of it came from somewhere else: another database, such as one restored from
// an older backup, or the memory store before it restarted. Streaming after it
// would skip every record up to it, so the request is refused instead. A
// Last-Event-ID ahead of the head is refused too: it shows the store changed
// since the stream began, so :cursor, from the same stream, is no position in
// this store either.
//
// While no record arrives, the stream sends an SSE comment every keepAlive,
// which an SSE client ignores.
func firehoseAfterHandler(revocations store.RevocationStore, keepAlive time.Duration) echo.HandlerFunc {
	return func(c echo.Context) error {
		var after store.Cursor
		now := c.Param("cursor") == "now"
		if !now {
			var err error
			if after, err = store.ParseCursor(c.Param("cursor")); err != nil {
				return echo.NewHTTPError(http.StatusBadRequest, err.Error())
			}
		}
		head, err := revocations.Head(c.Request().Context())
		if err != nil {
			return fmt.Errorf("reading the revocation stream head: %w", err)
		}
		if after.Compare(head) > 0 {
			return errCursorAhead
		}
		if resumed, ok := lastEventID(c.Request()); ok {
			if resumed.Compare(head) > 0 {
				return errCursorAhead
			}
			after, now = resumed, false
		}
		if now {
			after = head
		}
		return streamFirehose(c, revocations, after, now, keepAlive)
	}
}

// firehoseKeepAliveInterval is how often a quiet stream sends a comment.
// Something on the path between prod Swarf and its clients closes a
// connection that has carried no bytes for about 340 seconds, and revocations
// can be hours apart, so a quiet stream must not stay silent that long.
const firehoseKeepAliveInterval = 30 * time.Second

// errCursorAhead refuses a cursor ahead of the stream's head.
var errCursorAhead = echo.NewHTTPError(http.StatusConflict,
	"cursor is ahead of the revocation stream; it was not issued by this stream's database")

// headerLastEventID is the header an SSE client sends when it reconnects: the
// id of the last event it received.
const headerLastEventID = "Last-Event-ID"

// lastEventID returns the cursor in a request's Last-Event-ID header, if it
// holds one. A header that does not is ignored, and the stream starts where
// the request's URL says.
func lastEventID(request *http.Request) (store.Cursor, bool) {
	value := request.Header.Get(headerLastEventID)
	if value == "" {
		return store.Cursor{}, false
	}
	cursor, err := store.ParseCursor(value)
	if err != nil {
		return store.Cursor{}, false
	}
	return cursor, true
}

// streamFirehose writes the records after the after cursor as server-sent
// events, each with its cursor as its id. With announce, it first sends the
// after cursor alone. It sends the headers at once, so a client sees the
// stream open even when no record is due, and while no record arrives it sends
// a comment every keepAlive, so the connection never sits idle.
//
// The store's stream blocks until a record arrives, so it runs in a goroutine
// of its own, and only this one writes the response.
func streamFirehose(c echo.Context, revocations store.RevocationStore, after store.Cursor, announce bool, keepAlive time.Duration) error {
	response := c.Response()
	response.Header().Set(echo.HeaderContentType, "text/event-stream")
	response.Header().Set(echo.HeaderCacheControl, "no-cache")
	response.Header().Set(echo.HeaderConnection, "keep-alive")
	response.WriteHeader(http.StatusOK)

	if announce {
		// An event with only an id sets the client's last event ID without
		// dispatching anything, so a client that reconnects before the first
		// record resumes from here rather than from a later head. It goes out
		// with the headers: a client that saw the stream open without it would
		// reconnect to "now" and skip the records stored in between.
		if _, err := fmt.Fprintf(response, "id: %s\n\n", after); err != nil {
			return fmt.Errorf("writing stream head: %w", err)
		}
	}
	response.Flush()

	ctx, cancel := context.WithCancel(c.Request().Context())
	records := make(chan streamedRecord)
	go func() {
		defer close(records)
		// This goroutine is outside the request's panic recovery, so a panic
		// in the store ends the stream with an error rather than the process.
		defer func() {
			if r := recover(); r != nil {
				select {
				case records <- streamedRecord{err: fmt.Errorf("revocation stream panicked: %v", r)}:
				case <-ctx.Done():
				}
			}
		}()
		for record, err := range revocations.Stream(ctx, after) {
			select {
			case records <- streamedRecord{record: record, err: err}:
			case <-ctx.Done():
				return
			}
			if err != nil {
				return
			}
		}
	}()
	// Stop the store's stream, and wait for its goroutine to end.
	defer func() {
		cancel()
		for range records {
		}
	}()

	ticker := time.NewTicker(keepAlive)
	defer ticker.Stop()
	for {
		select {
		case streamed, ok := <-records:
			if !ok {
				return nil
			}
			if err := streamed.err; err != nil {
				if errors.Is(err, context.Canceled) {
					return nil
				}
				writeFirehoseError(response, err)
				// The response committed 200 before the stream began, so the
				// status cannot carry this. Returning the error is the only
				// thing an error handler or request logger ever sees; on nil
				// a failed stream is indistinguishable from a clean one.
				return fmt.Errorf("streaming revocations: %w", err)
			}
			if err := writeFirehoseRecord(response, streamed.record); err != nil {
				return err
			}
			ticker.Reset(keepAlive)
		case <-ticker.C:
			if _, err := fmt.Fprint(response, ": keep-alive\n\n"); err != nil {
				// A client that hung up is no failure.
				if ctx.Err() != nil {
					return nil
				}
				return fmt.Errorf("writing stream keep-alive: %w", err)
			}
			response.Flush()
		}
	}
}

// streamedRecord is one item of a store's stream: a record, or the error that
// ends the stream.
type streamedRecord struct {
	record store.StreamRecord
	err    error
}

func revocationHandler(revocations store.RevocationStore) echo.HandlerFunc {
	return func(c echo.Context) error {
		delegation, err := cid.Decode(c.Param("cid"))
		if err != nil {
			return echo.NewHTTPError(http.StatusBadRequest, "invalid delegation CID")
		}
		record, err := revocations.Get(c.Request().Context(), delegation)
		if errors.Is(err, store.ErrNotFound) {
			return echo.NewHTTPError(http.StatusNotFound, "revocation not found")
		}
		if err != nil {
			return fmt.Errorf("getting revocation: %w", err)
		}
		data, err := encodeRevocationRecord(record)
		if err != nil {
			return fmt.Errorf("encoding revocation: %w", err)
		}
		c.Response().Header().Set(echo.HeaderCacheControl, "public, max-age=31536000, immutable")
		return c.Blob(http.StatusOK, "application/vnd.ipld.dag-json", data)
	}
}

func writeFirehoseRecord(response *echo.Response, record store.StreamRecord) error {
	path := make([]cid.Cid, len(record.Path))
	for i, delegation := range record.Path {
		path[i] = delegation.Link()
	}
	data, err := encodeFirehoseEvent(api.FirehoseRevocation{
		Revoke:     record.Revoke,
		Path:       path,
		Cause:      record.Cause.Link(),
		Authority:  record.Cause.Subject(),
		RecordedAt: jsg.DagJsonTime(record.RecordedAt),
	})
	if err != nil {
		return err
	}
	if _, err := fmt.Fprintf(response, "id: %s\nevent: revocation\ndata: %s\n\n", record.Cursor, data); err != nil {
		return fmt.Errorf("writing revocation event: %w", err)
	}
	response.Flush()
	return nil
}

func encodeRevocationRecord(record store.RevocationRecord) ([]byte, error) {
	cause, err := invocation.Encode(record.Cause)
	if err != nil {
		return nil, fmt.Errorf("encoding revocation cause: %w", err)
	}
	path := make([][]byte, len(record.Path))
	for i, dlg := range record.Path {
		path[i], err = delegation.Encode(dlg)
		if err != nil {
			return nil, fmt.Errorf("encoding delegation at path index %d: %w", i, err)
		}
	}
	value := api.Revocation{
		Revoke:     record.Revoke,
		Cause:      cause,
		Path:       path,
		RecordedAt: jsg.DagJsonTime(record.RecordedAt),
	}
	var data bytes.Buffer
	err = value.MarshalDagJSON(&data)
	if err != nil {
		return nil, fmt.Errorf("encoding revocation record as DAG-JSON: %w", err)
	}
	return data.Bytes(), nil
}

func encodeFirehoseEvent(event api.FirehoseRevocation) ([]byte, error) {
	var data bytes.Buffer
	if err := event.MarshalDagJSON(&data); err != nil {
		return nil, fmt.Errorf("encoding firehose record as DAG-JSON: %w", err)
	}
	return data.Bytes(), nil
}

func writeFirehoseError(response *echo.Response, err error) {
	data, marshalErr := json.Marshal(map[string]string{"error": err.Error()})
	if marshalErr != nil {
		return
	}
	_, _ = fmt.Fprintf(response, "event: error\ndata: %s\n\n", data)
	response.Flush()
}

// evictionInterval is how often expired revocations are evicted.
const evictionInterval = time.Hour

// evictionGrace is how long a revocation is kept after the delegation it
// revokes has expired, so that a validator whose clock runs behind still finds
// the revocation for as long as it would accept the delegation.
const evictionGrace = time.Hour

// registerEviction evicts expired revocations (see
// [store.RevocationStore.EvictExpired]) when the service starts and every
// evictionInterval after, until it stops.
func registerEviction(lc fx.Lifecycle, revocations store.RevocationStore, logger *zap.Logger) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	lc.Append(fx.StartStopHook(
		func() {
			go func() {
				defer close(done)
				runEviction(ctx, revocations, logger, evictionInterval)
			}()
		},
		// The stop waits for the loop, so no eviction is still running when
		// the store's pool closes. Canceling ctx ends one in progress.
		func() {
			cancel()
			<-done
		},
	))
}

// runEviction evicts expired revocations once, then every interval, until ctx
// is canceled. A failed eviction is logged and tried again at the next
// interval: the records it left are of expired delegations, so they cost
// space and nothing else.
func runEviction(ctx context.Context, revocations store.RevocationStore, logger *zap.Logger, interval time.Duration) {
	ticker := time.NewTicker(interval)
	defer ticker.Stop()
	for {
		evicted, err := revocations.EvictExpired(ctx, time.Now().Add(-evictionGrace))
		switch {
		case ctx.Err() != nil:
			return
		case err != nil:
			logger.Error("evicting expired revocations failed", zap.Error(err))
		case evicted > 0:
			logger.Info("evicted expired revocations", zap.Int64("count", evicted))
		}
		select {
		case <-ctx.Done():
			return
		case <-ticker.C:
		}
	}
}

func registerServerLifecycle(lc fx.Lifecycle, e *echo.Echo, cfg *config.Config) {
	lc.Append(fx.Hook{
		OnStart: func(context.Context) error {
			address := net.JoinHostPort(cfg.Server.Host, fmt.Sprint(cfg.Server.Port))
			listener, err := net.Listen("tcp", address)
			if err != nil {
				return fmt.Errorf("binding %s: %w", address, err)
			}
			e.Listener = listener
			go func() { _ = e.Start(address) }()
			return nil
		},
		OnStop: func(ctx context.Context) error { return e.Shutdown(ctx) },
	})
}
