package itest

import (
	"context"
	"fmt"
	"net"
	"net/http"
	"net/url"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"testing"
	"time"

	"github.com/fil-forge/libforge/identity"
	"github.com/fil-forge/swarf/internal/testutil"
	"github.com/fil-forge/swarf/pkg/api"
	swarfclient "github.com/fil-forge/swarf/pkg/client"
	"github.com/fil-forge/swarf/pkg/config"
	appfx "github.com/fil-forge/swarf/pkg/fx"
	"github.com/fil-forge/ucantone/multikey"
	"github.com/fil-forge/ucantone/multikey/ed25519"
	"github.com/fil-forge/ucantone/ucan"
	"github.com/fil-forge/ucantone/ucan/command"
	"github.com/fil-forge/ucantone/ucan/delegation"
	"github.com/ipfs/go-cid"
	"github.com/stretchr/testify/require"
	"github.com/testcontainers/testcontainers-go"
	tcpostgres "github.com/testcontainers/testcontainers-go/modules/postgres"
	"github.com/testcontainers/testcontainers-go/wait"
	"go.uber.org/fx"
	"go.uber.org/fx/fxtest"
)

func TestRevocationHappyPath(t *testing.T) {
	if testing.Short() {
		t.Skip("integration test requires Docker")
	}
	if testutil.IsRunningInCI(t) && runtime.GOOS == "linux" {
		if !testutil.IsDockerAvailable(t) {
			t.Fatalf("docker is expected in CI linux testing environments, but wasn't found")
		}
	}
	if !testutil.IsDockerAvailable(t) {
		t.SkipNow()
	}
	ctx := t.Context()
	container, err := tcpostgres.Run(ctx,
		"postgres:16-alpine",
		tcpostgres.WithDatabase("swarf"),
		tcpostgres.WithUsername("swarf"),
		tcpostgres.WithPassword("swarf"),
		testcontainers.WithWaitStrategy(
			wait.ForLog("database system is ready to accept connections").
				WithOccurrence(2).
				WithStartupTimeout(30*time.Second),
		),
	)
	require.NoError(t, err)
	testcontainers.CleanupContainer(t, container)
	dsn, err := container.ConnectionString(ctx, "sslmode=disable")
	require.NoError(t, err)

	serviceSigner, err := ed25519.Generate()
	require.NoError(t, err)
	serviceIssuer := multikey.KeyIssuer(serviceSigner)
	keyFile := filepath.Join(t.TempDir(), "service.pem")
	pem, err := identity.EncodeSignerToPEM(serviceSigner)
	require.NoError(t, err)
	require.NoError(t, os.WriteFile(keyFile, pem, 0o600))
	port := freePort(t)
	app := fxtest.New(t, appfx.AppModule(&config.Config{
		Identity: config.IdentityConfig{KeyFile: keyFile},
		Server:   config.ServerConfig{Host: "127.0.0.1", Port: port},
		Log:      config.LogConfig{Level: "error"},
		Storage: config.StorageConfig{
			Type: config.StorageTypePostgres,
			Postgres: config.PostgresConfig{
				DSN: dsn,
			},
		},
	}), fx.NopLogger)
	app.RequireStart()
	t.Cleanup(app.RequireStop)

	serviceURL, err := url.Parse("http://127.0.0.1:" + portString(port))
	require.NoError(t, err)
	alice, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	bob, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	carol, err := ed25519.GenerateIssuer()
	require.NoError(t, err)
	client, err := swarfclient.New(serviceIssuer.DID(), *serviceURL)
	require.NoError(t, err)

	// A consumer can store the head before any revocation arrives, and later
	// stream after it without missing one.
	start, err := client.Head(ctx)
	require.NoError(t, err)
	require.Equal(t, swarfclient.Cursor("0"), start)

	first := revocationPath(t, alice, bob, carol)
	require.NoError(t, client.Publish(ctx, bob, first[len(first)-1], swarfclient.WithWitnessPath(first[:len(first)-1]...)))
	record := onlyRevocation(t, client, first[len(first)-1].Link())
	require.NotNil(t, record.Cause)
	require.Equal(t, first[len(first)-1].Link(), record.Revoke)
	require.Equal(t, first[len(first)-1].Link(), record.Path[len(record.Path)-1].Link())
	require.Empty(t, record.Proof)

	second := revocationPath(t, alice, bob, carol)
	expected := second[len(second)-1].Link()
	witnesses := second[:len(second)-1]
	streamCtx, cancelStream := context.WithCancel(ctx)
	defer cancelStream()
	records := make(chan error, 1)
	go func() {
		// The stream after the stored head delivers the first revocation,
		// published since, then the second, and nothing else.
		expecting := []cid.Cid{record.Revoke, expected}
		for event, err := range client.StreamAfter(streamCtx, start) {
			if err != nil {
				records <- err
				return
			}
			if event.Revocation.Revoke != expecting[0] {
				records <- fmt.Errorf("stream returned an unexpected revocation: %s", event.Revocation.Revoke)
				return
			}
			// bob published both revocations under his own authority, so the
			// stream names bob as their authority.
			if event.Revocation.Authority != bob.DID() {
				records <- fmt.Errorf("stream named %s as the authority of a revocation bob published", event.Revocation.Authority)
				return
			}
			expecting = expecting[1:]
			if len(expecting) == 0 {
				records <- nil
				return
			}
		}
	}()
	require.NoError(t, client.Publish(ctx, bob, second[len(second)-1], swarfclient.WithWitnessPath(witnesses...)))
	select {
	case err := <-records:
		require.NoError(t, err)
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out waiting for streamed revocation")
	}

	// bob issued the target delegation directly, so no witness path is needed.
	third := revocationPath(t, alice, bob, carol)
	direct := third[len(third)-1]
	require.NoError(t, client.Publish(ctx, bob, direct))
	directRecord := onlyRevocation(t, client, direct.Link())
	require.Len(t, directRecord.Path, 1)
	require.Equal(t, direct.Link(), directRecord.Path[0].Link())

	// A stream after Now starts at the firehose's head when it connects, so
	// a revocation published once it has connected is delivered, with a
	// cursor that resumes after it.
	connected := make(chan struct{}, 1)
	followClient, err := swarfclient.New(serviceIssuer.DID(), *serviceURL, swarfclient.WithHTTPClient(&http.Client{
		Transport: roundTripFunc(func(request *http.Request) (*http.Response, error) {
			response, err := http.DefaultTransport.RoundTrip(request)
			if err == nil && strings.HasPrefix(request.URL.Path, "/revocations/after/") {
				select {
				case connected <- struct{}{}:
				default:
				}
			}
			return response, err
		}),
	}))
	require.NoError(t, err)
	followCtx, cancelFollow := context.WithCancel(ctx)
	defer cancelFollow()
	events := make(chan swarfclient.Event)
	go func() {
		for event, err := range followClient.StreamAfter(followCtx, swarfclient.Now) {
			if err != nil {
				return
			}
			select {
			case events <- event:
			case <-followCtx.Done():
				return
			}
		}
	}()
	select {
	case <-connected:
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out connecting the stream after now")
	}
	fourth := revocationPath(t, alice, bob, carol)
	require.NoError(t, client.Publish(ctx, bob, fourth[len(fourth)-1]))
	var followed swarfclient.Event
	select {
	case followed = <-events:
	case <-time.After(10 * time.Second):
		require.Fail(t, "timed out waiting for the revocation after now")
	}
	require.Equal(t, fourth[len(fourth)-1].Link(), followed.Revocation.Revoke)
	require.NotEmpty(t, followed.Cursor)
	cancelFollow()

	fifth := revocationPath(t, alice, bob, carol)
	require.NoError(t, client.Publish(ctx, bob, fifth[len(fifth)-1]))
	resumeCtx, cancelResume := context.WithTimeout(ctx, 10*time.Second)
	defer cancelResume()
	var resumed int
	for event, err := range client.StreamAfter(resumeCtx, followed.Cursor) {
		require.NoError(t, err)
		require.Equal(t, fifth[len(fifth)-1].Link(), event.Revocation.Revoke)
		// The fifth revocation is the last one, so its cursor is the head.
		head, err := client.Head(ctx)
		require.NoError(t, err)
		require.Equal(t, event.Cursor, head)
		resumed++
		break
	}
	require.Equal(t, 1, resumed)

	// alice issued the delegation above the first revoked one, so she can
	// revoke it too, with the same witness path. Each revocation keeps its
	// own record, and the lookup lists both in the order they were stored,
	// each naming its authority as its subject.
	require.NoError(t, client.Publish(ctx, alice, first[len(first)-1], swarfclient.WithWitnessPath(first[:len(first)-1]...)))
	var authorities []string
	for revocation, err := range client.Revocations(ctx, first[len(first)-1].Link()) {
		require.NoError(t, err)
		authorities = append(authorities, revocation.Cause.Subject().String())
	}
	require.Equal(t, []string{bob.DID().String(), alice.DID().String()}, authorities)
}

// onlyRevocation returns the one revocation the service has of revoked.
func onlyRevocation(t *testing.T, client *swarfclient.Client, revoked cid.Cid) api.Revocation {
	t.Helper()
	var revocations []api.Revocation
	for revocation, err := range client.Revocations(t.Context(), revoked) {
		require.NoError(t, err)
		revocations = append(revocations, revocation)
	}
	require.Len(t, revocations, 1)
	return revocations[0]
}

type roundTripFunc func(*http.Request) (*http.Response, error)

func (f roundTripFunc) RoundTrip(request *http.Request) (*http.Response, error) { return f(request) }

func revocationPath(t *testing.T, alice, bob, carol ucan.Issuer) []ucan.Delegation {
	t.Helper()
	command, err := command.Parse("/test/invoke")
	require.NoError(t, err)
	authority, err := delegation.Delegate(alice, bob.DID(), alice.DID(), command)
	require.NoError(t, err)
	target, err := delegation.Delegate(bob, carol.DID(), alice.DID(), command)
	require.NoError(t, err)
	return []ucan.Delegation{authority, target}
}

func freePort(t *testing.T) int {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	require.NoError(t, err)
	defer listener.Close()
	return listener.Addr().(*net.TCPAddr).Port
}

func portString(port int) string {
	return fmt.Sprintf("%d", port)
}
