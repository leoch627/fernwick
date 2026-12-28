package core

import (
	"context"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"runtime"
	"strings"
	"sync"
	"testing"
)

func assertOnlyDeviceFile(t *testing.T, path string) {
	t.Helper()
	entries, err := os.ReadDir(filepath.Dir(path))
	if err != nil || len(entries) != 1 || entries[0].Name() != filepath.Base(path) {
		t.Fatalf("files left behind: %v %v", entries, err)
	}
}

func TestDeviceIDIsRandomPrivateAndStable(t *testing.T) {
	path := filepath.Join(t.TempDir(), "data", "device-id")
	id := NewDeviceID(path).Value()
	if !deviceIDPattern.MatchString(id) {
		t.Fatal("not a UUID v4")
	}
	if NewDeviceID(path).Value() != id {
		t.Fatal("changed after a restart")
	}
	if NewDeviceID(filepath.Join(t.TempDir(), "device-id")).Value() == id {
		t.Fatal("two installations share a value")
	}
	assertOnlyDeviceFile(t, path)
	if info, err := os.Stat(path); err != nil || runtime.GOOS != "windows" && info.Mode().Perm() != 0600 {
		t.Fatalf("permissions %v %v", info, err)
	}
}

func TestDeviceIDConcurrentCreationAgrees(t *testing.T) {
	for range 50 {
		path := filepath.Join(t.TempDir(), "device-id")
		// Separate instances share no lock, as separate processes would not.
		values := make([]string, 16)
		start := make(chan struct{})
		var wait sync.WaitGroup
		for i := range values {
			wait.Add(1)
			go func() {
				defer wait.Done()
				<-start
				values[i] = NewDeviceID(path).Value()
			}()
		}
		close(start)
		wait.Wait()
		stored, err := readDeviceID(path)
		if err != nil || stored == "" {
			t.Fatalf("nothing stored: %v", err)
		}
		for _, value := range values {
			if value != stored {
				t.Fatal("two values for one installation")
			}
		}
		assertOnlyDeviceFile(t, path)
	}
}

func TestDeviceIDReplacesDamagedFile(t *testing.T) {
	for _, damaged := range []string{"", "\n", "not an id", "00000000-0000-0000-0000-000000000000", strings.Repeat("a", 4096)} {
		path := filepath.Join(t.TempDir(), "device-id")
		if err := os.WriteFile(path, []byte(damaged), 0600); err != nil {
			t.Fatal(err)
		}
		id := NewDeviceID(path).Value()
		if !deviceIDPattern.MatchString(id) || NewDeviceID(path).Value() != id {
			t.Fatalf("damaged file %.20q not replaced", damaged)
		}
		assertOnlyDeviceFile(t, path)
	}
}

func TestDeviceIDConcurrentRepairNeverSendsTwoValues(t *testing.T) {
	for range 200 {
		path := filepath.Join(t.TempDir(), "device-id")
		if err := os.WriteFile(path, []byte("damaged"), 0600); err != nil {
			t.Fatal(err)
		}
		var values [2]string
		var wait sync.WaitGroup
		for i := range values {
			wait.Add(1)
			go func() { defer wait.Done(); values[i] = NewDeviceID(path).Value() }()
		}
		wait.Wait()
		stored := NewDeviceID(path).Value()
		for _, value := range values {
			// Empty is allowed: that request goes without the header and the next one reads the file.
			if stored == "" || value != "" && value != stored {
				t.Fatal("two values for one installation")
			}
		}
	}
}

// Another process replaced the damaged file between our reading and discarding it.
func TestDeviceIDKeepsAnotherProcessReplacement(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-id")
	id := NewDeviceID(path).Value()
	if !discardDamagedDeviceID(path) {
		t.Fatal("not discarded")
	}
	if NewDeviceID(path).Value() != id {
		t.Fatal("the other process's value was lost")
	}
	assertOnlyDeviceFile(t, path)
}

func deviceFixture(t *testing.T, path string, transport Transport) *V2BoardAdapter {
	t.Helper()
	f := newSignedFixture(t)
	f.build.TrustedSubscriptionOrigins = []string{"https://panel.example.invalid"}
	return NewV2BoardAdapter(f.build, contractFixture(t), transport).WithDeviceID(NewDeviceID(path))
}

const deviceTestURL = "https://panel.example.invalid/api/v1/client/subscribe?token=SUB_SECRET&flag="

func TestDeviceIDUnwritableStorageOmitsHeader(t *testing.T) {
	// A file where the folder should be fails on every system and for every user.
	blocked := filepath.Join(t.TempDir(), "blocked")
	if err := os.WriteFile(blocked, nil, 0600); err != nil {
		t.Fatal(err)
	}
	calls := 0
	panel := deviceFixture(t, filepath.Join(blocked, "device-id"), transportFunc(func(_ context.Context, input HTTPRequest) (HTTPResponse, error) {
		calls++
		if _, ok := input.Headers[subscriptionDeviceHeader]; ok {
			t.Error("unsaved identifier sent")
		}
		return HTTPResponse{Status: 200, Body: "list"}, nil
	}))
	for range 2 {
		if body, err := panel.FetchNodes(context.Background(), SubscriptionDescriptor{URL: deviceTestURL}); err != nil || body != "list" {
			t.Fatalf("fetch broken: %v", err)
		}
	}
	if calls != 2 {
		t.Fatalf("calls %d", calls)
	}
}

func TestDeviceIDSentOnlyWithOwnSubscription(t *testing.T) {
	path := filepath.Join(t.TempDir(), "device-id")
	requests := []HTTPRequest{}
	panel := deviceFixture(t, path, transportFunc(func(_ context.Context, input HTTPRequest) (HTTPResponse, error) {
		requests = append(requests, input)
		return HTTPResponse{Status: 200, Body: "{}"}, nil
	}))
	ctx := context.Background()
	for _, other := range []string{"https://other.example.invalid/sub", "https://panel.example.invalid.evil.invalid/sub", "https://panel.example.invalid:8443/sub", "http://panel.example.invalid/sub"} {
		if _, err := panel.FetchNodes(ctx, SubscriptionDescriptor{URL: other}); err == nil {
			t.Fatalf("%s accepted", other)
		}
	}
	if len(requests) != 0 {
		t.Fatal("request sent to another address")
	}
	// The account API is the panel too, but only the subscription is counted.
	_, _ = panel.Login(ctx, "primary", "alice@example.invalid", "secret")
	_, _ = panel.FetchAccount(ctx, "primary", Session{Token: "token"})
	_, _ = panel.FetchSubscriptionDescriptor(ctx, "primary", Session{Token: "token"})
	if len(requests) != 3 {
		t.Fatalf("requests %d", len(requests))
	}
	for _, request := range requests {
		if _, ok := request.Headers[subscriptionDeviceHeader]; ok {
			t.Fatal("sent with an account request")
		}
	}
	requests = nil
	for range 2 {
		if _, err := panel.FetchNodes(ctx, SubscriptionDescriptor{URL: deviceTestURL}); err != nil {
			t.Fatal(err)
		}
	}
	id := NewDeviceID(path).Value()
	if len(requests) != 2 || id == "" || requests[0].Headers[subscriptionDeviceHeader] != id || requests[1].Headers[subscriptionDeviceHeader] != id {
		t.Fatal("subscription request does not carry the stored identifier")
	}
}

func TestDeviceIDNotSentAcrossRedirect(t *testing.T) {
	reached := false
	other := httptest.NewTLSServer(http.HandlerFunc(func(http.ResponseWriter, *http.Request) { reached = true }))
	defer other.Close()
	id := ""
	origin := httptest.NewTLSServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		id = r.Header.Get("X-Hwid")
		http.Redirect(w, r, other.URL, http.StatusFound)
	}))
	defer origin.Close()
	transport := NewDirectHTTPSTransport()
	// Trust both test certificates, so only the redirect rule can stop the second request.
	transport.client.Transport = origin.Client().Transport
	panel := deviceFixture(t, filepath.Join(t.TempDir(), "device-id"), transport)
	panel.build.TrustedSubscriptionOrigins = []string{origin.URL}
	_, err := panel.FetchNodes(context.Background(), SubscriptionDescriptor{URL: origin.URL + "/sub"})
	if CodeOf(err) != "CONTROL_UNAVAILABLE" || !deviceIDPattern.MatchString(id) || reached {
		t.Fatalf("redirect: %v, header present %v, followed %v", err, id != "", reached)
	}
}

func TestDeviceIDStaysOutOfEventsReportsAndDiagnostics(t *testing.T) {
	sent := ""
	reports := transportFunc(func(_ context.Context, input HTTPRequest) (HTTPResponse, error) {
		sent += input.Body
		for name, value := range input.Headers {
			sent += name + value
		}
		return HTTPResponse{Status: 200, Body: `{"code":"ABC234"}`}, nil
	})
	folder := t.TempDir()
	store := filepath.Join(folder, "telemetry.json")
	telemetry := NewTelemetry(BuildConfig{UpdateFeedURLs: []string{"https://up.example.invalid/feed"}}, store, reports, func() TelemetryInfo { return TelemetryInfo{} })
	path := filepath.Join(folder, "device-id")
	panel := deviceFixture(t, path, NewObservedTransport(transportFunc(func(context.Context, HTTPRequest) (HTTPResponse, error) {
		return HTTPResponse{}, NewAppError("CONTROL_UNAVAILABLE")
	}), telemetry))
	_, err := panel.FetchNodes(context.Background(), SubscriptionDescriptor{URL: deviceTestURL})
	if err == nil {
		t.Fatal("failure expected")
	}
	id := NewDeviceID(path).Value()
	events := telemetry.Recent(10)
	if id == "" || len(events) != 1 {
		t.Fatalf("events %d", len(events))
	}
	telemetry.Persist()
	if _, reportErr := telemetry.Report(context.Background(), "", events, nil); reportErr != nil {
		t.Fatal(reportErr)
	}
	if flushErr := telemetry.Flush(context.Background()); flushErr != nil {
		t.Fatal(flushErr)
	}
	diagnostics := NewDiagnostics()
	if recordErr := diagnostics.Record(DiagnosticInput{Stage: "sync", Code: string(CodeOf(err))}); recordErr != nil {
		t.Fatal(recordErr)
	}
	export, _ := EncodeJSON(diagnostics.Export("1", "linux", "x64"))
	saved, _ := os.ReadFile(store)
	recorded, _ := json.Marshal(events)
	if !strings.Contains(sent, "events") || len(saved) == 0 {
		t.Fatal("nothing was reported")
	}
	for name, text := range map[string]string{"upload": sent, "queue": string(saved), "events": string(recorded), "diagnostics": string(export), "error": err.Error()} {
		if strings.Contains(text, id) {
			t.Errorf("identifier in %s", name)
		}
	}
}

// The build identifier covers the service's source, so a service from before this header is
// refused before it gets any request, and the subscription is fetched directly.
func TestDeviceIDSubscriptionSurvivesTheService(t *testing.T) {
	for name, mutate := range map[string]func(*nativeReply){"older service": func(r *nativeReply) { r.BuildID = "older" }, "refused request": nil} {
		t.Run(name, func(t *testing.T) {
			driver := testRPCDriver(t, mutate, func(map[string]any) nativeReply {
				if mutate != nil {
					t.Error("command sent to an older service")
				}
				return nativeReply{Error: "INVALID_INPUT"}
			})
			driver.verified, driver.ticket = true, "ticket"
			transport := &HelperTransport{native: driver, direct: transportFunc(func(_ context.Context, input HTTPRequest) (HTTPResponse, error) {
				if !deviceIDPattern.MatchString(input.Headers[subscriptionDeviceHeader]) {
					t.Error("header missing")
				}
				return HTTPResponse{Status: 200, Body: "list"}, nil
			})}
			panel := deviceFixture(t, filepath.Join(t.TempDir(), "device-id"), transport)
			if body, err := panel.FetchNodes(context.Background(), SubscriptionDescriptor{URL: deviceTestURL}); err != nil || body != "list" {
				t.Fatalf("subscription lost: %v", err)
			}
		})
	}
}
