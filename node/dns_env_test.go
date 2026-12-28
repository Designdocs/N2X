package node

import (
	"fmt"
	"os"
	"sync"
	"testing"
	"time"

	"github.com/go-acme/lego/v4/challenge"
	"github.com/go-acme/lego/v4/providers/dns"
)

type stubDNSProvider struct{}

func (stubDNSProvider) Present(string, string, string) error { return nil }
func (stubDNSProvider) CleanUp(string, string, string) error { return nil }

func TestNewScopedDNSProviderDoesNotLeakEnvBetweenNodes(t *testing.T) {
	unsetForTest(t, "CLOUDFLARE_EMAIL", "CLOUDFLARE_API_KEY", "CF_DNS_API_TOKEN")

	_, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CLOUDFLARE_EMAIL":   "first@example.com",
		"CLOUDFLARE_API_KEY": "first-key",
	}, func(string) (challenge.Provider, error) {
		if got := os.Getenv("CLOUDFLARE_API_KEY"); got != "first-key" {
			t.Fatalf("expected first node key during construction, got %q", got)
		}
		return stubDNSProvider{}, nil
	})
	if err != nil {
		t.Fatalf("first provider: %v", err)
	}

	_, err = newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "second-token",
	}, func(string) (challenge.Provider, error) {
		if _, leaked := os.LookupEnv("CLOUDFLARE_EMAIL"); leaked {
			t.Fatal("first node CLOUDFLARE_EMAIL leaked into second node provider")
		}
		if _, leaked := os.LookupEnv("CLOUDFLARE_API_KEY"); leaked {
			t.Fatal("first node CLOUDFLARE_API_KEY leaked into second node provider")
		}
		if got := os.Getenv("CF_DNS_API_TOKEN"); got != "second-token" {
			t.Fatalf("expected second node token, got %q", got)
		}
		return stubDNSProvider{}, nil
	})
	if err != nil {
		t.Fatalf("second provider: %v", err)
	}

	for _, key := range []string{"CLOUDFLARE_EMAIL", "CLOUDFLARE_API_KEY", "CF_DNS_API_TOKEN"} {
		if _, exists := os.LookupEnv(key); exists {
			t.Fatalf("expected %s to be removed after provider construction", key)
		}
	}
}

func TestNewScopedDNSProviderRestoresProcessEnv(t *testing.T) {
	t.Setenv("CF_DNS_API_TOKEN", "process-token")

	_, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "node-token",
	}, func(string) (challenge.Provider, error) {
		if got := os.Getenv("CF_DNS_API_TOKEN"); got != "node-token" {
			t.Fatalf("expected node token to override process env, got %q", got)
		}
		return stubDNSProvider{}, nil
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if got := os.Getenv("CF_DNS_API_TOKEN"); got != "process-token" {
		t.Fatalf("expected process token to be restored, got %q", got)
	}
}

func TestNewScopedDNSProviderRestoresEnvOnFactoryError(t *testing.T) {
	unsetForTest(t, "CF_DNS_API_TOKEN")

	_, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "node-token",
	}, func(string) (challenge.Provider, error) {
		return nil, fmt.Errorf("boom")
	})
	if err == nil {
		t.Fatal("expected factory error to be returned")
	}
	if _, exists := os.LookupEnv("CF_DNS_API_TOKEN"); exists {
		t.Fatal("expected node token to be removed after factory error")
	}
}

func TestNewScopedDNSProviderSerializesConcurrentNodes(t *testing.T) {
	unsetForTest(t, "CF_DNS_API_TOKEN")

	var wg sync.WaitGroup
	errs := make(chan error, 16)
	for i := 0; i < 16; i++ {
		token := fmt.Sprintf("token-%d", i)
		wg.Add(1)
		go func() {
			defer wg.Done()
			_, err := newScopedDNSProvider("cloudflare", map[string]string{
				"CF_DNS_API_TOKEN": token,
			}, func(string) (challenge.Provider, error) {
				time.Sleep(time.Millisecond)
				if got := os.Getenv("CF_DNS_API_TOKEN"); got != token {
					return nil, fmt.Errorf("expected %q, got %q", token, got)
				}
				return stubDNSProvider{}, nil
			})
			errs <- err
		}()
	}
	wg.Wait()
	close(errs)
	for err := range errs {
		if err != nil {
			t.Fatal(err)
		}
	}
}

// unsetForTest clears keys for the test and puts back whatever the process
// had afterwards, so a developer's own CLOUDFLARE_* shell variables survive.
func unsetForTest(t *testing.T, keys ...string) {
	t.Helper()
	for _, key := range keys {
		t.Setenv(key, "")
		if err := os.Unsetenv(key); err != nil {
			t.Fatalf("unset %s: %v", key, err)
		}
	}
}

func TestNewScopedDNSProviderIsolatesCloudflareProcessEnv(t *testing.T) {
	staleVars := map[string]string{
		"CF_API_KEY":                    "stale-global-key",
		"CLOUDFLARE_EMAIL":              "stale@example.com",
		"CLOUDFLARE_API_KEY":            "stale-cf-key",
		"CF_API_EMAIL":                  "stale-alt@example.com",
		"CLOUDFLARE_DNS_API_TOKEN":      "stale-higher-precedence-token",
		"CLOUDFLARE_ZONE_API_TOKEN":     "stale-zone-token",
		"CF_ZONE_API_TOKEN":             "stale-cf-zone-token",
		"CLOUDFLARE_API_KEY_FILE":       "/tmp/stale-key-file",
		"CLOUDFLARE_DNS_API_TOKEN_FILE": "/tmp/stale-token-file",
	}
	for key, val := range staleVars {
		t.Setenv(key, val)
	}
	t.Setenv("CLOUDFLARE_TTL", "180")
	unsetForTest(t, "CF_DNS_API_TOKEN")

	_, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "cfat_node_token",
	}, func(string) (challenge.Provider, error) {
		if got := os.Getenv("CF_DNS_API_TOKEN"); got != "cfat_node_token" {
			t.Fatalf("expected node CF_DNS_API_TOKEN, got %q", got)
		}
		for key := range staleVars {
			if got, leaked := os.LookupEnv(key); leaked {
				t.Fatalf("process env %s=%q leaked into cloudflare provider", key, got)
			}
		}
		if got := os.Getenv("CLOUDFLARE_TTL"); got != "180" {
			t.Fatalf("expected non-credential CLOUDFLARE_TTL to remain visible, got %q", got)
		}
		return stubDNSProvider{}, nil
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}

	for key, want := range staleVars {
		if got := os.Getenv(key); got != want {
			t.Fatalf("expected process env %s=%q to be restored, got %q", key, want, got)
		}
	}
	if _, exists := os.LookupEnv("CF_DNS_API_TOKEN"); exists {
		t.Fatal("expected node CF_DNS_API_TOKEN to be removed after construction")
	}
}

func TestNewScopedDNSProviderKeepsProcessCredentialsWhenDNSEnvHasNoCredentials(t *testing.T) {
	unsetForTest(t, "CLOUDFLARE_EMAIL", "CF_API_EMAIL", "CLOUDFLARE_API_KEY", "CF_API_KEY", "CLOUDFLARE_DNS_API_TOKEN")
	t.Setenv("CF_DNS_API_TOKEN", "process-token")

	for _, envs := range []map[string]string{nil, {}, {"CLOUDFLARE_TTL": "240"}} {
		_, err := newScopedDNSProvider("cloudflare", envs, func(string) (challenge.Provider, error) {
			if got := os.Getenv("CF_DNS_API_TOKEN"); got != "process-token" {
				t.Fatalf("expected process CF_DNS_API_TOKEN to remain available for envs=%v, got %q", envs, got)
			}
			return stubDNSProvider{}, nil
		})
		if err != nil {
			t.Fatalf("provider with envs=%v: %v", envs, err)
		}
	}
}

func TestNewScopedDNSProviderIsolatesAliDNSProcessEnv(t *testing.T) {
	t.Setenv("ALICLOUD_SECURITY_TOKEN", "stale-sts")
	t.Setenv("ALICLOUD_RAM_ROLE", "stale-role")
	unsetForTest(t, "ALICLOUD_ACCESS_KEY", "ALICLOUD_SECRET_KEY")

	_, err := newScopedDNSProvider("alidns", map[string]string{
		"ALICLOUD_ACCESS_KEY": "node-ak",
		"ALICLOUD_SECRET_KEY": "node-sk",
	}, func(string) (challenge.Provider, error) {
		if _, leaked := os.LookupEnv("ALICLOUD_SECURITY_TOKEN"); leaked {
			t.Fatal("process ALICLOUD_SECURITY_TOKEN leaked into alidns provider")
		}
		if _, leaked := os.LookupEnv("ALICLOUD_RAM_ROLE"); leaked {
			t.Fatal("process ALICLOUD_RAM_ROLE leaked into alidns provider")
		}
		return stubDNSProvider{}, nil
	})
	if err != nil {
		t.Fatalf("provider: %v", err)
	}
	if got := os.Getenv("ALICLOUD_SECURITY_TOKEN"); got != "stale-sts" {
		t.Fatalf("expected ALICLOUD_SECURITY_TOKEN to be restored, got %q", got)
	}
	if got := os.Getenv("ALICLOUD_RAM_ROLE"); got != "stale-role" {
		t.Fatalf("expected ALICLOUD_RAM_ROLE to be restored, got %q", got)
	}
}

func TestNewScopedDNSProviderLegoCloudflareIgnoresStaleProcessGlobalKey(t *testing.T) {
	// Reproduces a systemd drop-in or .env leaving CF_API_KEY + CLOUDFLARE_EMAIL
	// in the N2X process environment while the node configures CF_DNS_API_TOKEN.
	t.Setenv("CF_API_KEY", "legacy-global-key")
	t.Setenv("CLOUDFLARE_EMAIL", "legacy@example.com")
	unsetForTest(t, "CLOUDFLARE_API_KEY", "CF_API_EMAIL", "CLOUDFLARE_DNS_API_TOKEN", "CF_DNS_API_TOKEN", "CLOUDFLARE_ZONE_API_TOKEN", "CF_ZONE_API_TOKEN")

	// With an empty CF_DNS_API_TOKEN in DNSEnv, lego must fail for missing
	// credentials instead of silently falling back to process CF_API_KEY.
	if _, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "",
	}, dns.NewDNSChallengeProviderByName); err == nil {
		t.Fatal("expected lego cloudflare provider to ignore process CF_API_KEY/CLOUDFLARE_EMAIL")
	}

	// With a real node token, lego constructs the provider cleanly and process
	// env vars are still intact afterwards.
	if _, err := newScopedDNSProvider("cloudflare", map[string]string{
		"CF_DNS_API_TOKEN": "cfat_example_account_token",
	}, dns.NewDNSChallengeProviderByName); err != nil {
		t.Fatalf("expected lego cloudflare provider to build with node token, got %v", err)
	}
	if got := os.Getenv("CF_API_KEY"); got != "legacy-global-key" {
		t.Fatalf("expected CF_API_KEY to be restored, got %q", got)
	}
	if got := os.Getenv("CLOUDFLARE_EMAIL"); got != "legacy@example.com" {
		t.Fatalf("expected CLOUDFLARE_EMAIL to be restored, got %q", got)
	}
}
