package node

import (
	"fmt"
	"os"
	"strings"
	"sync"

	"github.com/go-acme/lego/v4/challenge"
)

// lego DNS providers read their credentials from the process environment
// while they are constructed. Each node carries its own DNSEnv, so writing
// it with a bare os.Setenv lets one node's credentials leak into the next
// provider, and pre-existing process environment variables (for example a
// legacy systemd drop-in or .env file) can also override the node's DNSEnv:
// Cloudflare, for one, prefers CLOUDFLARE_EMAIL/API_KEY over a token and
// CLOUDFLARE_* names over CF_* names, so a leftover key silently wins over
// the token the node configured. The variables are therefore applied only for
// the duration of the construction, under a lock shared by every node, with
// competing process credential variables temporarily cleared and restored
// afterwards.
var dnsEnvMu sync.Mutex

// providerCredentialEnvKeys lists the base credential environment variable
// names inspected by lego DNS providers that support multiple auth modes or
// aliases. lego's env.GetOrFile also reads "<NAME>_FILE" for each entry.
var providerCredentialEnvKeys = map[string][]string{
	"cloudflare": {
		"CLOUDFLARE_EMAIL",
		"CF_API_EMAIL",
		"CLOUDFLARE_API_KEY",
		"CF_API_KEY",
		"CLOUDFLARE_DNS_API_TOKEN",
		"CF_DNS_API_TOKEN",
		"CLOUDFLARE_ZONE_API_TOKEN",
		"CF_ZONE_API_TOKEN",
	},
	"alidns": {
		"ALICLOUD_ACCESS_KEY",
		"ALICLOUD_SECRET_KEY",
		"ALICLOUD_SECURITY_TOKEN",
		"ALICLOUD_RAM_ROLE",
	},
}

type dnsProviderFactory func(name string) (challenge.Provider, error)

func newScopedDNSProvider(
	name string,
	envs map[string]string,
	factory dnsProviderFactory,
) (challenge.Provider, error) {
	dnsEnvMu.Lock()
	defer dnsEnvMu.Unlock()

	unsetKeys := conflictingProcessEnvKeys(name, envs)
	restore, err := applyScopedEnv(envs, unsetKeys)
	defer restore()
	if err != nil {
		return nil, err
	}
	return factory(name)
}

// conflictingProcessEnvKeys returns credential variables for provider that
// must be temporarily unset from the process environment so they cannot shadow
// credentials explicitly supplied in envs. If envs supplies no credentials for
// provider (e.g. empty DNSEnv or tuning-only keys), nil is returned so process
// environment credentials continue to work.
func conflictingProcessEnvKeys(provider string, envs map[string]string) []string {
	if len(envs) == 0 {
		return nil
	}
	baseKeys := providerCredentialEnvKeys[strings.ToLower(strings.TrimSpace(provider))]
	if len(baseKeys) == 0 {
		return nil
	}
	candidates := make([]string, 0, len(baseKeys)*2)
	suppliesCredential := false
	for _, base := range baseKeys {
		for _, key := range [2]string{base, base + "_FILE"} {
			if _, ok := envs[key]; ok {
				suppliesCredential = true
			} else {
				candidates = append(candidates, key)
			}
		}
	}
	if !suppliesCredential {
		return nil
	}
	return candidates
}

type savedEnv struct {
	value   string
	existed bool
}

// applyScopedEnv temporarily unsets unsetKeys (which must be disjoint from
// envs), sets envs, and returns a func that puts every touched key back to
// its previous state. The restore func is valid even on error, so a
// half-applied set is still rolled back.
func applyScopedEnv(envs map[string]string, unsetKeys []string) (func(), error) {
	previous := make(map[string]savedEnv, len(envs)+len(unsetKeys))
	restore := func() {
		for key, saved := range previous {
			if saved.existed {
				_ = os.Setenv(key, saved.value)
			} else {
				_ = os.Unsetenv(key)
			}
		}
	}
	for _, key := range unsetKeys {
		old, existed := os.LookupEnv(key)
		if !existed {
			continue
		}
		previous[key] = savedEnv{value: old, existed: true}
		if err := os.Unsetenv(key); err != nil {
			return restore, fmt.Errorf("unset dns env %q: %w", key, err)
		}
	}
	for key, value := range envs {
		old, existed := os.LookupEnv(key)
		previous[key] = savedEnv{value: old, existed: existed}
		if err := os.Setenv(key, value); err != nil {
			return restore, fmt.Errorf("set dns env %q: %w", key, err)
		}
	}
	return restore, nil
}
