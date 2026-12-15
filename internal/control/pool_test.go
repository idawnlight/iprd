package control

import (
	"testing"
	"time"

	"iprd/internal/auth"
	"iprd/internal/relay"
)

func TestIssuanceFailure404ForcesConfigRefresh(t *testing.T) {
	now := time.Now()
	ingress := Proxy{Name: "Apple", Server: "mask.icloud.com:443", ServerName: "mask.icloud.com", ProxyURL: "https://mask.icloud.com:443", PublicKeys: [][]byte{{1}}, TokenKey: []byte("apple-key-v1")}
	ingress.ID = proxyIdentity(ingress)
	egressOld := Proxy{Name: "CloudFlare", Server: "cp4.cloudflare.com:443", ServerName: "cp4.cloudflare.com", ProxyURL: "https://cp4.cloudflare.com:443", PublicKeys: [][]byte{{2}}, TokenKey: []byte("cf-key-v1")}
	egressOld.ID = proxyIdentity(egressOld)

	m := &Manager{
		options:           Options{TokenTarget: 60},
		changed:           make(chan struct{}),
		pools:             make(map[string]*tokenPool),
		subscription:      auth.Subscription{CanUse: true, AccessToken: "tok", ExpiresAt: now.Add(time.Hour)},
		subscriptionNext:  now.Add(time.Hour),
		configurationNext: now.Add(time.Hour),
	}
	m.installConfigurationLocked(Configuration{
		Ingress: ingress, Egress: egressOld, Proxies: []Proxy{ingress, egressOld},
		FetchedAt: now, RefreshAt: now.Add(time.Hour),
	})
	// Ingress pool is already full; only the egress hop needs refill.
	m.pools[ingress.ID].tokens = make([]relay.Credential, 60)
	for i := range m.pools[ingress.ID].tokens {
		m.pools[ingress.ID].tokens[i] = relay.Credential{Authorization: "PrivateToken token=ok", ExpiresAt: now.Add(time.Hour)}
	}

	pool := m.pools[egressOld.ID]
	next, _, abort := m.recordIssuanceFailureLocked(egressOld.ID, pool, &IssuanceError{HopName: "CloudFlare", StatusCode: 404}, now)
	if !abort {
		t.Fatal("expected HTTP 404 to abort refill loop for immediate config refresh")
	}
	if !m.configurationForce {
		t.Fatal("expected HTTP 404 to set configurationForce")
	}
	if m.subscriptionForce {
		t.Fatal("expected HTTP 404 not to force subscription refresh")
	}
	if next.Sub(now) != time.Second {
		t.Fatalf("first backoff = %s, want 1s", next.Sub(now))
	}
	if delay := m.nextDelayLocked(now); delay != 0 {
		t.Fatalf("nextDelayLocked with configurationForce = %s, want 0", delay)
	}

	// If the refreshed configuration still has the same keyID, backoff is preserved.
	m.configurationForce = false
	m.installConfigurationLocked(Configuration{
		Ingress: ingress, Egress: egressOld, Proxies: []Proxy{ingress, egressOld},
		FetchedAt: now, RefreshAt: now.Add(time.Hour),
	})
	if delay := m.nextDelayLocked(now); delay <= 0 {
		t.Fatalf("expected positive backoff when keyID did not change, got %s", delay)
	}

	// Once the refreshed configuration rotates the key, a fresh pool replaces the backed-off one.
	egressNew := egressOld
	egressNew.TokenKey = []byte("cf-key-v2")
	egressNew.ID = proxyIdentity(egressNew)
	m.installConfigurationLocked(Configuration{
		Ingress: ingress, Egress: egressNew, Proxies: []Proxy{ingress, egressNew},
		FetchedAt: now, RefreshAt: now.Add(time.Hour),
	})
	if m.pools[egressOld.ID] != nil {
		t.Fatal("expected retired proxy pool to be removed")
	}
	if m.pools[egressNew.ID] == nil || !m.pools[egressNew.ID].retry.next.IsZero() {
		t.Fatal("expected rotated proxy pool to start with zero retry delay")
	}
	if delay := m.nextDelayLocked(now); delay != 0 {
		t.Fatalf("expected immediate refill for rotated proxy pool, got %s", delay)
	}
}

func TestIssuanceFailure404StaticConfigFileAndOtherCodes(t *testing.T) {
	now := time.Now()
	proxy := Proxy{ID: "hop-1", Name: "CloudFlare"}
	pool := &tokenPool{proxy: proxy}

	m := &Manager{
		options: Options{TokenTarget: 60, ConfigFile: "config.pb"},
		pools:   map[string]*tokenPool{proxy.ID: pool},
	}
	_, _, abort := m.recordIssuanceFailureLocked(proxy.ID, pool, &IssuanceError{HopName: "CloudFlare", StatusCode: 404}, now)
	if abort || m.configurationForce {
		t.Fatalf("static config-file 404: abort=%v configurationForce=%v, want false/false", abort, m.configurationForce)
	}

	m.options.ConfigFile = ""
	_, _, abort = m.recordIssuanceFailureLocked(proxy.ID, pool, &IssuanceError{HopName: "CloudFlare", StatusCode: 500}, now)
	if abort || m.configurationForce || m.subscriptionForce {
		t.Fatalf("HTTP 500: abort=%v configForce=%v subForce=%v, want all false", abort, m.configurationForce, m.subscriptionForce)
	}

	_, _, abort = m.recordIssuanceFailureLocked(proxy.ID, pool, &IssuanceError{HopName: "CloudFlare", StatusCode: 401}, now)
	if !abort || !m.configurationForce || !m.subscriptionForce {
		t.Fatalf("HTTP 401: abort=%v configForce=%v subForce=%v, want all true", abort, m.configurationForce, m.subscriptionForce)
	}
}
