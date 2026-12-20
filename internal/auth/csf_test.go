package auth

import (
	"context"
	"encoding/base64"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
)

// csfTestAccount returns an account pointing at a local CSF endpoint. The
// server answers 401, which is all these tests need: the request shape is
// what is under test.
func csfTestAccount(t *testing.T, server *httptest.Server) Account {
	t.Helper()
	return Account{
		DSID:          "1234567890",
		AuthToken:     "mme-auth-token",
		URLTemplate:   server.URL + "/v3/devices/{udId}/subscriptions/features/{featureKey}",
		DeviceID:      "device-uuid",
		CSFClientInfo: "<MacBookPro13,3> <Mac OS X;27.2.1;26B131> <com.apple.AOSKit/282 (com.apple.accountsd/113)>",
	}
}

func TestFetchSubscriptionSendsAnisetteHeaders(t *testing.T) {
	request := make(chan *http.Request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request <- r.Clone(r.Context())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	account := csfTestAccount(t, server)
	anisette := map[string]string{
		"X-Apple-I-MD":       "mid",
		"X-Apple-I-MD-M":     "otp",
		"X-Apple-I-MD-RINFO": "17106176",
		// The account owns the client info and device id; anisette must not
		// replace them.
		"X-MMe-Client-Info": "stale anisette profile",
		"X-Mme-Device-Id":   "stale device id",
	}
	if _, err := FetchSubscription(context.Background(), server.Client(), account, anisette); err == nil {
		t.Fatal("FetchSubscription on HTTP 401 succeeded")
	}

	got := <-request
	for name, want := range map[string]string{
		"X-Apple-I-MD":       "mid",
		"X-Apple-I-MD-M":     "otp",
		"X-Apple-I-MD-RINFO": "17106176",
		"X-MMe-Client-Info":  account.CSFClientInfo,
		"X-Mme-Device-Id":    account.DeviceID,
		"X-Apple-DSID":       account.DSID,
		"X-MMe-Timezone":     "UTC",
		"Accept-Language":    "en-US",
	} {
		if value := got.Header.Get(name); value != want {
			t.Errorf("%s = %q, want %q", name, value, want)
		}
	}
	if want := "/v3/devices/device-uuid/subscriptions/features/networking.privacy.subscriber"; got.URL.Path != want {
		t.Errorf("path = %q, want %q", got.URL.Path, want)
	}
	wantAuth := "Basic " + base64.StdEncoding.EncodeToString([]byte(account.DSID+":"+account.AuthToken))
	if value := got.Header.Get("Authorization"); value != wantAuth {
		t.Errorf("Authorization = %q, want %q", value, wantAuth)
	}
}

func TestFetchSubscriptionWithoutAnisetteOmitsAppleMDHeaders(t *testing.T) {
	request := make(chan *http.Request, 1)
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		request <- r.Clone(r.Context())
		http.Error(w, "unauthorized", http.StatusUnauthorized)
	}))
	defer server.Close()

	account := csfTestAccount(t, server)
	if _, err := FetchSubscription(context.Background(), server.Client(), account, nil); err == nil {
		t.Fatal("FetchSubscription on HTTP 401 succeeded")
	}
	got := <-request
	for name := range got.Header {
		if strings.HasPrefix(strings.ToLower(name), "x-apple-i-md") {
			t.Errorf("unexpected %s header without anisette state", name)
		}
	}
	if value := got.Header.Get("X-MMe-Client-Info"); value != account.CSFClientInfo {
		t.Errorf("X-MMe-Client-Info = %q, want %q", value, account.CSFClientInfo)
	}
}
