package auth

import "testing"

func TestProviderClientProfileOverride(t *testing.T) {
	provider := &Provider{info: providerClientInfo{
		ClientInfo: "<MacBookPro13,3> <Mac OS X;10.12.6;16G29> <com.apple.AuthKit/1 (com.apple.akd/1.0)>",
		UserAgent:  "akd/1.0 CFNetwork/811.5.4 Darwin/16.7.0",
	}}
	if got, want := provider.ClientInfo(), provider.info.ClientInfo; got != want {
		t.Fatalf("ClientInfo() = %q, want the provider profile %q", got, want)
	}

	provider.SetClientProfile(" <MacBookPro13,3> <Mac OS X;27.2.1;26B131> ", "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0")
	if got, want := provider.ClientInfo(), "<MacBookPro13,3> <Mac OS X;27.2.1;26B131>"; got != want {
		t.Errorf("ClientInfo() = %q, want %q", got, want)
	}
	if got, want := provider.UserAgent(), "akd/1.0 CFNetwork/3896.200.61 Darwin/27.2.0"; got != want {
		t.Errorf("UserAgent() = %q, want %q", got, want)
	}
	if got, want := provider.identityHeaders()["X-MMe-Client-Info"], provider.ClientInfo(); got != want {
		t.Errorf("identityHeaders() X-MMe-Client-Info = %q, want %q", got, want)
	}

	provider.SetClientProfile("", "")
	if got, want := provider.ClientInfo(), provider.info.ClientInfo; got != want {
		t.Errorf("clearing the override left ClientInfo() = %q, want %q", got, want)
	}
}
