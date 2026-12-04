package db

import "testing"

func TestNormalizeFindingTargetEndpoint(t *testing.T) {
	endpoint, err := normalizeFindingTargetEndpoint(&FindingTargetEndpoint{
		AssetID: 7,
		Port:    8443,
		Scheme:  " HTTPS ",
	})
	if err != nil {
		t.Fatal(err)
	}
	if endpoint.AssetID != 7 || endpoint.Port != 8443 || endpoint.Scheme != "https" {
		t.Fatalf("normalized endpoint = %#v", endpoint)
	}

	for _, endpoint := range []*FindingTargetEndpoint{
		{AssetID: 0, Port: 443, Scheme: "https"},
		{AssetID: 7, Port: 0, Scheme: "https"},
		{AssetID: 7, Port: 443, Scheme: "udp"},
	} {
		if _, err := normalizeFindingTargetEndpoint(endpoint); err == nil {
			t.Fatalf("invalid endpoint accepted: %#v", endpoint)
		}
	}
}

func TestFindingEndpointInAssets(t *testing.T) {
	endpoint := &FindingTargetEndpoint{AssetID: 9, Port: 443, Scheme: "https"}
	if !findingEndpointInAssets(endpoint, []int64{8, 9}) {
		t.Fatal("matching endpoint asset must be accepted")
	}
	if findingEndpointInAssets(endpoint, []int64{8}) {
		t.Fatal("unanchored endpoint must be rejected")
	}
	if !findingEndpointInAssets(nil, nil) {
		t.Fatal("legacy finding without endpoint must remain compatible")
	}
}
