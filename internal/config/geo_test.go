package config

import "testing"

func TestGeoValidateDefaultsOffline(t *testing.T) {
	var g GeoConfig
	if err := g.Validate(); err != nil {
		t.Fatal(err)
	}
	if g.Provider != GeoProviderOffline {
		t.Fatalf("provider = %q, want offline default", g.Provider)
	}
}

func TestGeoValidate(t *testing.T) {
	cases := []struct {
		name string
		cfg  GeoConfig
		ok   bool
	}{
		{"offline with db", GeoConfig{Provider: "offline", DatabasePath: "dbip.csv.gz"}, true},
		{"off", GeoConfig{Provider: "off"}, true},
		{"ipinfo with token", GeoConfig{Provider: "ipinfo", APIKey: "tok"}, true},
		{"ipinfo no token", GeoConfig{Provider: "ipinfo"}, false},
		{"freeipapi no key", GeoConfig{Provider: "freeipapi"}, true},
		{"freeipapi with key", GeoConfig{Provider: "freeipapi", APIKey: "x"}, false},
		{"dkly with key", GeoConfig{Provider: "dkly", APIKey: "k"}, true},
		{"dkly no key", GeoConfig{Provider: "dkly"}, false},
		{"offline with key", GeoConfig{Provider: "offline", APIKey: "k"}, false},
		{"dkly with db path", GeoConfig{Provider: "dkly", APIKey: "k", DatabasePath: "x.csv"}, false},
		{"unknown provider", GeoConfig{Provider: "ip-api"}, false},
		{"key whitespace", GeoConfig{Provider: "dkly", APIKey: " k"}, false},
		{"server ip public", GeoConfig{Provider: "offline", ServerIP: "8.8.8.8"}, true},
		{"server ip private", GeoConfig{Provider: "offline", ServerIP: "192.168.1.1"}, false},
		{"server ip junk", GeoConfig{Provider: "offline", ServerIP: "example.com"}, false},
	}
	for _, c := range cases {
		cfg := c.cfg
		err := cfg.Validate()
		if c.ok && err != nil {
			t.Errorf("%s: unexpected error %v", c.name, err)
		}
		if !c.ok && err == nil {
			t.Errorf("%s: accepted, want rejection", c.name)
		}
	}
}
