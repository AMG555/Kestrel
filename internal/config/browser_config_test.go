package config

import (
	"os"
	"path/filepath"
	"testing"
)

func TestBrowserNetworkCaptureDefaultsOff(t *testing.T) {
	var zero BrowserConfig
	if zero.NetworkCapture {
		t.Fatal("browser network capture must default off")
	}
	if zero.Enabled {
		t.Fatal("live browser must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Browser.Enabled || example.Browser.NetworkCapture {
		t.Fatal("config.example.yaml must ship browser disabled with network_capture false")
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`server:
  host: 127.0.0.1
  port: 8080
browser:
  enabled: true
  network_capture: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Browser.Enabled || !loaded.Browser.NetworkCapture {
		t.Fatalf("explicit browser config not loaded: %+v", loaded.Browser)
	}
}
