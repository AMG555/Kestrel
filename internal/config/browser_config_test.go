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
	if zero.NetworkCaptureToTraffic {
		t.Fatal("browser network export must default off")
	}
	if zero.AuthCaptureEnabled {
		t.Fatal("browser authenticated capture must default off")
	}

	example, err := Load(filepath.Join("..", "..", "config.example.yaml"))
	if err != nil {
		t.Fatal(err)
	}
	if example.Browser.Enabled || example.Browser.NetworkCapture || example.Browser.NetworkCaptureToTraffic || example.Browser.AuthCaptureEnabled {
		t.Fatal("config.example.yaml must ship browser disabled with capture and auth capture false")
	}

	path := filepath.Join(t.TempDir(), "config.yaml")
	if err := os.WriteFile(path, []byte(`server:
  host: 127.0.0.1
  port: 8080
browser:
  enabled: true
  network_capture: true
  network_capture_to_traffic: true
  auth_capture_enabled: true
`), 0o600); err != nil {
		t.Fatal(err)
	}
	loaded, err := Load(path)
	if err != nil {
		t.Fatal(err)
	}
	if !loaded.Browser.Enabled || !loaded.Browser.NetworkCapture || !loaded.Browser.NetworkCaptureToTraffic || !loaded.Browser.AuthCaptureEnabled {
		t.Fatalf("explicit browser config not loaded: %+v", loaded.Browser)
	}
}
