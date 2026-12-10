package multiagent

import (
	"os"
	"path/filepath"
	"strings"
	"testing"

	"kestrel/internal/pathguard"
)

func TestPathguardGuardBlocksOperatorSecrets(t *testing.T) {
	home, err := os.UserHomeDir()
	if err != nil || home == "" {
		t.Skip("no home directory")
	}
	pol, err := pathguard.New([]string{"~/.ssh/**", "**/kestrel_deploy_key"})
	if err != nil {
		t.Fatalf("pathguard.New: %v", err)
	}
	pathguard.SetGlobal(pol)
	t.Cleanup(func() { pathguard.SetGlobal(nil) })

	refusal, blocked := pathguardDenyMessage(map[string]interface{}{"file_path": filepath.Join(home, ".ssh", "id_rsa")})
	if !blocked {
		t.Fatal("a file argument naming ~/.ssh/id_rsa must be blocked")
	}
	if !strings.Contains(refusal, "~/.ssh/**") {
		t.Fatalf("refusal should name the deny rule: %q", refusal)
	}

	if _, blocked := pathguardCommandDenyMessage("cat ~/.ssh/id_ed25519"); !blocked {
		t.Fatal("a command reading ~/.ssh/id_ed25519 must be blocked")
	}
	if _, blocked := pathguardCommandDenyMessage("tar cf - /data/config/kestrel_deploy_key"); !blocked {
		t.Fatal("a command touching the deploy key must be blocked")
	}

	if _, blocked := pathguardDenyMessage(map[string]interface{}{"file_path": "/tmp/engagement/notes.txt"}); blocked {
		t.Fatal("an ordinary engagement file must not be blocked")
	}
	if _, blocked := pathguardCommandDenyMessage("nmap -sV 10.0.0.9"); blocked {
		t.Fatal("an ordinary scan command must not be blocked")
	}

	// With the guard off (nil policy) nothing is blocked.
	pathguard.SetGlobal(nil)
	if _, blocked := pathguardDenyMessage(map[string]interface{}{"file_path": filepath.Join(home, ".ssh", "id_rsa")}); blocked {
		t.Fatal("a disabled guard must not block")
	}
	if _, blocked := pathguardCommandDenyMessage("cat ~/.ssh/id_rsa"); blocked {
		t.Fatal("a disabled guard must not block commands")
	}
}
