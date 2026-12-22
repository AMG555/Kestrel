package handler

import (
	"os"
	"path/filepath"
	"sync"

	"kestrel/internal/atomicfile"
)

// configFileMu serializes complete read-modify-write transactions across
// handlers that share config.yaml. Per-handler locks cannot prevent lost
// updates when another settings page saves a different YAML section.
var configFileMu sync.Mutex

// configFilePerm is owner read/write only: config.yaml carries provider and bot
// API keys, webhook secrets, the JWT signing secret and external MCP headers.
const configFilePerm os.FileMode = 0o600

// resolveConfigPath resolves a symlink at path so atomic replacement updates the
// real config file instead of replacing the link itself. A missing path is
// returned unchanged.
func resolveConfigPath(path string) string {
	if resolved, err := filepath.EvalSymlinks(path); err == nil {
		return resolved
	}
	return path
}

// writeConfigFile atomically replaces a secret-bearing configuration file with
// owner-only permissions. A crash or concurrent reader sees the old complete
// file or the new complete file, never a truncated one.
func writeConfigFile(path string, data []byte) error {
	return atomicfile.WriteFile(resolveConfigPath(path), data, configFilePerm)
}

// backupConfigFile keeps the previous config beside it with the same owner-only
// permissions, atomically as well.
func backupConfigFile(path string, data []byte) error {
	return atomicfile.WriteFile(path+".backup", data, configFilePerm)
}
