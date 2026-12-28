package skillpackage

import (
	"fmt"
	"os"
	"path/filepath"
	"strings"
)

// ResolveSkillDir returns the path to a skill package directory after ensuring
// the skill identifier is a single safe path segment contained in skillsRoot.
func ResolveSkillDir(skillsRoot, skillID string) (string, error) {
	skillID = strings.TrimSpace(skillID)
	if skillID == "" || skillID == "." || skillID == ".." ||
		strings.HasPrefix(skillID, ".") ||
		strings.ContainsAny(skillID, `/\`+"\x00") ||
		filepath.Base(skillID) != skillID {
		return "", fmt.Errorf("invalid skill id %q", skillID)
	}
	cleanRoot := filepath.Clean(skillsRoot)
	abs := filepath.Join(cleanRoot, skillID)
	rel, err := filepath.Rel(cleanRoot, abs)
	if err != nil || rel == ".." || strings.HasPrefix(rel, ".."+string(filepath.Separator)) {
		return "", fmt.Errorf("skill id escapes skills directory: %q", skillID)
	}
	if st, err := os.Lstat(abs); err == nil && st.Mode()&os.ModeSymlink != 0 {
		return "", fmt.Errorf("skill %q must not be a symlink", skillID)
	}
	return abs, nil
}

// ResolveSKILLPath returns SKILL.md path or error if missing.
func ResolveSKILLPath(skillPath string) (string, error) {
	md := filepath.Join(skillPath, "SKILL.md")
	if st, err := os.Stat(md); err != nil || st.IsDir() {
		return "", fmt.Errorf("missing SKILL.md in %q (Agent Skills standard)", filepath.Base(skillPath))
	}
	return md, nil
}

// SkillsRootFromConfig resolves cfg.SkillsDir relative to the config file directory.
func SkillsRootFromConfig(skillsDir string, configPath string) string {
	if skillsDir == "" {
		skillsDir = "skills"
	}
	configDir := filepath.Dir(configPath)
	if !filepath.IsAbs(skillsDir) {
		skillsDir = filepath.Join(configDir, skillsDir)
	}
	return skillsDir
}

// DirLister lists skill package directory names under SkillsRoot.
type DirLister struct {
	SkillsRoot string
}

// ListSkills returns skill package directory names that contain SKILL.md.
func (d DirLister) ListSkills() ([]string, error) {
	return ListSkillDirNames(d.SkillsRoot)
}

// ListSkillDirNames returns subdirectory names under skillsRoot that contain SKILL.md.
func ListSkillDirNames(skillsRoot string) ([]string, error) {
	if _, err := os.Stat(skillsRoot); os.IsNotExist(err) {
		return nil, nil
	}
	entries, err := os.ReadDir(skillsRoot)
	if err != nil {
		return nil, fmt.Errorf("read skills directory: %w", err)
	}
	var names []string
	for _, entry := range entries {
		if !entry.IsDir() || strings.HasPrefix(entry.Name(), ".") {
			continue
		}
		skillPath := filepath.Join(skillsRoot, entry.Name())
		if _, err := ResolveSKILLPath(skillPath); err == nil {
			names = append(names, entry.Name())
		}
	}
	return names, nil
}
