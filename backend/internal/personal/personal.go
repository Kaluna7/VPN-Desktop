// Package personal serves WireGuard configs the operator stored for one user,
// so that user's computers get them after signing in instead of importing files.
package personal

import (
	"errors"
	"io/fs"
	"os"
	"path/filepath"
	"regexp"
	"strings"
)

const (
	maxFiles = 20
	maxSize  = 16 * 1024
)

// The directory name is the account id, never something a client sends.
var accountID = regexp.MustCompile(`^[0-9a-f]{8}(?:-[0-9a-f]{4}){3}-[0-9a-f]{12}$`)

// Config is one file as the operator stored it.
type Config struct {
	Name string `json:"name"`
	Text string `json:"text"`
}

// Load returns the .conf files in root/<userID>, in name order. An unset root
// or a user without a directory simply has none.
func Load(root, userID string) ([]Config, error) {
	out := []Config{}
	if root == "" || !accountID.MatchString(userID) {
		return out, nil
	}
	dir := filepath.Join(root, userID)
	entries, err := os.ReadDir(dir)
	if errors.Is(err, fs.ErrNotExist) {
		return out, nil
	}
	if err != nil {
		return nil, err
	}
	for _, e := range entries {
		if !e.Type().IsRegular() || !strings.HasSuffix(e.Name(), ".conf") {
			continue
		}
		info, err := e.Info()
		if err != nil || info.Size() > maxSize {
			continue
		}
		text, err := os.ReadFile(filepath.Join(dir, e.Name()))
		if err != nil {
			return nil, err
		}
		if out = append(out, Config{Name: e.Name(), Text: string(text)}); len(out) == maxFiles {
			break
		}
	}
	return out, nil
}
