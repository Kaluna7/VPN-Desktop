package personal

import (
	"os"
	"path/filepath"
	"testing"
)

const (
	owner = "3f0c3c5e-7a55-4c9c-9f3e-0f6a2b1c4d5e"
	other = "4f0c3c5e-7a55-4c9c-9f3e-0f6a2b1c4d5e"
)

func TestLoadReturnsOnlyTheOwnersConfigs(t *testing.T) {
	root := t.TempDir()
	dir := filepath.Join(root, owner)
	if err := os.MkdirAll(dir, 0o700); err != nil {
		t.Fatal(err)
	}
	for name, text := range map[string]string{"2-jp.conf": "jp", "1-sg.conf": "sg", "notes.txt": "no", "big.conf": string(make([]byte, maxSize+1))} {
		if err := os.WriteFile(filepath.Join(dir, name), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
	}
	got, err := Load(root, owner)
	if err != nil || len(got) != 2 || got[0] != (Config{"1-sg.conf", "sg"}) || got[1].Text != "jp" {
		t.Fatalf("got %v, %v", got, err)
	}
	for _, id := range []string{other, "", "..", "../" + owner, owner + "/.."} {
		if got, err := Load(root, id); err != nil || len(got) != 0 {
			t.Fatalf("%q got %v, %v", id, got, err)
		}
	}
	if got, _ := Load("", owner); len(got) != 0 {
		t.Fatal("an unset root must serve nothing")
	}
}
