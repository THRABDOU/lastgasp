package update

import (
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"os"
	"path/filepath"
	"runtime"
	"testing"
)

func TestVerify(t *testing.T) {
	pub, priv, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	old := PublicKey
	t.Cleanup(func() { PublicKey = old })
	PublicKey = hex.EncodeToString(pub)
	dir := t.TempDir()
	meta, sig, file := filepath.Join(dir, "update.json"), filepath.Join(dir, "update.sig"), filepath.Join(dir, "package")
	write := func(path string, data []byte) {
		if err := os.WriteFile(path, data, 0600); err != nil {
			t.Fatal(err)
		}
	}
	payload := []byte("test package")
	m := Manifest{"lastgasp.update.v1", "v1.1.0", runtime.GOOS, runtime.GOARCH, "package", fmt.Sprintf("%x", sha256.Sum256(payload))}
	data, err := json.Marshal(m)
	if err != nil {
		t.Fatal(err)
	}
	write(file, payload)
	write(meta, data)
	write(sig, ed25519.Sign(priv, data))
	for _, tc := range []struct {
		version         string
		rollback, valid bool
	}{
		{"v1.0.0", false, true}, {"v1.1.0", false, false}, {"v1.2.0", false, false}, {"v1.2.0", true, true},
	} {
		if _, err := Verify(meta, sig, file, tc.version, tc.rollback); (err == nil) != tc.valid {
			t.Fatalf("version check %+v: %v", tc, err)
		}
	}
	write(file, []byte("changed"))
	if _, err := Verify(meta, sig, file, "v1.0.0", false); err == nil {
		t.Fatal("accepted changed package")
	}
	write(file, payload)
	write(meta, append(data, ' '))
	if _, err := Verify(meta, sig, file, "v1.0.0", false); err == nil {
		t.Fatal("accepted changed manifest")
	}
}
