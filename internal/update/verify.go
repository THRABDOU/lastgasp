// Package update verifies offline release artifacts before an operator installs them.
package update

import (
	"crypto/ed25519"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"os"
	"path/filepath"
	"runtime"
	"strings"

	"golang.org/x/mod/semver"
)

// PublicKey is set at build time by the release process. Development builds
// fail closed. The downloaded bundle cannot supply its own trust anchor.
var PublicKey string

type Manifest struct {
	Schema  string `json:"schema"`
	Version string `json:"version"`
	OS      string `json:"os"`
	Arch    string `json:"arch"`
	File    string `json:"file"`
	SHA256  string `json:"sha256"`
}

func readSmall(path string, limit int64) ([]byte, error) {
	f, err := os.Open(path)
	if err != nil {
		return nil, err
	}
	defer f.Close()
	b, err := io.ReadAll(io.LimitReader(f, limit+1))
	if int64(len(b)) > limit {
		return nil, errors.New("update metadata exceeds size limit")
	}
	return b, err
}

func Verify(manifest, signature, artifact, current string, rollback bool) (Manifest, error) {
	var m Manifest
	key, err := hex.DecodeString(PublicKey)
	if err != nil || len(key) != ed25519.PublicKeySize {
		return m, errors.New("this build has no trusted update key")
	}
	data, err := readSmall(manifest, 16384)
	if err != nil {
		return m, err
	}
	sig, err := readSmall(signature, ed25519.SignatureSize)
	if err != nil {
		return m, err
	}
	if !ed25519.Verify(key, data, sig) {
		return m, errors.New("invalid update signature")
	}
	if err := json.Unmarshal(data, &m); err != nil {
		return m, err
	}
	if m.Schema != "lastgasp.update.v1" || m.OS != runtime.GOOS || m.Arch != runtime.GOARCH ||
		m.File != filepath.Base(artifact) || strings.ContainsAny(m.File, "/\\") {
		return m, errors.New("update does not match this platform or artifact")
	}
	if !semver.IsValid(current) || semver.Canonical(m.Version) != m.Version || semver.Prerelease(m.Version) != "" {
		return m, errors.New("invalid release version")
	}
	order := semver.Compare(m.Version, current)
	if (!rollback && order <= 0) || (rollback && order >= 0) {
		return m, errors.New("unexpected version direction")
	}
	f, err := os.Open(artifact)
	if err != nil {
		return m, err
	}
	defer f.Close()
	info, err := f.Stat()
	if err != nil || !info.Mode().IsRegular() {
		return m, errors.New("expected a regular artifact file")
	}
	sum := sha256.New()
	if _, err := io.Copy(sum, f); err != nil {
		return m, err
	}
	if fmt.Sprintf("%x", sum.Sum(nil)) != m.SHA256 {
		return m, errors.New("artifact checksum mismatch")
	}
	return m, nil
}
