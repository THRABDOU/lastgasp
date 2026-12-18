package web

import (
	"io/fs"
	"strings"
	"testing"
)

func TestBuiltAndDistFS(t *testing.T) {
	if !Built() {
		t.Fatal("Built() = false; web/dist/index.html must be committed")
	}
	ui := DistFS()

	index, err := fs.ReadFile(ui, "index.html")
	if err != nil {
		t.Fatalf("read index.html from DistFS: %v", err)
	}
	html := string(index)
	if !strings.Contains(html, `id="root"`) {
		t.Errorf("index.html does not contain the React root: %s", html)
	}
	if strings.Contains(html, "http://") || strings.Contains(html, "https://") {
		t.Errorf("index.html references an external URL (the UI must be self-contained): %s", html)
	}
	// The script and stylesheet must be same-origin absolute /assets/ paths,
	// which is what the CSP and the Go asset handler expect.
	if !strings.Contains(html, `src="/assets/`) || !strings.Contains(html, `href="/assets/`) {
		t.Errorf("index.html does not reference built /assets/ files: %s", html)
	}

	assets, err := fs.ReadDir(ui, "assets")
	if err != nil {
		t.Fatalf("read assets dir: %v", err)
	}
	if len(assets) == 0 {
		t.Fatal("web/dist/assets is empty")
	}
	var js, css bool
	for _, a := range assets {
		name := a.Name()
		if a.IsDir() {
			t.Errorf("unexpected directory in assets: %s", name)
		}
		switch {
		case strings.HasSuffix(name, ".js"):
			js = true
		case strings.HasSuffix(name, ".css"):
			css = true
		}
	}
	if !js || !css {
		t.Errorf("assets has js=%v css=%v, want both", js, css)
	}
}

func TestDistFSRootIsDist(t *testing.T) {
	// The FS handed to the API is rooted at dist: "dist/index.html" must not
	// exist inside it, otherwise the API's fs.ReadFile(opts.UI, "index.html")
	// would look in the wrong place.
	if _, err := fs.Stat(DistFS(), "dist"); err == nil {
		t.Error("DistFS() is not rooted at dist")
	}
}
