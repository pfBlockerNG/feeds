package scripttest

import (
	"context"
	"io"
	"os"
	"path/filepath"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// loads says whether Core can load the script name of dir and finds a transform() in it, without running that.
func loads(t *testing.T, dir, name string) bool {
	t.Helper()
	work := t.TempDir()
	probe, in := filepath.Join(work, "probe.star"), filepath.Join(work, "in")
	text := "load(\"" + name + "\", loaded=\"transform\")\n\ndef transform(text, family):\n    return [type(loaded)]\n"
	if os.WriteFile(probe, []byte(text), 0o600) != nil || os.WriteFile(in, []byte("\n"), 0o600) != nil {
		t.Fatal("cannot write the probe")
	}
	return feedparse.RunStarPreScript(context.Background(), probe, []string{dir}, in, filepath.Join(work, "out"), io.Discard, "_v4").OK
}

func TestCoreLoadsEveryScriptAFeedCanName(t *testing.T) {
	scripts, err := filepath.Glob(filepath.Join(shippedScripts, "*_pfB_*.star"))
	if err != nil || len(scripts) == 0 {
		t.Fatalf("no scripts: %v", err)
	}
	for _, script := range scripts {
		if !loads(t, shippedScripts, filepath.Base(script)) {
			t.Errorf("Core cannot load %s", script)
		}
	}
	for text, want := range map[string]bool{"def transform(text, family):\n    return []\n": true, "def transform(:\n": false, "x = 1\n": false} {
		dir := t.TempDir()
		if err := os.WriteFile(filepath.Join(dir, "a.star"), []byte(text), 0o600); err != nil {
			t.Fatal(err)
		}
		if got := loads(t, dir, "a.star"); got != want {
			t.Errorf("loads(%q) = %v, want %v", text, got, want)
		}
	}
}
