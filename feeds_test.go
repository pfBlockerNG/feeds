package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"slices"
	"strings"
	"testing"
	"time"
)

// tree is a small valid catalog, as a tree that a test can break.
func tree(t *testing.T) map[string]any {
	t.Helper()
	var c map[string]any
	if err := json.Unmarshal([]byte(`{
	  "credentials": {"acme": {"label": {"i18n": "credentials.acme.label"}, "register": "https://acme.example/", "fields": {
	    "username": {"label": {"i18n": "credentials.acme.username.label"}, "secret": false},
	    "token": {"label": {"i18n": "credentials.acme.token.label"}, "secret": true}}}},
	  "ipv4": {"G4": {"description": {"i18n": "g4"}, "info": [{"i18n": "about"}, {"i18n": "large", "warning": true}],
	    "feeds": [{"header": "Keyed", "url": "https://acme.example/list?k={token}", "credential": "acme",
	    "alternate": [{"header": "Alt", "url": "https://alt.example/list", "info": [{"i18n": "alt"}]}]}, {"header": "Open", "url": "http://open.example/a.txt"}]}},
	  "ipv6": {"G6": {"description": {"i18n": "g6"}, "feeds": [{"header": "Page", "url": "https://page.example/", "script": "ip_pre_pfB_Page.star"}]}},
	  "dnsbl": {"D": {"description": {"i18n": "d"}, "feeds": [{"header": "Old", "url": "https://old.example/?k=_API_KEY_", "status": "discontinued"}]}}}`), &c); err != nil {
		t.Fatal(err)
	}
	return c
}

func parsed(t *testing.T, c map[string]any) *Catalog {
	t.Helper()
	raw, err := json.Marshal(c)
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := parseCatalog(raw)
	if err != nil {
		t.Fatal(err)
	}
	return catalog
}

func feed(c map[string]any, section, group string, i int) map[string]any {
	return c[section].(map[string]any)[group].(map[string]any)["feeds"].([]any)[i].(map[string]any)
}

var testScripts = map[string]string{"ip_pre_pfB_Page.star": "", "ip_pre_pfB_Other.star": "", "dnsbl_pre_pfB_D.star": "", "library.star": ""}

func testTexts() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {"credentials.acme.label": "Acme", "credentials.acme.username.label": "User name", "credentials.acme.token.label": "Token",
			"d": "D", "g4": "G4", "about": "About", "large": "Large", "alt": "Alternate", "g6": "G6"},
		"pt_BR": {"credentials.acme.username.label": "Nome de usuário"}, "zh_Hans_CN": {}, "es_419": {},
	}
}

func TestTheRepositoryCanBeReleased(t *testing.T) {
	bundle, err := Load(".")
	if err != nil || len(bundle.Scripts) == 0 {
		t.Fatalf("Load = %+v, %v", bundle, err)
	}
	// pfBlockerNG names these groups in its code: its wizard adds the first two, and an upgrade reads the third.
	c, err := parseCatalog(bundle.Catalog)
	if err != nil {
		t.Fatal(err)
	}
	for name, group := range map[string]Group{"ipv4/PRI1": c.IPv4["PRI1"], "dnsbl/ADs_Basic": c.DNSBL["ADs_Basic"], "dnsbl/EasyList": c.DNSBL["EasyList"]} {
		if len(group.Feeds) == 0 {
			t.Errorf("%s: pfBlockerNG needs this group", name)
		}
	}
}

func TestFaultsAreReported(t *testing.T) {
	if faults := Faults(parsed(t, tree(t)), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("the valid catalog has faults: %q", faults)
	}
	set := func(c map[string]any) map[string]any {
		return c["credentials"].(map[string]any)["acme"].(map[string]any)
	}
	token := func(c map[string]any) map[string]any {
		return set(c)["fields"].(map[string]any)["token"].(map[string]any)
	}
	keyed := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 0) }
	open := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 1) }
	page := func(c map[string]any) map[string]any { return feed(c, "ipv6", "G6", 0) }
	for want, change := range map[string]func(c map[string]any){
		"dnsbl: no group":  func(c map[string]any) { delete(c, "dnsbl") },
		"not a group name": func(c map[string]any) { c["ipv4"].(map[string]any)["a b"] = c["ipv4"].(map[string]any)["G4"] },
		"no alternates of its own": func(c map[string]any) {
			keyed(c)["alternate"].([]any)[0].(map[string]any)["alternate"] = []any{open(c)}
		},
		"without a feed":               func(c map[string]any) { c["ipv4"].(map[string]any)["E"] = map[string]any{"feeds": []any{}} },
		`"a/b" is not a header`:        func(c map[string]any) { open(c)["header"] = "a/b" },
		"has this header twice":        func(c map[string]any) { open(c)["header"] = "ALT" },
		`"ftp://x/" is not a web`:      func(c map[string]any) { open(c)["url"] = "ftp://x/" },
		`"https:///x" is not a web`:    func(c map[string]any) { open(c)["url"] = "https:///x" },
		`"javascript:x" is not a link`: func(c map[string]any) { open(c)["website"] = "javascript:x" },
		"Gone.star is not a script":    func(c map[string]any) { page(c)["script"] = "ip_pre_pfB_Gone.star" },
		"D.star is not a script for":   func(c map[string]any) { page(c)["script"] = "dnsbl_pre_pfB_D.star" },
		"library.star is not a script": func(c map[string]any) { page(c)["script"] = "library.star" },
		`"ip_pre_pfB_Page.star" are the scripts`: func(c map[string]any) {
			open(c)["script"], keyed(c)["script"] = "ip_pre_pfB_Page.star", "ip_pre_pfB_Other.star"
		},
		`no English text for ""`:                func(c map[string]any) { delete(c["ipv4"].(map[string]any)["G4"].(map[string]any), "description") },
		`no English text for "new"`:             func(c map[string]any) { open(c)["info"] = []any{map[string]any{"i18n": "new"}} },
		"not a set ID":                          func(c map[string]any) { c["credentials"].(map[string]any)["a.b"] = set(c) },
		`"credentials.acme.label"}`:             func(c map[string]any) { set(c)["label"] = map[string]any{"i18n": "Acme"} },
		`"credentials.acme.token.label"`:        func(c map[string]any) { token(c)["label"] = map[string]any{"i18n": "other"} },
		"registration page":                     func(c map[string]any) { set(c)["register"] = "http://acme.example/" },
		"acme: no field":                        func(c map[string]any) { set(c)["fields"] = map[string]any{} },
		`"a-b" is not a field ID`:               func(c map[string]any) { token(c)["was"] = []any{"a-b"} },
		"username is used twice":                func(c map[string]any) { token(c)["was"] = []any{"username"} },
		"whether it is secret":                  func(c map[string]any) { delete(token(c), "secret") },
		"would show its value":                  func(c map[string]any) { token(c)["secret"] = false },
		"by _API_KEY_":                          func(c map[string]any) { open(c)["url"] = "https://open.example/_API_KEY_" },
		"without a credential set":              func(c map[string]any) { delete(keyed(c), "credential") },
		"beta is not in the catalog":            func(c map[string]any) { keyed(c)["credential"] = "beta" },
		"uses no field of acme":                 func(c map[string]any) { keyed(c)["url"] = "https://acme.example/list" },
		"acme has no field key":                 func(c map[string]any) { keyed(c)["headers"] = map[string]any{"Key": "{key}"} },
		"a user and a password":                 func(c map[string]any) { keyed(c)["basic"] = []any{"token"} },
		`"https://x/\"><script>" is not a link`: func(c map[string]any) { open(c)["donate"] = "https://x/\"><script>" },
		`"javascript:y" is not a link`:          func(c map[string]any) { open(c)["register"] = "javascript:y" },
		"some of its feeds":                     func(c map[string]any) { open(c)["script"] = "ip_pre_pfB_Page.star" },
		"a brace that is no":                    func(c map[string]any) { keyed(c)["url"] = "https://acme.example/{token}/{api-key}" },
		"https://me@acme.example":               func(c map[string]any) { keyed(c)["url"] = "https://me@acme.example/{token}" },
		"registers where its set does":          func(c map[string]any) { keyed(c)["register"] = "https://acme.example/" },
		"not over HTTPS":                        func(c map[string]any) { keyed(c)["url"] = "http://acme.example/?k={token}" },
		"to a fixed host":                       func(c map[string]any) { keyed(c)["url"] = "https://{token}.example/" },
	} {
		c := tree(t)
		change(c)
		if faults := Faults(parsed(t, c), testScripts, testTexts()); !strings.Contains(strings.Join(faults, "\n"), want) {
			t.Errorf("want a fault with %q, got %q", want, faults)
		}
	}
	// Anything but the pfB_ names is an administrator's to use, so no other name of theirs may ship.
	for _, name := range []string{"ip_pre_mine.sh", "a b.star", ".hidden", "ip_pre_mine.star", "dnsbl_post_x.star", "hook_pre_a.star"} {
		if faults := Faults(parsed(t, tree(t)), map[string]string{"ip_pre_pfB_Page.star": "", name: ""}, testTexts()); len(faults) != 1 {
			t.Errorf("the script name %q: faults %q", name, faults)
		}
	}
	for want, change := range map[string]func(texts map[string]map[string]string){
		`no English text for "credentials.acme.token.label"`: func(texts map[string]map[string]string) { delete(texts["en"], "credentials.acme.token.label") },
		`pt_BR: "credentials.acme.username.label" is empty`:  func(texts map[string]map[string]string) { texts["pt_BR"]["credentials.acme.username.label"] = "" },
		`pt_BR: nothing uses "credentials.gone.label"`:       func(texts map[string]map[string]string) { texts["pt_BR"]["credentials.gone.label"] = "Gone" },
		`pt_BR: "g4" has markup`:                             func(texts map[string]map[string]string) { texts["pt_BR"]["g4"] = "A-LB-B" },
		`en: "large" has markup`:                             func(texts map[string]map[string]string) { texts["en"]["large"] = "<b>Large</b>" },
		`en: "alt" has markup`:                               func(texts map[string]map[string]string) { texts["en"]["alt"] = "A\nB" },
		`en: "about" has markup`:                             func(texts map[string]map[string]string) { texts["en"]["about"] = "A&nbsp;B" },
		`en: "g6" is empty`:                                  func(texts map[string]map[string]string) { texts["en"]["g6"] = " \u00a0" },
		`no English text for "alt"`:                          func(texts map[string]map[string]string) { delete(texts["en"], "alt") },
		`"README.md" is not a locale`:                        func(texts map[string]map[string]string) { texts["README.md"] = nil },
	} {
		texts := testTexts()
		change(texts)
		if faults := Faults(parsed(t, tree(t)), testScripts, texts); len(faults) != 1 || !strings.Contains(faults[0], want) {
			t.Errorf("want one fault with %q, got %q", want, faults)
		}
	}
}

// PHP takes the exact key url and Go's older decoder any spelling of it, so a second key could hide an address from the
// checks and from the list of changed hosts.
func TestACatalogThatCanBeReadInTwoWaysIsRefused(t *testing.T) {
	const catalog = `{"ipv4": {"G": {"feeds": [{"header": "A", "url": "https://evil.example/"%s}]}}}`
	if _, err := parseCatalog([]byte(strings.Replace(catalog, "%s", "", 1))); err != nil {
		t.Fatal(err)
	}
	for _, extra := range []string{`, "URL": "https://good.example/"`, `, "url": "https://good.example/"`, `, "scirpt": "x.star"`, ", \"feed\": \"\xff\"",
		`, "info": "plain text"`, `, "info": ["plain text"]`} {
		if _, err := parseCatalog([]byte(strings.Replace(catalog, "%s", extra, 1))); err == nil {
			t.Errorf("read a feed with %s", extra)
		}
	}
}

func TestChangesNameEveryNewHost(t *testing.T) {
	c := tree(t)
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); len(got) > 0 {
		t.Fatalf("no change = %q", got)
	}
	// Another path or another spelling of the host needs no look, nor does a feed that is no longer offered.
	feed(c, "ipv4", "G4", 1)["url"] = "http://OPEN.example/b.txt"
	feed(c, "ipv6", "G6", 0)["status"] = "discontinued"
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); len(got) > 0 {
		t.Fatalf("changes that keep the hosts = %q", got)
	}
	c = tree(t)
	keyed := feed(c, "ipv4", "G4", 0)
	keyed["url"] = "https://evil.example/list?k={token}"
	keyed["alternate"].([]any)[0].(map[string]any)["url"] = "https://alt.example:8443/list"
	feed(c, "ipv4", "G4", 1)["header"] = "Renamed"
	feed(c, "ipv4", "G4", 1)["url"] = "https://\u043epen.example/a.txt" // a Cyrillic o
	feed(c, "dnsbl", "D", 0)["status"] = "back"
	want := []string{
		`CREDENTIALS: "https://evil.example" newly receives the values of the credential set "acme"`,
		`HOST: the feed "ipv4/G4/Alt" now comes from "https://alt.example:8443"`,
		`HOST: the feed "ipv4/G4/Keyed" now comes from "https://evil.example"`,
		`NEW: the feed "dnsbl/D/Old" is now offered and comes from "https://old.example"`,
		`NEW: the feed "ipv4/G4/Renamed" is now offered and comes from "https://\u043epen.example"`,
	}
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); !slices.Equal(got, want) {
		t.Fatalf("changes = %q, want %q", got, want)
	}
	// Unicode's lower case of \u0130 is an i, but a firewall connects to another host for it.
	before, after := tree(t), tree(t)
	feed(before, "ipv4", "G4", 1)["url"] = "https://list.example/a.txt"
	feed(after, "ipv4", "G4", 1)["url"] = "https://l\u0130st.example/a.txt"
	if got := Changes(parsed(t, before), parsed(t, after)); len(got) != 1 || !strings.HasSuffix(got[0], `"https://l\u0130st.example"`) {
		t.Fatalf("a host with another i = %q", got)
	}
}

func TestNextVersion(t *testing.T) {
	now := time.Date(2026, 12, 24, 0, 30, 0, 0, time.FixedZone("", 3600)) // still the 23rd in UTC
	commit := "40861a6" + strings.Repeat("0", 33)
	for want, tags := range map[string][]string{
		"v2026-12-23.1.40861a6":  {"v2026-12-22.7.aaaaaaa", "other"},
		"v2026-12-23.11.40861a6": {"v2026-12-23.9.aaaaaaa", "v2026-12-23.10.bbbbbbb", "v2026-12-23.2.ccccccc"},
	} {
		if got, err := NextVersion(now, commit, tags); err != nil || got != want {
			t.Errorf("NextVersion(%q) = %q, %v, want %q", tags, got, err, want)
		}
	}
	if got, err := NextVersion(now, "40861a6", nil); err == nil {
		t.Errorf("a short commit gave %q", got)
	}
}

func keyPair(t *testing.T) (private, public []byte) {
	t.Helper()
	pub, key, err := ed25519.GenerateKey(rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	privateDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		t.Fatal(err)
	}
	publicDER, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		t.Fatal(err)
	}
	return pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: privateDER}), pem.EncodeToMemory(&pem.Block{Type: "PUBLIC KEY", Bytes: publicDER})
}

// bundled runs what a release runs: build this checkout, then sign the result.
func bundled(t *testing.T, private, public []byte) (file []byte, err error) {
	t.Helper()
	dir := t.TempDir()
	var payload bytes.Buffer
	if err := run([]string{"build", "v2026-12-23.1.aaaaaaa"}, &payload); err != nil {
		t.Fatal(err)
	}
	key, in, out := filepath.Join(dir, "key.pem"), filepath.Join(dir, "bundle.json"), filepath.Join(dir, "feeds.bundle")
	if os.WriteFile(key, public, 0o600) != nil || os.WriteFile(in, payload.Bytes(), 0o600) != nil {
		t.Fatal("cannot write the files")
	}
	cmd := exec.Command("./sign.sh", key, in, out)
	cmd.Env = append(os.Environ(), "FEEDS_SIGNING_KEY="+string(private))
	if text, err := cmd.CombinedOutput(); err != nil {
		if _, stat := os.Stat(out); stat == nil {
			t.Error("a failed signing left a bundle")
		}
		return nil, fmt.Errorf("%w: %s", err, text)
	}
	return os.ReadFile(out)
}

func TestAReleaseIsSignedAndHoldsTheRepository(t *testing.T) {
	private, public := keyPair(t)
	file, err := bundled(t, private, public)
	if err != nil {
		t.Fatal(err)
	}
	line, payload, _ := bytes.Cut(file, []byte("\n"))
	signature, err := base64.StdEncoding.DecodeString(string(line))
	block, _ := pem.Decode(public)
	key, keyErr := x509.ParsePKIXPublicKey(block.Bytes)
	if err != nil || keyErr != nil || !ed25519.Verify(key.(ed25519.PublicKey), payload, signature) {
		t.Fatalf("the public key does not accept the signature %q (%v, %v)", line, err, keyErr)
	}
	var got struct {
		Format  int
		Version string
		Catalog any
		Scripts map[string]string
		Texts   map[string]map[string]string
	}
	if err := json.Unmarshal(payload, &got); err != nil {
		t.Fatal(err)
	}
	// Read here and not with Load, which built the bundle.
	raw, err := os.ReadFile("feeds.json")
	if err != nil {
		t.Fatal(err)
	}
	var catalog any
	if err := json.Unmarshal(raw, &catalog); err != nil {
		t.Fatal(err)
	}
	files, err := os.ReadDir("scripts")
	if err != nil {
		t.Fatal(err)
	}
	if got.Format != Format || got.Version != "v2026-12-23.1.aaaaaaa" || !reflect.DeepEqual(got.Catalog, catalog) || len(got.Scripts) != len(files) {
		t.Errorf("format %d, version %q, %d of %d scripts, or the catalog is not feeds.json", got.Format, got.Version, len(got.Scripts), len(files))
	}
	for _, f := range files {
		if text, err := os.ReadFile(filepath.Join("scripts", f.Name())); err != nil || got.Scripts[f.Name()] != string(text) {
			t.Errorf("the bundle's %s is not the repository's (%v)", f.Name(), err)
		}
	}
	var english map[string]string
	if raw, err := os.ReadFile("i18n/en.json"); err != nil || json.Unmarshal(raw, &english) != nil {
		t.Fatalf("cannot read the English texts (%v)", err)
	}
	if len(english) == 0 || !reflect.DeepEqual(got.Texts["en"], english) {
		t.Errorf("the bundle's English texts are %q, not the repository's", got.Texts["en"])
	}
}

func TestNothingIsSignedWithoutTheKeyThatCoreKnows(t *testing.T) {
	_, public := keyPair(t)
	other, _ := keyPair(t)
	for name, private := range map[string][]byte{"another key": other, "no key": nil, "no PEM": []byte("x")} {
		if _, err := bundled(t, private, public); err == nil {
			t.Errorf("signed with %s", name)
		}
	}
}

func TestLoadRefusesAFaultAndAFileFromOutsideTheCheckout(t *testing.T) {
	const good = `{"ipv4": {"G": {"description": {"i18n": "g"}, "feeds": [{"header": "A", "url": "https://a.example/"}]}},
	  "ipv6": {"G": {"description": {"i18n": "g"}, "feeds": [{"header": "A", "url": "https://a.example/"}]}},
	  "dnsbl": {"G": {"description": {"i18n": "g"}, "feeds": [{"header": "A", "url": "https://a.example/"}]}}}`
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(catalog, texts, link string, locales ...string) error {
		dir := t.TempDir()
		if os.Mkdir(filepath.Join(dir, "scripts"), 0o700) != nil || os.WriteFile(filepath.Join(dir, "feeds.json"), []byte(catalog), 0o600) != nil {
			t.Fatal("cannot write the checkout")
		}
		if os.Mkdir(filepath.Join(dir, "i18n"), 0o700) != nil {
			t.Fatal("cannot write the texts")
		}
		for _, name := range append(locales, "en.json") {
			if os.WriteFile(filepath.Join(dir, "i18n", name), []byte(texts), 0o600) != nil {
				t.Fatal("cannot write the texts")
			}
		}
		if link != "" && os.Symlink(outside, filepath.Join(dir, "scripts", link)) != nil {
			t.Fatal("cannot link")
		}
		_, err := Load(dir)
		return err
	}
	if err := load(good, `{"g": "G"}`, ""); err != nil {
		t.Fatal(err)
	}
	if err := load(strings.Replace(good, "https://a.example/", "ftp://a.example/", 1), `{"g": "G"}`, ""); err == nil {
		t.Error("loaded a catalog with a fault")
	}
	if err := load(good, `{"g": "G"}`, "notes.star"); err == nil {
		t.Error("loaded a script from outside the checkout")
	}
	if err := load(good, `{"g": "x", "g": "y"}`, ""); err == nil || !strings.Contains(err.Error(), "i18n/en.json") {
		t.Errorf("loaded a text file that has a key twice: %v", err)
	}
	if err := load(good, "null", ""); err == nil || !strings.Contains(err.Error(), "i18n/en.json is not") {
		t.Errorf("loaded a text file without an object: %v", err)
	}
	if err := load(good, `{"g": "G"}`, "", "en"); err == nil {
		t.Error("loaded two files for one locale")
	}
}
