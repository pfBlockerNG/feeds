package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/x509"
	"encoding/json"
	"encoding/pem"
	"os"
	"path/filepath"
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
	  "ipv4": {"G4": {"feeds": [{"header": "Keyed", "url": "https://acme.example/list?k={token}", "credential": "acme",
	    "alternate": [{"header": "Alt", "url": "https://alt.example/list"}]}, {"header": "Open", "url": "http://open.example/a.txt"}]}},
	  "ipv6": {"G6": {"feeds": [{"header": "Page", "url": "https://page.example/", "script": "ip_pre_pfB_Page.star"}]}},
	  "dnsbl": {"D": {"feeds": [{"header": "Old", "url": "https://old.example/?k=_API_KEY_", "status": "discontinued"}]}}}`), &c); err != nil {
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

func TestTheRepositoryCanBeReleased(t *testing.T) {
	if _, scripts, err := Load("."); err != nil || len(scripts) == 0 {
		t.Fatalf("Load = %d scripts, %v", len(scripts), err)
	}
}

func TestFaultsAreReported(t *testing.T) {
	if faults := Faults(parsed(t, tree(t)), testScripts); len(faults) > 0 {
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
		"dnsbl: no group":              func(c map[string]any) { delete(c, "dnsbl") },
		"not a group name":             func(c map[string]any) { c["ipv4"].(map[string]any)["a b"] = c["ipv4"].(map[string]any)["G4"] },
		"without a feed":               func(c map[string]any) { c["ipv4"].(map[string]any)["E"] = map[string]any{"feeds": []any{}} },
		`"a/b" is not a header`:        func(c map[string]any) { open(c)["header"] = "a/b" },
		"has this header twice":        func(c map[string]any) { open(c)["header"] = "ALT" },
		`"ftp://x/" is not a web`:      func(c map[string]any) { open(c)["url"] = "ftp://x/" },
		`"https:///x" is not a web`:    func(c map[string]any) { open(c)["url"] = "https:///x" },
		`"javascript:x" is not a link`: func(c map[string]any) { open(c)["website"] = "javascript:x" },
		"Gone.star is not a script":    func(c map[string]any) { page(c)["script"] = "ip_pre_pfB_Gone.star" },
		"D.star is not a script for":   func(c map[string]any) { page(c)["script"] = "dnsbl_pre_pfB_D.star" },
		"library.star is not a script": func(c map[string]any) { page(c)["script"] = "library.star" },
		"a group has one script": func(c map[string]any) {
			open(c)["script"], keyed(c)["script"] = "ip_pre_pfB_Page.star", "ip_pre_pfB_Other.star"
		},
		"not a set ID":                   func(c map[string]any) { c["credentials"].(map[string]any)["a.b"] = set(c) },
		`"credentials.acme.label"}`:      func(c map[string]any) { set(c)["label"] = "Acme" },
		`"credentials.acme.token.label"`: func(c map[string]any) { token(c)["label"] = map[string]any{"i18n": "other"} },
		"registration page":              func(c map[string]any) { set(c)["register"] = "http://acme.example/" },
		"acme: no field":                 func(c map[string]any) { set(c)["fields"] = map[string]any{} },
		`"a-b" is not a field ID`:        func(c map[string]any) { token(c)["was"] = []any{"a-b"} },
		"username is used twice":         func(c map[string]any) { token(c)["was"] = []any{"username"} },
		"whether it is secret":           func(c map[string]any) { delete(token(c), "secret") },
		"would show its value":           func(c map[string]any) { token(c)["secret"] = false },
		"by _API_KEY_":                   func(c map[string]any) { open(c)["url"] = "https://open.example/_API_KEY_" },
		"without a credential set":       func(c map[string]any) { delete(keyed(c), "credential") },
		"beta is not in the catalog":     func(c map[string]any) { keyed(c)["credential"] = "beta" },
		"uses no field of acme":          func(c map[string]any) { keyed(c)["url"] = "https://acme.example/list" },
		"acme has no field key":          func(c map[string]any) { keyed(c)["headers"] = map[string]any{"Key": "{key}"} },
		"a user and a password":          func(c map[string]any) { keyed(c)["basic"] = []any{"token"} },
		"registers where its set does":   func(c map[string]any) { keyed(c)["register"] = "https://acme.example/" },
		"not over HTTPS":                 func(c map[string]any) { keyed(c)["url"] = "http://acme.example/?k={token}" },
		"to a fixed host":                func(c map[string]any) { keyed(c)["url"] = "https://{token}.example/" },
	} {
		c := tree(t)
		change(c)
		if faults := Faults(parsed(t, c), testScripts); !strings.Contains(strings.Join(faults, "\n"), want) {
			t.Errorf("want a fault with %q, got %q", want, faults)
		}
	}
	for _, name := range []string{"ip_pre_mine.sh", "a b.star", ".hidden"} {
		if faults := Faults(parsed(t, tree(t)), map[string]string{"ip_pre_pfB_Page.star": "", name: ""}); len(faults) != 1 {
			t.Errorf("the script name %q: faults %q", name, faults)
		}
	}
}

func TestChangesNameEveryNewHost(t *testing.T) {
	c := tree(t)
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); len(got) > 0 {
		t.Fatalf("no change = %q", got)
	}
	// Another path, a new feed without a key and a removed feed need no look at their host.
	feed(c, "ipv4", "G4", 1)["url"] = "http://open.example/b.txt"
	c["ipv6"].(map[string]any)["N"] = map[string]any{"feeds": []any{map[string]any{"header": "New", "url": "https://new.example/"}}}
	c["dnsbl"] = map[string]any{}
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); len(got) > 0 {
		t.Fatalf("changes that keep the hosts = %q", got)
	}
	c = tree(t)
	keyed := feed(c, "ipv4", "G4", 0)
	keyed["url"] = "https://evil.example/list?k={token}"
	keyed["alternate"].([]any)[0].(map[string]any)["url"] = "http://alt.example/list"
	c["ipv6"].(map[string]any)["N"] = map[string]any{"feeds": []any{map[string]any{"header": "New", "url": "https://new.example/{token}", "credential": "acme"}}}
	want := []string{
		`CREDENTIALS: "https://evil.example" newly receives the values of the credential set "acme"`,
		`CREDENTIALS: "https://new.example" newly receives the values of the credential set "acme"`,
		`HOST: the feed "ipv4/G4/Alt" now comes from "http://alt.example"`,
		`HOST: the feed "ipv4/G4/Keyed" now comes from "https://evil.example"`,
	}
	if got := Changes(parsed(t, tree(t)), parsed(t, c)); !slices.Equal(got, want) {
		t.Fatalf("changes = %q, want %q", got, want)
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

// The commands a release runs: build this checkout, then sign the result.
func TestAReleaseCanBeOpenedAndHoldsTheRepository(t *testing.T) {
	private, public := keyPair(t)
	var payload, file bytes.Buffer
	if err := run([]string{"build", strings.Repeat("a", 40)}, nil, &payload); err != nil {
		t.Fatal(err)
	}
	dir := t.TempDir()
	keyFile, payloadFile := filepath.Join(dir, "key.pem"), filepath.Join(dir, "bundle.json")
	if os.WriteFile(keyFile, public, 0o600) != nil || os.WriteFile(payloadFile, payload.Bytes(), 0o600) != nil {
		t.Fatal("cannot write the files")
	}
	if err := run([]string{"sign", keyFile, payloadFile}, bytes.NewReader(private), &file); err != nil {
		t.Fatal(err)
	}
	got, err := Open(file.Bytes(), public)
	if err != nil {
		t.Fatal(err)
	}
	var bundle Bundle
	if err := json.Unmarshal(got, &bundle); err != nil {
		t.Fatal(err)
	}
	raw, scripts, err := Load(".")
	if err != nil {
		t.Fatal(err)
	}
	var wantCatalog, gotCatalog any
	if json.Unmarshal(raw, &wantCatalog) != nil || json.Unmarshal(bundle.Catalog, &gotCatalog) != nil {
		t.Fatal("a catalog is no JSON")
	}
	want, _ := json.Marshal(wantCatalog)
	if have, _ := json.Marshal(gotCatalog); !bytes.Equal(have, want) {
		t.Error("the bundle's catalog is not feeds.json")
	}
	if bundle.Format != Format || !strings.HasSuffix(bundle.Version, ".1.aaaaaaa") || len(bundle.Scripts) != len(scripts) {
		t.Errorf("bundle = format %d, version %q, %d scripts", bundle.Format, bundle.Version, len(bundle.Scripts))
	}
	for name, text := range scripts {
		if bundle.Scripts[name] != text {
			t.Errorf("the bundle's %s is not the repository's", name)
		}
	}
}

func TestAWrongKeyOrAChangedBundleIsRefused(t *testing.T) {
	private, public := keyPair(t)
	otherPrivate, otherPublic := keyPair(t)
	payload := []byte("{\"format\": 1}\n")
	file, err := Sign(payload, private, public)
	if err != nil {
		t.Fatal(err)
	}
	if got, err := Open(file, public); err != nil || !bytes.Equal(got, payload) {
		t.Fatalf("Open = %q, %v", got, err)
	}
	if _, err := Sign(payload, otherPrivate, public); err == nil {
		t.Error("signed with a key that the public key does not know")
	}
	if _, err := Sign(payload, nil, public); err == nil {
		t.Error("signed without a key")
	}
	if _, err := Open(file, otherPublic); err == nil {
		t.Error("another key opened the bundle")
	}
	if got, err := Open(bytes.Replace(file, []byte(`"format": 1`), []byte(`"format": 2`), 1), public); err == nil {
		t.Errorf("a changed bundle opened as %q", got)
	}
	if got, err := Open(payload, public); err == nil {
		t.Errorf("an unsigned bundle opened as %q", got)
	}
}
