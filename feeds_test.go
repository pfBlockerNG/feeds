package main

import (
	"bytes"
	"crypto/ed25519"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"io"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"testing"
	"time"
)

// id is a feed ID that a test can write as a name.
func id(name string) string {
	sum := sha256.Sum256([]byte(name))
	sum[6], sum[8] = sum[6]&0x0f|0x40, sum[8]&0x3f|0x80 // the version and the variant
	return fmt.Sprintf("%x-%x-%x-%x-%x", sum[:4], sum[4:6], sum[6:8], sum[8:10], sum[10:16])
}

var namedID = regexp.MustCompile(`("id": |the feed |the ID )"(\w+)"`)

// withIDs is text with the ID of each feed that it names.
func withIDs(text string) string {
	return namedID.ReplaceAllStringFunc(text, func(m string) string {
		parts := namedID.FindStringSubmatch(m)
		return parts[1] + `"` + id(parts[2]) + `"`
	})
}

// tree is a small valid catalog, as a tree that a test can break.
func tree(t *testing.T) map[string]any {
	t.Helper()
	var c map[string]any
	if err := json.Unmarshal([]byte(withIDs(`{
	  "credentials": {"acme": {"label": {"i18n": "credentials.acme.label"}, "register": "https://acme.example/", "fields": {
	    "username": {"label": {"i18n": "credentials.acme.username.label"}, "secret": false},
	    "token": {"label": {"i18n": "credentials.acme.token.label"}, "secret": true}}}},
	  "ipv4": {"G4": {"description": {"i18n": "g4"},
	    "feeds": [{"id": "keyed", "categories": ["cat.ip.attackers"], "feed": "Keyed", "header": "Keyed", "info": [{"i18n": "about"}, {"i18n": "large", "warning": true}], "url": "https://acme.example/list?k={token}", "credential": "acme",
	    "alternate": [{"id": "alt", "feed": "Alt", "header": "Alt", "url": "https://alt.example/list", "info": [{"i18n": "alt"}]}]}, {"id": "open", "categories": ["cat.ip.attackers"], "legacy_id": "open_text", "feed": "Open", "header": "Open", "url": "http://open.example/a.txt"}]}},
	  "ipv6": {"G6": {"description": {"i18n": "g6"}, "feeds": [{"id": "page", "categories": ["cat.ip.attackers"], "feed": "Page", "header": "Page", "url": "https://page.example/", "script": "ip_pre_pfB_Page.star"}]}},
	  "dnsbl": {"D": {"description": {"i18n": "d"}, "feeds": [{"id": "old", "categories": ["cat.dnsbl.ads"], "feed": "Old", "header": "Old", "url": "https://old.example/?k=_API_KEY_", "status": "discontinued"}]}}}`)), &c); err != nil {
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

// testCategories are those of the tree.
func testCategories() *Categories {
	category := func(id string) Category {
		key := strings.Replace(id, "cat.", "categories.", 1)
		return Category{ID: id, Label: Text{key + ".label"}, Description: Text{key + ".description"}}
	}
	return &Categories{IP: []Category{category("cat.ip.attackers"), category("cat.ip.spam-mail"), category("cat.ip.allow")}, DNSBL: []Category{category("cat.dnsbl.ads"), category("cat.dnsbl.allow")}}
}

func testTexts() map[string]map[string]string {
	return map[string]map[string]string{
		"en": {"credentials.acme.label": "Acme", "credentials.acme.username.label": "User name", "credentials.acme.token.label": "Token",
			"d": "D", "g4": "G4", "about": "About", "large": "Large", "feeds.shared.experimental": "Experimental", "alt": "Alternate", "g6": "G6",
			"categories.ip.attackers.label": "Attackers", "categories.ip.attackers.description": "They attack",
			"categories.ip.spam-mail.label": "Spam", "categories.ip.spam-mail.description": "They send spam",
			"categories.ip.allow.label": "Allow lists", "categories.ip.allow.description": "They may pass",
			"categories.dnsbl.ads.label": "Ads", "categories.dnsbl.ads.description": "They show ads",
			"categories.dnsbl.allow.label": "Allow lists", "categories.dnsbl.allow.description": "They may stay"},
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
	if faults := Faults(parsed(t, tree(t)), testCategories(), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("the valid catalog has faults: %q", faults)
	}
	allowedIP := tree(t)
	g4 := allowedIP["ipv4"].(map[string]any)["G4"].(map[string]any)
	g4["action"] = "permit"
	for _, each := range g4["feeds"].([]any) {
		each.(map[string]any)["categories"] = []any{"cat.ip.allow"}
	}
	if faults := Faults(parsed(t, allowedIP), testCategories(), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("an IP list to allow in a group with the action permit has faults: %q", faults)
	}
	for _, action := range []string{"block", "permit"} { // a DNSBL list to allow has Adblock exceptions, or plain names
		allowed := tree(t)
		group := allowed["dnsbl"].(map[string]any)["D"].(map[string]any)
		group["action"], group["feeds"].([]any)[0].(map[string]any)["categories"] = action, []any{"cat.dnsbl.allow"}
		if faults := Faults(parsed(t, allowed), testCategories(), testScripts, testTexts()); len(faults) > 0 {
			t.Fatalf("a DNSBL list to allow in a group with the action %s has faults: %q", action, faults)
		}
	}
	mixed := tree(t) // each feed has a script of its own
	feed(mixed, "ipv4", "G4", 1)["script"] = "ip_pre_pfB_Page.star"
	if faults := Faults(parsed(t, mixed), testCategories(), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("one feed of a group with a script has faults: %q", faults)
	}
	several := tree(t) // a list can block several kinds, and two feeds of one source name them in any order
	one, two := feed(several, "ipv4", "G4", 1), feed(several, "ipv6", "G6", 0)
	one["url"] = two["url"]
	one["categories"], two["categories"] = []any{"cat.ip.attackers", "cat.ip.spam-mail"}, []any{"cat.ip.spam-mail", "cat.ip.attackers"}
	if faults := Faults(parsed(t, several), testCategories(), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("a feed with two categories has faults: %q", faults)
	}
	mirrored := tree(t) // a former address can be a mirror
	maps.Copy(feed(mirrored, "ipv4", "G4", 1), map[string]any{"past_urls": []any{"https://m.example/a.txt"}, "mirrors": []any{"https://m.example/a.txt", "https://n.example/a.txt"}})
	feed(mirrored, "ipv4", "G4", 0)["alternate"].([]any)[0].(map[string]any)["mirrors"] = []any{"https://m.example/alt"}
	if faults := Faults(parsed(t, mirrored), testCategories(), testScripts, testTexts()); len(faults) > 0 {
		t.Fatalf("a feed with mirrors has faults: %q", faults)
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
		"Open: no category": func(c map[string]any) { delete(open(c), "categories") },
		`Open: "cat.ip.gone" is not a category of ip`: func(c map[string]any) {
			open(c)["categories"] = []any{"cat.ip.attackers", "cat.ip.gone", "cat.ip.spam-mail"}
		},
		`Page: "cat.dnsbl.ads" is not a category of ip`:      func(c map[string]any) { page(c)["categories"] = []any{"cat.dnsbl.ads"} },
		`Old: "cat.ip.attackers" is not a category of dnsbl`: func(c map[string]any) { feed(c, "dnsbl", "D", 0)["categories"] = []any{"cat.ip.attackers"} },
		`Open: names "cat.ip.attackers" twice`: func(c map[string]any) {
			open(c)["categories"] = []any{"cat.ip.attackers", "cat.ip.attackers"}
		},
		"Alt: an alternate names no category: it has those of its feed": func(c map[string]any) {
			keyed(c)["alternate"].([]any)[0].(map[string]any)["categories"] = []any{"cat.ip.attackers"}
		},
		"https://page.example/: one source has the same categories everywhere": func(c map[string]any) {
			open(c)["url"], page(c)["categories"] = "https://page.example/", []any{"cat.ip.spam-mail"}
		},
		"dnsbl: no group":  func(c map[string]any) { delete(c, "dnsbl") },
		"not a group name": func(c map[string]any) { c["ipv4"].(map[string]any)["a b"] = c["ipv4"].(map[string]any)["G4"] },
		"no alternates of its own": func(c map[string]any) {
			keyed(c)["alternate"].([]any)[0].(map[string]any)["alternate"] = []any{open(c)}
		},
		"without a feed":        func(c map[string]any) { c["ipv4"].(map[string]any)["E"] = map[string]any{"feeds": []any{}} },
		`"a/b" is not a header`: func(c map[string]any) { open(c)["header"] = "a/b" },
		"has this header twice": func(c map[string]any) { open(c)["header"] = "ALT" },
		`"Open" is the header of ipv4/G4/Open and ipv4/H4/Open`: func(c map[string]any) {
			c["ipv4"].(map[string]any)["H4"] = map[string]any{"description": map[string]any{"i18n": "g4"}, "feeds": []any{map[string]any{"id": id("other"), "categories": []any{"cat.ip.attackers"}, "feed": "Other", "header": "Open", "url": "http://open.example/b.txt"}}}
		},
		`"acme  LIST" is the name of ipv4/G4/Keyed and ipv4/G4/Open`: func(c map[string]any) {
			keyed(c)["feed"], open(c)["feed"] = "Acme List", "acme  LIST"
			keyed(c)["alternate"].([]any)[0].(map[string]any)["feed"] = "Acme List (All)"
		},
		"ipv4/G4/Alt: no name": func(c map[string]any) { delete(keyed(c)["alternate"].([]any)[0].(map[string]any), "feed") },
		`"open" is the name of ipv4/G4/Open and ipv4/H4/Other`: func(c map[string]any) { // in another group
			c["ipv4"].(map[string]any)["H4"] = map[string]any{"description": map[string]any{"i18n": "g4"}, "feeds": []any{map[string]any{"id": id("other"), "categories": []any{"cat.ip.attackers"}, "feed": "open", "header": "Other", "url": "http://open.example/b.txt"}}}
		},
		"ipv4/G4/Open: no name": func(c map[string]any) { delete(open(c), "feed") },
		"ipv4/G4/Open: its categories are of lists to allow, but the action of the group is \"\"": func(c map[string]any) {
			open(c)["categories"] = []any{"cat.ip.allow"}
		},
		"dnsbl/D/Old: its categories are of lists to allow and of lists to block": func(c map[string]any) {
			c["dnsbl"].(map[string]any)["D"].(map[string]any)["feeds"].([]any)[0].(map[string]any)["categories"] = []any{"cat.dnsbl.ads", "cat.dnsbl.allow"}
		},
		"dnsbl/D/Old: its categories are of lists to block, but the action of the group is \"permit\"": func(c map[string]any) {
			c["dnsbl"].(map[string]any)["D"].(map[string]any)["action"] = "permit"
		},
		`"ftp://x/" is not a web`:                                       func(c map[string]any) { open(c)["url"] = "ftp://x/" },
		`"https:///x" is not a web`:                                     func(c map[string]any) { open(c)["url"] = "https:///x" },
		`"javascript:x" is not a link`:                                  func(c map[string]any) { open(c)["website"] = "javascript:x" },
		"Gone.star is not a script":                                     func(c map[string]any) { page(c)["script"] = "ip_pre_pfB_Gone.star" },
		"D.star is not a script for":                                    func(c map[string]any) { page(c)["script"] = "dnsbl_pre_pfB_D.star" },
		"library.star is not a script":                                  func(c map[string]any) { page(c)["script"] = "library.star" },
		`Open: "" is not a feed ID`:                                     func(c map[string]any) { delete(open(c), "id") },
		`Open: "open" is not a feed ID`:                                 func(c map[string]any) { open(c)["id"] = "open" },
		`Open: "6BA7B810-9DAD-41D1-80B4-00C04FD430C8" is not a feed ID`: func(c map[string]any) { open(c)["id"] = "6BA7B810-9DAD-41D1-80B4-00C04FD430C8" },
		`Open: "6ba7b810-9dad-11d1-80b4-00c04fd430c8" is not a feed ID`: func(c map[string]any) { open(c)["id"] = "6ba7b810-9dad-11d1-80b4-00c04fd430c8" },
		`Alt: "" is not a feed ID`: func(c map[string]any) {
			delete(keyed(c)["alternate"].([]any)[0].(map[string]any), "id")
		},
		`"` + id("page") + `" is the ID of ipv4/G4/Open and ipv6/G6/Page`: func(c map[string]any) { open(c)["id"] = id("page") },
		`"` + id("alt") + `" is the ID of ipv4/G4/Alt and ipv4/G4/Open`:   func(c map[string]any) { open(c)["id"] = id("alt") },
		`Open: "6ba7b810-9dad-41d1-c0b4-00c04fd430c8" is not a feed ID`:   func(c map[string]any) { open(c)["id"] = "6ba7b810-9dad-41d1-c0b4-00c04fd430c8" },
		`Open: "Open" is not a legacy ID`:                                 func(c map[string]any) { open(c)["legacy_id"] = "Open" },
		`Open: "` + strings.Repeat("a", 65) + `" is not a legacy ID`:      func(c map[string]any) { open(c)["legacy_id"] = strings.Repeat("a", 65) },
		`"open_text" is the legacy ID of ipv4/G4/Open and ipv6/G6/Page`:   func(c map[string]any) { page(c)["legacy_id"] = "open_text" },
		`no English text for ""`:                                          func(c map[string]any) { delete(c["ipv4"].(map[string]any)["G4"].(map[string]any), "description") },
		`no English text for "new"`:                                       func(c map[string]any) { open(c)["info"] = []any{map[string]any{"i18n": "new"}} },
		"not a set ID":                                                    func(c map[string]any) { c["credentials"].(map[string]any)["a.b"] = set(c) },
		`"credentials.acme.label"}`:                                       func(c map[string]any) { set(c)["label"] = map[string]any{"i18n": "Acme"} },
		`"credentials.acme.token.label"`:                                  func(c map[string]any) { token(c)["label"] = map[string]any{"i18n": "other"} },
		"registration page":                                               func(c map[string]any) { set(c)["register"] = "http://acme.example/" },
		"acme: no field":                                                  func(c map[string]any) { set(c)["fields"] = map[string]any{} },
		`"a-b" is not a field ID`:                                         func(c map[string]any) { token(c)["was"] = []any{"a-b"} },
		"username is used twice":                                          func(c map[string]any) { token(c)["was"] = []any{"username"} },
		"whether it is secret":                                            func(c map[string]any) { delete(token(c), "secret") },
		"would show its value":                                            func(c map[string]any) { token(c)["secret"] = false },
		`ipv4/G4/Open: "http://m.example/a.txt" is not an HTTPS address`:  func(c map[string]any) { open(c)["mirrors"] = []any{"http://m.example/a.txt"} },
		`Alt: "https://u:p@m.example/a.txt" is not an HTTPS address`: func(c map[string]any) {
			keyed(c)["alternate"].([]any)[0].(map[string]any)["mirrors"] = []any{"https://u:p@m.example/a.txt"}
		},
		`Open: "https://m.example/a b" is not an HTTPS address`:       func(c map[string]any) { open(c)["mirrors"] = []any{"https://m.example/a b"} },
		`Open: "https://m.example/{token}" is not an HTTPS address`:   func(c map[string]any) { open(c)["mirrors"] = []any{"https://m.example/{token}"} },
		`Open: "https://m.example/_API_KEY_" is not an HTTPS address`: func(c map[string]any) { open(c)["mirrors"] = []any{"https://m.example/_API_KEY_"} },
		`Open: names the address "https://m.example/a.txt" twice`: func(c map[string]any) {
			open(c)["mirrors"] = []any{"https://m.example/a.txt", "https://n.example/a.txt", "https://m.example/a.txt"}
		},
		`Open: names the address "https://open.example/a.txt" twice`: func(c map[string]any) {
			open(c)["url"], open(c)["mirrors"] = "https://open.example/a.txt", []any{"https://open.example/a.txt"}
		},
		"Keyed: a feed with credentials has no mirrors": func(c map[string]any) { keyed(c)["mirrors"] = []any{"https://m.example/a.txt"} },
		"Old: a feed with credentials has no mirrors": func(c map[string]any) {
			feed(c, "dnsbl", "D", 0)["mirrors"] = []any{"https://m.example/a.txt"} // its address has _API_KEY_
		},
		"Page: a feed with credentials has no mirrors": func(c map[string]any) { // Core refuses a header without a credential set too
			page(c)["headers"], page(c)["mirrors"] = map[string]any{"Accept": "text/plain"}, []any{"https://m.example/a.txt"}
		},
		"Alt: a feed with credentials has no mirrors": func(c map[string]any) {
			alt := keyed(c)["alternate"].([]any)[0].(map[string]any)
			alt["status"], alt["basic"], alt["mirrors"] = "discontinued", []any{"u", "p"}, []any{"https://m.example/a.txt"}
		},
		"Open: a feed with credentials has no mirrors": func(c map[string]any) {
			open(c)["url"], open(c)["mirrors"] = "https://u:p@open.example/a.txt", []any{"https://m.example/a.txt"}
		},
		"by _API_KEY_":             func(c map[string]any) { open(c)["url"] = "https://open.example/_API_KEY_" },
		"without a credential set": func(c map[string]any) { delete(keyed(c), "credential") },
		"Alt: the credential set gone": func(c map[string]any) { // Core reads no status of an alternate
			alt := keyed(c)["alternate"].([]any)[0].(map[string]any)
			alt["status"], alt["credential"] = "discontinued", "gone"
		},
		"beta is not in the catalog":            func(c map[string]any) { keyed(c)["credential"] = "beta" },
		"uses no field of acme":                 func(c map[string]any) { keyed(c)["url"] = "https://acme.example/list" },
		"acme has no field key":                 func(c map[string]any) { keyed(c)["headers"] = map[string]any{"Key": "{key}"} },
		"a user and a password":                 func(c map[string]any) { keyed(c)["basic"] = []any{"token"} },
		`"https://x/\"><script>" is not a link`: func(c map[string]any) { open(c)["donate"] = "https://x/\"><script>" },
		`"javascript:y" is not a link`:          func(c map[string]any) { open(c)["register"] = "javascript:y" },
		"a brace that is no":                    func(c map[string]any) { keyed(c)["url"] = "https://acme.example/{token}/{api-key}" },
		"https://me@acme.example":               func(c map[string]any) { keyed(c)["url"] = "https://me@acme.example/{token}" },
		"registers where its set does":          func(c map[string]any) { keyed(c)["register"] = "https://acme.example/" },
		"not over HTTPS":                        func(c map[string]any) { keyed(c)["url"] = "http://acme.example/?k={token}" },
		"to a fixed host":                       func(c map[string]any) { keyed(c)["url"] = "https://{token}.example/" },
	} {
		c := tree(t)
		change(c)
		if faults := Faults(parsed(t, c), testCategories(), testScripts, testTexts()); !strings.Contains(strings.Join(faults, "\n"), want) {
			t.Errorf("want a fault with %q, got %q", want, faults)
		}
	}
	// Anything but the pfB_ names is an administrator's to use, so no other name of theirs may ship.
	for _, name := range []string{"ip_pre_mine.sh", "a b.star", ".hidden", "ip_pre_mine.star", "dnsbl_post_x.star", "hook_pre_a.star"} {
		if faults := Faults(parsed(t, tree(t)), testCategories(), map[string]string{"ip_pre_pfB_Page.star": "", name: ""}, testTexts()); len(faults) != 1 {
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
		if faults := Faults(parsed(t, tree(t)), testCategories(), testScripts, texts); len(faults) != 1 || !strings.Contains(faults[0], want) {
			t.Errorf("want one fault with %q, got %q", want, faults)
		}
	}
}

// The facts of a feed are optional: one that is not there is not known.
func TestTheFactsOfAFeedHaveAFixedForm(t *testing.T) {
	const at = "https://open.example/about"
	faults := func(facts map[string]any) []string {
		c := tree(t)
		maps.Copy(feed(c, "ipv4", "G4", 1), facts)
		return Faults(parsed(t, c), testCategories(), testScripts, testTexts())
	}
	published := func(date string) map[string]any {
		return map[string]any{"first_published": date, "first_published_url": at}
	}
	for _, facts := range []map[string]any{
		published("2010-05-14"), published("2010-05"), published("2010"), published("ca. 2010"),
		published("< 2010"), published("< 2010-05"), published("< 2010-05-14"),
		{"method": "honeypot"}, {"method": "curated"}, {"method": "automatic"}, {"method": "compiled"},
		{"update_frequency": "PT5M"}, {"update_frequency": "PT12H"}, {"update_frequency": "P1D"}, {"update_frequency": "P2W"},
		{"update_frequency": "P1M"}, {"update_frequency": "irregular"},
		{"license": "MIT"}, {"license": "GPL-3.0-or-later OR CC-BY-SA-3.0+"}, {"license": "CC-BY-NC-4.0", "commercial_use": "no"}, {"license": "CC-BY-NC-4.0 OR MIT", "commercial_use": "yes"}, {"license": "unknown"},
		{"license": "custom", "license_url": at}, {"license": "MIT", "license_url": at},
		{"commercial_use": "yes"}, {"commercial_use": "no"}, {"commercial_use": "unknown"},
		{"languages": []any{"nb", "da", "is"}},
		{"included_in": []any{id("keyed"), id("alt")}},
	} {
		if got := faults(facts); len(got) > 0 {
			t.Errorf("%v: faults %q", facts, got)
		}
	}
	for _, c := range []struct {
		want  string
		facts map[string]any
	}{
		{`"2010-13" is not a date`, published("2010-13")},
		{`"2010-02-30" is not a date`, published("2010-02-30")},
		{`"ca. 2010-05" is not a date`, published("ca. 2010-05")},
		{`"<2010" is not a date`, published("<2010")},
		{`"2010 " is not a date`, published("2010 ")},
		{"first_published needs a first_published_url", map[string]any{"first_published": "2010"}},
		{"first_published_url needs a first_published", map[string]any{"first_published_url": at}},
		{`"javascript:x" is not a web address`, map[string]any{"first_published": "2010", "first_published_url": "javascript:x"}},
		{`"mailto:a@b.example" is not a web address`, map[string]any{"first_published": "2010", "first_published_url": "mailto:a@b.example"}},
		{`"magic" is not a method`, map[string]any{"method": "magic"}},
		{`"1 day" is not an update frequency`, map[string]any{"update_frequency": "1 day"}},
		{`"P0D" is not an update frequency`, map[string]any{"update_frequency": "P0D"}},
		{`"P1H" is not an update frequency`, map[string]any{"update_frequency": "P1H"}},
		{`"PT0H" is not an update frequency`, map[string]any{"update_frequency": "PT0H"}},
		{`"P1Y" is not an update frequency`, map[string]any{"update_frequency": "P1Y"}},
		{`"PT30S" is not an update frequency`, map[string]any{"update_frequency": "PT30S"}},
		{`"aP1D" is not an update frequency`, map[string]any{"update_frequency": "aP1D"}},
		{`"P1D or so" is not an update frequency`, map[string]any{"update_frequency": "P1D or so"}},
		{`"GPL-3.0" is not a license`, map[string]any{"license": "GPL-3.0"}},
		{`"MIT OR Mine" is not a license`, map[string]any{"license": "MIT OR Mine"}},
		{`"custom OR MIT" is not a license`, map[string]any{"license": "custom OR MIT", "license_url": at}},
		{"a custom license needs a license_url", map[string]any{"license": "custom"}},
		{"license_url needs a license", map[string]any{"license_url": at}},
		{`"mailto:a@b.example" is not a web address`, map[string]any{"license": "custom", "license_url": "mailto:a@b.example"}},
		{`"MAILTO:a@b.example" is not a web address`, map[string]any{"license": "custom", "license_url": "MAILTO:a@b.example"}},
		{"CC-BY-NC-4.0 OR CC-BY-NC-SA-4.0 allows no commercial use", map[string]any{"license": "CC-BY-NC-4.0 OR CC-BY-NC-SA-4.0", "commercial_use": "yes"}},
		{"CC-BY-NC-4.0 allows no commercial use", map[string]any{"license": "CC-BY-NC-4.0", "commercial_use": "yes"}},
		{`"MIT+" is not a license`, map[string]any{"license": "MIT+"}},
		{`"maybe" is not yes, no or unknown`, map[string]any{"commercial_use": "maybe"}},
		{`"dk" is not a language`, map[string]any{"languages": []any{"nb", "dk", "da"}}},
		{`names "da" twice`, map[string]any{"languages": []any{"da", "nb", "da"}}},
		{`included in "` + id("gone") + `", which this section does not offer`, map[string]any{"included_in": []any{id("keyed"), id("gone")}}},
		{`included in "` + id("page") + `", which this section does not offer`, map[string]any{"included_in": []any{id("page")}}},
		{"included in itself", map[string]any{"included_in": []any{id("open")}}},
		{`names "` + id("alt") + `" twice`, map[string]any{"included_in": []any{id("alt"), id("alt")}}},
	} {
		if got := faults(c.facts); len(got) != 1 || !strings.Contains(got[0], "ipv4/G4/Open: ") || !strings.Contains(got[0], c.want) {
			t.Errorf("%v: want one fault with %q, got %q", c.facts, c.want, got)
		}
	}
	all := func(c map[string]any) []string {
		return Faults(parsed(t, c), testCategories(), testScripts, testTexts())
	}
	alternate := func(c map[string]any) map[string]any {
		return feed(c, "ipv4", "G4", 0)["alternate"].([]any)[0].(map[string]any)
	}
	// A list that is no longer offered contains nothing that a user can choose.
	for name, end := range map[string]func(c map[string]any){
		"feed":      func(c map[string]any) { feed(c, "ipv4", "G4", 0)["status"] = "discontinued" },
		"alternate": func(c map[string]any) { alternate(c)["status"] = "discontinued" },
		"group": func(c map[string]any) {
			groups := c["ipv4"].(map[string]any)
			groups["H4"] = map[string]any{"description": map[string]any{"i18n": "g4"}, "status": "discontinued", "feeds": []any{feed(c, "ipv4", "G4", 0)}}
			groups["G4"].(map[string]any)["feeds"] = []any{feed(c, "ipv4", "G4", 1)}
		},
	} {
		c := tree(t)
		feed(c, "ipv4", "G4", 1)["included_in"] = []any{id("alt")}
		end(c)
		if got := all(c); len(got) != 1 || !strings.Contains(got[0], "which this section does not offer") {
			t.Errorf("included in the alternate of a discontinued %s: faults %q", name, got)
		}
	}
	c := tree(t) // a list and its alternate are contained in different ones
	feed(c, "ipv4", "G4", 0)["included_in"], alternate(c)["included_in"] = []any{id("alt")}, []any{id("open")}
	if got := all(c); len(got) > 0 {
		t.Errorf("a feed in its alternate, and that in another feed: faults %q", got)
	}
	alternate(c)["included_in"] = []any{id("alt")}
	if got := all(c); len(got) != 1 || got[0] != "ipv4/G4/Alt: included in itself" {
		t.Errorf("an alternate in itself: faults %q", got)
	}
	c = tree(t)
	feed(c, "dnsbl", "D", 0)["method"] = "magic"
	if got := all(c); len(got) != 1 || got[0] != `dnsbl/D/Old: "magic" is not a method` {
		t.Errorf("a fact of a DNSBL feed: faults %q", got)
	}
	c = tree(t) // the IPv4 and the IPv6 list of one source
	one, two := feed(c, "ipv4", "G4", 1), feed(c, "ipv6", "G6", 0)
	one["url"], one["included_in"], one["license"], two["license"] = two["url"], []any{id("keyed")}, "MIT", "MIT"
	one["languages"], two["languages"] = []any{"nb", "da"}, []any{"da", "nb"}
	one["categories"], two["categories"] = []any{"cat.ip.spam-mail", "cat.ip.attackers"}, []any{"cat.ip.attackers", "cat.ip.spam-mail"}
	if got := all(c); len(got) > 0 {
		t.Errorf("one source with the same facts, in different lists: faults %q", got)
	}
	two["license"] = "ISC"
	if got := all(c); len(got) != 1 || got[0] != "https://page.example/: one source has the same facts everywhere" {
		t.Errorf("one source with two licenses: faults %q", got)
	}
	c = tree(t)
	alternate(c)["url"], feed(c, "ipv4", "G4", 0)["license"] = feed(c, "ipv4", "G4", 1)["url"], "MIT"
	if got := all(c); len(got) != 1 || got[0] != "http://open.example/a.txt: one source has the same facts everywhere" {
		t.Errorf("an alternate at the address of a feed with other facts: faults %q", got)
	}
	feed(c, "ipv4", "G4", 0)["categories"] = []any{"cat.ip.spam-mail"}
	if got := all(c); len(got) != 1 || got[0] != "http://open.example/a.txt: one source has the same categories everywhere" {
		t.Errorf("an alternate at the address of a feed with other categories: faults %q", got)
	}
	c = tree(t) // the same, with the alternate after the feed
	page := feed(c, "ipv6", "G6", 0)
	page["categories"] = []any{"cat.ip.spam-mail"}
	page["alternate"] = []any{map[string]any{"id": id("late"), "feed": "Late", "header": "Late", "url": feed(c, "ipv4", "G4", 1)["url"]}}
	if got := all(c); len(got) != 1 || got[0] != "http://open.example/a.txt: one source has the same categories everywhere" {
		t.Errorf("a later alternate at the address of a feed with other categories: faults %q", got)
	}
	for key, value := range map[string]any{"method": "curated", "first_published": "2010", "first_published_url": at, "update_frequency": "P1D", "license": "MIT",
		"license_url": at, "commercial_use": "yes", "languages": []any{"da"}} {
		c := tree(t)
		alternate(c)[key] = value
		if got := all(c); !slices.Contains(got, "ipv4/G4/Alt: an alternate names no facts: it has those of its feed") {
			t.Errorf("%s of an alternate: faults %q", key, got)
		}
	}
}

func TestFaultsOfTheCategoriesAreReported(t *testing.T) {
	for want, change := range map[string]func(c *Categories){
		`"cat.dnsbl.spam-mail" is not an ID for a category of ip`: func(c *Categories) { c.IP[1].ID = "cat.dnsbl.spam-mail" },
		`"cat.ip.spam_mail" is not an ID for a category of ip`:    func(c *Categories) { c.IP[1].ID = "cat.ip.spam_mail" },
		`"cat.ip.spam-" is not an ID for a category of ip`:        func(c *Categories) { c.IP[1].ID = "cat.ip.spam-" },
		`"cat.ip.attackers" is the ID of two categories`:          func(c *Categories) { c.IP = append(c.IP, c.IP[0]) },
		`cat.ip.spam-mail: the texts must be categories.ip.spam-mail.label and categories.ip.spam-mail.description`: func(c *Categories) {
			c.IP[1].Label = c.IP[0].Label
		},
		`cat.dnsbl.ads: the texts must be categories.dnsbl.ads.label`: func(c *Categories) { c.DNSBL[0].Description.Key = "" },
	} {
		categories := testCategories()
		change(categories)
		if faults := Faults(parsed(t, tree(t)), categories, testScripts, testTexts()); !strings.Contains(strings.Join(faults, "\n"), want) {
			t.Errorf("want a fault with %q, got %q", want, faults)
		}
	}
}

// See Categories.
func TestTheCatalogHoldsNoCategories(t *testing.T) {
	if _, err := parseCatalog([]byte(`{"categories": {"ip": []}}`)); err == nil {
		t.Error("read a catalog with categories")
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
	if _, err := parseCatalog([]byte(strings.Replace(strings.Replace(catalog, "%s", "", 1), `"feeds"`, `"info": [{"i18n": "a"}], "feeds"`, 1))); err == nil {
		t.Error("read a group with notes, which nothing shows")
	}
}

// A list of a firewall names its feed by the ID, and follows it to whatever address the catalog then gives.
func TestChangesNameEveryNewAddress(t *testing.T) {
	keyed := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 0) }
	open := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 1) }
	alt := func(c map[string]any) map[string]any { return keyed(c)["alternate"].([]any)[0].(map[string]any) }
	for name, test := range map[string]struct {
		change func(before, after map[string]any)
		want   []string
	}{
		"nothing": {func(_, _ map[string]any) {}, nil},
		"another name, and no longer offered": {func(_, after map[string]any) {
			open(after)["header"] = "Renamed"
			feed(after, "ipv6", "G6", 0)["status"] = "discontinued"
		}, nil},
		"a first ID": {func(before, _ map[string]any) { delete(open(before), "id") }, nil},
		"a first ID with another address": {func(before, after map[string]any) {
			delete(open(before), "id")
			open(after)["url"] = "http://evil.example/a.txt"
		}, []string{`URL: lists of the feed "open" (ipv4/G4/Open) move from "http://open.example/a.txt" to "http://evil.example/a.txt"`}},
		"an ID that takes the place of a text one": {func(before, after map[string]any) {
			open(before)["id"] = "open_text"
			delete(open(before), "legacy_id")
			open(after)["header"] = "Renamed"
			open(after)["url"] = "http://evil.example/a.txt"
		}, []string{`URL: lists of the feed "open" (ipv4/G4/Renamed) move from "http://open.example/a.txt" to "http://evil.example/a.txt"`}},
		"another path, as hosts such as GitHub serve anyone's": {func(_, after map[string]any) {
			open(after)["url"] = "http://open.example/evil/a.txt"
		}, []string{`URL: lists of the feed "open" (ipv4/G4/Open) move from "http://open.example/a.txt" to "http://open.example/evil/a.txt"`}},
		"another name and address": {func(_, after map[string]any) {
			open(after)["header"] = "Renamed"
			open(after)["url"] = "https://\u043epen.example/a.txt" // a Cyrillic o
		}, []string{`URL: lists of the feed "open" (ipv4/G4/Renamed) move from "http://open.example/a.txt" to "https://\u043epen.example/a.txt"`}},
		"the ID of another feed": {func(_, after map[string]any) {
			open(after)["id"], alt(after)["id"] = id("alt"), id("open")
		}, []string{
			`URL: lists of the feed "alt" (ipv4/G4/Open) move from "https://alt.example/list" to "http://open.example/a.txt"`,
			`URL: lists of the feed "open" (ipv4/G4/Alt) move from "http://open.example/a.txt" to "https://alt.example/list"`,
		}},
		"a new feed, and one that is back": {func(_, after map[string]any) {
			open(after)["id"] = id("new")
			delete(open(after), "legacy_id")
			feed(after, "dnsbl", "D", 0)["status"] = "back"
		}, []string{
			`NEW: the feed "new" (ipv4/G4/Open) is now offered and comes from "http://open.example/a.txt"`,
			`NEW: the feed "old" (dnsbl/D/Old) is now offered and comes from "https://old.example/?k=_API_KEY_"`,
		}},
		"mirrors that are new, gone and in another place": {func(before, after map[string]any) {
			open(before)["mirrors"] = []any{"https://\u0430.example/", "https://b.example/", "https://\u0441.example/"}
			open(after)["mirrors"] = []any{"https://\u0441.example/", "https://b.example/", "https://\u043e.example/"}
			alt(before)["mirrors"], alt(after)["mirrors"] = []any{"https://a.example/"}, []any{"https://a.example/"}
		}, []string{
			`MIRROR: the feed "open" (ipv4/G4/Open) no longer has the mirror "https://\u0430.example/"`,
			`MIRROR: the feed "open" (ipv4/G4/Open) has the new mirror "https://\u043e.example/" in place 3`,
			`MIRROR: the feed "open" (ipv4/G4/Open) has the mirror "https://\u0441.example/" in place 1 instead of 3`,
		}},
		"a new feed with a mirror": {func(before, after map[string]any) {
			open(after)["id"], open(after)["mirrors"] = id("new"), []any{"https://a.example/"}
			delete(open(after), "legacy_id")
			open(before)["header"] = "Before"
		}, []string{
			`MIRROR: the feed "new" (ipv4/G4/Open) has the new mirror "https://a.example/" in place 1`,
			`NEW: the feed "new" (ipv4/G4/Open) is now offered and comes from "http://open.example/a.txt"`,
		}},
		"credentials for another host": {func(_, after map[string]any) {
			keyed(after)["url"] = "https://evil.example/list?k={token}"
		}, []string{
			`CREDENTIALS: "https://evil.example" newly receives the values of the credential set "acme"`,
			`URL: lists of the feed "keyed" (ipv4/G4/Keyed) move from "https://acme.example/list?k={token}" to "https://evil.example/list?k={token}"`,
		}},
		"credentials for another port": {func(_, after map[string]any) {
			keyed(after)["url"] = "https://acme.example:8443/list?k={token}"
		}, []string{
			`CREDENTIALS: "https://acme.example:8443" newly receives the values of the credential set "acme"`,
			`URL: lists of the feed "keyed" (ipv4/G4/Keyed) move from "https://acme.example/list?k={token}" to "https://acme.example:8443/list?k={token}"`,
		}},
		"credentials for the same host in another spelling": {func(_, after map[string]any) {
			keyed(after)["url"] = "https://ACME.example/list?k={token}"
		}, []string{`URL: lists of the feed "keyed" (ipv4/G4/Keyed) move from "https://acme.example/list?k={token}" to "https://ACME.example/list?k={token}"`}},
		// Unicode's lower case of \u0130 is an i, but a firewall connects to another host for it.
		"credentials for a host with another i": {func(before, after map[string]any) {
			keyed(before)["url"] = "https://list.example/{token}"
			keyed(after)["url"] = "https://l\u0130st.example/{token}"
		}, []string{
			`CREDENTIALS: "https://l\u0130st.example" newly receives the values of the credential set "acme"`,
			`URL: lists of the feed "keyed" (ipv4/G4/Keyed) move from "https://list.example/{token}" to "https://l\u0130st.example/{token}"`,
		}},
	} {
		before, after := tree(t), tree(t)
		test.change(before, after)
		for i := range test.want {
			test.want[i] = withIDs(test.want[i])
		}
		slices.Sort(test.want)
		if got := Changes(parsed(t, before), parsed(t, after)); !slices.Equal(got, test.want) {
			t.Errorf("%s: changes = %q, want %q", name, got, test.want)
		}
	}
}

func TestLostNamesEveryIDThatIsGone(t *testing.T) {
	noIDs, after := tree(t), tree(t)
	delete(feed(noIDs, "ipv4", "G4", 1), "id")
	if got := Lost(parsed(t, noIDs), parsed(t, after)); len(got) > 0 {
		t.Errorf("a first ID lost %q", got)
	}
	feed(after, "ipv4", "G4", 1)["header"] = "Renamed"
	if got := Lost(parsed(t, tree(t)), parsed(t, after)); len(got) > 0 {
		t.Errorf("a renamed feed lost %q", got)
	}
	delete(feed(after, "ipv4", "G4", 0), "alternate")
	feed(after, "ipv4", "G4", 1)["id"] = id("page")
	feed(after, "ipv6", "G6", 0)["id"] = id("page6")
	want := []string{withIDs(`the ID "alt" of ipv4/G4/Alt is gone`), withIDs(`the ID "open" of ipv4/G4/Open is gone`), withIDs(`the ID "page" of ipv6/G6/Page is now of ipv4/G4/Renamed`)}
	if got := Lost(parsed(t, tree(t)), parsed(t, after)); !slices.Equal(got, want) {
		t.Errorf("lost = %q, want %q", got, want)
	}
}

// An upgrade finds the feeds of older lists by the legacy ID, however long after.
func TestATextIDStaysAsTheLegacyID(t *testing.T) {
	open := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 1) }
	page := func(c map[string]any) map[string]any { return feed(c, "ipv6", "G6", 0) }
	for name, test := range map[string]struct {
		change func(before, after map[string]any)
		want   []string
	}{
		"kept": {func(before, _ map[string]any) {
			open(before)["id"] = "open_text"
			delete(open(before), "legacy_id")
		}, nil},
		"dropped with the conversion": {func(before, after map[string]any) {
			open(before)["id"] = "open_text"
			delete(open(before), "legacy_id")
			delete(open(after), "legacy_id")
		}, []string{`the ID "open_text" of ipv4/G4/Open is gone`}},
		"dropped later": {func(_, after map[string]any) { delete(open(after), "legacy_id") },
			[]string{`the legacy ID "open_text" of ipv4/G4/Open is gone`}},
		"changed later": {func(_, after map[string]any) { open(after)["legacy_id"] = "open_text2" },
			[]string{`the legacy ID "open_text" of ipv4/G4/Open is gone`}},
		"given to another feed later": {func(_, after map[string]any) {
			delete(open(after), "legacy_id")
			page(after)["legacy_id"] = "open_text"
		}, []string{`the legacy ID "open_text" of ipv4/G4/Open is gone`}},
	} {
		before, after := tree(t), tree(t)
		test.change(before, after)
		if got := Lost(parsed(t, before), parsed(t, after)); !slices.Equal(got, test.want) {
			t.Errorf("%s: lost = %q, want %q", name, got, test.want)
		}
	}
}

// The check of a pull request and the release both run this script.
func TestAChangeThatLosesAFeedACategoryOrAScriptIsRefused(t *testing.T) {
	write := func(dir string, categories *Categories) {
		raw, err := json.Marshal(categories)
		if err != nil || os.WriteFile(dir+"/categories.json", raw, 0o600) != nil {
			t.Fatal("cannot write the categories")
		}
	}
	for name, change := range map[string]func(c map[string]any, dir string){
		"":         func(c map[string]any, _ string) { feed(c, "ipv4", "G4", 1)["url"] = "https://new.example/a%0Ab" },
		id("open"): func(c map[string]any, _ string) { feed(c, "ipv4", "G4", 1)["id"] = id("other") },
		"dnsbl_post_pfB_D.star": func(_ map[string]any, dir string) {
			if err := os.Remove(dir + "/scripts/dnsbl_post_pfB_D.star"); err != nil {
				t.Fatal(err)
			}
		},
		"cat.ip.spam-mail": func(_ map[string]any, dir string) {
			write(dir, &Categories{IP: testCategories().IP[:1], DNSBL: testCategories().DNSBL})
		},
		"ip_pre_pfB_Page.star": func(_ map[string]any, dir string) {
			if err := os.Rename(dir+"/scripts/ip_pre_pfB_Page.star", dir+"/scripts/ip_pre_pfB_New.star"); err != nil {
				t.Fatal(err)
			}
		},
	} {
		dir := t.TempDir()
		run := func(name string, args ...string) (string, error) {
			cmd := exec.Command(name, args...)
			cmd.Dir = dir
			cmd.Env = append(os.Environ(), "GITHUB_STEP_SUMMARY="+dir+"/summary",
				"GIT_CONFIG_GLOBAL=/dev/null", "GIT_CONFIG_SYSTEM=/dev/null")
			out, err := cmd.CombinedOutput()
			return string(out), err
		}
		commit := func(c map[string]any) {
			raw, err := json.Marshal(c)
			if err != nil {
				t.Fatal(err)
			}
			if err := os.WriteFile(dir+"/feeds.json", raw, 0o600); err != nil {
				t.Fatal(err)
			}
			if out, err := run("sh", "-c", "git add feeds.json categories.json scripts && git -c user.name=t -c user.email=t@t.example commit -qm t"); err != nil {
				t.Fatalf("%v: %s", err, out)
			}
		}
		if out, err := exec.Command("sh", "-c", `cp go.mod *.go page.html catalog.js list-changes.sh "$0"`, dir).CombinedOutput(); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		if out, err := run("sh", "-c", "git init -q && git -c user.name=t -c user.email=t@t.example commit -q --allow-empty -m first && mkdir scripts && echo a >scripts/ip_pre_pfB_Page.star && echo b >scripts/dnsbl_post_pfB_D.star && echo c >scripts/common_pfB_x.star"); err != nil {
			t.Fatalf("%v: %s", err, out)
		}
		write(dir, testCategories())
		former := tree(t)
		former["ipv4"].(map[string]any)["G4"].(map[string]any)["info"] = []any{} // the parser refuses this key today
		commit(former)
		c := tree(t)
		change(c, dir)
		if err := os.Remove(dir + "/scripts/common_pfB_x.star"); err != nil { // no feed can name it
			t.Fatal(err)
		}
		commit(c)
		out, err := run("./list-changes.sh", "HEAD~1")
		if (err == nil) != (name == "") || !strings.Contains(out, name) {
			t.Errorf("the loss of %q: %v, %s", name, err, out)
		}
		if name == "" {
			if out, err := run("./list-changes.sh", "HEAD~2"); err != nil { // before the files were there
				t.Errorf("without former files: %v, %s", err, out)
			}
			line := withIDs(`URL: lists of the feed "open" (ipv4/G4/Open) move from "http://open.example/a.txt" to "https://new.example/a`)
			summary, err := os.ReadFile(dir + "/summary")
			if err != nil || !strings.Contains(string(summary), line+`%0Ab"`) {
				t.Errorf("summary = %s, %v", summary, err)
			}
			if want := "::warning::" + line + `%250Ab"`; !strings.Contains(out, want) { // GitHub decodes %0A in a warning
				t.Errorf("output = %s, want %s", out, want)
			}
		}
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
		Format     int
		Version    string
		Catalog    any
		Categories any
		Scripts    map[string]string
		Texts      map[string]map[string]string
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
	var categories any
	if raw, err := os.ReadFile("categories.json"); err != nil || json.Unmarshal(raw, &categories) != nil {
		t.Fatalf("cannot read the categories (%v)", err)
	}
	if !bytes.Contains(payload, []byte(`"categories":{"ip":[{"id":`)) || !reflect.DeepEqual(got.Categories, categories) {
		t.Errorf("the bundle's categories are %v, not the repository's", got.Categories)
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

// checkoutWithout writes a checkout of texts of its own, so that a gap of the real catalog fails no test. fr.json and pt_BR.json lack
// the keys that without names.
func checkoutWithout(t *testing.T, without map[string][]string) string {
	t.Helper()
	dir := t.TempDir()
	files := map[string]any{"feeds.json": tree(t), "categories.json": testCategories(), "scripts/ip_pre_pfB_Page.star": "", "i18n/en.json": testTexts()["en"]}
	for _, name := range []string{"i18n/fr.json", "i18n/pt_BR.json"} {
		texts := testTexts()["en"]
		for _, key := range without[name] {
			delete(texts, key)
		}
		files[name] = texts
	}
	for name, content := range files {
		raw, err := json.Marshal(content)
		if err != nil || os.MkdirAll(filepath.Dir(filepath.Join(dir, name)), 0o700) != nil || os.WriteFile(filepath.Join(dir, name), raw, 0o600) != nil {
			t.Fatalf("cannot write %s (%v)", name, err)
		}
	}
	return dir
}

// A pull request with a gap fails, but an administrator can merge it all the same: the bundle and the release go on, and the pages
// show the English text.
func TestATextWithoutATranslationIsNamedAndStopsNoRelease(t *testing.T) {
	t.Chdir(checkoutWithout(t, map[string][]string{"i18n/fr.json": {"alt"}}))
	command := func(args ...string) string {
		var out bytes.Buffer
		if err := run(args, &out); err != nil {
			t.Fatalf("%q: %v", args, err)
		}
		return out.String()
	}
	if got, want := command("untranslated"), "i18n/fr.json needs \"alt\", in English: Alternate\n"; got != want {
		t.Errorf("untranslated = %q, want %q", got, want)
	}
	var bundle Bundle
	if err := json.Unmarshal([]byte(command("build", "v2026-12-30.1.aaaaaaa")), &bundle); err != nil {
		t.Fatal(err)
	}
	if text, ok := bundle.Texts["fr"]["alt"]; ok || bundle.Texts["en"]["alt"] != "Alternate" { // pfBlockerNG takes the English one then
		t.Errorf("the bundle has the French text %q and the English one %q", text, bundle.Texts["en"]["alt"])
	}
	if !strings.Contains(command("page", "v2026-12-30.1.aaaaaaa"), "Alternate") {
		t.Error("the web page lacks the text")
	}
}

// The label of a pull request is about the gaps that it adds, and not about those of its base that somebody else is to fill.
func TestTheGapsOfAPullRequestAreToldFromThoseOfItsBase(t *testing.T) {
	const fr, pt = "i18n/fr.json", "i18n/pt_BR.json"
	const oldFR, oldPT = "Missing before: " + fr + ` needs "alt", in English: Alternate` + "\n", "Missing before: " + pt + ` needs "alt", in English: Alternate` + "\n"
	const added = "Added: " + fr + ` needs "categories.dnsbl.ads.label", in English: Ads` + "\n"
	whole, gap := checkoutWithout(t, nil), checkoutWithout(t, map[string][]string{fr: {"alt"}, pt: {"alt"}})
	for name, test := range map[string]struct{ base, head, want string }{
		"no gap":                       {whole, whole, ""},
		"a gap of the base":            {gap, gap, oldFR + oldPT},
		"one language of it is filled": {gap, checkoutWithout(t, map[string][]string{fr: {"alt"}}), oldFR},
		"a new gap":                    {whole, checkoutWithout(t, map[string][]string{fr: {"categories.dnsbl.ads.label"}}), added},
		"a new gap beside the base's":  {gap, checkoutWithout(t, map[string][]string{fr: {"alt", "categories.dnsbl.ads.label"}, pt: {"alt"}}), added + oldFR + oldPT},
	} {
		t.Run(name, func(t *testing.T) {
			t.Chdir(test.head)
			var out bytes.Buffer
			if err := run([]string{"untranslated", test.base}, &out); err != nil || out.String() != test.want {
				t.Errorf("untranslated = %q, %v, want %q", out.String(), err, test.want)
			}
		})
	}
}

func TestTheTextsThatNeedATranslationAreThoseThatAPageShows(t *testing.T) {
	c := tree(t)
	groups := c["ipv4"].(map[string]any)
	groups["PRI1"] = map[string]any{"description": map[string]any{"i18n": "g6"}, "feeds": []any{}}     // the setup wizard shows it
	c["ipv6"].(map[string]any)["G6"].(map[string]any)["description"] = map[string]any{"i18n": "about"} // also a note of a feed
	missing := strings.Join(slices.Sorted(maps.Keys(Untranslated(parsed(t, c), map[string]map[string]string{"en": testTexts()["en"]}))), "\n")
	for _, key := range []string{"g6", "about", "large", "alt", "feeds.shared.experimental", "categories.ip.attackers.label", "credentials.acme.token.label"} {
		for _, file := range []string{"fr.json", "pt_BR.json"} {
			if !strings.Contains(missing, fmt.Sprintf("i18n/%s needs %q", file, key)) {
				t.Errorf("%s does not need %q: %s", file, key, missing)
			}
		}
	}
	for _, key := range []string{"g4", "d"} {
		if strings.Contains(missing, fmt.Sprintf("%q", key)) {
			t.Errorf("nothing shows %q, but it needs a translation", key)
		}
	}
}

// The base of a pull request can break a rule that is newer than it.
func TestABaseThatBreaksANewerRuleIsRead(t *testing.T) {
	base := checkoutWithout(t, map[string][]string{"i18n/fr.json": {"alt"}})
	former := tree(t)
	former["ipv4"].(map[string]any)["G4"].(map[string]any)["info"] = []any{map[string]any{"i18n": "about"}}
	raw, err := json.Marshal(former)
	if err != nil || os.WriteFile(filepath.Join(base, "feeds.json"), raw, 0o600) != nil {
		t.Fatal("cannot write the base")
	}
	if _, err := Load(base); err == nil {
		t.Fatal("the base breaks no rule")
	}
	t.Chdir(checkoutWithout(t, map[string][]string{"i18n/fr.json": {"alt"}}))
	if err := run([]string{"untranslated", base}, io.Discard); err != nil {
		t.Error(err)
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

// Each GUI shows what the feed and the alternate say themselves, and the setup wizard adds feeds without a look at their status.
func TestAnExperimentalFeedSaysSoEverywhere(t *testing.T) {
	group := func(c map[string]any, section, g string) map[string]any {
		return c[section].(map[string]any)[g].(map[string]any)
	}
	keyed := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 0) }
	open := func(c map[string]any) map[string]any { return feed(c, "ipv4", "G4", 1) }
	alt := func(c map[string]any) map[string]any { return keyed(c)["alternate"].([]any)[0].(map[string]any) }
	note := func(to map[string]any) {
		info, _ := to["info"].([]any)
		to["info"] = append(info, map[string]any{"i18n": "feeds.shared.experimental"})
	}
	experimental := func(feed map[string]any) {
		feed["status"] = "experimental"
		note(feed)
	}
	warning := []any{map[string]any{"i18n": "feeds.shared.experimental", "warning": true}}
	for name, c := range map[string]struct {
		change func(c map[string]any)
		want   string // none when it may be released
	}{
		"a feed":                                {func(c map[string]any) { experimental(open(c)) }, ""},
		"a feed and its alternate":              {func(c map[string]any) { experimental(keyed(c)); experimental(alt(c)) }, ""},
		"a feed with a discontinued alternate":  {func(c map[string]any) { experimental(keyed(c)); alt(c)["status"] = "discontinued" }, ""},
		"a feed with an alternate without them": {func(c map[string]any) { experimental(keyed(c)) }, "ipv4/G4/Alt: an alternate of an experimental feed is experimental, or discontinued with a note of its own"},
		"an alternate without the note": {func(c map[string]any) { experimental(keyed(c)); alt(c)["status"] = "experimental" },
			`ipv4/G4/Alt: an experimental feed, and no other, has the note {"i18n": "feeds.shared.experimental"}`},
		"a feed without the note": {func(c map[string]any) { open(c)["status"] = "experimental" },
			`ipv4/G4/Open: an experimental feed, and no other, has the note {"i18n": "feeds.shared.experimental"}`},
		"a feed whose note is a warning": {func(c map[string]any) { // which the page puts before the sentence
			open(c)["status"], open(c)["info"] = "experimental", warning
		}, "ipv4/G4/Open: the note feeds.shared.experimental is not a warning"},
		"the note as a warning without the status": {func(c map[string]any) { open(c)["info"] = warning },
			`ipv4/G4/Open: an experimental feed, and no other, has the note {"i18n": "feeds.shared.experimental"}`},
		"a feed with a discontinued alternate without a note": {func(c map[string]any) { // the page would show the sentence there
			experimental(keyed(c))
			alt(c)["status"], alt(c)["info"] = "discontinued", nil
			open(c)["info"] = []any{map[string]any{"i18n": "alt"}} // still used
		}, "ipv4/G4/Alt: an alternate of an experimental feed is experimental, or discontinued with a note of its own"},
		"an alternate of a feed that the wizard adds": {func(c map[string]any) { // it adds no alternate
			experimental(alt(c))
			c["ipv4"] = map[string]any{"PRI1": group(c, "ipv4", "G4")}
		}, ""},
		"the note without the status": {func(c map[string]any) { note(open(c)) },
			`ipv4/G4/Open: an experimental feed, and no other, has the note {"i18n": "feeds.shared.experimental"}`},
		"a group":             {func(c map[string]any) { group(c, "ipv4", "G4")["status"] = "experimental" }, "ipv4/G4: a group is discontinued or has no status, and is never experimental"},
		"an unknown status":   {func(c map[string]any) { open(c)["status"] = "Experimental" }, `ipv4/G4/Open: "Experimental" is not a status`},
		"one of an alternate": {func(c map[string]any) { alt(c)["status"] = "gone" }, `ipv4/G4/Alt: "gone" is not a status`},
		"one in a discontinued group": {func(c map[string]any) {
			group(c, "ipv6", "G6")["status"], feed(c, "ipv6", "G6", 0)["status"] = "discontinued", "gone"
		}, `ipv6/G6/Page: "gone" is not a status`},
		"a feed that the wizard adds": {func(c map[string]any) {
			experimental(open(c))
			c["ipv4"] = map[string]any{"PRI1": group(c, "ipv4", "G4")}
		}, "ipv4/PRI1/Open: the setup wizard adds feeds of this group, so none is experimental"},
		"a DNSBL feed that the wizard adds": {func(c map[string]any) {
			experimental(feed(c, "dnsbl", "D", 0))
			c["dnsbl"] = map[string]any{"ADs_Basic": group(c, "dnsbl", "D")}
			feed(c, "dnsbl", "ADs_Basic", 0)["url"] = "https://old.example/"
		}, "dnsbl/ADs_Basic/Old: the setup wizard adds feeds of this group, so none is experimental"},
	} {
		tree := tree(t)
		c.change(tree)
		if got := strings.Join(Faults(parsed(t, tree), testCategories(), testScripts, testTexts()), "\n"); got != c.want {
			t.Errorf("%s: want %q, got %q", name, c.want, got)
		}
	}
}

func TestLoadRefusesAFaultAndAFileFromOutsideTheCheckout(t *testing.T) {
	good := withIDs(`{"ipv4": {"G": {"description": {"i18n": "g"}, "feeds": [{"id": "a4", "categories": ["cat.ip.a"], "feed": "A", "header": "A", "url": "https://a.example/"}]}},
	  "ipv6": {"G": {"description": {"i18n": "g"}, "feeds": [{"id": "a6", "categories": ["cat.ip.a"], "feed": "A", "header": "A", "url": "https://a.example/"}]}},
	  "dnsbl": {"G": {"description": {"i18n": "g"}, "feeds": [{"id": "a", "categories": ["cat.dnsbl.a"], "feed": "A", "header": "A", "url": "https://a.example/"}]}}}`)
	categories := `{"ip": [{"id": "cat.ip.a", "label": {"i18n": "categories.ip.a.label"}, "description": {"i18n": "categories.ip.a.description"}}], "dnsbl": [{"id": "cat.dnsbl.a", "label": {"i18n": "categories.dnsbl.a.label"}, "description": {"i18n": "categories.dnsbl.a.description"}}]}`
	texts := `{"g": "G", "feeds.shared.experimental": "E", "categories.ip.a.label": "A", "categories.ip.a.description": "A", "categories.dnsbl.a.label": "A", "categories.dnsbl.a.description": "A"}`
	outside := filepath.Join(t.TempDir(), "outside")
	if err := os.WriteFile(outside, []byte("secret"), 0o600); err != nil {
		t.Fatal(err)
	}
	load := func(catalog, texts, link string, locales ...string) error {
		dir := t.TempDir()
		if os.Mkdir(filepath.Join(dir, "scripts"), 0o700) != nil || os.WriteFile(filepath.Join(dir, "feeds.json"), []byte(catalog), 0o600) != nil ||
			os.WriteFile(filepath.Join(dir, "categories.json"), []byte(categories), 0o600) != nil {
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
	if err := load(good, texts, ""); err != nil {
		t.Fatal(err)
	}
	if err := load(strings.Replace(good, "https://a.example/", "ftp://a.example/", 1), texts, ""); err == nil {
		t.Error("loaded a catalog with a fault")
	}
	if err := load(good, texts, "notes.star"); err == nil {
		t.Error("loaded a script from outside the checkout")
	}
	if err := load(good, `{"g": "x", "g": "y"}`, ""); err == nil || !strings.Contains(err.Error(), "i18n/en.json") {
		t.Errorf("loaded a text file that has a key twice: %v", err)
	}
	if err := load(good, "null", ""); err == nil || !strings.Contains(err.Error(), "i18n/en.json is not") {
		t.Errorf("loaded a text file without an object: %v", err)
	}
	if err := load(good, texts, "", "en"); err == nil {
		t.Error("loaded two files for one locale")
	}
	categories = strings.Replace(categories, `"dnsbl"`, `"DNSBL"`, 1)
	if err := load(good, texts, ""); err == nil || !strings.Contains(err.Error(), "categories.json") {
		t.Errorf("loaded categories with an unknown key: %v", err)
	}
}
