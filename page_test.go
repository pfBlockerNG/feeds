package main

import (
	"bytes"
	"html"
	"os"
	"strings"
	"testing"
	"time"
)

// The page shows the release and all that a user can choose, and nothing from the catalog can become markup.
func TestThePageShowsTheReleaseAndTheCatalog(t *testing.T) {
	c := tree(t)
	keyed, old := feed(c, "ipv4", "G4", 0), feed(c, "dnsbl", "D", 0)
	keyed["feed"], keyed["website"], old["feed"] = "<b>Acme</b>", "https://acme.example/about", "Gone"
	texts := testTexts()
	texts["en"]["g4"] = "Fish & chips"
	var out bytes.Buffer
	bundle := &Bundle{Version: "v2026-12-23.1.aaaaaaa", Texts: texts}
	if err := writePage(&out, bundle, parsed(t, c), time.Date(2026, 12, 23, 18, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{
		"https://github.com/pfBlockerNG/feeds/releases/tag/v2026-12-23.1.aaaaaaa",
		`datetime="2026-12-23T18:05:00Z">23 Dec 2026, 18:05 UTC<`,
		`<a href="https://acme.example/about">&lt;b&gt;Acme&lt;/b&gt;</a>`,
		"<code>https://acme.example/list?k={token}</code>", // no link, as the address is not complete
		`<a href="https://alt.example/list">https://alt.example/list</a>`,
		"Fish &amp; chips", "About", "Large", "Alternate", "ip_pre_pfB_Page.star", "Discontinued",
		"3 groups", "5 feeds",
		"<code>Keyed</code>", "<code>Alt</code>", "<code>Open</code>", "<code>Page</code>", "<code>Old</code>",
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %s", want)
		}
	}
	for _, bad := range []string{"<b>Acme", "ZgotmplZ", `href="https://acme.example/list`} {
		if strings.Contains(page, bad) {
			t.Errorf("the page has %s", bad)
		}
	}
}

func TestThePageOfTheRepositoryHasEveryFeedAndItsFiles(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"page", "v2026-12-23.1.aaaaaaa"}, &out); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	raw, err := os.ReadFile("feeds.json")
	if err != nil {
		t.Fatal(err)
	}
	catalog, err := parseCatalog(raw)
	if err != nil {
		t.Fatal(err)
	}
	catalog.each(func(where, _ string, feed Feed, _ bool) {
		if !strings.Contains(page, "<code>"+feed.Header+"</code>") || !strings.Contains(html.UnescapeString(page), feed.URL) {
			t.Errorf("the page has no %s, or not its address", where)
		}
	})
	if strings.Contains(page, "ZgotmplZ") {
		t.Error("the page has a link that html/template refused")
	}
	files := 0
	for part := range strings.SplitSeq(page, "./assets/") {
		if files++; files == 1 {
			continue // before the first
		}
		file := part[:strings.IndexAny(part, `") `)]
		if _, err := os.Stat("site/assets/" + file); err != nil {
			t.Error(err)
		}
	}
	if files < 5 {
		t.Errorf("the page names %d files, too few for its logo, icons and fonts", files-1)
	}
}
