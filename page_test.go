package main

import (
	"bytes"
	"html"
	"maps"
	"os"
	"strings"
	"testing"
	"time"
)

// The page shows the release and what the catalog says of each feed, and nothing from the catalog can become markup.
func TestThePageShowsTheReleaseAndTheCatalog(t *testing.T) {
	c := tree(t)
	merge := maps.Copy[map[string]any, map[string]any]
	merge(c["ipv4"].(map[string]any)["G4"].(map[string]any), map[string]any{"action": "block", "cron": "01hour"})
	merge(feed(c, "ipv4", "G4", 0), map[string]any{"feed": "<b>Acme</b>", "website": "https://acme.example/about", "contact": "mailto:a@acme.example",
		"delist": "https://acme.example/delist", "donate": "https://acme.example/donate"})
	merge(feed(c, "ipv4", "G4", 1), map[string]any{"feed": "Open", "status": "Suspended", "info": []any{map[string]any{"i18n": "large", "warning": true}},
		"alternate": []any{map[string]any{"header": "OpenAlt", "url": "https://open.example/b.txt"}}})
	merge(feed(c, "dnsbl", "D", 0), map[string]any{"feed": "Gone", "register": "https://old.example/join", "credential": "removed"})
	merge(c["ipv6"].(map[string]any)["G6"].(map[string]any), map[string]any{"status": "discontinued"})
	texts := testTexts()
	texts["en"]["g4"] = "Fish & chips"
	var out bytes.Buffer
	bundle := &Bundle{Version: "v2026-12-23.1.aaaaaaa", Texts: texts}
	if err := writePage(&out, bundle, parsed(t, c), time.Date(2026, 12, 23, 18, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	for _, want := range []string{
		`<dt>Last updated</dt><dd><time datetime="2026-12-23T18:05:00Z">23 Dec 2026, 18:05 UTC<`,
		`<dt>GitHub release</dt><dd><a href="https://github.com/pfBlockerNG/feeds/releases/tag/v2026-12-23.1.aaaaaaa">v2026-12-23.1.aaaaaaa</a>`,
		`<a href="./feeds.bundle">`,
		"3 groups, 4 feeds and 2 discontinued ones",
		`<b>G4</b> &middot; 4 feeds</summary>`,
		`<b>G6</b> &middot; 1 feed<span class="badge">Discontinued</span></summary>`, // the group is
		`<b>D</b> &middot; 1 feed<span class="badge">Discontinued</span></summary>`,  // all its feeds are
		`<p class="blurb">Fish &amp; chips</p>`,
		`<li>About</li><li class="warning">Warning: Large</li>`,
		`Suggested action: <code>block</code> &middot; Suggested update: Every hour`,
		`<td><a href="https://acme.example/about">&lt;b&gt;Acme&lt;/b&gt;</a></td><td><code>Keyed</code></td>`,
		"<code>https://acme.example/list?k={token}</code>", // no link, as the address is not complete
		`<li>Needs credentials: <a href="https://acme.example/">Acme</a></li>`,
		`<li><a href="mailto:a@acme.example">Contact</a></li><li><a href="https://acme.example/delist">Delisting</a></li><li><a href="https://acme.example/donate">Donate</a></li>`,
		// An alternate has what it does not say itself from its feed, as on pfBlockerNG's Feeds page.
		`<td><a href="https://acme.example/about">&lt;b&gt;Acme&lt;/b&gt;</a><span class="badge">Alternate</span></td><td><code>Alt</code></td><td class="addr"><a href="https://alt.example/list">https://alt.example/list</a></td><td><ul class="notes"><li>Alternate</li></ul><ul class="notes"><li><a href="mailto:a@acme.example">Contact</a></li><li><a href="https://acme.example/delist">Delisting</a></li><li><a href="https://acme.example/donate">Donate</a></li></ul>`,
		`<td>Open<span class="badge">Suspended</span></td><td><code>Open</code>`,
		`<td>Open<span class="badge">Alternate</span><span class="badge">Suspended</span></td><td><code>OpenAlt</code></td><td class="addr"><a href="https://open.example/b.txt">https://open.example/b.txt</a></td><td><ul class="notes"><li class="warning">Warning: Large</li></ul>`,
		`<span class="badge">Discontinued</span></td><td><code>Page</code>`,
		`<li>Script: <a href="https://github.com/pfBlockerNG/feeds/blob/v2026-12-23.1.aaaaaaa/scripts/ip_pre_pfB_Page.star">`,
		`<td>Gone<span class="badge">Discontinued</span></td><td><code>Old</code></td><td class="addr"><code>https://old.example/?k=_API_KEY_</code></td><td><ul class="notes"><li><a href="https://old.example/join">Registration</a></li></ul>`,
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
	v4, v6, dns := strings.Index(page, ">IPv4</h3>"), strings.Index(page, ">IPv6</h3>"), strings.Index(page, ">DNSBL</h3>")
	if g4, g6 := strings.Index(page, "<b>G4<"), strings.Index(page, "<b>G6<"); v4 < 0 || v4 > g4 || g4 > v6 || v6 > g6 || g6 > dns || dns > strings.Index(page, "<b>D<") {
		t.Error("a group is not under its own kind")
	}
}

func TestThePageOfTheRepositoryHasEveryFeedAndItsFiles(t *testing.T) {
	var out bytes.Buffer
	if err := run([]string{"page", "v2026-12-23.1.aaaaaaa"}, &out); err != nil {
		t.Fatal(err)
	}
	page := out.String()
	if !strings.Contains(page, "/releases/tag/v2026-12-23.1.aaaaaaa\"") {
		t.Error("the page does not link to its release")
	}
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
