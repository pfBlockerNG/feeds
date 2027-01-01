package main

import (
	"bytes"
	"encoding/json"
	"html"
	"maps"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"testing"
	"time"
)

// testPage is the page of the tree c with the texts.
func testPage(t *testing.T, c map[string]any, texts map[string]map[string]string) string {
	t.Helper()
	categories, err := json.Marshal(testCategories())
	if err != nil {
		t.Fatal(err)
	}
	var out bytes.Buffer
	bundle := &Bundle{Version: "v2026-12-23.1.aaaaaaa", Categories: categories, Texts: texts}
	if err := writePage(&out, bundle, parsed(t, c), time.Date(2026, 12, 23, 18, 5, 0, 0, time.UTC)); err != nil {
		t.Fatal(err)
	}
	return out.String()
}

// The page shows the release and what the catalog says of each feed, and nothing from the catalog can become markup.
func TestThePageShowsTheReleaseAndTheCatalog(t *testing.T) {
	c := tree(t)
	merge := maps.Copy[map[string]any, map[string]any]
	merge(feed(c, "ipv4", "G4", 0), map[string]any{"feed": "<b>Acme\"</b>", "website": "https://acme.example/about", "contact": "mailto:a@acme.example",
		"delist": "https://acme.example/delist", "donate": "https://acme.example/donate", "categories": []any{"cat.ip.spam-mail", "cat.ip.attackers"},
		"method": "honeypot", "first_published": "< 2010", "first_published_url": "https://acme.example/since", "update_frequency": "PT30M",
		"license": "custom", "license_url": "https://acme.example/terms", "commercial_use": "no", "languages": []any{"nb", "da"}})
	feed(c, "ipv4", "G4", 0)["alternate"].([]any)[0].(map[string]any)["feed"] = "<b>Acme\"</b>"
	open := feed(c, "ipv4", "G4", 1)
	merge(open, map[string]any{"feed": "Open", "status": "experimental", "info": []any{map[string]any{"i18n": "feeds.shared.experimental"}, map[string]any{"i18n": "large", "warning": true}},
		"license": "MIT", "mirrors": []any{"https://m.example/a.txt", "https://n.example/a.txt"}, "included_in": []any{feed(c, "ipv4", "G4", 0)["id"]},
		"alternate": []any{map[string]any{"id": id("openalt"), "feed": "Open (All)", "header": "OpenAlt", "url": "https://open.example/b.txt"}}})
	merge(feed(c, "dnsbl", "D", 0), map[string]any{"feed": "Gone", "commercial_use": "yes", "register": "https://old.example/join", "credential": "removed"})
	merge(feed(c, "ipv6", "G6", 0), map[string]any{"license": "unknown", "license_url": "https://page.example/terms"})
	merge(c["ipv6"].(map[string]any)["G6"].(map[string]any), map[string]any{"status": "discontinued"})
	texts := testTexts()
	texts["en"]["categories.ip.attackers.description"] = "Fish & chips"
	page := testPage(t, c, texts)
	// box is the button of a feed and what it opens, with items after the short name.
	box := func(category, name, id, header, items string) string {
		return `<span class="nowrap">&nbsp;<button type="button" class="info" popovertarget="info-` + category + `-` + id + `" aria-label="About ` + name + `" title="About ` + name + `">i</button></span><div popover id="info-` + category + `-` + id + `" class="infobox"><ul><li><b>Short Name:</b> <code>` + header + `</code></li>` + items + `</ul></div>`
	}
	const (
		facts   = `data-first="&lt; 2010" data-license="custom" data-commercial="no"`
		known   = `<td>Honeypots</td><td>Every 30 minutes</td><td><a href="https://acme.example/since">&lt; 2010</a></td><td><a href="https://acme.example/terms">Provider&#39;s own terms</a></td><td class="use"><span class="no" role="img" aria-label="Commercial use: not allowed" title="Commercial use: not allowed">✗</span></td></tr>`
		links   = `<li><a href="mailto:a@acme.example">Contact</a></li><li><a href="https://acme.example/delist">Delisting</a></li><li><a href="https://acme.example/donate">Donate</a></li>`
		names   = `<a href="https://acme.example/about">&lt;b&gt;Acme&#34;&lt;/b&gt;</a>`
		unknown = `<span class="unknown" role="img" aria-label="Unknown" title="Unknown">?</span>`
		speak   = `<span class="badge">Norwegian Bokmål</span><span class="badge">Danish</span>`
	)
	for _, want := range []string{
		`<dt>Last Updated</dt><dd><time datetime="2026-12-23T18:05:00Z">23 Dec 2026, 18:05 UTC<`,
		`<dt>GitHub Release</dt><dd><a href="https://github.com/pfBlockerNG/feeds/releases/tag/v2026-12-23.1.aaaaaaa">v2026-12-23.1.aaaaaaa</a>`,
		`<a href="./feeds.bundle">`,
		"<dd>4 feeds and 2 discontinued ones</dd>",
		`<b>Attackers</b> <span class="badge pfb-count">4</span></summary>` + "\n" + `<p class="blurb">Fish &amp; chips</p>`,
		`<b>Spam</b> <span class="badge pfb-count">2</span></summary>`, // the first feed and its alternate again
		`" data-name="&lt;b&gt;Acme&#34;&lt;/b&gt;" data-short="Keyed https://acme.example/list?k={token}" ` + facts + ` data-account="yes" data-languages="nb da" data-discontinued="no"><td class="feed">` + names + box("cat.ip.attackers", "&lt;b&gt;Acme&#34;&lt;/b&gt;", id("keyed"), "Keyed", `<li><b>Description:</b><span>About</span><span class="warning">Warning: Large</span></li><li><b>Needs Credentials:</b> <a href="https://acme.example/">Acme</a></li>`+links) + speak + "</td>",
		"<code>https://acme.example/list?k={token}</code></td>" + known, // no link, as the address is not complete
		// An alternate has what it does not say itself from its feed.
		facts + ` data-account="no" data-languages="nb da" data-discontinued="no"><td class="feed">` + names + box("cat.ip.attackers", "&lt;b&gt;Acme&#34;&lt;/b&gt;", id("alt"), "Alt", `<li><b>Description:</b><span>Alternate</span></li>`+links) + `<span class="badge">Alternative</span>` + speak + `</td><td class="addr"><a href="https://alt.example/list">https://alt.example/list</a></td>` + known,
		`>Open` + box("cat.ip.attackers", "Open", id("open"), "Open", `<li><b>Description:</b><span>Experimental</span><span class="warning">Warning: Large</span></li><li><b>Included In:</b> &lt;b&gt;Acme&#34;&lt;/b&gt;</li><li><b>Mirrors:</b><ol><li><a href="https://m.example/a.txt">https://m.example/a.txt</a></li><li><a href="https://n.example/a.txt">https://n.example/a.txt</a></li></ol></li>`) + `<span class="badge">Experimental</span></td>`,
		`data-short="Open http://open.example/a.txt https://m.example/a.txt https://n.example/a.txt" `,
		`>Open (All)` + box("cat.ip.attackers", "Open (All)", id("openalt"), "OpenAlt", `<li><b>Description:</b><span>Experimental</span><span class="warning">Warning: Large</span></li>`) + `<span class="badge">Alternative</span><span class="badge">Experimental</span></td><td class="addr"><a href="https://open.example/b.txt">https://open.example/b.txt</a></td>`,
		`<td>` + unknown + `</td><td>` + unknown + `</td><td>` + unknown + `</td><td>MIT</td><td class="use"><span class="unknown" role="img" aria-label="Commercial use: unknown" title="Commercial use: unknown">?</span></td>`,
		`<td>` + unknown + `</td><td class="use">`,                          // a license that is not known
		`<td><a href="https://page.example/terms">` + unknown + `</a></td>`, // terms that nobody could classify
		`<th scope="col">Update Frequency</th><th scope="col">First Published</th><th scope="col">License</th><th scope="col">Commercial Use</th></tr>`,
		`<span class="yes" role="img" aria-label="Commercial use: allowed" title="Commercial use: allowed">✓</span>`,
		`data-first="" data-license="unknown" data-commercial="unknown" data-account="no" data-languages="" data-discontinued="yes"><td class="feed">Page<span class="nowrap">&nbsp;<button`,
		`<li><b>Script:</b> <a href="https://github.com/pfBlockerNG/feeds/blob/v2026-12-23.1.aaaaaaa/scripts/ip_pre_pfB_Page.star">`,
		`>Gone` + box("cat.dnsbl.ads", "Gone", id("old"), "Old", `<li><a href="https://old.example/join">Registration</a></li>`) + `<span class="badge">Discontinued</span></td><td class="addr"><code>https://old.example/?k=_API_KEY_</code></td>`,
	} {
		if !strings.Contains(page, want) {
			t.Errorf("the page has no %s", want)
		}
	}
	for _, bad := range []string{"<b>Acme", "ZgotmplZ", `href="https://acme.example/list`, "G4", "G6"} {
		if strings.Contains(page, bad) {
			t.Errorf("the page has %s", bad)
		}
	}
	if v4, v6, dns := strings.Index(page, ">IPv4</h3>"), strings.Index(page, "<code>Page<"), strings.Index(page, "<code>Old<"); v4 < 0 || v4 > strings.Index(page, "<code>Keyed<") ||
		strings.Index(page, ">IPv6</h3>") > v6 || v6 > strings.Index(page, ">DNSBL</h3>") || strings.Index(page, ">DNSBL</h3>") > dns {
		t.Error("a feed is not under its own kind")
	}
}

func TestAnUpdateFrequencyInWords(t *testing.T) {
	for frequency, want := range map[string]string{"": "", "irregular": "Irregular", "PT5M": "Every 5 minutes", "PT1H": "Every hour", "PT12H": "Every 12 hours",
		"P1D": "Every day", "P2W": "Every 2 weeks", "P1M": "Every month", "P3M": "Every 3 months"} {
		if got := (Facts{UpdateFrequency: frequency}).Updated(); got != want {
			t.Errorf("%q is %q, want %q", frequency, got, want)
		}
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

// It runs the page's script in Chrome, named by $CHROME if it is not in the PATH.
func TestThePageFindsSortsAndFiltersItsFeeds(t *testing.T) {
	chrome := os.Getenv("CHROME")
	for _, name := range []string{"google-chrome", "chromium"} {
		if path, err := exec.LookPath(name); chrome == "" && err == nil {
			chrome = path
		}
	}
	if chrome == "" {
		if os.Getenv("CI") != "" {
			t.Fatal("no Chrome")
		}
		t.Skip("no Chrome")
	}
	c := tree(t)
	maps.Copy(feed(c, "ipv4", "G4", 0), map[string]any{"feed": "Acme", "categories": []any{"cat.ip.attackers", "cat.ip.spam-mail"}, "first_published": "2012", "license": "ISC", "commercial_use": "no", "languages": []any{"nb", "da"}})
	feed(c, "ipv4", "G4", 0)["alternate"].([]any)[0].(map[string]any)["feed"] = "Acme (All Time)"                             // its short name, Alt, comes before that of its feed
	maps.Copy(feed(c, "ipv6", "G6", 0), map[string]any{"feed": "Zulu", "header": "Open", "url": "http://open.example/a.txt"}) // the same list as the next, but another feed
	maps.Copy(feed(c, "ipv4", "G4", 1), map[string]any{"feed": "Zulu", "first_published": "< 2010", "license": "MIT", "commercial_use": "yes"})
	// Each step adds the headings and feeds that show, with the summary of their category, and what the search says.
	page := strings.Replace(testPage(t, c, testTexts()), "</body>", `<pre id="steps"></pre><script>(function(){
var steps=document.getElementById('steps');
function step(name){var s=[];document.querySelectorAll('.kind h3,.group').forEach(function(g){if(!g.checkVisibility())return;
if(g.tagName==='H3'){s.push(g.textContent);return}
s.push(g.querySelector('summary').textContent+(g.open?' open':'')+':');
g.querySelectorAll('tbody tr').forEach(function(r){if(!r.hidden)s.push(r.querySelector('code').textContent)})});
steps.textContent+=name+' = '+s.join(' ')+' ['+document.querySelector('[role=status]').innerText+']\n'}
function set(selector,value){var e=document.querySelector(selector);e.value=value;e.dispatchEvent(new Event('input',{bubbles:true}))}
step('loaded');document.querySelector('.group').open=true;
addEventListener('pageshow',function(){set('[data-sort]','first');step('sorted');
set('[data-find]','ACME');step('found');set('[data-find]','alt.example');step('address');set('[data-find]','zuluu');step('similar');set('[data-find]','nothing');step('none');
set('[data-find]','-');step('cleared');
set('[data-filter=languages]','da');step('language');set('[data-filter=languages]','');set('[data-filter=license]','MIT');step('license');set('[data-filter=license]','');
set('[data-filter=commercial]','yes');step('commercial');set('[data-filter=commercial]','no');step('not commercial');set('[data-filter=commercial]','');
set('[data-filter=account]','yes');step('account');set('[data-filter=account]','');set('[data-filter=discontinued]','');step('discontinued');
var info=document.querySelector('.info'),box=info.parentElement.nextElementSibling,at,below;info.scrollIntoView({block:'center',behavior:'instant'});scrollBy({top:-60,behavior:'instant'});info.click(); // more room above, enough below
at=box.getBoundingClientRect();below=at.top-info.getBoundingClientRect().bottom;
steps.textContent+='box = '+document.querySelectorAll(':popover-open').length+' '+box.innerText.trim().split(/\s*\n\s*/).join(', ')+(at.left>=0&&at.right<=innerWidth&&at.width>100?' inside':' cut')+(below>=0&&below<12?', below':', elsewhere')+'\n';
box.hidePopover();info.parentElement.before(document.createElement('br')); // as in a narrow window
info.scrollIntoView({block:'end',behavior:'instant'});info.click();var name=document.createRange();name.setStart(info.closest('td'),0);name.setEndBefore(info);
steps.textContent+='at the bottom = '+(box.getBoundingClientRect().bottom<=name.getBoundingClientRect().top?'above the name':'elsewhere')+'\n';
var apart=0,cell=document.querySelector('[data-id] .feed a[href]')?.closest('td')||info.closest('td');cell.style.display='block';
var texts=document.createTreeWalker(cell,NodeFilter.SHOW_TEXT);texts.nextNode();texts.currentNode.data='Acme Networks - Persistent Attackers';name.selectNodeContents(texts.currentNode);
for(var width=130;width<400;width++){cell.style.width=width+'px';var line=[...name.getClientRects()].at(-1),dot=cell.querySelector('.info').getBoundingClientRect(),middle=(dot.top+dot.bottom)/2;if(middle<line.top||middle>line.bottom)apart++}
steps.textContent+='on another line than the name = '+apart+'\n';
var phone=document.body.appendChild(document.createElement('iframe'));phone.width=360;phone.contentDocument.write('<!DOCTYPE html><style>'+document.querySelector('style').textContent+'</style><button class="info">i</button>');
var circle=phone.contentDocument.querySelector('.info');steps.textContent+='on a phone = circle '+circle.offsetWidth+', to touch '+phone.contentWindow.getComputedStyle(circle,'::after').width+'\n';
steps.textContent+=document.querySelector('[data-filter=languages]').innerText.trim().split(/\s*\n\s*/).join(', ')+'\n'})})()</script></body>`, 1)
	file := filepath.Join(t.TempDir(), "index.html")
	if err := os.WriteFile(file, []byte(page), 0o600); err != nil {
		t.Fatal(err)
	}
	profile, err := os.MkdirTemp("", "chrome") // not t.TempDir: Chrome can still write to it after its exit, and that would fail the test
	if err != nil {
		t.Fatal(err)
	}
	defer os.RemoveAll(profile)
	dom, err := exec.CommandContext(t.Context(), chrome, "--headless", "--no-sandbox", "--disable-gpu", "--user-data-dir="+profile, "--dump-dom", "file://"+file).Output()
	if err != nil {
		t.Fatal(err)
	}
	_, steps, _ := strings.Cut(string(dom), `<pre id="steps">`)
	steps, _, _ = strings.Cut(steps, "</pre>")
	want := `loaded = IPv4 Attackers 3: Keyed Alt Open Spam 2: Keyed Alt IPv6 Attackers 1: Open []
sorted = IPv4 Attackers 3 open: Open Keyed Alt Spam 2: Keyed Alt IPv6 Attackers 1: Open []
found = IPv4 Attackers 2 open: Keyed Alt Spam 2 open: Keyed Alt []
address = IPv4 Attackers 1 open: Alt Spam 1 open: Alt []
similar = IPv4 Attackers 1 open: Open IPv6 Attackers 1 open: Open [Nothing has this name. These are similar names.]
none =  [No feed fits the search and the filters.]
cleared = IPv4 Attackers 3: Open Keyed Alt Spam 2: Keyed Alt IPv6 Attackers 1: Open []
language = IPv4 Attackers 2 open: Keyed Alt Spam 2 open: Keyed Alt []
license = IPv4 Attackers 1 open: Open []
commercial = IPv4 Attackers 1 open: Open []
not commercial = IPv4 Attackers 2 open: Keyed Alt Spam 2 open: Keyed Alt []
account = IPv4 Attackers 1 open: Keyed Spam 1 open: Keyed []
discontinued = IPv4 Attackers 3 open: Open Keyed Alt Spam 2 open: Keyed Alt IPv6 Attackers 1 open: Open DNSBL Ads 1 open: Old []
box = 1 Short Name: Open inside, below
at the bottom = above the name
on another line than the name = 0
on a phone = circle 20, to touch 40px
Any, Danish, Norwegian Bokmål
`
	if steps != want {
		t.Errorf("the page shows\n%swant\n%s", steps, want)
	}
}
