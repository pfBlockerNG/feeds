package main

import (
	"fmt"
	"html"
	"maps"
	"net/url"
	"reflect"
	"regexp"
	"slices"
	"strings"
	"time"
	"unicode"
)

// Catalog is feeds.json. Its types name every key that may appear there, as a key they do not name is refused.
type Catalog struct {
	Description string                   `json:"description"`
	Copyright   []string                 `json:"copyright"`
	Credentials map[string]CredentialSet `json:"credentials"`
	IPv4        map[string]Group         `json:"ipv4"`
	IPv6        map[string]Group         `json:"ipv6"`
	DNSBL       map[string]Group         `json:"dnsbl"`
}

// Categories is categories.json: what a feed blocks, by the kind of its addresses. It is no part of the catalog, because the Feeds
// page of a pfBlockerNG without categories takes any object there that it does not know for a kind of groups, and fails.
type Categories struct {
	IP    []Category `json:"ip"` // of ipv4 and ipv6
	DNSBL []Category `json:"dnsbl"`
}

type Category struct {
	ID          string `json:"id"` // never changes
	Label       Text   `json:"label"`
	Description Text   `json:"description"`
}

type CredentialSet struct {
	Label    Text             `json:"label"`
	Register string           `json:"register"`
	Fields   map[string]Field `json:"fields"`
}

type Field struct {
	Label  Text     `json:"label"`
	Secret *bool    `json:"secret"`
	Was    []string `json:"was"`
}

// Text names a text of the files in i18n/.
type Text struct {
	Key string `json:"i18n"`
}

// Note is a sentence about a feed. A warning is one that a user should see before they choose it.
type Note struct {
	Key     string `json:"i18n"`
	Warning bool   `json:"warning"`
}

type Group struct {
	Description Text   `json:"description"`
	Action      string `json:"action"`
	Cron        string `json:"cron"`
	Status      Status `json:"status"`
	Feeds       []Feed `json:"feeds"`
}

type Feed struct {
	ID         string            `json:"id"`         // a list of a firewall names its feed by it, so it never changes
	LegacyID   string            `json:"legacy_id"`  // finds the feed for a list of a version whose lists hold no ID, by the name that the feed had
	Categories []string          `json:"categories"` // the ID of each kind that it blocks; an alternate has those of its feed and names none
	Name       string            `json:"feed"`       // of the feed for people, an alternate too
	Header     string            `json:"header"`
	URL        string            `json:"url"`
	PastURLs   []string          `json:"past_urls"`
	Mirrors    []string          `json:"mirrors"` // addresses of the same list, which Core tries in this order when URL fails
	Info       []Note            `json:"info"`
	Website    string            `json:"website"`
	Contact    string            `json:"contact"`
	Delist     string            `json:"delist"`
	Donate     string            `json:"donate"`
	Register   string            `json:"register"`
	Status     Status            `json:"status"`
	Script     string            `json:"script"`
	Credential string            `json:"credential"`
	Basic      []string          `json:"basic"`
	Headers    map[string]string `json:"headers"`
	Alternate  []Feed            `json:"alternate"`
	IncludedIn []string          `json:"included_in"` // the IDs of the feeds and alternates that contain this very list
	Facts
}

// Facts are what a user should know of a feed before they choose it, written by hand. One that is not there is not known. An alternate has
// those of its feed and names none.
type Facts struct {
	Method            Method        `json:"method"` // how the list is made
	FirstPublished    string        `json:"first_published"`
	FirstPublishedURL string        `json:"first_published_url"` // says so
	UpdateFrequency   string        `json:"update_frequency"`    // as the provider states it
	License           string        `json:"license"`             // a License, or several with " OR " between them
	LicenseURL        string        `json:"license_url"`
	CommercialUse     CommercialUse `json:"commercial_use"`
	Languages         []Language    `json:"languages"` // of a list for some languages only
}

// Status is the state of a group, a feed or an alternate; most have none. Rows says what an alternate, or a feed of a discontinued group,
// takes from the other.
type Status string

const (
	StatusDiscontinued Status = "discontinued" // a dead feed: it stays in the catalog, but nobody can choose it
	StatusExperimental Status = "experimental" // a feed without a track record yet; a group is never experimental
)

// experimentalNote is the key of the note that tells a user what StatusExperimental means.
const experimentalNote = "feeds.shared.experimental"

func (n Note) experimental() bool { return n.Key == experimentalNote }

// wizardGroups are the groups whose feeds pfBlockerNG's setup wizard adds, without a look at whether they are experimental.
var wizardGroups = []string{SectionIPv4 + "/PRI1", SectionDNSBL + "/ADs_Basic"}

// Gone says that it is discontinued.
func (s Status) Gone() bool { return s == StatusDiscontinued }

// Experimental says that it has no track record yet.
func (s Status) Experimental() bool { return s == StatusExperimental }

// The sections of the catalog, as its keys name them.
const (
	SectionIPv4  = "ipv4"
	SectionIPv6  = "ipv6"
	SectionDNSBL = "dnsbl"
)

// The kinds of categories and scripts: the lists of both IP versions share theirs.
const (
	KindIP    = "ip"
	KindDNSBL = "dnsbl"
)

var (
	name        = regexp.MustCompile(`^\w+$`)
	setID       = regexp.MustCompile(`^[A-Za-z0-9_-]{1,64}$`)
	feedID      = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-4[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`) // a UUID of version 4
	categoryID  = regexp.MustCompile(`^cat\.(ip|dnsbl)\.[a-z]+(-[a-z]+)*$`)
	legacyID    = regexp.MustCompile(`^[a-z0-9_]{1,64}$`)
	placeholder = regexp.MustCompile(`\{(\w+)\}`)
	fixedHost   = regexp.MustCompile(`^https://[^/{}@]+/`)
	frequency   = regexp.MustCompile(`^(irregular|P([1-9]\d*[DWM]|T[1-9]\d*[HM]))$`) // a duration of ISO 8601
	scriptName  = regexp.MustCompile(`^\w+\.star$`)
	shippedName = regexp.MustCompile(`^(ip|dnsbl)_(pre|post)_pfB_`)
	localeName  = regexp.MustCompile(`^[a-z]{2,3}(_[A-Za-z0-9]+)*$`)
	adminName   = regexp.MustCompile(`^(ip|dnsbl|hook)_`)
)

// sections are the catalog's three sections, with the kind of the categories and of the scripts that their feeds may use.
func (c *Catalog) sections() []section {
	return []section{{SectionIPv4, KindIP, c.IPv4}, {SectionIPv6, KindIP, c.IPv6}, {SectionDNSBL, KindDNSBL, c.DNSBL}}
}

type section struct {
	name, kind string
	groups     map[string]Group
}

// each calls f for every feed and alternate, in a fixed order; where names it.
func (c *Catalog) each(f func(where, scripts string, feed Feed, offered bool)) {
	for _, s := range c.sections() {
		for _, g := range slices.Sorted(maps.Keys(s.groups)) {
			for _, feed := range s.groups[g].Feeds {
				group := s.name + "/" + g
				offered := !feed.Status.Gone() // the Feeds page does not offer such a feed
				f(group+"/"+feed.Header, s.kind+"_pre_pfB_", feed, offered)
				for _, alt := range feed.Alternate {
					f(group+"/"+alt.Header, s.kind+"_pre_pfB_", alt, offered)
				}
			}
		}
	}
}

// Faults says why the catalog, the categories, the scripts and the texts cannot be released; none when they can.
func Faults(c *Catalog, categories *Categories, scripts map[string]string, texts map[string]map[string]string) []string {
	var faults []string
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf(format, args...)) }

	for file := range scripts {
		if !scriptName.MatchString(file) || (adminName.MatchString(file) && !shippedName.MatchString(file)) {
			fault("scripts/%s: not a name for a shipped script", file)
		}
	}
	keys := c.keys(false)
	keys[experimentalNote] = true // also while no feed is experimental
	known := map[string]string{}  // the kind of each category
	for kind, list := range map[string][]Category{KindIP: categories.IP, KindDNSBL: categories.DNSBL} {
		for _, category := range list {
			if m := categoryID.FindStringSubmatch(category.ID); m == nil || m[1] != kind {
				fault("%q is not an ID for a category of %s", category.ID, kind)
				continue
			}
			if known[category.ID] != "" {
				fault("%q is the ID of two categories", category.ID)
			}
			known[category.ID] = kind
			text := "categories." + strings.TrimPrefix(category.ID, "cat.")
			if category.Label.Key != text+".label" || category.Description.Key != text+".description" {
				fault("%s: the texts must be %s.label and %s.description", category.ID, text, text)
			}
			keys[category.Label.Key], keys[category.Description.Key] = true, true
		}
	}
	sources := map[string]Feed{}   // the categories and facts of each kind and address, sorted
	choices := map[string]string{} // the section of each feed and alternate that a user can choose
	for _, s := range c.sections() {
		if len(s.groups) == 0 {
			fault("%s: no group", s.name)
		}
		names := map[string]string{} // where each name is, whatever its capitals and spaces: a page shows only the name of a feed, so no two have the same
		for _, g := range slices.Sorted(maps.Keys(s.groups)) {
			group := s.groups[g]
			if !name.MatchString(g) || len(group.Feeds) == 0 {
				fault("%s/%s: not a group name, or a group without a feed", s.name, g)
			}
			if group.Status != "" && !group.Status.Gone() {
				fault("%s/%s: a group is discontinued or has no status, and is never experimental", s.name, g)
			}
			for _, row := range group.Rows() {
				if !row.Status.Gone() {
					choices[row.ID] = s.name
				}
				where := s.name + "/" + g + "/" + row.Header
				switch key := strings.ToLower(strings.Join(strings.Fields(row.Name), " ")); {
				case key == "":
					fault("%s: no name", where)
				case names[key] != "":
					fault("%q is the name of %s and %s", row.Name, names[key], where)
				default:
					names[key] = where
				}
			}
			for _, feed := range group.Feeds {
				if feed.Status.Experimental() && slices.Contains(wizardGroups, s.name+"/"+g) {
					fault("%s/%s/%s: the setup wizard adds feeds of this group, so none is experimental", s.name, g, feed.Header)
				}
				if len(feed.Categories) == 0 {
					fault("%s/%s/%s: no category", s.name, g, feed.Header)
				}
				// The Feeds page adds a feed with the action of its group. Deny would block what a list to allow names, but not what a DNSBL list
				// has as Adblock exceptions (@@||name^): these work on Deny, and do nothing on Permit.
				allows, permits := slices.Contains(feed.Categories, "cat."+s.kind+".allow"), group.Action == "permit"
				switch {
				case allows && len(feed.Categories) > 1:
					fault("%s/%s/%s: its categories are of lists to allow and of lists to block", s.name, g, feed.Header)
				case s.kind == KindIP && allows && !permits:
					fault("%s/%s/%s: its categories are of lists to allow, but the action of the group is %q", s.name, g, feed.Header, group.Action)
				case permits && !allows:
					fault("%s/%s/%s: its categories are of lists to block, but the action of the group is %q", s.name, g, feed.Header, group.Action)
				}
				sorted := slices.Sorted(slices.Values(feed.Categories))
				for i, category := range sorted {
					if known[category] != s.kind {
						fault("%s/%s/%s: %q is not a category of %s", s.name, g, feed.Header, category, s.kind)
					}
					if i > 0 && category == sorted[i-1] {
						fault("%s/%s/%s: names %q twice", s.name, g, feed.Header, category)
					}
				}
				facts := feed.Facts
				facts.Languages = slices.Sorted(slices.Values(facts.Languages))
				for _, one := range append([]Feed{feed}, feed.Alternate...) {
					// pfBlockerNG's Feeds page shows only what an alternate says itself, not what Rows adds.
					switch where := s.name + "/" + g + "/" + one.Header; {
					case one.Status != "" && !one.Status.Gone() && !one.Status.Experimental():
						fault("%s: %q is not a status", where, one.Status)
					case feed.Status.Experimental() && (one.Status == "" || one.Status.Gone() && len(one.Info) == 0):
						fault("%s: an alternate of an experimental feed is experimental, or discontinued with a note of its own", where)
					case one.Status.Experimental() != slices.ContainsFunc(one.Info, Note.experimental):
						fault("%s: an experimental feed, and no other, has the note {\"i18n\": %q}", where, experimentalNote)
					case slices.Contains(one.Info, Note{experimentalNote, true}): // the page would put a word before the sentence
						fault("%s: the note %s is not a warning", where, experimentalNote)
					}
					if first, ok := sources[s.kind+one.URL]; !ok {
						sources[s.kind+one.URL] = Feed{Categories: sorted, Facts: facts}
					} else if !slices.Equal(first.Categories, sorted) {
						fault("%s: one source has the same categories everywhere", one.URL)
					} else if !reflect.DeepEqual(first.Facts, facts) {
						fault("%s: one source has the same facts everywhere", one.URL)
					}
				}
				for _, alt := range feed.Alternate {
					if len(alt.Categories) > 0 {
						fault("%s/%s/%s: an alternate names no category: it has those of its feed", s.name, g, alt.Header)
					}
					if !reflect.DeepEqual(alt.Facts, Facts{}) {
						fault("%s/%s/%s: an alternate names no facts: it has those of its feed", s.name, g, alt.Header)
					}
					if len(alt.Alternate) > 0 {
						fault("%s/%s/%s: an alternate has no alternates of its own", s.name, g, alt.Header)
					}
				}
			}
		}
	}
	for id, set := range c.Credentials {
		faults = append(faults, credentialFaults(id, set)...)
	}
	faults = append(faults, textFaults(keys, texts)...)

	headers, ids, legacy := map[string]bool{}, map[string]string{}, map[string]string{}
	files := map[string]string{} // pfBlockerNG names a feed's file by its header, one for each kind of group and letter case
	c.each(func(where, prefix string, feed Feed, offered bool) {
		if !feedID.MatchString(feed.ID) {
			fault("%s: %q is not a feed ID", where, feed.ID)
		} else if first, ok := ids[feed.ID]; ok {
			fault("%q is the ID of %s and %s", feed.ID, first, where)
		} else {
			ids[feed.ID] = where
		}
		if first, ok := legacy[feed.LegacyID]; ok {
			fault("%q is the legacy ID of %s and %s", feed.LegacyID, first, where)
		} else if feed.LegacyID != "" {
			legacy[feed.LegacyID] = where
			if !legacyID.MatchString(feed.LegacyID) {
				fault("%s: %q is not a legacy ID", where, feed.LegacyID)
			}
		}
		if !name.MatchString(feed.Header) {
			fault("%s: %q is not a header", where, feed.Header)
		}
		section, _, _ := strings.Cut(where, "/")
		if key, file := strings.ToLower(where), section+"/"+feed.Header; headers[key] {
			fault("%s: the group has this header twice", where)
		} else if first, ok := files[file]; ok {
			fault("%q is the header of %s and %s", feed.Header, first, where)
		} else {
			headers[key], files[file] = true, where
		}
		if !isLink(feed.URL) || strings.HasPrefix(feed.URL, "mailto:") {
			fault("%s: %q is not a web address", where, feed.URL)
		}
		if strings.ContainsAny(placeholder.ReplaceAllString(feed.URL, ""), "{}") {
			fault("%s: %q has a brace that is no field", where, feed.URL)
		}
		if u, err := url.Parse(feed.URL); len(feed.Mirrors) > 0 && (!feed.Linked() || len(feed.Basic)+len(feed.Headers) > 0 || err == nil && u.User != nil) {
			fault("%s: a feed with credentials has no mirrors", where)
		}
		for i, mirror := range feed.Mirrors {
			if !fixedHost.MatchString(mirror) || !isLink(mirror) || !(Feed{URL: mirror}).Linked() {
				fault("%s: %q is not an HTTPS address that anyone can open", where, mirror)
			} else if mirror == feed.URL || slices.Contains(feed.Mirrors[:i], mirror) {
				fault("%s: names the address %q twice", where, mirror)
			}
		}
		for _, link := range []string{feed.Website, feed.Contact, feed.Delist, feed.Donate, feed.Register} {
			if link != "" && !isLink(link) {
				fault("%s: %q is not a link", where, link)
			}
		}
		if feed.Script != "" {
			if _, ok := scripts[feed.Script]; !ok || !strings.HasPrefix(feed.Script, prefix) {
				fault("%s: %s is not a script for this feed", where, feed.Script)
			}
		}
		faults = append(faults, factFaults(where, feed, choices)...)
		if offered {
			faults = append(faults, useFaults(where, feed, c.Credentials)...)
		}
	})
	slices.Sort(faults) // the maps above have no order
	return faults
}

// factFaults checks what a feed or an alternate says of itself; choices are the sections of those that a user can choose.
func factFaults(where string, feed Feed, choices map[string]string) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, where+": "+fmt.Sprintf(format, args...)) }
	for _, link := range []string{feed.FirstPublishedURL, feed.LicenseURL} {
		if link != "" && !(isLink(link) && strings.HasPrefix(link, "http")) {
			fault("%q is not a web address", link)
		}
	}
	if feed.Method != "" && methods[feed.Method] == "" {
		fault("%q is not a method", feed.Method)
	}
	switch {
	case feed.FirstPublished == "" && feed.FirstPublishedURL != "":
		fault("first_published_url needs a first_published")
	case feed.FirstPublished != "" && !isDate(feed.FirstPublished):
		fault("%q is not a date", feed.FirstPublished)
	case feed.FirstPublished != "" && feed.FirstPublishedURL == "":
		fault("first_published needs a first_published_url")
	}
	if feed.UpdateFrequency != "" && !frequency.MatchString(feed.UpdateFrequency) {
		fault("%q is not an update frequency", feed.UpdateFrequency)
	}
	switch {
	case feed.License == "" && feed.LicenseURL != "":
		fault("license_url needs a license")
	case feed.License != "" && !isLicense(feed.License):
		fault("%q is not a license", feed.License)
	case feed.License == string(LicenseCustom) && feed.LicenseURL == "":
		fault("a custom license needs a license_url")
	case feed.CommercialUse == CommercialUseYes && !slices.ContainsFunc(strings.Split(feed.License, " OR "), func(id string) bool { return !strings.Contains(id, "-NC-") }):
		fault("%s allows no commercial use", feed.License)
	}
	if feed.CommercialUse != "" && commercialUses[feed.CommercialUse] == "" {
		fault("%q is not yes, no or unknown", feed.CommercialUse)
	}
	for i, code := range feed.Languages {
		if languages[code] == "" {
			fault("%q is not a language", code)
		} else if slices.Contains(feed.Languages[:i], code) {
			fault("names %q twice", code)
		}
	}
	section, _, _ := strings.Cut(where, "/")
	for i, id := range feed.IncludedIn {
		if id == feed.ID {
			fault("included in itself")
		} else if choices[id] != section {
			fault("included in %q, which this section does not offer", id)
		} else if slices.Contains(feed.IncludedIn[:i], id) {
			fault("names %q twice", id)
		}
	}
	return faults
}

// isDate accepts a date as exactly as it is known: a day, a month or a year, "< " and one of them, or "ca. " and a year.
func isDate(text string) bool {
	const month, year = "2006-01", "2006"
	is := func(layout, text string) bool {
		_, err := time.Parse(layout, text)
		return err == nil
	}
	if around, ok := strings.CutPrefix(text, "ca. "); ok {
		return is(year, around)
	}
	text = strings.TrimPrefix(text, "< ")
	return is(time.DateOnly, text) || is(month, text) || is(year, text)
}

// isLicense accepts LicenseCustom, LicenseUnknown, and one or more SPDX IDs to choose from.
func isLicense(text string) bool {
	return License(text) == LicenseCustom || License(text) == LicenseUnknown ||
		!slices.ContainsFunc(strings.Split(text, " OR "), func(id string) bool { return !slices.Contains(licenses, License(id)) })
}

// keys are those of the texts that the catalog names, or only those that a page shows: the setup wizard shows the descriptions of the
// groups that it makes, and nothing shows those of the others.
func (c *Catalog) keys(shown bool) map[string]bool {
	keys := map[string]bool{}
	for _, set := range c.Credentials {
		keys[set.Label.Key] = true
		for _, field := range set.Fields {
			keys[field.Label.Key] = true
		}
	}
	for _, s := range c.sections() {
		for name, group := range s.groups {
			if !shown || slices.Contains(wizardGroups, s.name+"/"+name) {
				keys[group.Description.Key] = true
			}
		}
	}
	c.each(func(_, _ string, feed Feed, _ bool) {
		for _, note := range feed.Info {
			keys[note.Key] = true
		}
	})
	return keys
}

// textFaults checks the texts against the keys in use. Each GUI has a layout of its own, so a text has none.
func textFaults(keys map[string]bool, texts map[string]map[string]string) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, fmt.Sprintf("i18n"+format, args...)) }
	for key := range keys {
		if _, ok := texts["en"][key]; !ok {
			fault(": no English text for %q", key)
		}
	}
	for locale, entries := range texts {
		if !localeName.MatchString(locale) {
			fault(": %q is not a locale", locale)
		}
		for key, text := range entries {
			switch {
			case !keys[key]:
				fault("/%s: nothing uses %q", locale, key)
			case strings.TrimSpace(text) == "":
				fault("/%s: %q is empty", locale, key)
			case strings.ContainsAny(text, "<>\u2028\u2029") || strings.ContainsFunc(text, unicode.IsControl) ||
				strings.Contains(text, "-LB-") || html.UnescapeString(text) != text:
				fault("/%s: %q has markup", locale, key)
			}
		}
	}
	return faults
}

// Untranslated is the English text of each one that a page shows and that French or Portuguese lacks, by the file and the key that it
// needs. pfBlockerNG shows the English text then.
func Untranslated(c *Catalog, texts map[string]map[string]string) map[string]string {
	missing := map[string]string{}
	shown := c.keys(true)
	shown[experimentalNote] = true
	for key := range texts["en"] {
		if strings.HasPrefix(key, "categories.") {
			shown[key] = true
		}
	}
	for _, locale := range []string{"fr", "pt_BR"} {
		for key := range shown {
			if texts[locale][key] == "" {
				missing[fmt.Sprintf("i18n/%s.json needs %q", locale, key)] = texts["en"][key]
			}
		}
	}
	return missing
}

// isLink accepts what a GUI may put in a link: a web or mail address, without a character that could end the attribute.
func isLink(link string) bool {
	u, err := url.Parse(link)
	if err != nil || strings.ContainsAny(link, "\"'<>`\\ \t\r\n") {
		return false
	}
	return u.Scheme == "mailto" || (u.Scheme == "https" || u.Scheme == "http") && u.Hostname() != ""
}

// credentialFaults checks one provider's credential set.
func credentialFaults(id string, set CredentialSet) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, id+": "+fmt.Sprintf(format, args...)) }
	label := func(text Text, key string) {
		if text.Key != key {
			fault(`the label must be {"i18n": %q}`, key)
		}
	}
	if !setID.MatchString(id) {
		fault("not a set ID")
	}
	label(set.Label, "credentials."+id+".label")
	if strings.HasPrefix(set.Register, "http:") || !isLink(set.Register) {
		fault("has no https:// or mailto: registration page")
	}
	if len(set.Fields) == 0 {
		fault("no field")
	}
	seen := map[string]bool{}
	for field, spec := range set.Fields {
		label(spec.Label, "credentials."+id+"."+field+".label")
		for _, f := range append([]string{field}, spec.Was...) {
			if !name.MatchString(f) {
				fault("%q is not a field ID", f)
			}
			if seen[f] {
				fault("the field ID %s is used twice", f)
			}
			seen[f] = true
		}
		switch {
		case spec.Secret == nil:
			fault("%s does not say whether it is secret", field)
		case !*spec.Secret && field != "username":
			fault("%s is no secret, so the Credentials page would show its value", field)
		}
	}
	return faults
}

// useFaults checks how a feed uses its credential set.
func useFaults(where string, feed Feed, sets map[string]CredentialSet) (faults []string) {
	fault := func(format string, args ...any) { faults = append(faults, where+": "+fmt.Sprintf(format, args...)) }
	used := map[string]bool{}
	for _, text := range append(slices.Collect(maps.Values(feed.Headers)), feed.URL) {
		for _, m := range placeholder.FindAllStringSubmatch(text, -1) {
			used[m[1]] = true
		}
	}
	for _, field := range feed.Basic {
		used[field] = true
	}
	if strings.Contains(feed.URL, "_API_KEY_") {
		fault("names its key by _API_KEY_ instead of a credential set")
	}
	if feed.Credential == "" {
		if len(used) > 0 {
			fault("uses %v without a credential set", slices.Sorted(maps.Keys(used)))
		}
		return faults
	}
	set, ok := sets[feed.Credential]
	if !ok {
		fault("the credential set %s is not in the catalog", feed.Credential)
		return faults
	}
	if len(used) == 0 {
		fault("uses no field of %s", feed.Credential)
	}
	for _, field := range slices.Sorted(maps.Keys(used)) {
		if _, ok := set.Fields[field]; !ok {
			fault("%s has no field %s", feed.Credential, field)
		}
	}
	if feed.Basic != nil && len(feed.Basic) != 2 {
		fault("basic must name a user and a password field")
	}
	if feed.Register != "" {
		fault("registers where its set does, not on a page of its own")
	}
	if !fixedHost.MatchString(feed.URL) {
		fault("sends credentials to %s, not over HTTPS to a fixed host", feed.URL)
	}
	return faults
}

// Changes lists what a reviewer must look at between two catalogs: a feed that is newly offered, a feed whose lists move to
// another address, a mirror that is new, gone or in another place, and a host that newly receives the values of a credential set.
// Addresses are in ASCII, so that one with a lookalike letter does not pass for another.
func Changes(before, after *Catalog) []string {
	type was struct {
		url     string
		mirrors []string
		offered bool
	}
	type sent struct{ credential, origin string }
	feeds, hosts := map[string]was{}, map[sent]bool{}
	before.each(func(where, _ string, feed Feed, offered bool) {
		key := feed.ID
		if key == "" { // from before feeds had IDs
			key = where
		}
		feeds[key] = was{feed.URL, feed.Mirrors, offered}
		hosts[sent{feed.Credential, origin(feed)}] = true
	})
	changes := map[string]bool{} // more than one feed can give the same line
	after.each(func(where, _ string, feed Feed, offered bool) {
		if from := origin(feed); feed.Credential != "" && !hosts[sent{feed.Credential, from}] {
			changes[fmt.Sprintf("CREDENTIALS: %+q newly receives the values of the credential set %+q", from, feed.Credential)] = true
		}
		old, ok := feeds[feed.ID]
		if !ok && feed.LegacyID != "" { // the feed had its text ID
			old, ok = feeds[feed.LegacyID]
		}
		if !ok {
			old, ok = feeds[where]
		}
		if ok && old.url != feed.URL {
			changes[fmt.Sprintf("URL: lists of the feed %+q (%s) move from %+q to %+q", feed.ID, where, old.url, feed.URL)] = true
		}
		mirror := func(format string, args ...any) {
			changes[fmt.Sprintf("MIRROR: the feed %+q (%s) ", feed.ID, where)+fmt.Sprintf(format, args...)] = true
		}
		for i, address := range feed.Mirrors {
			if place := slices.Index(old.mirrors, address); place < 0 {
				mirror("has the new mirror %+q in place %d", address, i+1)
			} else if place != i {
				mirror("has the mirror %+q in place %d instead of %d", address, i+1, place+1)
			}
		}
		for _, address := range old.mirrors {
			if !slices.Contains(feed.Mirrors, address) {
				mirror("no longer has the mirror %+q", address)
			}
		}
		if offered && !old.offered {
			changes[fmt.Sprintf("NEW: the feed %+q (%s) is now offered and comes from %+q", feed.ID, where, feed.URL)] = true
		}
	})
	return slices.Sorted(maps.Keys(changes))
}

// Lost names the feed IDs and legacy IDs of before that after does not have, or has for another kind of list. A firewall can have a list
// with such an ID, so a feed that is dead stays in the catalog as discontinued.
func Lost(before, after *Catalog) (lost []string) {
	now, legacy := map[string]string{}, map[string]string{} // where each ID is, and the legacy ID of each
	after.each(func(where, _ string, feed Feed, _ bool) {
		if feed.LegacyID != "" { // it stands for the text ID that the feed had
			now[feed.LegacyID] = where
		}
		now[feed.ID], legacy[feed.ID] = where, feed.LegacyID
	})
	before.each(func(where, _ string, feed Feed, _ bool) {
		section, _, _ := strings.Cut(where, "/")
		switch to, ok := now[feed.ID]; {
		case feed.ID == "": // from before feeds had IDs
		case !ok:
			lost = append(lost, fmt.Sprintf("the ID %q of %s is gone", feed.ID, where))
		case !strings.HasPrefix(to, section+"/"):
			lost = append(lost, fmt.Sprintf("the ID %q of %s is now of %s", feed.ID, where, to))
		case feed.LegacyID != "" && legacy[feed.ID] != feed.LegacyID:
			lost = append(lost, fmt.Sprintf("the legacy ID %q of %s is gone", feed.LegacyID, where))
		}
	})
	return lost
}

// origin is the scheme, host and port that a feed comes from. Only ASCII letters lose their case: strings.ToLower would
// also turn some other letters into ASCII ones, and so into the name of another host.
func origin(feed Feed) string {
	u, err := url.Parse(feed.URL)
	if err != nil {
		return feed.URL
	}
	return strings.Map(func(r rune) rune {
		if 'A' <= r && r <= 'Z' {
			return r + 'a' - 'A'
		}
		return r
	}, u.Scheme+"://"+u.Host)
}
