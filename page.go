package main

import (
	"cmp"
	_ "embed"
	"encoding/json"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"
)

//go:embed page.html
var pageHTML string

// catalogJS searches, sorts and filters the catalog. It is a copy of pfblockerng_feeds_catalog.js of pfBlockerNG.
//
//go:embed catalog.js
var catalogJS string

// row is a feed or an alternate, as the page shows it.
type row struct {
	Feed
	Alternate bool
	Account   bool // whether the user needs one
}

// Rows are the group's feeds, each followed by its alternates. An alternate has the website, the categories and the facts of its feed, and
// its name, state, notes and links unless it has its own. A discontinued group has no other feeds.
func (g Group) Rows() (rows []row) {
	for _, feed := range g.Feeds {
		if g.Status.Gone() {
			feed.Status = g.Status
		}
		rows = append(rows, row{Feed: feed})
		for _, alt := range feed.Alternate {
			alt.Name, alt.Website, alt.Categories, alt.Facts = cmp.Or(alt.Name, feed.Name), feed.Website, feed.Categories, feed.Facts
			if alt.Status == "" || feed.Status.Gone() {
				alt.Status = feed.Status
			}
			if alt.Info == nil {
				alt.Info = feed.Info
			}
			alt.Contact, alt.Delist = cmp.Or(alt.Contact, feed.Contact), cmp.Or(alt.Delist, feed.Delist)
			alt.Donate, alt.Register = cmp.Or(alt.Donate, feed.Donate), cmp.Or(alt.Register, feed.Register)
			rows = append(rows, row{Feed: alt, Alternate: true})
		}
	}
	return rows
}

// Linked says that the feed's address can be opened as it is, without credentials.
func (f Feed) Linked() bool {
	return f.Credential == "" && !strings.ContainsAny(f.URL, "{}") && !strings.Contains(f.URL, "_API_KEY_")
}

// Made is the feed's method in words, or empty when it is not known.
func (f Facts) Made() string { return methods[f.Method] }

// Commercial is whether the feed's terms allow commercial use, in words.
func (f Facts) Commercial() string { return commercialUses[f.CommercialUses()] }

// CommercialMark is Commercial as a sign: three shapes, so that nobody has to tell the colors apart.
func (f Facts) CommercialMark() string {
	switch f.CommercialUses() {
	case CommercialUseYes:
		return "✓"
	case CommercialUseNo:
		return "✗"
	}
	return "?"
}

// CommercialUses is CommercialUse, which is unknown when nobody looked.
func (f Facts) CommercialUses() CommercialUse { return cmp.Or(f.CommercialUse, CommercialUseUnknown) }

// Licensed is License, which is unknown when nobody looked.
func (f Facts) Licensed() string { return cmp.Or(f.License, string(LicenseUnknown)) }

// Terms is the feed's license in words, or empty when it is not known.
func (f Facts) Terms() string {
	switch License(f.Licensed()) {
	case LicenseCustom:
		return "Provider's own terms"
	case LicenseUnknown:
		return ""
	}
	return f.License
}

// units are the words for the units of an update frequency, by all but its number.
var units = map[string]string{"PTM": "minute", "PTH": "hour", "PD": "day", "PW": "week", "PM": "month"}

// Updated is the feed's update frequency in words, or empty when it is not known.
func (f Facts) Updated() string {
	switch f.UpdateFrequency {
	case "":
		return ""
	case "irregular":
		return "Irregular"
	}
	count := strings.Trim(f.UpdateFrequency, "PTMHDW")
	unit := units[strings.Replace(f.UpdateFrequency, count, "", 1)]
	if count == "1" {
		return "Every " + unit
	}
	return "Every " + count + " " + unit + "s"
}

// writePage writes the page that shows a release to people. It has the English texts.
func writePage(w io.Writer, bundle *Bundle, catalog *Catalog, now time.Time) error {
	page, err := template.New("page").Funcs(template.FuncMap{
		"text":     func(key string) string { return bundle.Texts["en"][key] },
		"language": func(code Language) string { return languages[code] },
	}).Parse(pageHTML)
	if err != nil {
		return err
	}
	var categories Categories
	if err := json.Unmarshal(bundle.Categories, &categories); err != nil {
		return err
	}
	type category struct {
		Category
		Rows []row
	}
	type kind struct {
		ID, Title  string
		Categories []category
		Names      map[string]string // by feed ID, for IncludedIn
	}
	kinds := []kind{}
	feeds, gone := 0, 0
	for _, s := range []struct {
		id, title  string
		groups     map[string]Group
		categories []Category
	}{
		{SectionIPv4, "IPv4", catalog.IPv4, categories.IP}, {SectionIPv6, "IPv6", catalog.IPv6, categories.IP},
		{SectionDNSBL, "DNSBL", catalog.DNSBL, categories.DNSBL},
	} {
		var rows []row
		k := kind{ID: s.id, Title: s.title, Names: map[string]string{}}
		for _, group := range s.groups {
			rows = append(rows, group.Rows()...)
		}
		slices.SortFunc(rows, func(a, b row) int {
			return cmp.Or(cmp.Compare(strings.ToLower(a.Name), strings.ToLower(b.Name)), cmp.Compare(a.Header, b.Header))
		})
		for i, r := range rows {
			rows[i].Account = r.Register != "" || len(catalog.Credentials[r.Credential].Fields) > 0
			k.Names[r.ID] = cmp.Or(r.Name, r.Header)
			if r.Status.Gone() {
				gone++
			} else {
				feeds++
			}
		}
		for _, c := range s.categories {
			in := slices.DeleteFunc(slices.Clone(rows), func(r row) bool { return !slices.Contains(r.Categories, c.ID) })
			if len(in) > 0 {
				k.Categories = append(k.Categories, category{c, in})
			}
		}
		kinds = append(kinds, k)
	}
	return page.Execute(w, map[string]any{
		"Version": bundle.Version, "Now": now.UTC(), "FeedCount": feeds, "GoneCount": gone,
		"Kinds": kinds, "Credentials": catalog.Credentials, "Script": template.JS(catalogJS),
	})
}
