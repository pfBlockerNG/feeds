package main

import (
	"cmp"
	_ "embed"
	"html/template"
	"io"
	"slices"
	"strings"
	"time"
)

//go:embed page.html
var pageHTML string

// updates are the values of a group's cron, in the words of pfBlockerNG's Update Frequency setting.
var updates = map[string]string{"01hour": "Every hour", "08hours": "Every 8 hours", "12hours": "Every 12 hours",
	"EveryDay": "Once a day", "Weekly": "Weekly"}

// row is a feed or an alternate, as the table shows it.
type row struct {
	Feed
	Alternate bool
}

// Rows are the group's feeds, each followed by its alternates. As on pfBlockerNG's Feeds page, an alternate has the name
// and the website of its feed, and its state, notes and links unless it has its own. A discontinued group has no other feeds.
func (g Group) Rows() (rows []row) {
	for _, feed := range g.Feeds {
		if g.Status == "discontinued" {
			feed.Status = g.Status
		}
		rows = append(rows, row{feed, false})
		for _, alt := range feed.Alternate {
			alt.Name, alt.Website = feed.Name, feed.Website
			if alt.Status == "" || feed.Status == "discontinued" {
				alt.Status = feed.Status
			}
			if alt.Info == nil {
				alt.Info = feed.Info
			}
			alt.Contact, alt.Delist = cmp.Or(alt.Contact, feed.Contact), cmp.Or(alt.Delist, feed.Delist)
			alt.Donate, alt.Register = cmp.Or(alt.Donate, feed.Donate), cmp.Or(alt.Register, feed.Register)
			rows = append(rows, row{alt, true})
		}
	}
	return rows
}

// Discontinued says that the group has no feed to choose.
func (g Group) Discontinued() bool {
	return !slices.ContainsFunc(g.Rows(), func(r row) bool { return r.Status != "discontinued" })
}

// Linked says that the feed's address can be opened as it is, without credentials.
func (f Feed) Linked() bool {
	return f.Credential == "" && !strings.ContainsAny(f.URL, "{}") && !strings.Contains(f.URL, "_API_KEY_")
}

// writePage writes the page that shows a release to people. It has the English texts.
func writePage(w io.Writer, bundle *Bundle, catalog *Catalog, now time.Time) error {
	page, err := template.New("page").Funcs(template.FuncMap{
		"text": func(key string) string { return bundle.Texts["en"][key] },
		"updates": func(cron string) string {
			if words, ok := updates[cron]; ok {
				return words
			}
			return cron
		},
	}).Parse(pageHTML)
	if err != nil {
		return err
	}
	type kind struct {
		ID, Title string
		Groups    map[string]Group
	}
	kinds := []kind{{"ipv4", "IPv4", catalog.IPv4}, {"ipv6", "IPv6", catalog.IPv6}, {"dnsbl", "DNSBL", catalog.DNSBL}}
	groups, feeds, gone := 0, 0, 0
	for _, kind := range kinds {
		groups += len(kind.Groups)
		for _, group := range kind.Groups {
			for _, row := range group.Rows() {
				if row.Status == "discontinued" {
					gone++
				} else {
					feeds++
				}
			}
		}
	}
	return page.Execute(w, map[string]any{
		"Version": bundle.Version, "Now": now.UTC(), "GroupCount": groups, "FeedCount": feeds, "GoneCount": gone,
		"Kinds": kinds, "Credentials": catalog.Credentials,
	})
}
