package scripttest

import (
	"context"
	"fmt"
	"os"
	"path/filepath"
	"strconv"
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// The scripts run as in Core: feedparse is Core's package, at the commit in go.mod, and this test binary is its child.
const shippedScripts = "../scripts"

// runShippedStar runs the shipped pre-script name on a copy of feed and returns the result, the staged rows and the log.
func runShippedStar(t *testing.T, name, feed, family string) (feedparse.PreScriptResult, string, string) {
	t.Helper()
	work := t.TempDir()
	norm, staged := filepath.Join(work, "feed"+family+".norm"), filepath.Join(work, "feed"+family+".pre")
	if err := os.WriteFile(norm, []byte(feed), 0o644); err != nil {
		t.Fatal(err)
	}
	var log strings.Builder
	r := feedparse.RunStarPreScript(context.Background(), filepath.Join(shippedScripts, name), []string{shippedScripts, t.TempDir()}, norm, staged, &log, family)
	rows := ""
	if r.OK {
		text, err := os.ReadFile(staged)
		if err != nil {
			t.Fatal(err)
		}
		rows = string(text)
	}
	return r, rows, log.String()
}

// Each AWS region pre-script keeps exactly its region's prefixes of ip-ranges.json (the fixture has one /24 and one /48 per
// region): IPv4 from "prefixes", IPv6 from "ipv6_prefixes". US is "us-", so it takes the us-gov- regions too.
func TestAWSRegionScriptsSelectTheirRegions(t *testing.T) {
	data, err := os.ReadFile("testdata/aws-ip-ranges.json")
	if err != nil {
		t.Fatal(err)
	}
	v4 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "10." + strconv.Itoa(i) + ".0.0/24\n"
		}
		return rows
	}
	v6 := func(n ...int) (rows string) {
		for _, i := range n {
			rows += "2001:db8:" + strconv.Itoa(i) + "::/48\n"
		}
		return rows
	}
	all := make([]int, 0, 21)
	for i := 10; i <= 30; i++ {
		all = append(all, i)
	}
	for _, tc := range []struct{ script, family, want string }{
		{"ip_pre_pfB_AWS_AF.star", "_v4", v4(10)},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v4", v4(all...)},
		{"ip_pre_pfB_AWS_AP.star", "_v4", v4(11, 12, 13, 14)},
		{"ip_pre_pfB_AWS_AP_EAST.star", "_v4", v4(11)},
		{"ip_pre_pfB_AWS_AP_NORTHEAST.star", "_v4", v4(12)},
		{"ip_pre_pfB_AWS_AP_SOUTH.star", "_v4", v4(13)},
		{"ip_pre_pfB_AWS_AP_SOUTHEAST.star", "_v4", v4(14)},
		{"ip_pre_pfB_AWS_CA.star", "_v4", v4(15)},
		{"ip_pre_pfB_AWS_CN.star", "_v4", v4(16, 17)},
		{"ip_pre_pfB_AWS_CN_NORTH.star", "_v4", v4(16)},
		{"ip_pre_pfB_AWS_CN_NORTHWEST.star", "_v4", v4(17)},
		{"ip_pre_pfB_AWS_EU.star", "_v4", v4(18, 19, 20, 21)},
		{"ip_pre_pfB_AWS_EU_CENTRAL.star", "_v4", v4(18)},
		{"ip_pre_pfB_AWS_EU_NORTH.star", "_v4", v4(19)},
		{"ip_pre_pfB_AWS_EU_SOUTH.star", "_v4", v4(20)},
		{"ip_pre_pfB_AWS_EU_WEST.star", "_v4", v4(21)},
		{"ip_pre_pfB_AWS_IL.star", "_v4", v4(22)},
		{"ip_pre_pfB_AWS_ME.star", "_v4", v4(23, 24)},
		{"ip_pre_pfB_AWS_ME_CENTRAL.star", "_v4", v4(23)},
		{"ip_pre_pfB_AWS_ME_SOUTH.star", "_v4", v4(24)},
		{"ip_pre_pfB_AWS_SA.star", "_v4", v4(25)},
		{"ip_pre_pfB_AWS_US.star", "_v4", v4(26, 27, 28, 29)},
		{"ip_pre_pfB_AWS_US_EAST.star", "_v4", v4(26)},
		{"ip_pre_pfB_AWS_US_GOV.star", "_v4", v4(28, 29)},
		{"ip_pre_pfB_AWS_US_WEST.star", "_v4", v4(27)},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v6", v6(all...)},
		{"ip_pre_pfB_AWS_EU.star", "_v6", v6(18, 19, 20, 21)},
		{"ip_pre_pfB_AWS_US.star", "_v6", v6(26, 27, 28, 29)},
		{"ip_pre_pfB_AWS_US_GOV.star", "_v6", v6(28, 29)},
		{"ip_pre_pfB_AWS_AP_SOUTH.star", "_v6", v6(13)},
		{"ip_pre_pfB_AWS_AP_SOUTHEAST.star", "_v6", v6(14)},
	} {
		r, rows, log := runShippedStar(t, tc.script, string(data), tc.family)
		if !r.OK || rows != tc.want {
			t.Errorf("%s %s = %+v rows %q (log %q), want %q", tc.script, tc.family, r, rows, log, tc.want)
		}
	}

	// Every shipped region script is in the table above.
	shipped, _ := filepath.Glob(filepath.Join(shippedScripts, "ip_pre_pfB_AWS_*.star"))
	if len(shipped) != 25 {
		t.Fatalf("shipped AWS region scripts = %d, want 25", len(shipped))
	}
}

// An IPv4 prefix AWS lists for several services is kept once and the rows come out sorted by byte order, as the IPv6 ones
// do (#1079). The rows are not merged: a prefix that covers the others must not absorb them before they are checked.
func TestAWSRegionScriptsDedupBothFamiliesWithoutMerging(t *testing.T) {
	feed := `{"prefixes": [
	  {"ip_prefix": "10.0.1.0/25", "region": "eu-west-1"}, {"ip_prefix": "10.0.1.128/25", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.1.0/25", "region": "eu-west-1"}],
	 "ipv6_prefixes": [
	  {"ipv6_prefix": "2001:db8:14::/48", "region": "eu-west-1"}, {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"},
	  {"ipv6_prefix": "2001:db8:13::/48", "region": "eu-west-1"}]}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4"); !r.OK ||
		rows != "10.0.1.0/24\n10.0.1.0/25\n10.0.1.128/25\n" {
		t.Errorf("v4 = %+v rows %q (log %q), want each prefix once, sorted, not merged", r, rows, log)
	}
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v6"); !r.OK ||
		rows != "2001:db8:13::/48\n2001:db8:14::/48\n" {
		t.Errorf("v6 = %+v rows %q (log %q), want each prefix once, sorted", r, rows, log)
	}
}

// A wide prefix in the document does not take the others with it: every valid prefix of the region is published.
func TestAWSRegionScriptsKeepEveryPrefixNextToAWideOne(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "0.0.0.0/0", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.2.0/24", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4"); !r.OK ||
		rows != "0.0.0.0/0\n10.0.1.0/24\n10.0.2.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %q), want all three prefixes", r, rows, log)
	}
}

// A row that is not an IPv4 prefix is dropped before anything is merged or sorted, and the log says how many went: the
// others are published as they are.
func TestAWSRegionScriptsDropRowsThatAreNotIPv4PrefixesAndCountThem(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.2.0/33", "region": "eu-west-1"},
	  {"ip_prefix": "300.0.0.0/24", "region": "eu-west-1"}, {"ip_prefix": "not-a-prefix", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.3.0/24x", "region": "eu-west-1"}, {"ip_prefix": "10.0.4.0", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.5.0/24", "region": "eu-west-1"}, {"ip_prefix": "10.0.1/24", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.1.0.0/24", "region": "eu-west-1"}, {"ip_prefix": "0010.0.1.0/24", "region": "eu-west-1"},
	  {"ip_prefix": null, "region": "eu-west-1"}, {"ip_prefix": 123, "region": "eu-west-1"}], "ipv6_prefixes": []}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4")
	if !r.OK || rows != "10.0.1.0/24\n10.0.5.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %q), want the two valid prefixes", r, rows, log)
	}
	if !strings.Contains(log, "dropped 10 ") {
		t.Errorf("log %q does not count the 10 dropped rows", log)
	}
}

// A download that is not ip-ranges.json, or has no prefix for the region, fails the stage: the list keeps its last feed.
func TestAWSRegionScriptsFailOnBadOrUnmatchedFeeds(t *testing.T) {
	for name, feed := range map[string]string{
		"malformed": "not-json{",
		"truncated": `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}`,
		"unmatched": `{"prefixes": [{"ip_prefix": "10.0.0.0/24", "region": "us-east-1"}], "ipv6_prefixes": []}`,
	} {
		r, _, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v4")
		if r.OK || r.Reason != feedparse.PreScriptExit {
			t.Errorf("%s feed = %+v (log %q), want the stage failed", name, r, log)
		}
		if name == "unmatched" && !strings.Contains(log, "no prefixes matched") {
			t.Errorf("unmatched feed log %q does not say no prefixes matched", log)
		}
	}
}

// An entry of "prefixes" or "ipv6_prefixes" that is not an object is not an AWS ip-ranges.json entry: the whole document is
// refused, so the stage fails and the list keeps its last feed, even when the other entries hold good prefixes of the region.
func TestAWSRegionScriptsFailOnAnEntryThatIsNotAnObject(t *testing.T) {
	for name, entry := range map[string]string{
		"string": `"10.0.2.0/24"`,
		"number": `7`,
		"null":   `null`,
		"list":   `["af-south-1", "10.0.2.0/24"]`,
	} {
		for _, family := range []string{"_v4", "_v6"} {
			feed := `{"prefixes": [{"ip_prefix": "10.0.1.0/24", "region": "af-south-1"}, ` + entry + `], ` +
				`"ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, ` + entry + `]}`
			if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, family); r.OK || r.Reason != feedparse.PreScriptExit {
				t.Errorf("%s entry (%s) = %+v rows %q (log %q), want the stage failed", name, family, r, rows, log)
			}
		}
	}
}

// Region rows whose prefixes all fail the check leave nothing: as the shell script's empty-output check
// did, that fails the stage instead of publishing an empty list.
func TestAWSRegionScriptsFailWhenNoPrefixPassesTheCheck(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "not-a-prefix", "region": "af-south-1"}], "ipv6_prefixes": []}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v4"); r.OK || r.Reason != feedparse.PreScriptExit ||
		!strings.Contains(log, "no prefixes matched") {
		t.Fatalf("unparseable prefixes = %+v rows %q (log %q), want the stage failed", r, rows, log)
	}
}

// IPv6 rows that are not strings are dropped and counted as rows that are not an IPv6 prefix, as the IPv4 ones are.
func TestAWSRegionScriptsDropIPv6RowsThatAreNotStringsAndCountThem(t *testing.T) {
	feed := `{"prefixes": [], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, {"ipv6_prefix": 5, "region": "af-south-1"}, {"region": "af-south-1"}]}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v6")
	if !r.OK || rows != "2001:db8:1::/48\n" || !strings.Contains(log, "dropped 2 row(s) that are not an IPv6 prefix") {
		t.Fatalf("v6 = %+v rows %q (log %.300q), want the string row kept and two dropped", r, rows, log)
	}
}

// An octet or a mask of two or more digits that starts with 0 is not how a prefix is written: such a row is dropped and
// counted, as the 4.0 script does, instead of being kept beside the same network written plainly.
func TestAWSRegionScriptsDropAPrefixWithALeadingZero(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "192.0.2.0/24", "region": "eu-west-1"}, {"ip_prefix": "192.000.2.0/24", "region": "eu-west-1"},
	  {"ip_prefix": "010.0.0.0/8", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.00/24", "region": "eu-west-1"},
	  {"ip_prefix": "10.0.0.0/024", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.0/08", "region": "eu-west-1"},
	  {"ip_prefix": "0.0.0.0/0", "region": "eu-west-1"}, {"ip_prefix": "10.0.0.0/8", "region": "eu-west-1"}], "ipv6_prefixes": []}`
	r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_EU_WEST.star", feed, "_v4")
	if !r.OK || rows != "0.0.0.0/0\n10.0.0.0/8\n192.0.2.0/24\n" {
		t.Fatalf("v4 = %+v rows %q (log %.300q), want the three prefixes written without a leading zero", r, rows, log)
	}
	if !strings.Contains(log, "dropped 5 row(s) that are not an IPv4 prefix") || strings.Contains(log, "region") {
		t.Errorf("log %.300q does not count the 5 dropped rows as rows that are not a prefix, apart from any region", log)
	}
}

// An entry whose region is missing or is not a string has no region to match: it is dropped and counted, and the other
// entries publish, for one region as for all of them (as the 4.0 script does).
func TestAWSRegionScriptsDropAnEntryWithoutAStringRegion(t *testing.T) {
	feed := `{"prefixes": [{"ip_prefix": "10.0.0.0/24", "region": "af-south-1"}, {"ip_prefix": "10.1.0.0/24"},
	  {"ip_prefix": "10.2.0.0/24", "region": 7}, {"ip_prefix": "10.3.0.0/24", "region": null},
	  {"ip_prefix": "10.4.0.0/24", "region": {"name": "af-south-1"}}, {"ip_prefix": "10.5.0.0/24", "region": ["af-south-1"]}],
	 "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:1::/48", "region": "af-south-1"}, {"ipv6_prefix": "2001:db8:2::/48", "region": 7}]}`
	for _, tc := range []struct{ script, family, rows, dropped string }{
		{"ip_pre_pfB_AWS_AF.star", "_v4", "10.0.0.0/24\n", "dropped 5 entries without a string region"},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v4", "10.0.0.0/24\n", "dropped 5 entries without a string region"},
		{"ip_pre_pfB_AWS_AF.star", "_v6", "2001:db8:1::/48\n", "dropped 1 entries without a string region"},
		{"ip_pre_pfB_AWS_ALL_REGIONS.star", "_v6", "2001:db8:1::/48\n", "dropped 1 entries without a string region"},
	} {
		t.Run(tc.script+tc.family, func(t *testing.T) {
			r, rows, log := runShippedStar(t, tc.script, feed, tc.family)
			if !r.OK || rows != tc.rows || !strings.Contains(log, tc.dropped) {
				t.Fatalf("%s %s = %+v rows %q (log %.300q), want rows %q and %q", tc.script, tc.family, r, rows, log, tc.rows, tc.dropped)
			}
		})
	}
}

// An IPv6 row is kept only as a prefix: hex groups of 1 to 4 digits split by ':', with at most one '::' standing for the
// groups left out (eight groups without it, at most seven with it), and a mask 0-128 without a leading zero. The others
// are dropped and counted, the same rows as the 4.0 script drops.
func TestAWSRegionScriptsKeepAnIPv6RowOnlyWhenItIsAPrefix(t *testing.T) {
	entries := func(rows ...string) string {
		var b strings.Builder
		b.WriteString(`{"prefixes": [], "ipv6_prefixes": [`)
		for i, row := range rows {
			if i > 0 {
				b.WriteString(", ")
			}
			fmt.Fprintf(&b, `{"ipv6_prefix": %q, "region": "af-south-1"}`, row)
		}
		b.WriteString("]}")
		return b.String()
	}
	for name, tc := range map[string]struct {
		feed, rows, dropped string
	}{
		"rows that are no prefix": {
			entries("2001:db8:1::/48", "", "# comment", "not-an-ip", "2001:db8:2::/129", "2001:db8:4::/048", "10.0.0.0/24", "2001:db8:3::/48"),
			"2001:db8:1::/48\n2001:db8:3::/48\n", "dropped 6 row(s) that are not an IPv6 prefix",
		},
		"the shape of the groups": {
			entries("2001:db8::/32", "::/0", "::1/128", "2001:0db8:0000:0000:0000:0000:0000:0001/128", "fe80::1:2/64", "1::/16",
				"2001:DB8:5::/48", "1:2:3:4:5:6:7::/112", "2001:db8:::/48", "12345::/64", ":::::::::/64", "1.2.3.4:/0", ":/0",
				"1::2::3/64", "1:2:3:4:5:6:7/112", "1:2:3:4:5:6:7:8:9/128", "1:2:3:4::5:6:7:8/128", "2001:db8:g::/48"),
			"1:2:3:4:5:6:7::/112\n1::/16\n2001:0db8:0000:0000:0000:0000:0000:0001/128\n2001:DB8:5::/48\n2001:db8::/32\n::/0\n::1/128\nfe80::1:2/64\n",
			"dropped 10 row(s) that are not an IPv6 prefix",
		},
	} {
		t.Run(name, func(t *testing.T) {
			r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", tc.feed, "_v6")
			if !r.OK || rows != tc.rows || !strings.Contains(log, tc.dropped) {
				t.Fatalf("v6 = %+v rows %q (log %.300q), want rows %q and %q", r, rows, log, tc.rows, tc.dropped)
			}
		})
	}
}

// When no IPv6 row has the shape of a prefix, nothing is left: the stage fails and the list keeps its last feed.
func TestAWSRegionScriptsFailWhenNoIPv6RowIsAPrefix(t *testing.T) {
	feed := `{"prefixes": [], "ipv6_prefixes": [{"ipv6_prefix": "2001:db8:::/48", "region": "af-south-1"},
	  {"ipv6_prefix": "12345::/64", "region": "af-south-1"}, {"ipv6_prefix": ":::::::::/64", "region": "af-south-1"},
	  {"ipv6_prefix": "1.2.3.4:/0", "region": "af-south-1"}, {"ipv6_prefix": ":/0", "region": "af-south-1"}]}`
	if r, rows, log := runShippedStar(t, "ip_pre_pfB_AWS_AF.star", feed, "_v6"); r.OK || r.Reason != feedparse.PreScriptExit ||
		!strings.Contains(log, "no prefixes matched") {
		t.Fatalf("v6 rows of a bad shape = %+v rows %q (log %.300q), want the stage failed", r, rows, log)
	}
}
