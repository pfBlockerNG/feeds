package scripttest

import (
	"strings"
	"testing"

	"github.com/pfBlockerNG/pfBlockerNG/go/pfb_core/feedparse"
)

// The lists are laid out as their providers write them; every value is made up.
const (
	phishTankHeader = "phish_id,url,phish_detail_url,submission_time,verified,verification_time,online,target\n"
	phishTankEnd    = ",http://www.phishtank.com/phish_detail.php?phish_id=1,2026-01-01T00:00:00+00:00,yes,2026-01-01T00:00:00+00:00,yes,Other\n"
	bambenekEnd     = ",Domain used by Example,2026-01-01,http://osint.bambenekconsulting.com/manual/example.txt\n"
)

// GIVEN a DNSBL list in CSV
// THEN its script returns the column with the domain name or web address as it is, path included, so that the list's
// Feed Line Parsing decides what it blocks. It takes blanks out of a web address, where the text after one would be read as a
// name of its own, takes the user name out of an address of PhishTank, leaves damaged rows out and says how many.
func TestDNSBLCSVScriptsReturnTheirColumn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ script, text, want, says string }{
		"PhishTank": {
			"dnsbl_pre_pfB_PhishTank.star",
			phishTankHeader + "1,https://a.example" + phishTankEnd + "2,https://b.example/login.php?x=1" + phishTankEnd +
				"3,\"https://c.example/a,b?q=\"\"1\"\"\"" + phishTankEnd + "4,https://d.example/a b.example" + phishTankEnd +
				"5,https://e.example/a\tb.example" + phishTankEnd + "\n6,https://cut.example,http://www.phish\n7,https://wide.example,x" + phishTankEnd,
			"https://a.example\nhttps://b.example/login.php?x=1\nhttps://c.example/a,b?q=\"1\"\nhttps://d.example/ab.example\nhttps://e.example/ab.example\n",
			"left out 2 damaged",
		},
		// What stands before the @ is a name to sign in with, made to look like a known site. A browser ends the host at a \ too.
		// The last two have no host, and Core leaves out what remains of them.
		"PhishTank with a user name before the host": {
			"dnsbl_pre_pfB_PhishTank.star",
			phishTankHeader + "1,https://www.known.example-login1@a.example" + phishTankEnd + "2,https://u:p@x@b.example:8080/c@d?e@f" + phishTankEnd +
				"3,https://c.example/@name" + phishTankEnd + "4,https://d.example?m=a@known.example" + phishTankEnd +
				"5,https://e.example#a@known.example" + phishTankEnd + "6,https://f.example\\@known.example" + phishTankEnd + "7,https://g.example/?r=http://u@known.example" + phishTankEnd +
				"8,https://www.known.example-login@" + phishTankEnd + "9,https://www.known.example-login@/x" + phishTankEnd,
			"https://a.example\nhttps://b.example:8080/c@d?e@f\nhttps://c.example/@name\nhttps://d.example?m=a@known.example\n" +
				"https://e.example#a@known.example\nhttps://f.example\\@known.example\nhttps://g.example/?r=http://u@known.example\nhttps://\nhttps:///x\n",
			"",
		},
		"PhishTank with other line ends": {
			"dnsbl_pre_pfB_PhishTank.star",
			strings.ReplaceAll(phishTankHeader+"1,https://a.example"+phishTankEnd, "\n", "\r\n"), "https://a.example\n", "",
		},
		"Bambenek": {
			"dnsbl_pre_pfB_Bambenek.star",
			"####\n## Feed generated at: now, by, John, Bambenek\n####\n\na.example" + bambenekEnd + "b.example,Domain used by Example,2026-01-01,\nc.example,Domain used\nwide.example,x" + bambenekEnd,
			"a.example\nb.example\n", "left out 2 damaged",
		},
		"AlienVault OTX": {
			"dnsbl_pre_pfB_AlienVault_OTX.star",
			"Indicator type,Indicator,Description\ndomain,a.example,x\nhostname,b.example,\"x, y\"\nURL,http://c.example/x,\nURL,http://d.example/a b.example,x\n" +
				"IPv4,192.0.2.1,x\nFileHash-MD5,00,x\n\ndomain,cut.example\ndomain,wide.example,x,x\n",
			"a.example\nb.example\nhttp://c.example/x\nhttp://d.example/ab.example\n", "left out 2 damaged",
		},
		"ET IQRisk": {
			"dnsbl_pre_pfB_ET_IQRisk.star",
			"domain, category, score\na.example,1,99\nb.example,2,50\n\ncut.example,1\nwide.example,1,1,1\n", "a.example\nb.example\n", "left out 2 damaged",
		},
	} {
		r, rows, log := runShippedStar(t, tc.script, tc.text, "_v4")
		if !r.OK || rows != tc.want || !strings.Contains(log, tc.says) || tc.says == "" && log != "" {
			t.Errorf("%s = %+v rows %q (log %q), want %q, saying %q", name, r, rows, log, tc.want, tc.says)
		}
	}
}

// GIVEN an answer that is not the script's list
// THEN the script fails, so that the feed keeps its last list.
func TestDNSBLCSVScriptsRefuseAnotherDocument(t *testing.T) {
	t.Parallel()
	for script, header := range map[string]string{
		"dnsbl_pre_pfB_PhishTank.star":      phishTankHeader,
		"dnsbl_pre_pfB_Bambenek.star":       "## Domain feed\n",
		"dnsbl_pre_pfB_AlienVault_OTX.star": "Indicator type,Indicator,Description\n",
		"dnsbl_pre_pfB_ET_IQRisk.star":      "domain, category, score\n",
	} {
		for name, text := range map[string]string{
			"a web page":           "<!DOCTYPE html>\n<html>\n<body>a,b,c,d</body>\n</html>\n",
			"plain domain names":   "a.example\nb.example\n",
			"another list in CSV":  "id,name,x\ndomain,a.example,x\nb.example,x,x,x\n1,http://c.example,x,x,x,x,x,x\n",
			"a list without a row": header,
			"only a damaged row":   header + "a.example\n",
		} {
			if r, rows, log := runShippedStar(t, script, text, "_v4"); r.OK || r.Reason != feedparse.PreScriptExit || !strings.Contains(log, "not a list of") && !strings.Contains(log, "has no") {
				t.Errorf("%s: %s = %+v rows %q (log %q), want the script failed, saying why", script, name, r, rows, log)
			}
		}
	}
}
