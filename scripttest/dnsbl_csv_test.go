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
// Feed Line Parsing decides what it blocks. It leaves damaged rows out and says how many.
func TestDNSBLCSVScriptsReturnTheirColumn(t *testing.T) {
	t.Parallel()
	for name, tc := range map[string]struct{ script, text, want, says string }{
		"PhishTank": {
			"dnsbl_pre_pfB_PhishTank.star",
			phishTankHeader + "1,https://a.example" + phishTankEnd + "2,https://b.example/login.php?x=1" + phishTankEnd +
				"3,\"https://c.example/a,b?q=\"\"1\"\"\"" + phishTankEnd + "4,https://d.example/a b.example" + phishTankEnd +
				"\n5,https://cut.example,http://www.phish\n",
			"https://a.example\nhttps://b.example/login.php?x=1\nhttps://c.example/a,b?q=\"1\"\nhttps://d.example/ab.example\n",
			"left out 1 damaged",
		},
		"PhishTank with other line ends": {
			"dnsbl_pre_pfB_PhishTank.star",
			strings.ReplaceAll(phishTankHeader+"1,https://a.example"+phishTankEnd, "\n", "\r\n"), "https://a.example\n", "",
		},
		"Bambenek": {
			"dnsbl_pre_pfB_Bambenek.star",
			"####\n## Feed generated at: now, by, John, Bambenek\n####\n\na.example" + bambenekEnd + "b.example" + bambenekEnd + "c.example,Domain used\n",
			"a.example\nb.example\n", "left out 1 damaged",
		},
		"AlienVault OTX": {
			"dnsbl_pre_pfB_AlienVault_OTX.star",
			"Indicator type,Indicator,Description\ndomain,a.example,x\nhostname,b.example,\"x, y\"\nURL,http://c.example/x,\n" +
				"IPv4,192.0.2.1,x\nFileHash-MD5,00,x\n\ndomain,cut.example\n",
			"a.example\nb.example\nhttp://c.example/x\n", "left out 1 damaged",
		},
		"ET IQRisk": {
			"dnsbl_pre_pfB_ET_IQRisk.star",
			"domain, category, score\na.example,1,99\nb.example,2,50\n\ncut.example,1\n", "a.example\nb.example\n", "left out 1 damaged",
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
			"a list without a row": header,
			"only a damaged row":   header + "a.example\n",
		} {
			if r, rows, log := runShippedStar(t, script, text, "_v4"); r.OK || r.Reason != feedparse.PreScriptExit || !strings.Contains(log, "not a list of") && !strings.Contains(log, "has no") {
				t.Errorf("%s: %s = %+v rows %q (log %q), want the script failed, saying why", script, name, r, rows, log)
			}
		}
	}
}
