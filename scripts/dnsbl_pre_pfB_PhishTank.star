# dnsbl_pre_pfB_PhishTank.star - the web addresses of PhishTank's list (online-valid.csv), for pfb-core.
# An address keeps its path, because the list's Feed Line Parsing decides what becomes of it: Strict leaves out an address with a path,
# as blocking its domain name would block the whole site.

def transform(text, family):
    if not text.startswith("phish_id,url,"):
        fail("the download is not a list of PhishTank")
    rows, damaged = [], 0
    for line in text.splitlines()[1:]:
        row = csv.read_row(line)
        if len(row) == 8:
            rows.append("".join(row[1].split()))  # text after a blank would be read as a name of its own
        elif row:
            damaged += 1
    if not rows:
        fail("the list has no address")
    if damaged:
        print("PhishTank pre-script: left out %d damaged rows" % damaged)
    return rows
