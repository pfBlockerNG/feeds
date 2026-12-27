# dnsbl_pre_pfB_Bambenek.star - the domain names of a Bambenek Consulting list (dga-feed, c2-dommasterlist), for pfb-core.
# A row is the domain name, what uses it, a date and the address of a page about it.

def transform(text, family):
    rows, damaged = [], 0
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        row = csv.read_row(line)
        if len(row) == 4 and "bambenekconsulting.com" in row[3]:
            rows.append(row[0])
        elif row:
            damaged += 1
    if not rows:
        fail("the download is not a list of Bambenek Consulting, or has no domain name")
    if damaged:
        print("Bambenek pre-script: left out %d damaged rows" % damaged)
    return rows
