# dnsbl_pre_pfB_Bambenek.star - the domain names of a Bambenek Consulting list (dga-feed, c2-dommasterlist), for pfb-core.
# A row is the domain name, what uses it, a date and the address of a page about it.

def transform(text, family):
    if "bambenekconsulting.com" not in text:
        fail("the download is not a list of Bambenek Consulting")
    rows, damaged = [], 0
    for line in text.splitlines():
        if line.startswith("#"):
            continue
        row = csv.read_row(line)
        if len(row) == 4:
            rows.append("%s" % row[0])  # a copy: row[0] alone would keep the whole row in memory, and the list has some 600,000
        elif row:
            damaged += 1
    if not rows:
        fail("the list has no domain name")
    if damaged:
        print("Bambenek pre-script: left out %d damaged rows" % damaged)
    return rows
