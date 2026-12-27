# dnsbl_pre_pfB_ET_IQRisk.star - the domain names of the Emerging Threats IQRisk list of domains, for pfb-core.
# A row is the domain name, the number of its category and its score.

def transform(text, family):
    lines = text.splitlines()
    if not lines or not lines[0].startswith("domain, category, score"):
        fail("the download is not a list of ET IQRisk")
    rows, damaged = [], 0
    for line in lines[1:]:
        row = csv.read_row(line)
        if len(row) == 3:
            rows.append(row[0])
        elif row:
            damaged += 1
    if not rows:
        fail("the list has no domain name")
    if damaged:
        print("ET IQRisk pre-script: left out %d damaged rows" % damaged)
    return rows
