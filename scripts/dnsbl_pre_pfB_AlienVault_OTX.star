# dnsbl_pre_pfB_AlienVault_OTX.star - the domain names and web addresses of a pulse of AlienVault OTX, exported as CSV, for pfb-core.
# A row is the type of the indicator, the indicator and a description. Other types, such as IPv4 and FileHash-MD5, are left out.
# A web address keeps its path, because the list's Feed Line Parsing decides what becomes of it.

def transform(text, family):
    if not text.startswith("Indicator type,Indicator,Description"):
        fail("the download is not a list of AlienVault OTX")
    rows, damaged = [], 0
    for line in text.splitlines()[1:]:
        row = csv.read_row(line)
        if len(row) == 3:
            if row[0] in ("domain", "hostname", "URL"):
                rows.append("".join(row[1].split()))  # text after a blank would be read as a name of its own
        elif row:
            damaged += 1
    if not rows:
        fail("the list has no domain name or web address")
    if damaged:
        print("AlienVault OTX pre-script: left out %d damaged rows" % damaged)
    return rows
