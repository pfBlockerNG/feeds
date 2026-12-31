# dnsbl_pre_pfB_PhishTank.star - the web addresses of PhishTank's list (online-valid.csv), for pfb-core.
# An address keeps its path, because the list's Feed Line Parsing decides what becomes of it: Strict leaves out an address with a path,
# as blocking its domain name would block the whole site.

# without_user takes the user name out of an address: https://www.known.example-login@real.example opens real.example. Strict leaves out
# any address with a user name, so real.example would not be blocked. As in a browser, a \ ends the host, so an @ after it stays.
def without_user(address):
    scheme, mark, rest = address.partition("://")
    authority = rest.replace("\\", "/").replace("?", "/").replace("#", "/").split("/", 1)[0]
    return scheme + mark + rest[authority.rfind("@") + 1:]  # all of rest without an @, as rfind is -1 then

def transform(text, family):
    if not text.startswith("phish_id,url,"):
        fail("the download is not a list of PhishTank")
    rows, damaged = [], 0
    for line in text.splitlines()[1:]:
        row = csv.read_row(line)
        if len(row) == 8:
            rows.append(without_user("".join(row[1].split())))  # text after a blank would be read as a name of its own
        elif row:
            damaged += 1
    if not rows:
        fail("the list has no address")
    if damaged:
        print("PhishTank pre-script: left out %d damaged rows" % damaged)
    return rows
