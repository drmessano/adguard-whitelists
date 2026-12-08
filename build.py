#!/usr/bin/env python3
"""Build the AdGuard whitelists.

trackers.txt           HaGeZi's Allowlist Referral: the click-tracking and
                       affiliate redirect domains that break links in emails,
                       search results and sponsored posts.
smarttv.txt            Every host Perflyst's Smart TV blocklist mentions,
                       rolled up to its registered domain and limited to
                       clients tagged device_tv in AdGuard Home.
smarttv-untagged.txt   The same list without the tag, for setups that can't
                       tag clients. It applies to every device on the network.
thirdparty.txt         Retired. Left in place so existing subscribers get an
                       empty list, not a 404. The build doesn't touch it.

A list is rewritten, and its "Last modified" date bumped, only when its
rules change. Run with no arguments to build everything.
"""
import datetime
import os
import re
import sys
import urllib.request

REFERRAL = "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/adblock/whitelist-referral.txt"
PERFLYST = "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt"
PSL = "https://raw.githubusercontent.com/publicsuffix/list/main/public_suffix_list.dat"

# Shared hosting and ad platforms. Hosts under these stay exact hostnames,
# because rolling them up would allow all of CloudFront, Amazon or Google.
SHARED = {
    "amazon.com", "amazon.co.uk", "amazonaws.com", "cloudfront.net",
    "akamaihd.net", "akamaized.net", "edgesuite.net", "azureedge.net",
    "msecnd.net", "googleapis.com", "google.com", "doubleclick.net",
    "amazon-adsystem.com",
}

# Streaming and ISP domains that TV apps need but Perflyst never mentions.
TV_EXTRAS = [
    "disneyplus.com", "hbo.com", "conviva.com",
    "comcast.net", "xfinity.com", "cox.net", "spectrum.com", "wowway.com",
]

def shared(host):
    return any(host == d or host.endswith("." + d) for d in SHARED)


HOST = re.compile(r"[a-z0-9*-]+(\.[a-z0-9*-]+)+")

HEADER = """\
# drmessano's ADGuard {title}
# Homepage: https://github.com/drmessano/adguard-whitelists
# Contribute: https://github.com/drmessano/adguard-whitelists/issues
# Changelog: https://github.com/drmessano/adguard-whitelists/commits/main/{file}
# License: https://mit-license.org/
{about}
#
# Last modified: {date}
#"""

LISTS = {
    "trackers.txt": dict(
        title="Referral Links Whitelist",
        about="# Fixes links in emails, search results and sponsored posts that fail\n"
              "# because their click-tracking redirect is blocked.\n"
              "# Source: HaGeZi's Allowlist Referral (hagezi/dns-blocklists)"),
    "smarttv.txt": dict(
        title="Smart TV Whitelist",
        about="# Applies only to clients tagged device_tv in AdGuard Home.\n"
              "# Tag your TVs under Settings > Client settings, or this list does nothing.\n"
              "# Source: Perflyst/PiHoleBlocklist SmartTV-AGH.txt, rolled up to registered domains"),
    "smarttv-untagged.txt": dict(
        title="Smart TV Whitelist (untagged)",
        about="# Same as smarttv.txt but applies to EVERY device on the network,\n"
              "# including the TV ad and telemetry domains. Use smarttv.txt if you can tag clients.\n"
              "# Source: Perflyst/PiHoleBlocklist SmartTV-AGH.txt, rolled up to registered domains"),
}


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "adguard-whitelists-build"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8").splitlines()


class Suffixes:
    """Registered-domain lookup against the Public Suffix List."""

    def __init__(self, lines):
        self.rules, self.wild, self.exc = set(), set(), set()
        for l in lines:
            l = l.strip()
            if not l or l.startswith("//"):
                continue
            if l.startswith("!"):
                self.exc.add(l[1:])
            elif l.startswith("*."):
                self.wild.add(l[2:])
            else:
                self.rules.add(l)

    def registered(self, host):
        labels = host.split(".")
        for i in range(len(labels)):
            cand = ".".join(labels[i:])
            parent = ".".join(labels[i + 1:])
            if cand in self.exc:
                return cand
            if cand in self.rules or parent in self.wild:
                return ".".join(labels[i - 1:]) if i else None
        return ".".join(labels[-2:])


def perflyst_hosts(lines):
    """Every hostname Perflyst blocks, allows or flags in a comment."""
    hosts = []
    for line in lines:
        line = line.strip().lower()
        if line.startswith("!"):
            line = line[1:].strip()
        token = line.split()[0] if line.split() else ""
        token = token.removeprefix("@@").lstrip("|").split("$")[0].rstrip("^|")
        if "://" in token or not HOST.fullmatch(token):
            continue
        hosts.append(token)
    return hosts


def build_smarttv():
    psl = Suffixes(fetch(PSL))
    out = []
    for host in perflyst_hosts(fetch(PERFLYST)) + TV_EXTRAS:
        if "*" in host:
            # Wildcard rules: roll up only when the part after the last
            # wildcard is a clean registered domain (api.*.hismarttv.com).
            tail = host.rsplit("*", 1)[1].lstrip(".-")
            reg = psl.registered(tail) if HOST.fullmatch(tail) else None
            out.append(reg if reg and not shared(host) else host)
            continue
        reg = psl.registered(host)
        out.append(host if reg is None or shared(host) else reg)
    # Drop duplicates and anything already covered by a parent domain.
    uniq = sorted(set(out), key=lambda h: h.split(".")[::-1])
    keep = [h for h in uniq
            if not any(h != p and h.endswith("." + p) for p in uniq if "*" not in p)]
    return keep


def build_referral():
    rules = []
    for l in fetch(REFERRAL):
        l = l.strip()
        if re.fullmatch(r"@@\|\|[a-z0-9.*_-]+\^", l):
            rules.append(l)
    return list(dict.fromkeys(rules))


def current(path):
    """Return (date line, rules) of an existing list, or (None, [])."""
    if not os.path.exists(path):
        return None, []
    lines = open(path).read().splitlines()
    date = next((l for l in lines if l.startswith("# Last modified:")), None)
    return date, [l for l in lines if l.startswith("@@")]


def write(path, rules):
    old_date, old_rules = current(path)
    changed = rules != old_rules
    if changed or not old_date:
        today = datetime.date.today()
        date = f"{today.day} {today:%B %Y}"
    else:
        date = old_date.removeprefix("# Last modified: ")
    header = HEADER.format(file=path, date=date, **LISTS[path])
    with open(path, "w") as fh:
        fh.write(header + "\n\n" + "\n".join(rules) + "\n")
    print(f"{path}: {'updated' if changed else 'unchanged'}, {len(rules)} rules")


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))

    referral = build_referral()
    tv = build_smarttv()
    for name, rules, floor in (("trackers.txt", referral, 300), ("smarttv.txt", tv, 50)):
        if len(rules) < floor:
            sys.exit(f"{name}: only {len(rules)} rules built, refusing to write (upstream problem?)")

    write("trackers.txt", referral)
    write("smarttv.txt", [f"@@||{h}^$ctag=device_tv" for h in tv])
    write("smarttv-untagged.txt", [f"@@||{h}^" for h in tv])


if __name__ == "__main__":
    main()
