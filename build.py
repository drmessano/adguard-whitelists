#!/usr/bin/env python3
"""Build the AdGuard whitelists.

trackers.txt           HaGeZi's Allowlist Referral: the click-tracking and
                       affiliate redirect domains that break links in emails,
                       search results and sponsored posts.
smarttv.txt            TV vendor and breakage hosts from Perflyst's Smart TV
                       blocklist, rolled up to registered domains. Global:
                       applies to every device, so Perflyst's cross-vendor
                       ad and analytics networks are left out.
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
        about="# Keeps smart TV apps, logins and updates working behind ad blocking.\n"
              "# Applies to every device. Cross-vendor ad networks (advertising.com,\n"
              "# DoubleClick, smartclip, SpotX, Alphonso, Nielsen) stay blocked.\n"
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


# Perflyst sections that hold cross-vendor ad and analytics networks rather
# than TV vendor services. Hosts blocked there are never allowed, not even
# through a parent domain. Hosts Perflyst flags there as needed still are.
AD_SECTIONS = ("multiple brands", "other useless connections", "amazon fire tv (third-party)")
SECTION = re.compile(r"! ([A-Z][^#:]*)$")


def perflyst_hosts(lines):
    """Return (wanted, excluded) hostnames from Perflyst's list.

    wanted: hosts it blocks, allows or flags in a comment, outside the ad
    sections, plus hosts flagged as needed inside them.
    excluded: hosts it blocks inside the ad sections.
    """
    wanted, excluded, section = [], [], ""
    for raw in lines:
        line = raw.strip()
        m = SECTION.match(line)
        if m and "." not in m.group(1).split()[0]:
            section = m.group(1).strip().lower()
            continue
        blocked = not line.startswith(("!", "@@"))
        body = line.lstrip("!").strip().lower()
        token = body.split()[0] if body.split() else ""
        token = token.removeprefix("@@").lstrip("|").split("$")[0].rstrip("^|")
        if "://" in token or not HOST.fullmatch(token):
            continue
        if blocked and section.startswith(AD_SECTIONS):
            excluded.append(token)
        else:
            wanted.append(token)
    return wanted, excluded


def build_smarttv():
    psl = Suffixes(fetch(PSL))
    wanted, excluded = perflyst_hosts(fetch(PERFLYST))

    def covers_excluded(domain):
        return any(e == domain or e.endswith("." + domain) for e in excluded)

    out = []
    for host in wanted + TV_EXTRAS:
        if "*" in host:
            # Wildcard rules: roll up only when the part after the last
            # wildcard is a clean registered domain (api.*.hismarttv.com).
            tail = host.rsplit("*", 1)[1].lstrip(".-")
            reg = psl.registered(tail) if HOST.fullmatch(tail) else None
        else:
            reg = psl.registered(host)
        if reg is None or shared(host) or covers_excluded(reg):
            out.append(host)
        else:
            out.append(reg)
    # Drop duplicates and anything already covered by a parent domain.
    uniq = sorted(set(out), key=lambda h: h.split(".")[::-1])
    return [h for h in uniq
            if not any(h != p and h.endswith("." + p) for p in uniq if "*" not in p)]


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
    write("smarttv.txt", [f"@@||{h}^" for h in tv])


if __name__ == "__main__":
    main()
