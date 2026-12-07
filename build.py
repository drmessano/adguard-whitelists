#!/usr/bin/env python3
"""Build the AdGuard whitelists.

trackers.txt    EasyPrivacy tracking-server rules as allow rules, normalized to
                host-level rules a DNS filter can apply.
thirdparty.txt  EasyPrivacy third-party rules as allow rules, verbatim.
smarttv.txt     Hand-maintained. Linted here, and checked against Perflyst's
                Smart TV blocklist for breakage exceptions we don't cover.

A file is rewritten, and its "Last modified" date bumped, only when its
rules change. Run with no arguments to build everything.
"""
import datetime
import os
import re
import sys
import urllib.request

EP = "https://raw.githubusercontent.com/easylist/easylist/master/easyprivacy/"
TRACKER_FILES = [
    "easyprivacy_trackingservers.txt",
    "easyprivacy_trackingservers_general.txt",
    "easyprivacy_trackingservers_thirdparty.txt",
    "easyprivacy_trackingservers_admiral.txt",
    "easyprivacy_trackingservers_mining.txt",
    "easyprivacy_trackingservers_notifications.txt",
]
THIRDPARTY_FILE = "easyprivacy_thirdparty.txt"
PERFLYST = "https://raw.githubusercontent.com/Perflyst/PiHoleBlocklist/master/SmartTV-AGH.txt"

# Modifiers that make no sense inside an exception rule.
UNEXCEPTABLE = re.compile(r"\$.*\b(rewrite|redirect|redirect-rule|removeparam|csp)=")
HOST_RULE = re.compile(r"@@\|\|[a-z0-9.*_-]+\^(\$third-party)?")


def fetch(url):
    req = urllib.request.Request(url, headers={"User-Agent": "adguard-whitelists-build"})
    with urllib.request.urlopen(req, timeout=60) as r:
        return r.read().decode("utf-8").splitlines()


def rules_only(lines):
    return [l.strip() for l in lines if l.strip() and not l.lstrip().startswith(("!", "#"))]


def dedupe(rules):
    seen, out = set(), []
    for r in rules:
        if r not in seen:
            seen.add(r)
            out.append(r)
    return out


def build_trackers():
    out, hosts = [], set()
    for f in TRACKER_FILES:
        for r in rules_only(fetch(EP + f)):
            base, _, mods = r.partition("$")
            # Path rules can't be applied by DNS, and widening them to the
            # whole host would allow entire sites.
            if not re.fullmatch(r"\|\|[a-z0-9.*_-]+\^?", base):
                continue
            if not base.endswith("^"):
                base += "^"
            if base in hosts:
                continue
            hosts.add(base)
            out.append("@@" + base + ("$third-party" if mods == "third-party" else ""))
    return out


def build_thirdparty():
    return dedupe("@@" + r for r in rules_only(fetch(EP + THIRDPARTY_FILE))
                  if not UNEXCEPTABLE.search(r))


def check_smarttv(rules):
    """Fail on invalid or duplicate rules; warn about uncovered Perflyst exceptions."""
    bad = [r for r in rules if not HOST_RULE.fullmatch(r)]
    dupes = sorted({r for r in rules if rules.count(r) > 1})
    if bad or dupes:
        sys.exit(f"smarttv.txt: invalid rules {bad}, duplicates {dupes}")
    allowed = [r[4:].split("^")[0] for r in rules]
    covered = lambda h: any(h == a or h.endswith("." + a) for a in allowed)
    exceptions = [l[4:].split("^")[0] for l in fetch(PERFLYST) if l.startswith("@@||")]
    missing = [h for h in exceptions if not covered(h)]
    if missing:
        msg = "Perflyst allows these Smart TV hosts that smarttv.txt doesn't: " + ", ".join(missing)
        print("::warning::" + msg)
        summary = os.environ.get("GITHUB_STEP_SUMMARY")
        if summary:
            with open(summary, "a") as fh:
                fh.write(msg + "\n")


def split(path):
    """Return (header lines, body lines, rule lines) of an existing list."""
    lines = open(path).read().splitlines()
    end = next(i for i, l in enumerate(lines) if not l.startswith("#"))
    body = lines[end:]
    return lines[:end], body, [l for l in body if l.startswith("@@")]


def write(path, header, body, changed):
    if changed:
        today = datetime.date.today()
        stamp = f"# Last modified: {today.day} {today:%B %Y}"
        header = [stamp if l.startswith("# Last modified:") else l for l in header]
    with open(path, "w") as fh:
        fh.write("\n".join(header + body).rstrip("\n") + "\n")
    print(f"{path}: {'updated' if changed else 'unchanged'}, "
          f"{sum(l.startswith('@@') for l in body)} rules")


def main():
    os.chdir(os.path.dirname(os.path.abspath(__file__)))
    for path, builder in (("trackers.txt", build_trackers), ("thirdparty.txt", build_thirdparty)):
        header, _, old = split(path)
        new = builder()
        if len(new) < 500:
            sys.exit(f"{path}: only {len(new)} rules built, refusing to write (upstream problem?)")
        write(path, header, [""] + new, new != old)

    header, body, rules = split("smarttv.txt")
    check_smarttv(rules)
    write("smarttv.txt", header, body, False)


if __name__ == "__main__":
    main()
