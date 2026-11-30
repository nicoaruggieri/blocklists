#!/usr/bin/env python3
"""Convert AdGuard/ABP-syntax filter lists into a Shadowrocket RULE-SET."""
import re
import urllib.request

# Paste the same list URLs you have enabled in wBlock
LISTS = [
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/2_optimized.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/3_optimized.txt",
    "https://raw.githubusercontent.com/0xCUB3/wBlock/main/filters/ad-tracking-hosts.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/25_optimized.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/118_optimized.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/259_optimized.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/208_optimized.txt",
    "https://raw.githubusercontent.com/AdguardTeam/FiltersRegistry/master/platforms/extension/safari/filters/207_optimized.txt",
    "https://raw.githubusercontent.com/0xCUB3/Website/refs/heads/main/content/bpc-paywall-filter.txt"
]

# Your wBlock whitelist + anything that breaks (these are never blocked)
ALLOW_EXTRA = {
    # "example.com",
}

OUT = "wblock-reject.list"

DOMAIN = r"([a-z0-9-]+(?:\.[a-z0-9-]+)*\.[a-z]{2,})"
BLOCK = re.compile(rf"^\|\|{DOMAIN}\^(?:\$(.*))?$", re.I)
ALLOW = re.compile(rf"^@@\|\|{DOMAIN}\^(?:\$(.*))?$", re.I)
# Modifiers that still mean "block the whole domain"
SAFE_MODS = {"", "important", "all", "document", "doc"}


def mods_ok(mods):
    return all(m.strip().lower() in SAFE_MODS for m in (mods or "").split(","))


blocked, allowed = set(), set(ALLOW_EXTRA)

for url in LISTS:
    req = urllib.request.Request(url, headers={"User-Agent": "Mozilla/5.0"})
    text = urllib.request.urlopen(req, timeout=60).read().decode("utf-8", "ignore")
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        if m := ALLOW.match(line):
            if mods_ok(m.group(2)):
                allowed.add(m.group(1).lower())
        elif m := BLOCK.match(line):
            if mods_ok(m.group(2)):
                blocked.add(m.group(1).lower())


def is_allowed(d):
    parts = d.split(".")
    return any(".".join(parts[i:]) in allowed for i in range(len(parts) - 1))


final = {d for d in blocked if not is_allowed(d)}

# Drop subdomains already covered by a parent (DOMAIN-SUFFIX covers them)
def covered(d):
    parts = d.split(".")
    return any(".".join(parts[i:]) in final for i in range(1, len(parts) - 1))

final = sorted(d for d in final if not covered(d))

with open(OUT, "w") as f:
    f.write(f"# Generated from wBlock lists — {len(final)} domains\n")
    f.writelines(f"DOMAIN-SUFFIX,{d}\n" for d in final)

print(f"Wrote {len(final)} rules to {OUT}")