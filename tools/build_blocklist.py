#!/usr/bin/env python3
"""Preprocess hosts/domain blocklists into a sorted truncated-FNV-1a hash blob
for the ESP32-C3 ad-blocker. Hashes live in flash and are binary-searched on the
device, so no PSRAM is needed.

HASH_BYTES MUST match the firmware (src/main.cpp). 5 bytes (40-bit) keeps
~0 collisions up to ~500k domains while fitting half a million in <3 MB.

Usage: build_blocklist.py [out.bin] [src ...] [--allow-missing] [--no-oracle] [--oracle SRC]...
                         [--popular tranco.zip] [--max-entries N]
  src = local file or URL. With none given, builds the default family set:
    StevenBlack base + Hagezi Pro                      (ads, trackers, malware, scams)
    + the ad-only part of Hagezi Pro++                 (names with ads/adserver/ssp/rtb/... labels)
    + Hagezi DoH/HTTPDNS endpoints                     (so apps can't bypass the box with their own DNS)
    + tools/extra_tw.txt                               (curated Taiwan ad/tracker names)
    + tools/extra_niche.txt                            (popunder hosts seen on niche adult/piracy sites)
    - tools/allow_default.txt                          (link redirectors that never show ads)
  ~= 240k entries after subdomain pruning.

  Matching on the device: a listed name blocks itself and all of its subdomains, and
  "www.X" is treated literally (it does NOT block X). Many lists only carry "www.X" for a
  site, so widening it to all of X used to block whole apps (newsbreak.com, plarium.com).
  A www-only entry is widened to X only when an "oracle" list (Hagezi Ultimate + AdGuard DNS
  filter by default) blocks X itself, i.e. a second maintainer agrees the whole domain is junk.

  For the aggressive "test the limits" build (~500k, also blocks social/messaging):
    build_blocklist.py blocklist.bin \\
      https://raw.githubusercontent.com/StevenBlack/hosts/master/alternates/fakenews-gambling-porn-social/hosts \\
      https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/ultimate-onlydomains.txt
"""
import re
import sys, os, math, urllib.request

HASH_BYTES = 5                          # 40-bit hashes -- must match firmware
MASK = (1 << (HASH_BYTES * 8)) - 1
FNV_OFFSET = 0xcbf29ce484222325
FNV_PRIME  = 0x100000001b3
U64 = (1 << 64) - 1
HERE = os.path.dirname(os.path.abspath(__file__))

HAGEZI = 'https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/'

# Default: StevenBlack + Hagezi Pro, sized for the single-app partition table (2.44 MB
# LittleFS, see partitions.csv). Hagezi's wildcard lists drop subdomains that the firmware's
# parent matching already covers. Measured 2026-11-30 together with StevenBlack:
#   Light ~133k / 0.63 MB    Normal (multi) ~230k / 1.10 MB    Pro ~270k / 1.29 MB
#   Pro++ (pro.plus) ~286k / 1.37 MB    Ultimate ~314k / 1.50 MB
# Pro was chosen as "rarely breaks anything" for a whole-family network. Measured 2026-12-02
# against the top 1M names: the rest of Pro++ / Ultimate mostly adds anti-fraud checkout
# scripts (forter, signifyd), graph.instagram.com, game/telemetry hosts -> breakage, so
# only its ad-serving names are taken (FILTERED_SOURCES).
DEFAULT_SOURCES = [
    'https://raw.githubusercontent.com/StevenBlack/hosts/master/hosts',   # base: ads + malware
    HAGEZI + 'pro-onlydomains.txt',              # Hagezi Pro (wildcard = domain + subdomains)
    HAGEZI + 'doh-onlydomains.txt',              # encrypted-DNS / in-app HTTPDNS endpoints: apps that
                                                 # bypass this box fall back to it (and its blocking)
    os.path.join(HERE, 'extra_tw.txt'),          # curated Taiwan ad/tracker names
    os.path.join(HERE, 'extra_niche.txt'),       # popunder / ad hosts seen on niche adult & piracy sites
    os.path.join(HERE, 'allow_default.txt'),     # @@ rules: email/link redirectors
]

# Size budget. The device keeps the live list while it downloads the next one, so two copies plus
# the 20 KB index file must fit its 2.44 MB LittleFS: measured 2026-12-05, live list + free space =
# ~2,541,700 B -> at most ~250,000 entries per copy. Upstream lists keep growing (254,620 entries on
# 2026-12-05 broke the old 1,270,000 B cap), so a default build that comes out larger is trimmed:
# only StevenBlack names that no other source has, that no other source's names sit under, and that
# are not (under) a Tranco top-1M site are dropped -- rarely seen and often long-dead names. The
# popular ones StevenBlack alone blocks (doubleclick.net, googletagmanager.com ...) always stay.
MAX_ENTRIES = 249_000
TRIMMABLE_SOURCE = 0                     # index in DEFAULT_SOURCES: StevenBlack

def read_popular(path):
    """Tranco top-1M (.zip or .csv, 'rank,domain' lines) -> set of names"""
    import zipfile
    if path.endswith('.zip'):
        with zipfile.ZipFile(path) as z:
            text = z.read(z.namelist()[0]).decode('utf-8', 'ignore')
    else:
        with open(path, encoding='utf-8', errors='ignore') as f:
            text = f.read()
    return {line.split(',', 1)[1].strip().lower() for line in text.splitlines() if ',' in line}

def trim_to_budget(domains, trimmable, keep, popular, budget):
    """Drop names from `domains` until it has at most `budget` entries, choosing only names that
    came from the trimmable source alone (not in `keep`), that have no `keep` name under them
    (dropping such a parent would unblock those), and that are not a popular site, under one,
    or above one. Stable choice (by hash), so the same names go every run. Returns the dropped."""
    over = len(domains) - budget
    if over <= 0:
        return []
    above_keep = {p for k in keep for p in list(parents(k))[1:]}
    above_pop = {p for k in popular for p in list(parents(k))[1:]}
    cand = [d for d in domains
            if d in trimmable and d not in keep and d not in above_keep
            and d not in above_pop and not covered(d, popular)]
    cand.sort(key=lambda d: fnv(d.encode()))
    drop = cand[:over]
    domains.difference_update(drop)
    return drop

# Apps the user never wants blocked: every list entry equal to or under these domains is dropped.
APP_ALLOW = os.path.join(HERE, 'allow_apps.txt')

def load_app_roots(path):
    roots = set()
    with open(path, encoding='utf-8') as f:
        for line in f:
            line = line.split('#', 1)[0].strip().lower()
            if line:
                if not VALID_HOST.match(line):
                    raise ValueError(f'{path}: not a domain: {line!r}')
                roots.add(line)
    return roots

def under_roots(name, roots):
    """True if name is one of roots or a subdomain of one"""
    while True:
        if name in roots:
            return True
        dot = name.find('.')
        if dot < 0:
            return False
        name = name[dot + 1:]

# (source, regex): only names matching the regex are taken from the source.
# Label tokens that only ad serving uses. Deliberately NOT a bare "ad" label (Active Directory
# hosts like ad.<university>.edu.tw, the .ad.jp network SLD) and not "banner"/"vast"
# (mail-security banners, company names).
AD_TOKENS = re.compile(r'(^|[.-])(ads|adserver|adservice|adsrv|adx|adtrack|adsystem|advert|advertising|'
                       r'pagead|popunder|popads|adnetwork|admob|adclick|ssp|dsp|rtb|prebid)[0-9]*([.-]|$)')
AD_TOKEN_EXCLUDE = ('.ad.jp', '.edu', '.edu.tw', '.gov', '.gov.tw', '.ac.jp')
FILTERED_SOURCES = [
    (HAGEZI + 'pro.plus-onlydomains.txt', AD_TOKENS),
]

# Lists consulted ONLY to decide whether a www-only entry may block its whole domain.
ORACLE_SOURCES = [
    HAGEZI + 'ultimate-onlydomains.txt',
    'https://adguardteam.github.io/AdGuardSDNSFilter/Filters/filter.txt',
]

# ||domain^  or  @@||domain^  optionally followed by $modifiers
ADG = re.compile(r'^(@@)?\|\|([a-z0-9._-]+)\^?(\$.*)?$', re.I)
VALID_HOST = re.compile(r'^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?(\.[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?)+$')
LOCAL_NAMES = {'localhost', 'localhost.localdomain', 'local', 'broadcasthost', 'ip6-localhost', 'ip6-loopback'}

ALLOW_MISSING = False

def fnv(b: bytes) -> int:
    h = FNV_OFFSET
    for c in b:
        h = ((h ^ c) * FNV_PRIME) & U64
    return h & MASK                      # truncate to HASH_BYTES

def norm(d: str) -> str:
    # "www." is kept: the firmware matches it literally (see widen_www for the exception)
    return d.strip().lower().lstrip('*').lstrip('.').rstrip('.')

def valid_domain(d: str) -> bool:
    if not d or len(d) > 253 or d in LOCAL_NAMES or d.endswith(('.localhost', '.localdomain')):
        return False
    if not VALID_HOST.match(d):
        return False
    # Reject IPv4 literals (e.g. '0.0.0.0' in hosts files): valid TLDs are never all-numeric.
    return not d.rsplit('.', 1)[-1].isdigit()

def parents(d: str):
    """d itself, then each parent down to (not including) the bare TLD — the firmware's walk."""
    while True:
        yield d
        i = d.find('.')
        if i < 0 or '.' not in d[i + 1:]:
            return
        d = d[i + 1:]

def covered(d: str, names: set) -> bool:
    return any(p in names for p in parents(d))

def prune_subdomains(domains: set) -> int:
    """Drop subdomains whose parent domain is already blocked.
    The firmware walks every parent domain (a.b.example.com -> b.example.com -> example.com),
    so keeping redundant subdomains wastes flash, raises hash collisions, and prevents runtime
    allowlisting of a parent domain from unblocking its subdomains."""
    pruned = {d for d in domains if any(p in domains for p in list(parents(d))[1:])}
    domains -= pruned
    return len(pruned)

def widen_www(domains: set, allow: set, oracle: set) -> int:
    """www.X -> X when the oracle blocks X (or a parent of X). Returns how many were widened."""
    widened = 0
    for d in [d for d in domains if d.startswith('www.')]:
        x = d[4:]
        if '.' not in x or x in allow:
            continue
        if x in domains:
            domains.discard(d)           # X already blocks www.X
        elif oracle and covered(x, oracle):
            domains.discard(d); domains.add(x); widened += 1
    return widened

def read_source(src: str) -> str:
    if os.path.exists(src):
        with open(src, encoding='utf-8', errors='ignore') as f:
            return f.read()
    print(f'  downloading {src} ...', file=sys.stderr)
    with urllib.request.urlopen(src, timeout=180) as resp:
        return resp.read().decode('utf-8', 'ignore')

def parse(data: str):
    """Returns (block, allow, skipped) from hosts / plain-domain / AdGuard-basic text."""
    block, allow, skipped = set(), set(), 0
    for line in data.splitlines():
        s = line.strip()
        if s.startswith(('||', '@@')):
            line = s                   # AdGuard/ABP syntax: never treat as hosts comment
        elif not s.startswith('#') and ('##' in s or '#@#' in s or '#?#' in s or '#%#' in s):
            skipped += 1; continue    # cosmetic rule (baidu.com##div.ad) — the old
                                      # split('#') heuristic ate '##' and added the
                                      # bare domain (baidu.com!) to the blocklist
        else:
            line = s.split('#', 1)[0].strip()
        if not line or line[0] in '!/[':
            continue
        # AdGuard / ABP basic rules: ||example.com^  and allow rules @@||example.com^
        m = ADG.match(line)
        if m:
            if m.group(3):            # has $modifiers (client/dnstype/etc.) -> can't express, skip
                skipped += 1; continue
            d = norm(m.group(2))
            if valid_domain(d):
                (allow if m.group(1) else block).add(d)
            continue
        if line.startswith(('||', '@@', '|')) or any(c in line for c in '^$*'):
            skipped += 1; continue    # other adblock syntax (regex, wildcards, cosmetic) -> skip
        parts = line.split()
        if parts[0] in ('0.0.0.0', '127.0.0.1', '::1', '::'):
            entries = parts[1:]
        else:
            entries = parts if len(parts) == 1 else []
        for d in entries:
            d = norm(d)
            if valid_domain(d):
                block.add(d)
    return block, allow, skipped

def load(src: str, required: bool = True):
    try:
        return parse(read_source(src))
    except Exception as e:
        # Fail loudly: silently dropping a source shrinks the list without anyone noticing
        # (happened when Hagezi retired domains/light.txt). Pass --allow-missing to continue.
        print(f'  !! FAILED to read {src}: {e}', file=sys.stderr)
        if required and not ALLOW_MISSING: sys.exit(1)
        return None

def main():
    global ALLOW_MISSING
    argv = sys.argv[1:]
    ALLOW_MISSING = '--allow-missing' in argv
    no_oracle = '--no-oracle' in argv
    oracle_srcs, args, i = [], [], 0
    popular_path, max_entries = None, None
    while i < len(argv):
        a = argv[i]
        if a == '--oracle' and i + 1 < len(argv):
            oracle_srcs.append(argv[i + 1]); i += 2; continue
        if a == '--popular' and i + 1 < len(argv):
            popular_path = argv[i + 1]; i += 2; continue
        if a == '--max-entries' and i + 1 < len(argv):
            max_entries = int(argv[i + 1]); i += 2; continue
        if a not in ('--allow-missing', '--no-oracle'):
            args.append(a)
        i += 1
    out = args[0] if args else 'blocklist.bin'
    defaults = len(args) <= 1
    sources = DEFAULT_SOURCES if defaults else args[1:]
    filtered = FILTERED_SOURCES if defaults else []
    if not oracle_srcs and defaults and not no_oracle:
        oracle_srcs = ORACLE_SOURCES
    if max_entries is None and defaults:
        max_entries = MAX_ENTRIES

    domains, allow = set(), set()
    trimmable, keep = set(), set()                   # for the size budget (defaults only)
    skipped = 0
    for k, src in enumerate(sources):
        r = load(src)
        if r is None: continue
        domains |= r[0]; allow |= r[1]; skipped += r[2]
        (trimmable if defaults and k == TRIMMABLE_SOURCE else keep).update(r[0])
    for src, rx in filtered:
        r = load(src)
        if r is None: continue
        take = {d for d in r[0] if rx.search(d) and not d.endswith(AD_TOKEN_EXCLUDE)}
        print(f'filtered source  : {len(take):,} ad-serving names from {src.rsplit("/", 1)[-1]}', file=sys.stderr)
        domains |= take; keep |= take

    # an allowed bare name also covers its www. form (the firmware treats them alike)
    allow |= {'www.' + a for a in allow if not a.startswith('www.')}
    if allow:
        before = len(domains); domains -= allow
        print(f'allowlisted      : {before - len(domains):,} removed ({len(allow):,} @@ rules)', file=sys.stderr)

    if defaults and os.path.exists(APP_ALLOW):
        roots = load_app_roots(APP_ALLOW)
        before = len(domains)
        domains = {d for d in domains if not under_roots(d, roots)}
        print(f'app allowlist    : {before - len(domains):,} removed ({len(roots)} apps domains)', file=sys.stderr)

    oracle = set()
    for src in oracle_srcs:
        r = load(src, required=False)    # an unreachable oracle only means less widening
        if r: oracle |= r[0]
    widened = widen_www(domains, allow, oracle)
    still_www = sum(1 for d in domains if d.startswith('www.'))
    print(f'www. entries     : {widened:,} widened to the whole domain (oracle agrees), '
          f'{still_www:,} kept literal', file=sys.stderr)

    pruned = prune_subdomains(domains)
    if pruned:
        print(f'pruned subdomains: {pruned:,} (already covered by a blocked parent domain)', file=sys.stderr)
    if skipped:
        print(f'skipped rules    : {skipped:,} (adblock syntax that a DNS hash list cannot express)', file=sys.stderr)

    if max_entries and len(domains) > max_entries:
        if popular_path and os.path.exists(popular_path):
            popular = read_popular(popular_path)
            before = len(domains)
            dropped = trim_to_budget(domains, trimmable, keep, popular, max_entries)
            print(f'size budget      : {before:,} > {max_entries:,} entries -> dropped {len(dropped):,} '
                  f'StevenBlack-only names outside the top 1M', file=sys.stderr)
        else:
            print(f'size budget      : {len(domains):,} > {max_entries:,} entries, but no --popular list '
                  f'to protect popular sites -> not trimmed', file=sys.stderr)

    hashes = [fnv(d.encode()) for d in domains]
    uniq = sorted(set(hashes))                       # one entry per distinct hash
    collisions = len(hashes) - len(uniq)
    blob = bytearray(len(uniq) * HASH_BYTES)
    for idx, h in enumerate(uniq):
        blob[idx * HASH_BYTES:(idx + 1) * HASH_BYTES] = h.to_bytes(HASH_BYTES, 'little')
    tmp = out + '.tmp'                               # never leave a half-written list behind
    with open(tmp, 'wb') as f:
        f.write(blob)
    os.replace(tmp, out)

    n, size = len(uniq), len(uniq) * HASH_BYTES
    print(f'source domains   : {len(domains):,}')
    print(f'hash entries     : {n:,}  ({HASH_BYTES}-byte / {HASH_BYTES*8}-bit)')
    print(f'collisions       : {collisions}  (domains sharing a hash -> over-block)')
    print(f'flash blob       : {size:,} bytes  ({size/1024/1024:.2f} MB)  -> {out}')
    print(f'lookup           : ~{math.ceil(math.log2(max(n,2)))} reads/query')

if __name__ == '__main__':
    main()
