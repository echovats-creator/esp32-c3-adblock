#!/usr/bin/env python3
"""False-positive guard for a freshly built blocklist.

Compares NEW.bin with the previously published OLD.bin on the most popular sites (Tranco top
list) using the firmware's own matching (a listed name blocks itself and its subdomains) and
fails when the new list suddenly blocks many popular sites the old one did not - the typical
sign of a broken or hijacked source. The report lists every newly blocked popular site.

Usage: fp_guard.py NEW.bin TRANCO.csv [OLD.bin] [--top10k-max N] [--top100k-max N]
Exit code 1 = do not publish.
"""
import sys

HASH_BYTES = 5

def fnv(s: str) -> int:
    h = 0xcbf29ce484222325
    for c in s.encode():
        h = ((h ^ c) * 0x100000001b3) & 0xFFFFFFFFFFFFFFFF
    return h & ((1 << (HASH_BYTES * 8)) - 1)

def load(path):
    b = open(path, 'rb').read()
    return {int.from_bytes(b[i:i + HASH_BYTES], 'little') for i in range(0, len(b), HASH_BYTES)}

def blocked(name, H):
    p = name
    while True:
        if fnv(p) in H:
            return True
        i = p.find('.')
        if i < 0 or '.' not in p[i + 1:]:
            return False
        p = p[i + 1:]

def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    opts = dict(zip(sys.argv[1::2], sys.argv[2::2]))
    top10k_max = int(opts.get('--top10k-max', 10))
    top100k_max = int(opts.get('--top100k-max', 150))
    new = load(args[0])
    old = load(args[2]) if len(args) > 2 else None
    sites = []
    with open(args[1], encoding='utf-8', errors='ignore') as f:
        for line in f:
            r, _, d = line.strip().partition(',')
            if d:
                sites.append((int(r), d.lower()))
            if len(sites) >= 100000:
                break
    newly = [(r, d) for r, d in sites
             if (blocked(d, new) or blocked('www.' + d, new)) and not (old and (blocked(d, old) or blocked('www.' + d, old)))]
    if old is None:
        print(f'no previous list: {len(newly)} of the top 100k sites are blocked (baseline, not judged)')
        return 0
    n10 = sum(1 for r, _ in newly if r <= 10000)
    print(f'newly blocked popular sites: {n10} in top 10k (max {top10k_max}), {len(newly)} in top 100k (max {top100k_max})')
    for r, d in newly[:200]:
        print(f'  #{r:<6} {d}')
    if n10 > top10k_max or len(newly) > top100k_max:
        print('FAIL: unusually many popular sites newly blocked - not publishing; check the sources')
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
