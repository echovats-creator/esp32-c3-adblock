#!/usr/bin/env python3
"""False-positive guard for a freshly built blocklist.

Compares NEW.bin with the previously published OLD.bin on two lists of popular sites, using the
firmware's own matching (a listed name blocks itself and its subdomains):
  * Tranco top 100k            - global popularity (rank 1..100000)
  * CrUX country list (Taiwan) - what Chrome users in Taiwan actually open (rank buckets
                                 1000/5000/10000/50000/...; origins like https://www.momoshop.com.tw)
Fails when the new list suddenly blocks many popular sites the old one did not - the typical
sign of a broken or hijacked source - and lists every newly blocked popular site.

Usage: fp_guard.py NEW.bin TRANCO.csv [OLD.bin] [--crux CRUX.csv(.gz)] [--top10k-max N]
       [--top100k-max N] [--tw10k-max N] [--tw50k-max N]
Exit code 1 = do not publish.
"""
import sys, gzip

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

def tranco(path, limit=100000):
    out = []
    with open(path, encoding='utf-8', errors='ignore') as f:
        for line in f:
            r, _, d = line.strip().partition(',')
            if d:
                out.append((int(r), d.lower()))
            if len(out) >= limit:
                break
    return out

def crux(path, max_rank=50000):
    opener = gzip.open if path.endswith('.gz') else open
    out = []
    with opener(path, 'rt', encoding='utf-8', errors='ignore') as f:
        for line in f:
            origin, _, rank = line.strip().rpartition(',')
            if not rank.isdigit() or int(rank) > max_rank:
                continue
            host = origin.split('://', 1)[-1].split('/')[0].split(':')[0].lower()
            if host:
                out.append((int(rank), host))
    return out

def main():
    argv = sys.argv[1:]
    opts, args, i = {}, [], 0
    while i < len(argv):
        if argv[i].startswith('--') and i + 1 < len(argv):
            opts[argv[i]] = argv[i + 1]; i += 2
        else:
            args.append(argv[i]); i += 1
    lim = {k: int(opts.get('--' + k, d)) for k, d in
           (('top10k-max', 10), ('top100k-max', 150), ('tw10k-max', 5), ('tw50k-max', 40))}
    new = load(args[0])
    old = load(args[2]) if len(args) > 2 else None

    def newly(sites, also_www):
        res = []
        for r, d in sites:
            hit = blocked(d, new) or (also_www and blocked('www.' + d, new))
            if hit and not (old and (blocked(d, old) or (also_www and blocked('www.' + d, old)))):
                res.append((r, d))
        return res

    checks = []
    g = newly(tranco(args[1]), True)
    checks.append(('global top 10k', sum(1 for r, _ in g if r <= 10000), lim['top10k-max']))
    checks.append(('global top 100k', len(g), lim['top100k-max']))
    tw = []
    if '--crux' in opts:
        tw = newly(crux(opts['--crux']), False)
        checks.append(('Taiwan top 10k', sum(1 for r, _ in tw if r <= 10000), lim['tw10k-max']))
        checks.append(('Taiwan top 50k', len(tw), lim['tw50k-max']))

    if old is None:
        print('no previous list: baseline only, not judged')
        for name, n, _ in checks:
            print(f'  {name}: {n} blocked')
        return 0
    fail = False
    for name, n, mx in checks:
        flag = n > mx
        fail |= flag
        print(f'newly blocked, {name}: {n} (max {mx}){"  <-- TOO MANY" if flag else ""}')
    if g:
        print('global:'); [print(f'  #{r:<6} {d}') for r, d in g[:150]]
    if tw:
        print('Taiwan (CrUX rank bucket):'); [print(f'  <={r:<6} {d}') for r, d in sorted(tw)[:150]]
    if fail:
        print('FAIL: unusually many popular sites newly blocked - not publishing; check the sources')
        return 1
    return 0

if __name__ == '__main__':
    sys.exit(main())
