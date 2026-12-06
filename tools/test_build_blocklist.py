import pathlib
import subprocess
import sys
import tempfile
import unittest

from build_blocklist import HASH_BYTES, fnv


class BuildBlocklistTests(unittest.TestCase):
    def test_cosmetic_rules_do_not_leak_domains(self):
        # 'domain##selector' cosmetic rules must be skipped entirely — the old
        # split('#') comment heuristic ate '##' and added the bare domain
        # (baidu.com, qq.com, github.com ...) to the blocklist.
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'easylist.txt'
            output = root / 'blocklist.bin'
            source.write_text('||ads.example.com^\n'
                              'baidu.com##div.ad\n'
                              'example.org#@#.ad\n'
                              'tmall.com#?#.popup\n'
                              '# plain hosts comment\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            self.assertEqual(hashes, {fnv(domain.encode()) for domain in ('ads.example.com',)})

    def test_hosts_line_includes_every_domain(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'hosts'
            output = root / 'blocklist.bin'
            source.write_text('0.0.0.0 ads.example.com tracker.example.com # comment\n'
                              '127.0.0.1 metrics.example.com\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            expected = {fnv(domain.encode()) for domain in
                        ('ads.example.com', 'tracker.example.com', 'metrics.example.com')}
            self.assertEqual(hashes, expected)

    def test_ignores_ips_localhost_and_invalid_adguard_entries(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'hosts'
            output = root / 'blocklist.bin'
            source.write_text('0.0.0.0 0.0.0.0\n'
                              '127.0.0.1 localhost localhost.localdomain\n'
                              '||..^\n'
                              '||192.168.1.1^\n'
                              '0.0.0.0 valid.example.com\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            self.assertEqual(hashes, {fnv(b'valid.example.com')})

    def test_prunes_redundant_subdomains_after_allowlist(self):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'mixed.txt'
            output = root / 'blocklist.bin'
            source.write_text('||tracker.net^\n'
                              '0.0.0.0 sub.tracker.net deep.sub.tracker.net\n'
                              '||shop.example.com^\n'
                              '@@||shop.example.com^\n'
                              '||ads.shop.example.com^\n', encoding='utf-8')

            subprocess.run([sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                            str(output), str(source)], check=True, capture_output=True, text=True)

            data = output.read_bytes()
            hashes = {int.from_bytes(data[i:i + HASH_BYTES], 'little')
                      for i in range(0, len(data), HASH_BYTES)}
            self.assertEqual(hashes, {fnv(b'tracker.net'), fnv(b'ads.shop.example.com')})


    def build(self, text, *extra):
        with tempfile.TemporaryDirectory() as directory:
            root = pathlib.Path(directory)
            source = root / 'src.txt'
            output = root / 'blocklist.bin'
            source.write_text(text, encoding='utf-8')
            args = [sys.executable, str(pathlib.Path(__file__).with_name('build_blocklist.py')),
                    str(output), str(source)]
            for name, body in extra:
                p = root / name
                p.write_text(body, encoding='utf-8')
                args += ['--oracle', str(p)]
            subprocess.run(args, check=True, capture_output=True, text=True)
            data = output.read_bytes()
            return {int.from_bytes(data[i:i + HASH_BYTES], 'little') for i in range(0, len(data), HASH_BYTES)}

    def test_www_entry_is_literal(self):
        # 'www.site.com' must not turn into 'site.com' (that blocked whole apps like newsbreak.com)
        self.assertEqual(self.build('0.0.0.0 www.site.com\n'), {fnv(b'www.site.com')})

    def test_www_entry_widened_when_oracle_blocks_bare_domain(self):
        got = self.build('0.0.0.0 www.tracker.net www.site.com\n', ('oracle.txt', '||tracker.net^\n'))
        self.assertEqual(got, {fnv(b'tracker.net'), fnv(b'www.site.com')})

    def test_www_entry_widened_when_oracle_blocks_a_parent(self):
        got = self.build('0.0.0.0 www.x.tracker.net\n', ('oracle.txt', 'tracker.net\n'))
        self.assertEqual(got, {fnv(b'x.tracker.net')})

    def test_www_entry_dropped_when_bare_domain_listed(self):
        self.assertEqual(self.build('0.0.0.0 site.com www.site.com\n'), {fnv(b'site.com')})

    def test_allowing_bare_domain_also_removes_its_www_form(self):
        self.assertEqual(self.build('0.0.0.0 www.site.com keep.net\n@@||site.com^\n'), {fnv(b'keep.net')})

    def test_app_allowlist_removes_whole_subtree(self):
        import build_blocklist as bb
        roots = bb.load_app_roots(pathlib.Path(__file__).parent / 'allow_apps.txt')
        self.assertIn('douyin.com', roots)
        self.assertIn('snssdk.com', roots)
        self.assertTrue(bb.under_roots('applog.snssdk.com', roots))
        self.assertTrue(bb.under_roots('pull-tsl-q13.douyincdn.com', roots))
        self.assertTrue(bb.under_roots('snssdk.com', roots))
        self.assertFalse(bb.under_roots('isnssdk.com.evil.net', roots))
        self.assertFalse(bb.under_roots('notdouyin.com', roots))
        self.assertFalse(bb.under_roots('doubleclick.net', roots))

    def test_firmware_app_list_matches_cloud_list(self):
        # src/app_allow.h is generated from tools/allow_apps.txt: run tools/gen_app_allow.py
        import re
        import build_blocklist as bb
        here = pathlib.Path(__file__).parent
        roots = bb.load_app_roots(here / 'allow_apps.txt')
        header = (here.parent / 'src' / 'app_allow.h').read_text(encoding='utf-8')
        self.assertEqual(set(re.findall(r'^  "([^"]+)",$', header, re.M)), roots)

    def test_bundled_extra_and_allow_files_parse(self):
        import build_blocklist as bb
        here = pathlib.Path(__file__).parent
        block, allow, _ = bb.parse((here / 'extra_tw.txt').read_text(encoding='utf-8'))
        self.assertGreaterEqual(len(block), 15)
        self.assertEqual(allow, set())
        self.assertTrue(all(bb.valid_domain(d) for d in block))
        block, _, _ = bb.parse((here / 'extra_niche.txt').read_text(encoding='utf-8'))
        self.assertIn('liguhayrhe.com', block)
        self.assertTrue(all(bb.valid_domain(d) for d in block))
        block, allow, _ = bb.parse((here / 'allow_default.txt').read_text(encoding='utf-8'))
        self.assertEqual(block, set())
        self.assertIn('awstrack.me', allow)

    def test_size_budget_trims_only_rare_single_source_names(self):
        from build_blocklist import trim_to_budget
        trimmable = {'rare1.example', 'rare2.example', 'rare3.example', 'shared.example',
                     'parent.example', 'ads.popular.example', 'popular-root.example', 'a.b.deep.example'}
        keep = {'shared.example', 'x.parent.example', 'hagezi-only.example'}
        popular = {'popular.example', 'cdn.popular-root.example'}
        domains = (trimmable | keep) - {'x.parent.example'}   # x.parent.example was pruned under parent.example
        budget = len(domains) - 2
        dropped = trim_to_budget(domains, trimmable, keep, popular, budget)
        self.assertEqual(len(dropped), 2)
        self.assertEqual(len(domains), budget)
        # never: names another source has, parents of another source's names, popular sites,
        # names under a popular site, parents of a popular name
        for d in ('shared.example', 'parent.example', 'hagezi-only.example', 'ads.popular.example',
                  'popular-root.example'):
            self.assertIn(d, domains)
        self.assertTrue(set(dropped) <= {'rare1.example', 'rare2.example', 'rare3.example', 'a.b.deep.example'})
        # same input -> same choice
        domains2 = (trimmable | keep) - {'x.parent.example'}
        self.assertEqual(sorted(dropped), sorted(trim_to_budget(domains2, trimmable, keep, popular, budget)))
        # under budget: nothing happens
        self.assertEqual(trim_to_budget(set(domains), trimmable, keep, popular, len(domains)), [])

    def test_ad_token_filter(self):
        import build_blocklist as bb
        take = ['ssp.disqus.com', 'ads.brave.com', 'prebid-server.com', 'rtb.linkedin.com', 'pagead46.l.doubleclick.net']
        skip = ['ad.nthu.edu.tw', 'graph.instagram.com', 'forter.com', 'nease.net', 'banner.mimecast.com', 'adobe.io']
        for d in take:
            self.assertTrue(bb.AD_TOKENS.search(d) and not d.endswith(bb.AD_TOKEN_EXCLUDE), d)
        for d in skip:
            self.assertFalse(bb.AD_TOKENS.search(d) and not d.endswith(bb.AD_TOKEN_EXCLUDE), d)

    def test_size_budget_deeper_tiers_always_fit(self):
        import build_blocklist as bb
        trimmable = {'sb1.example', 'sb2.example'}
        keep = {'one1.example', 'one2.example', 'one3.example', 'both.example', 'doh.example',
                'ads.popular.example', 'parent.example', 'x.parent.example'}
        counts = {d: 1 for d in trimmable | keep}
        counts['both.example'] = 2
        protected = {'doh.example'}
        popular = {'popular.example'}
        domains = (trimmable | keep) - {'x.parent.example'}       # pruned under parent.example
        # tier 1 takes both StevenBlack-only names, tier 2 single-source ones; not the protected
        # name, the two-source name, the popular one, or the parent of another source's name
        budget = len(domains) - 4
        dropped = bb.trim_to_budget(domains, trimmable, keep, popular, budget, counts, protected)
        self.assertEqual(len(domains), budget)
        self.assertEqual(bb.TRIM_TIERS, [2, 2])
        self.assertTrue(set(dropped) <= {'sb1.example', 'sb2.example', 'one1.example', 'one2.example', 'one3.example'})
        # far too big: tier 3 cuts anything but the protected names, popular-related ones last
        domains = (trimmable | keep) - {'x.parent.example'}
        bb.trim_to_budget(domains, trimmable, keep, popular, 2, counts, protected)
        self.assertEqual(domains, {'doh.example', 'ads.popular.example'})
        self.assertEqual(len(bb.TRIM_TIERS), 3)

    def test_failed_or_shrunk_source_uses_its_last_good_copy(self):
        import build_blocklist as bb
        url = 'https://lists.example/hosts.txt'
        good = ''.join(f'0.0.0.0 ad{i}.example.com\n' for i in range(10))
        served = {'text': good}

        def fake_read(src):
            if served['text'] is None:
                raise OSError('gone')
            return served['text']
        saved = (bb.read_source, bb.CACHE_DIR, dict(bb._state), list(bb.ALERTS))
        try:
            with tempfile.TemporaryDirectory() as d:
                bb.read_source, bb.CACHE_DIR = fake_read, d
                bb._state.clear(); bb.ALERTS.clear()
                want = bb.load(url)[0]
                self.assertEqual(len(want), 10)
                self.assertEqual(bb._state[url]['count'], 10)
                served['text'] = None                            # the source died
                self.assertEqual(bb.load(url)[0], want)
                self.assertEqual(bb.ALERTS, [])                  # just now: no alert yet
                served['text'] = '0.0.0.0 ad0.example.com\n'      # shrank to 1 of 10 names
                self.assertEqual(bb.load(url)[0], want)
                bb._state[url]['ok'] = '2020-01-01T00:00Z'        # failing for days -> alert
                served['text'] = None
                self.assertEqual(bb.load(url)[0], want)
                self.assertEqual(len(bb.ALERTS), 1)
                self.assertIn(url, bb.ALERTS[0])
                with self.assertRaises(SystemExit):              # no copy at all: fail as before
                    bb.load('https://lists.example/never-seen.txt')
        finally:
            bb.read_source, bb.CACHE_DIR = saved[0], saved[1]
            bb._state.clear(); bb._state.update(saved[2])
            bb.ALERTS[:] = saved[3]


if __name__ == '__main__':
    unittest.main()
