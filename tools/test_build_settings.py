import pathlib
import re
import subprocess
import sys
import tempfile
import unittest

from build_settings import (CLOUD_MAX_ENTRIES, MAX_BYTES, MAX_PAUSE_DAYS, RESOLVERS, check,
                            clean_domain, fnv32)

HERE = pathlib.Path(__file__).resolve().parent
ROOT = HERE.parent
FIRMWARE = (ROOT / 'src' / 'main.cpp').read_text(encoding='utf-8')


class BuildSettingsTests(unittest.TestCase):
    def ok(self, text):
        out, errors, _, _ = check(text)
        self.assertEqual(errors, [])
        return out

    def errors(self, text):
        out, errors, _, _ = check(text)
        self.assertIsNone(out)
        self.assertTrue(errors)
        return '\n'.join(errors)

    def test_repository_file_is_valid(self):
        out = self.ok((ROOT / 'cloud_settings.txt').read_text(encoding='utf-8'))
        self.assertIn('[upstream]\nmode=builtin\n', out)

    def test_resolvers_match_firmware(self):
        block = re.search(r'CLOUD_RESOLVERS\[\]\[4\] = \{(.*?)\n\};', FIRMWARE, re.S).group(1)
        fw = {'.'.join(m) for m in re.findall(r'\{(\d+), (\d+), (\d+), (\d+)\}', block)}
        self.assertEqual(fw, set(RESOLVERS))

    def test_limits_match_firmware(self):
        self.assertIn(f'CLOUD_MAX_BYTES = {MAX_BYTES};', FIRMWARE)
        self.assertIn(f'MAX_CLOUD_PAUSE_S = {MAX_PAUSE_DAYS}L * 86400;', FIRMWARE)
        self.assertLess(CLOUD_MAX_ENTRIES, int(re.search(r'#define MAX_CUSTOM (\d+)', FIRMWARE).group(1)))
        self.assertLess(CLOUD_MAX_ENTRIES, int(re.search(r'#define MAX_ALLOW (\d+)', FIRMWARE).group(1)))

    def test_hash_is_the_firmware_fnv1a(self):
        self.assertEqual(fnv32(b''), '811c9dc5')
        self.assertEqual(fnv32(b'a'), 'e40c292c')
        self.assertIn('h = (h ^ b[i]) * 16777619u', FIRMWARE)

    def test_clean_domain_like_firmware(self):
        cases = {
            'https://www.Example.com:443/path?q=1': 'example.com',
            '*.ads.example.com': 'ads.example.com',
            '.tracker.example.net.': 'tracker.example.net',
            'under_score.example.com': 'under_score.example.com',
            '1.2.3.4': '', 'localhost': '', 'a..b.com': '', '-bad.com': '', 'bad-.com': '',
            'x' * 64 + '.com': '', 'xn--fiq228c.tw': 'xn--fiq228c.tw', '中文.tw': '', 'ab': '',
        }
        for raw, want in cases.items():
            self.assertEqual(clean_domain(raw), want, raw)

    def test_lists_are_normalized_and_deduplicated(self):
        out = self.ok('[allow]\nhttps://www.Shop.example.com/x\nshop.example.com\n# note\n'
                      '[custom]\nads.example.net\n')
        # fixed section order, one entry each, header comment first
        self.assertEqual(out.splitlines()[1:], ['[custom]', 'ads.example.net', '[allow]', 'shop.example.com'])

    def test_sections_left_out_stay_out(self):
        out = self.ok('[allow]\nexample.com\n')
        self.assertNotIn('[upstream]', out)
        self.assertNotIn('[pause]', out)

    def test_upstream_rules(self):
        self.assertIn('mode=custom\nip=9.9.9.9\n', self.ok('[upstream]\nmode=custom\nip=9.9.9.9\n'))
        self.assertIn('不在允許的公開 DNS', self.errors('[upstream]\nmode=custom\nip=203.0.113.9\n'))
        self.assertIn('mode=', self.errors('[upstream]\nmode=auto\n'))
        self.assertIn('mode=', self.errors('[upstream]\nip=1.1.1.1\n'))
        # an ip next to builtin is dropped, not passed on
        self.assertNotIn('ip=', self.ok('[upstream]\nmode=builtin\nip=1.1.1.1\n'))

    def test_update_rules(self):
        self.assertIn('hours=24\nat=05:07\n', self.ok('[update]\nhours=24\nat=5:07\n'))
        for bad in ('hours=0', 'hours=25', 'hours=x', 'at=24:00', 'at=7', 'url=https://x/y.bin'):
            self.errors('[update]\n' + bad + '\n')

    def test_pause_rules(self):
        self.ok('[pause]\nuntil=\n')
        self.ok('[pause]\nuntil=2026-12-24 18:00\n')
        for bad in ('until=2026-13-01 00:00', 'until=tomorrow', 'until=2026-12-24', 'for=1h'):
            self.errors('[pause]\n' + bad + '\n')

    def test_structure_errors(self):
        self.assertIn('不在任何區段', self.errors('example.com\n'))
        self.assertIn('不認得的區段', self.errors('[banned]\n192.168.1.5\n'))
        self.assertIn('第二次', self.errors('[allow]\na.com\n[allow]\nb.com\n'))
        self.assertIn('不是有效的網域', self.errors('[custom]\nnot a domain\n'))
        self.assertIn('兩次', self.errors('[update]\nhours=1\nhours=2\n'))

    def test_entry_limit(self):
        text = '[custom]\n' + ''.join(f'a{i}.example.com\n' for i in range(CLOUD_MAX_ENTRIES + 1))
        self.assertIn('最多', self.errors(text))

    def test_cli_writes_nothing_on_error(self):
        with tempfile.TemporaryDirectory() as d:
            src, out = pathlib.Path(d, 'in.txt'), pathlib.Path(d, 'out.txt')
            src.write_text('[upstream]\nmode=custom\nip=203.0.113.9\n', encoding='utf-8')
            r = subprocess.run([sys.executable, str(HERE / 'build_settings.py'), str(src), str(out)],
                               capture_output=True)
            self.assertEqual(r.returncode, 1)
            self.assertFalse(out.exists())
            src.write_text('[allow]\nexample.com\n', encoding='utf-8')
            r = subprocess.run([sys.executable, str(HERE / 'build_settings.py'), str(src), str(out)],
                               capture_output=True)
            self.assertEqual(r.returncode, 0)
            r = subprocess.run([sys.executable, str(HERE / 'build_settings.py'), '--hash', str(out)],
                               capture_output=True, text=True)
            self.assertEqual(r.stdout.strip(), fnv32(out.read_bytes()))


if __name__ == '__main__':
    unittest.main()
