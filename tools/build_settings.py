#!/usr/bin/env python3
"""Check cloud_settings.txt and write the settings.txt that the ESP32s download.

Usage:
  build_settings.py cloud_settings.txt settings.txt   check; write settings.txt only if all is valid
  build_settings.py --hash FILE                       print the FNV-1a hash the firmware computes

The owner edits cloud_settings.txt in the repository (comments in it explain each section). The
blocklist workflow runs this script and publishes settings.txt in the 'blocklist' release, plus
manifest.txt with its hash; the devices read the manifest every check and apply a changed file
(src/main.cpp, "cloud settings"). This script is the friendly gate: it reports every problem with
its line number in Chinese, and nothing is published while any remains. The firmware checks
everything again on its side and never trusts the file: the download skips certificate checks.

What the cloud may set (least privilege, see the firmware comment):
  [custom] [allow]   domains, added to each device's own entries (CLOUD_MAX_ENTRIES each)
  [upstream]         mode=builtin | router | custom, ip= one of RESOLVERS (custom only)
  [update]           hours=1..24 (check interval), at=HH:MM (daily) or empty (interval mode)
  [pause]            until=YYYY-MM-DD HH:MM (Taiwan time) or empty
"""
import datetime
import re
import sys

# Public resolvers the cloud may choose; src/main.cpp CLOUD_RESOLVERS has the same list
# (test_build_settings.py keeps them equal). Any other address can only be set on the dashboard.
RESOLVERS = {
    '1.1.1.1': 'Cloudflare', '1.0.0.1': 'Cloudflare',
    '1.1.1.2': 'Cloudflare（擋惡意網站，內建預設）', '1.0.0.2': 'Cloudflare（擋惡意網站）',
    '1.1.1.3': 'Cloudflare（擋惡意和成人網站）', '1.0.0.3': 'Cloudflare（擋惡意和成人網站）',
    '8.8.8.8': 'Google', '8.8.4.4': 'Google',
    '9.9.9.9': 'Quad9', '149.112.112.112': 'Quad9',
    '101.101.101.101': 'TWNIC Quad101', '101.102.103.104': 'TWNIC Quad101',
    '168.95.1.1': '中華電信 HiNet', '168.95.192.1': '中華電信 HiNet',
}
SECTIONS = ['[custom]', '[allow]', '[upstream]', '[update]', '[pause]']   # output order
KEYS = {'[upstream]': ('mode', 'ip'), '[update]': ('hours', 'at'), '[pause]': ('until',)}
NAMES = {'[custom]': '自訂封鎖', '[allow]': '白名單', '[upstream]': '上游 DNS',
         '[update]': '更新時間', '[pause]': '暫停'}
CLOUD_MAX_ENTRIES = 150      # per list; each device holds 200 (MAX_CUSTOM / MAX_ALLOW) incl. its own
MAX_BYTES = 16384            # firmware CLOUD_MAX_BYTES
MAX_PAUSE_DAYS = 7           # firmware MAX_CLOUD_PAUSE_S
TAIWAN = datetime.timezone(datetime.timedelta(hours=8))   # firmware LOCAL_TZ (no DST)


def fnv32(data: bytes) -> str:
    """FNV-1a 32-bit as 8 hex digits: what the firmware computes over a downloaded file."""
    h = 2166136261
    for b in data:
        h = ((h ^ b) * 16777619) & 0xffffffff
    return '%08x' % h


def clean_domain(d: str) -> str:
    """Port of the firmware's cleanDomain(): '' = invalid. Accepts a pasted URL, strips scheme,
    path, port, leading '*.' and 'www.', so the entry matches what the device would store."""
    d = d.strip().lower()
    sc = d.find('://')
    if sc >= 0:
        d = d[sc + 3:]
    for sep in '/?#:':
        p = d.find(sep)
        if p >= 0:
            d = d[:p]
    d = d.lstrip('.*').rstrip('.')
    if d.startswith('www.'):
        d = d[4:]
    if len(d) < 3 or len(d) > 253 or d.find('.') <= 0:
        return ''
    labels = d.split('.')
    for lab in labels:
        if not lab or len(lab) > 63 or lab.startswith('-') or lab.endswith('-'):
            return ''
        if not re.fullmatch(r'[a-z0-9_-]+', lab):
            return ''
    if not re.search(r'[a-z_]', labels[-1]):           # raw IPv4 / all-numeric TLD
        return ''
    return d


def check(text: str):
    """-> (normalized settings text or None, errors, warnings, summary lines)"""
    errors, warnings = [], []
    sec, seen = None, {}
    lists = {'[custom]': [], '[allow]': []}
    values = {k: {} for k in KEYS}
    for no, raw in enumerate(text.splitlines(), 1):
        line = raw.strip()
        if not line or line.startswith('#'):
            continue
        if line.startswith('['):
            if line not in SECTIONS:
                errors.append(f'第 {no} 行：不認得的區段 {line}（只能用 {" ".join(SECTIONS)}）')
                sec = None
                continue
            if line in seen:
                errors.append(f'第 {no} 行：{line} 出現第二次（第 {seen[line]} 行已經有了）')
            seen.setdefault(line, no)
            sec = line
            continue
        if sec is None:
            errors.append(f'第 {no} 行：「{line}」不在任何區段裡（前面要有 [custom]、[allow] 之類的標題）')
            continue
        if sec in lists:
            d = clean_domain(line)
            if not d:
                errors.append(f'第 {no} 行：{NAMES[sec]}「{line}」不是有效的網域')
            elif d in lists[sec]:
                warnings.append(f'第 {no} 行：{d} 重複，只算一次')
            else:
                lists[sec].append(d)
            continue
        key, eq, val = line.partition('=')
        key, val = key.strip(), val.strip()
        if not eq or key not in KEYS[sec]:
            errors.append(f'第 {no} 行：{sec} 不認得「{line}」（可以寫 {"、".join(k + "=" for k in KEYS[sec])}）')
        elif key in values[sec]:
            errors.append(f'第 {no} 行：{sec} 的 {key}= 寫了兩次')
        else:
            values[sec][key] = (val, no)

    for sec in ('[custom]', '[allow]'):
        if len(lists[sec]) > CLOUD_MAX_ENTRIES:
            errors.append(f'{sec} 有 {len(lists[sec])} 筆，最多 {CLOUD_MAX_ENTRIES} 筆'
                          f'（每台裝置總共放得下 200 筆，要留空間給現場加的）')
    both = set(lists['[custom]']) & set(lists['[allow]'])
    for d in sorted(both):
        warnings.append(f'{d} 同時在 [custom] 和 [allow]：白名單優先，等於沒有封鎖')

    up = values['[upstream]']
    if '[upstream]' in seen:
        mode = up.get('mode', ('', seen['[upstream]']))[0]
        ip, ipno = up.get('ip', ('', seen['[upstream]']))
        if mode not in ('builtin', 'router', 'custom'):
            errors.append(f'[upstream] mode= 要寫 builtin（內建預設）、router（路由器的 DNS）或 custom（下面的 ip）'
                          f'，現在是「{mode}」')
        elif mode == 'custom' and ip not in RESOLVERS:
            errors.append(f'第 {ipno} 行：[upstream] ip=「{ip}」不在允許的公開 DNS 裡。雲端只能選這些：'
                          + '、'.join(f'{k}（{v}）' for k, v in RESOLVERS.items())
                          + '。其他位址請到那台的管理頁設定')
        elif mode != 'custom' and ip:
            warnings.append(f'第 {ipno} 行：mode={mode} 用不到 ip=，已忽略')
            up.pop('ip')

    upd = values['[update]']
    if 'hours' in upd:
        v, no = upd['hours']
        if not re.fullmatch(r'\d{1,2}', v) or not 1 <= int(v) <= 24:
            errors.append(f'第 {no} 行：[update] hours= 要是 1～24 的整數（1 = 每 15 分鐘檢查一次），現在是「{v}」')
    if 'at' in upd:
        v, no = upd['at']
        m = re.fullmatch(r'(\d{1,2}):(\d{2})', v)
        if v and not (m and int(m[1]) < 24 and int(m[2]) < 60):
            errors.append(f'第 {no} 行：[update] at= 要是 HH:MM（例如 05:17）或留空，現在是「{v}」')
        elif m:
            upd['at'] = ('%02d:%02d' % (int(m[1]), int(m[2])), no)
            warnings.append(f'第 {no} 行：at={upd["at"][0]} 表示每天只檢查一次，之後雲端設定的變更也要等到那時才會到裝置')

    pause = values['[pause]']
    if 'until' in pause:
        v, no = pause['until']
        if v:
            try:
                t = datetime.datetime.strptime(v, '%Y-%m-%d %H:%M')
            except ValueError:
                errors.append(f'第 {no} 行：[pause] until= 要是「YYYY-MM-DD HH:MM」（台灣時間，例如 2026-12-24 18:00）或留空，'
                              f'現在是「{v}」')
            else:
                now = datetime.datetime.now(TAIWAN).replace(tzinfo=None)
                if t > now + datetime.timedelta(days=MAX_PAUSE_DAYS):
                    warnings.append(f'第 {no} 行：暫停超過 {MAX_PAUSE_DAYS} 天，裝置最多只暫停 {MAX_PAUSE_DAYS} 天')
                elif t <= now:
                    warnings.append(f'第 {no} 行：{v} 已經過了：不會暫停（雲端之前暫停的會恢復封鎖）')

    summary = []
    for sec in SECTIONS:
        if sec not in seen:
            summary.append(f'{NAMES[sec]}：沒寫，各台自己決定')
        elif sec in lists:
            summary.append(f'{NAMES[sec]}：{len(lists[sec])} 筆')
        else:
            summary.append(f'{NAMES[sec]}：' + ('、'.join(f'{k}={v[0]}' for k, v in values[sec].items()) or '（空白）'))
    if errors:
        return None, errors, warnings, summary

    out = ['# settings.txt: generated from cloud_settings.txt by tools/build_settings.py']
    for sec in SECTIONS:
        if sec not in seen:
            continue
        out.append(sec)
        if sec in lists:
            out += lists[sec]
        else:
            out += [f'{k}={values[sec][k][0]}' for k in KEYS[sec] if k in values[sec]]
    result = '\n'.join(out) + '\n'
    if len(result.encode()) > MAX_BYTES:
        return None, [f'整理後的設定有 {len(result.encode())} bytes，裝置最多收 {MAX_BYTES} bytes'], warnings, summary
    return result, errors, warnings, summary


def main(argv):
    if len(argv) == 3 and argv[1] == '--hash':
        print(fnv32(open(argv[2], 'rb').read()))
        return 0
    if len(argv) != 3:
        print(__doc__)
        return 2
    try:
        text = open(argv[1], encoding='utf-8-sig').read()
    except (OSError, UnicodeDecodeError) as e:
        print(f'讀不到 {argv[1]}：{e}')
        return 1
    result, errors, warnings, summary = check(text)
    for s in summary:
        print('  ' + s)
    for w in warnings:
        print('注意：' + w)
    if errors:
        print(f'{argv[1]} 有 {len(errors)} 個錯誤，這次不發布雲端設定（裝置繼續用上一份）：')
        for e in errors:
            print('錯誤：' + e)
        return 1
    with open(argv[2], 'w', encoding='utf-8', newline='\n') as f:
        f.write(result)
    print(f'{argv[2]}：{len(result.encode())} bytes，版本 {fnv32(result.encode())}')
    return 0


if __name__ == '__main__':
    sys.exit(main(sys.argv))
