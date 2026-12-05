# esp32-c3-adblock

> **中文說明與交接文件：[架構與測試紀錄.md](架構與測試紀錄.md)**。接手維護請先看第 0 節「接手的人先看這裡」：權限、開發環境、要改什麼改哪裡、規則，以及雲端執行中的程式碼全文（第 12 節）。

[日本語 README](README_JP.md)

A **Pi-hole-style DNS ad-blocker** that runs on a **$2 ESP32-C3** — *no PSRAM required*.
Also builds for the **ESP8266** (NodeMCU / D1 mini, 4 MB flash) — see [ESP8266 notes](#esp8266-notes).

> 📰 Featured on [Tom's Hardware](https://www.tomshardware.com/networking/clever-hacker-fits-537-000-domains-in-a-tiny-usd5-esp32-ad-blocking-dongle-firmware-uses-only-around-50kb-of-ram-and-can-answer-blocked-lookups-in-10-milliseconds), [XDA Developers](https://www.xda-developers.com/this-tiny-esp32-powered-gadget-blocks-537000-domains-only-uses-50kb-of-ram/), and [Korben](https://korben.info/en/half-million-ad-blocking-domains-50kb-ram-esp32.html).

The trick everyone misses: you don't need to keep the blocklist in RAM. Store the
domains as **sorted 40-bit hashes in flash** and binary-search them. 140,000+ domains
fit in ~0.7 MB of flash and are matched in ~10 ms, using **~50 KB of RAM**.

```
query in ──▶ extract domain ──▶ FNV-1a hash (+ parent suffixes)
         ──▶ binary-search the flash hash table
              ├─ hit  ──▶ answer 0.0.0.0   (sinkholed)
              └─ miss ──▶ forward to upstream resolver, relay the reply
```

## Why this is interesting

Most ESP32 DNS sinkholes load the blocklist (domain *strings*) into RAM, so they
demand PSRAM. This project stores fixed **5-byte (40-bit) hashes in flash** instead:

| | string-in-RAM approach | this (hash-in-flash) |
|---|---|---|
| Hardware | ESP32 + PSRAM (~$8) | ESP32-C3, no PSRAM (~$2) |
| 141k domains | ~2.5 MB of RAM | **0.67 MB of flash** |
| RAM used | most of it | **~50 KB** |
| Lookup | string compare | ~18 flash reads (~10 ms incl. WiFi RTT) |
| Collisions | n/a | 0 at 141k (1 at 537k) |

**Why 40 bits?** It's the sweet spot for this flash budget. Collisions follow the
birthday bound — at 141k domains you get ~0, at 537k about 1 (i.e. one unlucky
domain gets over-blocked). Dropping to 32 bits would save 20% of the flash but
cost ~7 collisions at 250k; going to 64 bits wastes 3 bytes per domain to solve
a problem you don't have.

The same trick works on bigger chips — it isn't a C3 workaround. On a 16 MB
ESP32-S3 these hashes hold **~2.7M domains** vs ~466k for strings in 8 MB of
PSRAM. Hashes in flash beat strings in PSRAM basically everywhere; the C3 just
makes it undeniable.

## Hardware

- Any **ESP32-C3** board (tested on a C3 SuperMini), 4 MB flash, **no PSRAM needed**
- Classic **ESP32** (DevKit / WROOM, 4 MB) also builds: `pio run -e esp32dev -t upload` and `pio run -e esp32dev -t uploadfs` (confirmed on real hardware in #40; the C3 is the main tested target). Its temperature reading is uncalibrated, so treat it as approximate.
- **ESP8266** (NodeMCU / D1 mini / any ESP8266EX with 4 MB flash) also builds: `pio run -e esp8266 -t upload` — see [ESP8266 notes](#esp8266-notes) for what changes
- Power it from a **stable USB source** (a phone charger or your router's USB port).
  Cheap/loose USB-C→A adapters can brown out the radio during WiFi transmit.
- A **USB-A → USB-C dongle** lets it plug straight into the spare USB port on the
  back of most routers — no power supply, no extra box.

### ESP8266 notes

The ESP8266 runs the blocker too — it never had PSRAM to begin with, and the whole
blocklist lives in flash as 40-bit hashes either way. It is the slowest and most
cramped target, but it is the cheapest board you can plug into a router.

```bash
pio run -e esp8266 -t upload
pio run -e esp8266 -t uploadfs
```

What changes on the ESP8266 (the C3 and classic-ESP32 builds are untouched):

| | ESP32-C3 | ESP8266 |
|---|---|---|
| Flash used | ~1.27 MB (1.5 MB factory slot) | ~0.50 MB of a 1,044,464-byte app slot |
| Static RAM | ~110 KB of 320 KB | ~50 KB of 80 KB |
| Flash index (`INDEX_ENTRIES`) | 4096 | 1024 |
| Hash / DNS cache (`CACHE_SIZE` / `DNS_CACHE_SLOTS`) | 1024 / 64 | 64 / 16 |
| Tracked clients / custom / allow | 96 / 200 / 200 | 32 / 50 / 50 |
| Client identification | IP + MAC (lwIP ARP table) | IP only (no ARP table exposed) |
| Temperature reading | internal sensor | 0 °C (no sensor) |
| Filesystem | 2.44 MB LittleFS (`partitions.csv`) | 1 MB LittleFS |

`inFlash()` scans buckets in `MAX_RANGE` chunks, so oversized buckets never silently miss hashes. On ESP8266 (1 MB LittleFS), build a smaller list (e.g. Hagezi Light) so `blocklist.bin` fits the 1 MB filesystem.

Two shims make it work: `src/prefs_shim.h` backs the ESP32's NVS `Preferences` API
with the ESP8266's EEPROM, and `getMac()` is stubbed out (the ESP8266 exposes no ARP
table). Firmware OTA stages the image in the free sketch space between the app and
the filesystem, and the HTTPS blocklist fetch uses BearSSL (`setInsecure()`,
`setBufferSizes(8192, 1024)`) instead of mbedTLS.

### Enclosure

A printable case for the C3 SuperMini: [`hardware/esp32-c3-supermini-enclosure.stl`](hardware/esp32-c3-supermini-enclosure.stl)

Printing notes:
- No supports needed; 0.2 mm layers, ~15% infill is plenty.
- **Keep the antenna end clear.** The C3's PCB antenna is the zig-zag trace on the
  short edge opposite the USB-C port — don't bury it in solid plastic or put metal
  near it, or your RSSI will suffer.
- Leave the vents open: the board idles around 45–55 °C.

The C3 case does **not** fit an ESP8266 dev board (it is 44 × 25 mm, sized for
the SuperMini footprint). For NodeMCU / D1 mini class boards use the parametric
case: [`hardware/esp8266-enclosure.py`](hardware/esp8266-enclosure.py) writes the
STL itself (no CAD tool needed), and
[`hardware/esp8266-enclosure.scad`](hardware/esp8266-enclosure.scad) is the same
geometry for OpenSCAD. Pre-generated for the 30 × 58 mm NodeMCU:
[`hardware/esp8266-nodemcu-enclosure.stl`](hardware/esp8266-nodemcu-enclosure.stl)

Measure the board first — width across the two header rows, and length from the
USB end to the antenna end — then regenerate:

```
python3 hardware/esp8266-enclosure.py --board-w 30 --board-l 58 --out case.stl
```

It is a tray: the board drops in from the top, the side ribs catch the header
strips, the end wall leaves a slot for the USB plug, and the antenna end is left
open. Same printing notes as above.

## Build & flash (PlatformIO)

One USB flash to get going — after that, **firmware and blocklist both update over WiFi** (see below).

> ⚠️ Use a **current PlatformIO** — the VSCode PlatformIO extension's bundled core, or
> `pip install -U platformio` in a venv. The distro/apt `platformio` package (e.g. 4.3.4) is
> too old and fails with `AttributeError: ... 'resultcallback'` (issue #4). The platform version is
> pinned in `platformio.ini` (newer ones build the C3 image too big for the OTA slot).

```bash
# 1. copy the secrets template (gitignored, stays local) and edit it:
#    - WIFI_SSID / WIFI_PASS are optional — leave the placeholders and use the
#      on-device setup portal instead (below).
#    - WEB_USER / WEB_PASS / OTA_PASS are NOT optional: they gate the dashboard's
#      state-changing endpoints (/ban, /addblock, /upload, /update, /setupdate,
#      /forgetwifi) and network OTA. Pick real values — these used to be wide
#      open to anyone on the LAN.
cp src/secrets.example.h src/secrets.h
#    then edit src/secrets.h

# 2. build the blocklist hash table (default = StevenBlack base + Hagezi Pro + the ad-serving
#    names of Hagezi Pro++ + tools/extra_tw.txt, minus tools/allow_default.txt;
#    ~240k entries after redundant-subdomain pruning, WhatsApp/social safe)
python3 tools/build_blocklist.py data/blocklist.bin

# 3. flash firmware + the blocklist filesystem (the one and only USB flash)
pio run -t upload
pio run -t uploadfs          # classic ESP32: add -e esp32dev to BOTH commands

# 4. watch it boot, note the IP / open the dashboard
pio device monitor          # -> http://c3adblock.local
```

### Your own blocklists

`build_blocklist.py OUT.bin [SOURCE ...]` takes any mix of URLs and local files, in any of
these formats:

- **hosts files** — `0.0.0.0 ads.example.com tracker.example.com` (all domains on the line are included)
- **plain domain lists** — one domain per line
- **AdGuard / Adblock basic rules** — `||ads.example.com^` blocks, `@@||ok.example.com^`
  removes a domain (e.g. to mirror an AdGuard Home allowlist)

A blocked domain also blocks its subdomains. `www.` is matched literally: an entry
`www.example.com` blocks only that host, not `example.com` (many lists carry just the `www.`
form of a site; widening it used to block whole apps). With the default sources a `www.`-only
entry is widened to the bare domain only when a second maintainer agrees — Hagezi Ultimate or
the AdGuard DNS filter block the bare domain (`--oracle SRC` to choose, `--no-oracle` to skip).
Rules a DNS hash list can't express (regex,
wildcards, `$` modifiers, cosmetic `##` rules) are skipped and counted. An `@@` rule only
un-blocks that exact entry — it can't carve a subdomain out of a blocked parent. If a source
can't be downloaded the build stops instead of silently producing a smaller list
(`--allow-missing` to override).

### WiFi setup (no re-flash needed)

If it can't connect (or you never set `secrets.h`), it starts an open access point
**`C3-AdBlock-XXXX`** with a captive portal — join it from a phone, pick your network,
type the password, done. To move it to a new network later: click **Forget WiFi** on
the dashboard, or hold the **BOOT** button while powering on, and the setup portal
comes back. (`/forgetwifi` requires auth now, so it's no longer a bare URL you can
just visit — see Security below.)

Some C3 SuperMini boards have a poorly matched antenna and misbehave at full TX power
(#50). The setup AP always runs at 8.5 dBm, and if the C3 can't join your WiFi at full
power it retries once at 8.5 dBm. To pin a power level, build with e.g.
`-DWIFI_TX_POWER=WIFI_POWER_8_5dBm` in `build_flags`.

## Over-the-air updates (no more USB)

The dashboard at **http://c3adblock.local** does it all:

- **Blocklist** — drop a freshly built `blocklist.bin` into *Blocklist → Upload*, or set a
  URL under *Remote auto-update* and the device pulls a prebuilt `blocklist.bin`
  on a schedule. A fresh default list is rebuilt **every day** by GitHub Actions (and checked against the most popular sites first) and
  published at a stable URL, so pasting this once keeps a device current on its own:
  `https://github.com/echovats-creator/esp32-c3-adblock/releases/download/blocklist/blocklist.bin`
- **Firmware** — upload `.pio/build/c3/firmware.bin` under *Firmware → OTA update*; the
  device verifies it and reboots into the new image. Or push over WiFi from the CLI:
  ```bash
  pio run -t upload --upload-port c3adblock.local --upload-protocol espota
  ```

**4 MB flash layout:** `partitions.csv` defaults to a **single-app layout** (1.5 MB app +
2.44 MB LittleFS, holding **~500k domains**; blocklist updates over WiFi, firmware flashes
over USB). If you prefer wireless firmware OTA (`/update` + `ArduinoOTA`), set
`board_build.partitions = partitions_dual_ota.csv` in `platformio.ini` (two 1.31 MB app
slots + 1.31 MB LittleFS, ~250k domains max) — the firmware detects the second OTA slot at
boot and enables OTA + the dashboard upload form automatically. (If rebuilding `docs/` for
`esp-web-tools` with `partitions.csv`, remove `boot_app0.bin` and set `littlefs.bin` offset
to `1638400` / `0x190000` in `docs/manifest.json`.)

## Security

The dashboard's read-only view (`/`, `/stats.json`) stays open, but every
state-changing endpoint requires **HTTP Basic Auth** (`WEB_USER`/`WEB_PASS` from
`secrets.h`):

- `/ban`, `/addblock`, `/unblock`, `/allow`, `/unallow`, `/forgetwifi`, `/pause`, `/resume`, `/setdns`
- `/log.json` (the query log is browsing history, so even reading it needs the login)
- `/upload`, `/update` (blocklist and firmware OTA)
- `/setupdate`, `/fetchnow`

Network OTA (`ArduinoOTA`, e.g. `pio run -t upload --upload-port c3adblock.local
--upload-protocol espota`) requires `OTA_PASS` from the same file.

Without this, anyone who could reach the device on the LAN could reflash it
with arbitrary firmware or rewrite the blocklist with zero credentials — worth
knowing given the device sits in the path of every DNS query on your network.
Custom blocked-domain names are also HTML-escaped before being rendered on the
dashboard, closing a stored-XSS path where a domain string containing markup
(added via `/addblock`) would otherwise execute in the viewing browser.

**Basic Auth here is a LAN-trust-boundary control, not encryption.** Everything
is plain HTTP on :80 — this chip has no realistic budget to run a TLS server.
Basic Auth credentials are base64 (not encrypted) and sent on every authenticated
request; anyone who can already sniff your LAN traffic (open/guest WiFi, ARP
spoofing) can read them off the wire. This hardens against the common case —
another device on your network hitting the API with no credentials at all, or a
browser tab CSRF'ing it — not against an on-path network attacker.

**CSRF via cached Basic Auth:** browsers auto-attach cached Basic Auth
credentials to *any* subsequent request to an already-authenticated origin —
including one triggered by a totally unrelated page the same browser visits
later (e.g. `<img src="http://c3adblock.local/forgetwifi">`, no JS required).
That would let any webpage silently drive this API once you've logged into the
dashboard once, regardless of who's on your LAN. Every mutating endpoint above
now also requires a custom `X-Requested-With: c3-adblock` header, which a plain
`<img>`/auto-submitted `<form>` CSRF can't attach (only same-origin `fetch()`
can, which is what the dashboard's own JS does) — this is why `/forgetwifi` is
no longer a bare URL you can visit directly; use the dashboard button instead.

**Default credentials:** if `secrets.h` still has the placeholder
`CHANGE_ME_WEB_PASSWORD` / `CHANGE_ME_OTA_PASSWORD` values from
`secrets.example.h`, the device boots with a "password" that's public (it's
sitting in this repo's example file). The firmware logs a warning over serial
and shows a banner on the dashboard when this is the case — but it will still
boot and run, so don't skip setting real values in `secrets.h` before trusting
this on a network you don't fully control.

Out of scope for now: the WiFi setup portal's access point (`C3-AdBlock-XXXX`)
is still open (unencrypted) by design — it needs to be joinable without knowing
a password first. The real WiFi password you type into the portal is only as
safe as that local radio link during the brief setup window.

## Use it

Point a device's DNS at the C3's IP, or add it as a **secondary resolver** behind
your main DNS.

**Upstream resolver:** allowed lookups go to Cloudflare **1.1.1.2** (malware filtering) by
default, with Quad9 `9.9.9.9` as automatic failover. Measured from Taiwan, Quad9 answered in
~75 ms and steered CDNs to edges ~60 ms away, Cloudflare in ~17 ms with ~16 ms edges — choose
by measuring from your own network (`-DUPSTREAM_IP=a,b,c,d -DUPSTREAM_BACKUP_IP=...`). After 8
unanswered queries in a row the box switches to the alternate resolver (built-in → backup;
router/custom → built-in) and tries the preferred one again after 30 minutes. You can change
it under **UPSTREAM DNS** on the dashboard (presets, any IPv4, or "use router's DNS"). Keep a
public resolver if this box is the *backup* for a Pi-hole/AdGuard your router hands out,
because forwarding to it would fail exactly when the backup is needed. (From China, AliDNS
`223.5.5.5` is much faster; see #47.)

**Query log:** the dashboard's *Recent queries* table (behind the login) shows the last ~100
lookups with their verdict — allowed, cached, blocked by list, blocked via CNAME — and one-click
*block* / *allow* buttons. It lives in RAM only. Build with `-DQLOG_SLOTS=0` to turn it off.

**Top domains:** *Top domains* (behind the login) lists the ~40 most-allowed and most-blocked
names since boot (Space-Saving counting in a fixed table), with the same one-click buttons —
the quickest way to spot an ad host that slips through.

**Settings backup:** *Settings backup* downloads / restores the custom list, allowlist, banned
devices, upstream DNS and auto-update URL as a text file. `uploadfs` wipes those, so back up first.

**Answer cache:** 80 small (192 B) + 24 large (352 B) slots, sized from measured answer lengths.
Expired positive answers are served stale (30 s TTL, up to 2 h, RFC 8767) while a refresh goes
upstream in the background, so popular sites never wait on the upstream resolver when their
short CDN TTLs run out — and keep working through a short upstream outage.

**Encrypted-DNS bypass:** the default build includes Hagezi's DoH/HTTPDNS list, so browsers and
apps with their own resolver (Chrome/Firefox DoH, in-app HTTPDNS of Bilibili, Meituan, WeChat...)
fall back to this box and its blocking. `tools/allow_default.txt` exempts payments
(WeChat Pay), the Cloudflare WARP VPN API and a few entries that are ordinary websites.

**Flashing on Windows with a Big5/cp950 console:** use `pwsh -File tools/flash_c3.ps1`;
`pio run -t upload` hangs there because esptool's progress bar can't be printed.

**Per-device upstream limit:** each device may forward 50 queries/s to the upstream resolver (bursts up to 200); blocked names and cache hits don't count. One device spamming random names (malware, a broken app) used to get the house's public IP rate-limited by Cloudflare and Quad9. Over-limit queries get no answer, and the dashboard's device table shows a *限流* count. WiFi is re-associated on upstream silence only if LAN queries stopped too, or no resolver answered for 10 minutes. Tune with `-DUPSTREAM_CLIENT_QPS` / `-DUPSTREAM_CLIENT_BURST`.

**Flood resilience:** under a ~50k queries/s flood the WiFi driver claims ~50 KB of receive
buffers, so the static pools are sized to leave ~78 KB free. Low memory reboots only after 60 s under 6 KB
(exhausted) or 30 min under 16 KB (leak) - a flood only dips the heap temporarily - and a connectivity watchdog probes the
upstream resolver when no LAN query or upstream reply has been seen for 90 s: 3 minutes of total
silence re-associates the WiFi, 10 minutes reboots ("zombie" radio that is connected but deaf).

**Burst handling:** the DNS port is a raw lwIP PCB with its own 32-query ring. The Arduino
`WiFiUDP` socket it replaces queued only 6 datagrams (`CONFIG_LWIP_UDP_RECVMBOX_SIZE`), so a page
load's burst of lookups lost most queries and clients fell back to their second DNS server.

**Keep its address fixed:** reserve the board's IP in the router's DHCP settings. The router
hands that address out as the LAN's DNS server; if the board's lease ever changes, every
device silently falls back to the second DNS (or loses DNS).

**IPv6:** this resolver answers over IPv4. If your router also advertises an IPv6 DNS
server (RDNSS/DHCPv6), devices may use that and bypass the blocker, so turn it off or point
it elsewhere on the router.

Test:

```bash
dig @<c3-ip> doubleclick.net   # -> 0.0.0.0  (blocked)
dig @<c3-ip> github.com        # -> real IP  (forwarded)
```

## Gotchas (learned the hard way)

- **ModemManager** (default on Fedora/Ubuntu) grabs `/dev/ttyACM0` and toggles
  DTR/RTS, which **resets the C3** and blocks serial. Fix:
  ```bash
  sudo systemctl stop ModemManager
  echo 'ATTRS{idVendor}=="303a", ENV{ID_MM_DEVICE_IGNORE}="1"' | sudo tee /etc/udev/rules.d/99-esp-no-modemmanager.rules
  sudo udevadm control --reload-rules && sudo udevadm trigger
  ```
- The C3's USB-Serial-JTAG console can swallow early boot output until the host
  connects (`while(!Serial)` helps).
- DNS clients add an **EDNS OPT** record; a blocked reply must contain only the
  question + answer (ANCOUNT=1, NSCOUNT=ARCOUNT=0) or it's malformed.

## Done / how it could grow

- ✅ Web dashboard — per-client block/allow counts, ban a client, add custom domains
- ✅ mDNS (`c3adblock.local`) for discovery
- ✅ OTA — firmware + blocklist update over WiFi, plus scheduled remote blocklist pulls
- ✅ Captive-portal WiFi setup (no hardcoded creds)
- ✅ Weekly blocklist release + validated updates (a bad download never replaces a working list)
- ✅ Configurable upstream resolver
- ✅ DNS answer cache + non-blocking forwarding + CNAME-cloaking & DoH-bypass defense
- ⬜ One-click browser web-installer (built in `docs/`, needs hosting again)
- ⬜ Smaller on-flash format (#3/#21): 3-byte suffixes, ~40% more domains per MB
- ⬜ Act as the DHCP server (hand itself out as DNS) for true plug-and-play

## Credits

Inspired by [s60sc/ESP32_AdBlocker](https://github.com/s60sc/ESP32_AdBlocker) — the
"answer 0.0.0.0 for blocklisted domains" idea. This is an independent from-scratch
implementation focused on the hash-in-flash optimization for PSRAM-less chips.

## License

MIT — see [LICENSE](LICENSE).
