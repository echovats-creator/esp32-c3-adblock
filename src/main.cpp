// C3 AdBlock — DNS sinkhole + web dashboard for the ESP32-C3 (no PSRAM).
// Blocklist = sorted 40-bit FNV-1a hashes in flash, binary-searched.
// Dashboard at http://c3adblock.local : per-client stats, system info,
// ban clients, add custom block domains. All control state persisted to flash.

#include <Arduino.h>
#include <WiFiUdp.h>
#include <LittleFS.h>
#include <WiFiClientSecure.h>  // https fetch
#include <ArduinoOTA.h>        // network firmware flashing (pio run over wifi)
#include <DNSServer.h>         // captive-portal catch-all DNS
#if defined(ESP8266)
  #include <ESP8266WiFi.h>         // the ESP8266 core has no WiFi.h
  #include <ESP8266WebServer.h>    // the ESP8266 core has no WebServer.h
  #include <ESP8266HTTPClient.h>   // the ESP8266 core has no HTTPClient.h
  #include <ESP8266mDNS.h>
  #include <Updater.h>             // firmware OTA (the ESP8266 core ships Updater.h, not Update.h)
  #include "lwip/dns.h"            // dns_setserver() so HTTPClient never queries self
  #include "prefs_shim.h"          // EEPROM-backed stand-in for the NVS "Preferences" API
  typedef ESP8266WebServer WebServer;   // the ESP8266 class carries a different name
  #define UPDATE_SIZE_UNKNOWN ((size_t)0xFFFFFFFF)   // the ESP8266 Updater.h doesn't define it
#else
  #include <WiFi.h>
  #include <WebServer.h>
  #include <HTTPClient.h>        // remote blocklist fetch
  #include <ESPmDNS.h>
  #include <Update.h>           // firmware OTA
  #include <Preferences.h>      // NVS store for provisioned WiFi creds
  #include "lwip/etharp.h"
  #include "lwip/netif.h"
  #include "lwip/udp.h"         // raw UDP PCBs for the DNS port (see "UDP transport")
  #include "lwip/tcpip.h"       // LOCK_TCPIP_CORE()
  #include "lwip/pbuf.h"
  #include "lwip/sockets.h"          // send() for the time-limited dashboard replies
  #include "lwip/priv/tcp_priv.h"    // tcp_active_pcbs: reset a stuck dashboard connection
  #include "esp_ota_ops.h"      // esp_ota_get_next_update_partition()
  #include "esp_task_wdt.h"     // loop watchdog (see startWdt)
  #include "esp_system.h"       // esp_reset_reason()
#endif
#include "app_allow.h"   // APP_ALLOW_DOMAINS: apps that are never blocked
#include "secrets.h"   // WIFI_SSID / WIFI_PASS — used only as a FALLBACK if no creds
                       // have been provisioned via the captive portal (copy secrets.example.h)

// ---- config ----
// Measured 2026-12-02 from the home LAN (Taiwan): Quad9 answered in ~75 ms and, because its
// nearest node is far away, CDNs handed out edges ~60 ms away (Apple, Facebook, LINE, Shopee,
// momo). Cloudflare's 1.1.1.2 answered in ~17 ms with ~16 ms edges, and it also blocks malware.
// Quad9 stays as the automatic failover: a different company, so one outage can't take both.
#ifndef UPSTREAM_IP
#define UPSTREAM_IP 1, 1, 1, 2                    // Cloudflare "for Families" (malware filtering)
#endif
#ifndef UPSTREAM_BACKUP_IP
#define UPSTREAM_BACKUP_IP 9, 9, 9, 9             // Quad9 automatic failover
#endif
// TTL of the 0.0.0.0 answer for a blocked name. Short, so that allowlisting a name or pausing
// blocking takes effect on phones/PCs within a minute instead of after their 5-minute cache.
#ifndef BLOCKED_TTL_S
#define BLOCKED_TTL_S 60
#endif
#ifndef UPSTREAM_PORT
#define UPSTREAM_PORT 53
#endif
static const IPAddress UPSTREAM(UPSTREAM_IP);               // primary built-in resolver
static const IPAddress UPSTREAM_BACKUP(UPSTREAM_BACKUP_IP); // backup built-in resolver
static IPAddress upstreamDns;          // runtime upstream, see upstreamApply()
static const uint16_t DNS_PORT = 53;
static const char* BLOCKLIST_PATH = "/blocklist.bin";
static const int HASH_BYTES = 5;
static const uint64_t HASH_MASK = (1ULL << (HASH_BYTES * 8)) - 1;
// Overridable from build_flags (see platformio.ini): the ESP8266 gets a 1 MB app slot
// and ~80 KB of RAM, so it runs with a smaller index, cache and client/custom tables.
#ifndef INDEX_ENTRIES
#define INDEX_ENTRIES 4096   // 20 KB first-level flash index
#endif
#ifndef CACHE_SIZE
#define CACHE_SIZE 1024      // must be power of 2 (~7 KB RAM on ESP32-C3; overridden to 64 on ESP8266)
#endif
// MAX_RANGE must stay >= ceil(numHashes / INDEX_ENTRIES): inFlash() clamps the bucket
// it scans to MAX_RANGE hashes, so a smaller MAX_RANGE silently misses hashes that
// land in an overfull bucket. The default 112,556-domain list over INDEX_ENTRIES
// buckets is ~110 hashes/bucket, so MAX_RANGE=256 has headroom.
#ifndef MAX_RANGE
#define MAX_RANGE 256        // max hashes per index bucket (fine up to ~1M hashes; flash holds far fewer)
#endif
// Non-blocking forwarding: queries waiting for an upstream reply. A slot not answered
// within PENDING_TTL_MS is dropped (the client retries, as it would after a lost packet).
#ifndef MAX_PENDING
#define MAX_PENDING 64       // 16 overflowed in a 200-query burst test (2 drops); 64 ~ 2.5 KB RAM
#endif
static const uint32_t PENDING_TTL_MS = 2500;
// Hedging: a client's query still unanswered after HEDGE_MS is sent to the other resolver too
// (hedgeTarget()) and whichever answer arrives first is relayed. One lost UDP packet used to cost
// an Android client 5 s (its first retry) and a failure in its resolver statistics; after enough
// failures Android skips this box for 30 minutes and uses its other DNS server (seen 2026-12-05).
// A copy of each query waits in a small pool until it is answered or hedged; a query longer than
// HEDGE_BYTES, or one arriving while the pool is full, is simply not hedged.
static const uint32_t HEDGE_MS = 800;
#ifndef HEDGE_SLOTS
#define HEDGE_SLOTS 8        // 768 B; answers take ~20 ms, so few copies are held at once (RAM is tight, see DNS_CACHE_SMALL)
#endif
#define HEDGE_BYTES 96
// DNS answer cache: fixed slots allocated once (no heap churn). Replies larger than a slot
// are simply not cached. TTLs follow the upstream answer, capped as below.
// Two slot sizes, allocated once (no heap churn). Measured 2026-12-03 over the 600 most-queried
// names (A, AAAA, HTTPS): 82 % of answers fit 192 B and 99.3 % fit 352 B, so 80 small + 24 large
// slots hold 104 answers in ~28 KB, where 64 uniform 384-byte slots held 64 in 26 KB.
// (Sizes were trimmed 2026-12-04: a ~50k queries/s flood lets the WiFi driver claim ~50 KB of
// receive buffers, and with 59 KB free the radio ran out of memory and stopped passing packets.)
// Not more (tried 2026-12-05): 96 small slots (+3.7 KB) left ~16 KB of heap (largest block ~7.6 KB)
// when a list download opened its TLS connection, and mbedTLS failed to allocate ("SSL - Memory
// allocation failed"); the one download that did connect starved the WiFi of receive buffers and
// lost 24 % of DNS queries. With 80 the heap bottoms out at ~20 KB, which works.
#ifndef DNS_CACHE_SMALL
#define DNS_CACHE_SMALL 80
#endif
#ifndef DNS_CACHE_LARGE
#define DNS_CACHE_LARGE 24
#endif
#define DNS_CACHE_SLOTS (DNS_CACHE_SMALL + DNS_CACHE_LARGE)
static const uint16_t CACHE_SMALL_BYTES = 192, CACHE_LARGE_BYTES = 352;
static const uint32_t CACHE_MAX_TTL_S = 3600;   // positive answers: at most 1 hour
static const uint32_t CACHE_NEG_TTL_S = 60;     // NXDOMAIN / no-data answers: at most 60 s
// Serve-stale (RFC 8767): an expired positive answer is still served at once, with a 30 s TTL,
// for up to CACHE_STALE_S while a refresh goes upstream in the background. Popular sites then
// never wait on the upstream resolver when their short CDN TTLs (often 20-60 s) run out.
static const uint32_t CACHE_STALE_S     = 7200;
static const uint32_t STALE_SERVE_TTL_S = 30;
// Names whose answer lives under a minute are being load-balanced (Douyin's live-stream and API
// hosts: 3-30 s, measured 2026-12-05). Hours-old answers for them can point a player at an edge
// the CDN has since moved traffic off, so they are served stale for at most 5 minutes, and with
// their own TTL: an app that keeps using the name still never waits, an idle one gets a fresh
// answer the next time.
static const uint32_t SHORT_TTL_MS      = 60000;
static const uint32_t STALE_SHORT_MS    = 300000;
// Self-recovery. WDT_TIMEOUT_S must exceed the longest legitimately blocking call, which
// is the HTTPS GET of a remote blocklist (connect + TLS handshake + headers, possibly twice
// because of the GitHub -> CDN redirect). Long loops feed it via feedWdt().
#ifndef WDT_TIMEOUT_S
#define WDT_TIMEOUT_S 90
#endif
#ifndef WIFI_LOST_REBOOT_S
#define WIFI_LOST_REBOOT_S 300      // reboot if the station stays disconnected this long
#endif
#ifndef LOW_HEAP_BYTES              // reboot if free heap stays below this for 30 min (leak)
#if defined(ESP8266)
#define LOW_HEAP_BYTES 4096
#define LOW_HEAP_FLOOD_BYTES 2048
#else
#define LOW_HEAP_BYTES 16384
#define LOW_HEAP_FLOOD_BYTES 6144     // "really exhausted" floor (see watchHealth)
#endif
#endif
static const uint32_t MAX_UPDATE_INTERVAL_H = 720;   // 30 days; keeps h * 3600000 inside uint32
static const long     MAX_PAUSE_S           = 86400; // 1 day

// ---- globals ----
uint32_t webMaxMs = 0, webCuts = 0, webRsts = 0;   // longest handleClient(), replies cut off, RSTs ([diag])
uint32_t loopMaxMs = 0;                            // longest gap between loop() passes ([diag])
uint32_t dnsGapMs = 0;                             // longest gap between handleDns() calls ([diag])
#if defined(ESP8266)
WebServer web(80);
#else
// The dashboard server with a time limit on replies. The stock client write() waits up to 1 s per
// try and tries 10 times, starting over after every partial send: a client whose ACKs don't come
// back (its own link saturated by a query flood, or a weak signal) held the main loop - and with it
// every DNS reply in the house - for 204 s in the 2026-12-06 stress test. Here DNS is answered while
// a reply waits, and a reply gets budgetMs from its first byte and stallMs without progress; past
// either the connection is reset (RST, its buffers freed at once). Since DNS keeps going, the normal
// limits are long enough for a weak link: 1.5 s without progress cut the 21 KB page off at RSSI -59
// (one lost segment = an lwIP retransmission timeout of 1 s or more; 2026-12-06).
static bool serviceDns();              // defined below
class SafeWebServer : public WebServer {
 public:
  using WebServer::WebServer;
  uint32_t budgetMs = 20000, stallMs = 8000;  // set by loop(): 300 ms while a query flood is on
  void handleClient() override {
    const uint32_t t = millis();
    firstWrite = 0;
    WebServer::handleClient();
    const uint32_t d = millis() - t;
    if (d > webMaxMs) webMaxMs = d;
  }
  // WebServer::sendContent() writes each chunk's closing CRLF with the unlimited client write;
  // this one sends all of it through the time limit (the handlers call web.sendContent directly).
  void sendContent(const char* c, size_t len) {
    if (_chunked) {
      char sz[12];
      snprintf(sz, sizeof(sz), "%x\r\n", (unsigned)len);
      boundedWrite((const uint8_t*)sz, strlen(sz));
    }
    boundedWrite((const uint8_t*)c, len);
    if (_chunked) {
      boundedWrite((const uint8_t*)"\r\n", 2);
      if (!len) _chunked = false;
    }
  }
  void sendContent(const char* c) { sendContent(c, strlen(c)); }
  void sendContent(const String& c) { sendContent(c.c_str(), c.length()); }

 protected:
  size_t _currentClientWrite(const char* b, size_t l) override { return boundedWrite((const uint8_t*)b, l); }
  size_t _currentClientWrite_P(PGM_P b, size_t l) override { return boundedWrite((const uint8_t*)b, l); }

 private:
  uint32_t firstWrite = 0, lastProgress = 0;
  size_t boundedWrite(const uint8_t* b, size_t l) {
    if (!firstWrite) firstWrite = lastProgress = millis() | 1;
    size_t sent = 0;
    while (sent < l) {
      const int fd = _currentClient.fd();
      if (fd < 0) break;                 // closed, or cut off earlier in this reply
      const int r = lwip_send(fd, b + sent, l - sent, MSG_DONTWAIT);   // not WebServer::send
      if (r > 0) { sent += r; lastProgress = millis(); continue; }
      if (r < 0 && errno != EAGAIN && errno != EWOULDBLOCK) { _currentClient.stop(); break; }
      const uint32_t now = millis();
      if (now - firstWrite >= budgetMs || now - lastProgress >= stallMs) { webCuts++; resetClient(); break; }
      if (!serviceDns()) delay(1);       // TX buffer full / no memory: answer DNS meanwhile
    }
    return sent;
  }
  // The server socket is dual-stack (AF_INET6): IPv4 peers show up as ::ffff:a.b.c.d.
  static bool peerOf(const struct sockaddr_storage& a, uint16_t& port, uint32_t& v4) {
    if (a.ss_family == AF_INET) {
      const struct sockaddr_in* x = (const struct sockaddr_in*)&a;
      port = ntohs(x->sin_port); v4 = x->sin_addr.s_addr; return true;
    }
    if (a.ss_family == AF_INET6) {
      const struct sockaddr_in6* x = (const struct sockaddr_in6*)&a;
      port = ntohs(x->sin6_port); memcpy(&v4, x->sin6_addr.s6_addr + 12, 4); return true;
    }
    return false;
  }
  // RST instead of close(): a graceful close keeps the unsent reply queued and retransmitted for
  // minutes; tcp_abort() frees it now. (SO_LINGER {1,0} would do this, but CONFIG_LWIP_SO_LINGER is
  // off in this framework build.) The socket then sees a reset and close() just frees it.
  void resetClient() {
    const int fd = _currentClient.fd();
    struct sockaddr_storage ps, ls;
    socklen_t pl = sizeof(ps), ll = sizeof(ls);
    uint16_t rport, lport; uint32_t rip, lip;
    if (fd >= 0 && getpeername(fd, (struct sockaddr*)&ps, &pl) == 0 && getsockname(fd, (struct sockaddr*)&ls, &ll) == 0 &&
        peerOf(ps, rport, rip) && peerOf(ls, lport, lip)) {
      LOCK_TCPIP_CORE();
      for (struct tcp_pcb* pcb = tcp_active_pcbs; pcb; pcb = pcb->next) {
        if (pcb->local_port != lport || pcb->remote_port != rport) continue;
        const uint32_t a = IP_IS_V4_VAL(pcb->remote_ip) ? ip_2_ip4(&pcb->remote_ip)->addr : ip_2_ip6(&pcb->remote_ip)->addr[3];
        if (a == rip) { tcp_abort(pcb); webRsts++; break; }
      }
      UNLOCK_TCPIP_CORE();
    }
    _currentClient.stop();
  }
};
SafeWebServer web(80);
#endif
File blocklist;
uint32_t numHashes = 0, totalBlocked = 0, totalAllowed = 0;
uint8_t buf[1536];   // fits any non-fragmented UDP reply (EDNS answers can exceed 512)

// first-level flash index (sorted sample hashes) + small direct-mapped cache
static uint8_t blIndex[INDEX_ENTRIES][HASH_BYTES];
static uint8_t cacheKey[CACHE_SIZE][HASH_BYTES];
static uint8_t cacheRes[CACHE_SIZE];
static uint8_t cacheValid[CACHE_SIZE];
static uint8_t rangeBuf[MAX_RANGE * HASH_BYTES];

#ifndef MAX_CLIENTS
#define MAX_CLIENTS 96
#endif
#ifndef MAX_CUSTOM
#define MAX_CUSTOM 200
#endif
// Ban state lives in bannedIP[] (the source of truth), not here, so a banned client that is
// evicted from this table to make room for a new one stays banned.
// Per-device limit on queries forwarded upstream (blocked names and cache hits are not counted).
// One device spamming random names (malware, a broken app) got the house's public IP rate-limited
// by Cloudflare and then Quad9 (measured 2026-12-03 at 200-500 random names/s): everyone's DNS
// stalled. A token bucket lets a normal page load burst through and caps a flood; over-limit
// queries get no answer (the device retries or uses its second DNS server).
#ifndef UPSTREAM_CLIENT_QPS
#define UPSTREAM_CLIENT_QPS 50       // sustained forwards per second per device (must divide 1000)
#endif
#ifndef UPSTREAM_CLIENT_BURST
#define UPSTREAM_CLIENT_BURST 200    // bucket size: a cold page load needs far fewer
#endif
struct Dev { uint32_t ip; uint8_t mac[6]; uint32_t blocked, allowed, lastSeen, limited, tokAt; uint16_t tokens; };
uint32_t upLimited = 0;
Dev clients[MAX_CLIENTS]; int numClients = 0;

// upstream queries in flight (see forwardUpstream / handleUpstream); lseq = query-log row;
// upip2 = the resolver a slow query was also sent to (0 = not hedged); hb = hedge copy + 1 (0 = none)
struct Pend { uint64_t qh; uint32_t t0, cip, upip, lseq, upip2; uint16_t wid, cid, cport, ql; bool used; uint8_t hb; };
static Pend pend[MAX_PENDING];
uint32_t upTimeouts = 0, upDropped = 0;
uint32_t upHedged = 0, upHedgeWins = 0;   // queries also sent to the other resolver / answered by it first
static_assert(HEDGE_SLOTS <= 16 && HEDGE_BYTES <= 255, "hedgeUsed is a 16-bit mask, hedgeLen a byte");
static uint8_t  hedgeBuf[HEDGE_SLOTS][HEDGE_BYTES];
static uint8_t  hedgeLen[HEDGE_SLOTS];
static uint16_t hedgeUsed = 0;            // bit k set = hedgeBuf[k] holds a query
static void hedgeFree(Pend& p) { if (p.hb) { hedgeUsed &= (uint16_t)~(1u << (p.hb - 1)); p.hb = 0; } }

// DNS answer cache (see the "answer cache" section)
// refreshAt: when a background refresh of this (stale) entry was sent, 0 = none pending
struct CacheEnt { uint64_t key; uint32_t stored, ttlMs, lastUse, refreshAt; uint8_t* data; uint16_t len, cap;
                  uint16_t qlen : 14; uint16_t cloaked : 1; uint16_t negative : 1; };
static uint8_t cachePoolS[DNS_CACHE_SMALL][CACHE_SMALL_BYTES];
static uint8_t cachePoolL[DNS_CACHE_LARGE][CACHE_LARGE_BYTES];
static CacheEnt dcache[DNS_CACHE_SLOTS];     // [0, SMALL) use the small pool, the rest the large one
uint32_t cacheHits = 0, cacheMisses = 0, cacheStale = 0;
static void cacheFlush();            // defined with the cache; called wherever answers may go stale

// health / diagnostics
static bool   wdtOn = false;
static bool   otaEnabled = false;    // cached once in setup() so loop() doesn't re-query partitions
static String bootReason;            // hardware reset reason (+ our note, if we rebooted on purpose)

String customDom[MAX_CUSTOM]; uint64_t customHash[MAX_CUSTOM]; int numCustom = 0;

// Allowlist: names (and their subdomains) that are never blocked, to undo false positives of
// a big blocklist without rebuilding it. The most specific match wins: allowing example.com
// does not un-block ads.example.com if that exact name is listed.
#ifndef MAX_ALLOW
#define MAX_ALLOW 200
#endif
String allowDom[MAX_ALLOW]; uint64_t allowHash[MAX_ALLOW]; int numAllow = 0;
// Entries [0, numXLocal) of customDom / allowDom are the device's own (dashboard, /custom.txt,
// /allow.txt); the rest come from the cloud settings (/cloud.txt, see "cloud settings") and are
// re-read from there whenever either part changes. Lookups simply scan all numX entries.
int numCustomLocal = 0, numAllowLocal = 0;
static void cloudListsLoad(bool flush = true);   // defined with the cloud settings

static const int MAX_BAN = 32;
uint32_t bannedIP[MAX_BAN]; int numBanned = 0;

// remote blocklist auto-update
String updateUrl = "";              // URL of a prebuilt blocklist.bin (e.g. GitHub release asset)
uint32_t updateIntervalH = 24;      // hours between auto-fetches (used when no daily time is set / no clock yet)
static int fetchDay = -1;            // day-of-year of the last daily fetch; -1 = decide on the next check
int16_t  updateAtMin = 5 * 60 + 17;  // daily fetch at this local time (minutes after midnight), -1 = interval mode.
                                     // 05:17: the GitHub workflow publishes at 03:17 Taiwan time, 2 h earlier.
static const char* LOCAL_TZ = "CST-8";   // Taiwan, UTC+8, no DST (POSIX TZ string)
static int16_t parseHHMM(String v);      // defined with the auto-update code
static String  fmtHHMM(int16_t v);
uint32_t lastCheckMs = 0;
String updateStatus = "尚未執行";
static const char* TXT = "text/plain; charset=utf-8";
// List freshness. The upstream lists change every day, so a download that is byte-identical to
// the list in use means the cloud build did not run (GitHub skipped the schedule on 2026-12-05
// and nothing noticed). Kept in /listinfo.cfg; the dashboard warns after 2 days without change.
static uint32_t listHash = 0;            // 32-bit FNV-1a of the live list's bytes
static time_t   listChangedAt = 0;       // a download / upload last brought different content
static time_t   listCheckedAt = 0;       // last successful download / upload
static uint32_t validatedHash = 0;       // set by validBlocklistFile()   // replies the dashboard shows to the user (zh-Hant)
// Cloud settings (see "cloud settings"): what the device applied last, kept in /cloud.cfg.
static uint32_t cloudHash = 0;           // FNV-1a of the applied /cloud.txt, 0 = none yet
static time_t   cloudAppliedAt = 0;      // when it was applied
static time_t   cloudCheckedAt = 0;      // last manifest read (RAM only)
static uint8_t  cloudSecs = 0;           // sections the applied file has (CS_* bits)
static uint16_t cloudFull = 0;           // cloud custom/allow entries that found no free slot
static uint16_t cloudBad = 0;            // lines of the applied file the device ignored
static String   cloudErr;                // last fetch problem ("" = none)
static bool clockValid();                // true once SNTP has set the clock

// WiFi provisioning (captive portal)
Preferences prefs;
DNSServer   dnsPortal;
String      portalOpts;             // <option> list of scanned networks, built once at portal start

// blocking pause (Pi-hole-style "disable for a while")
bool     blockingOn = true;
uint32_t resumeAt   = 0;            // millis() to auto-resume; 0 = paused indefinitely / not paused

// ---------- platform shims ----------
#if defined(ESP8266)
// The ESP8266EX has no internal temperature sensor. Same name/signature as the ESP32
// core's temperatureRead() so the stats JSON is identical on both boards.
static float temperatureRead() { return 0.0f; }
#endif

static inline uint16_t rand16() {
#if defined(ESP8266)
  return (uint16_t)ESP.random();      // the ESP8266 core's EspClass has random()
#else
  return (uint16_t)esp_random();      // ESP32's EspClass has no random()
#endif
}
static uint32_t maxAllocHeap() {
#if defined(ESP8266)
  return ESP.getMaxFreeBlockSize();
#else
  return ESP.getMaxAllocHeap();
#endif
}
static bool hasOtaSlot() {
#if defined(ESP8266)
  return ESP.getFreeSketchSpace() > 0x10000;
#else
  return esp_ota_get_next_update_partition(NULL) != NULL;
#endif
}

// ---------- UDP transport ----------
// The DNS port used to be an Arduino WiFiUDP socket. On the ESP32 those sit on an lwIP
// mailbox of only 6 datagrams (CONFIG_LWIP_UDP_RECVMBOX_SIZE in the prebuilt core), and a
// browser opening one page fires dozens of lookups at once (A + AAAA + HTTPS per host).
// Measured 2026-12-02: of a burst of 12 queries ~6 were lost, of 48 ~40, even for names
// answered locally. Clients then waited 1 s (Windows) to 5 s (Android) and often retried on
// the router's second DNS server, which bypasses the blocklist.
// Now the port is a raw lwIP PCB. Its receive callback runs in the lwIP thread and copies each
// query into our own ring (QRING_SLOTS deep), releasing the WiFi buffer at once; upstream
// replies are queued as pbufs. loop() drains both rings. Every lwIP call made from loop()
// holds the core lock (the core is built with LWIP_TCPIP_CORE_LOCKING and checks it).
#ifndef QRING_SLOTS
#define QRING_SLOTS 32            // queued client queries (32 x ~330 B = 10.5 KB)
#endif
#ifndef URING_SLOTS
#define URING_SLOTS 32            // queued upstream replies (pointers only)
#endif
static const int QPKT_BYTES = 320;   // plain DNS queries are ~30-120 B; larger ones are dropped
uint32_t rxOverflow = 0, rxOversize = 0, txFail = 0;
uint32_t txOk = 0;                   // replies handed to the WiFi driver ([diag] serial line)
static uint32_t lastOverflowMs = 0;  // last second the query ring overflowed (= a flood is on)
static bool floodNow() { return lastOverflowMs && millis() - lastOverflowMs < 3000UL; }
static uint32_t diagClient = 0;      // last client served ([diag]: is its ARP entry there?)

#if defined(ESP8266)
// ESP8266: lwIP callbacks never preempt loop() and its WiFiUDP queues without a 6-packet cap.
static WiFiUDP dnsSock, upSock;
static bool udpStart() { return dnsSock.begin(DNS_PORT) && upSock.begin(0); }
static void upRebind() { upSock.stop(); upSock.begin(0); }
static int sockRecv(WiFiUDP& s, uint32_t& ip, uint16_t& port) {
  const int sz = s.parsePacket(); if (sz <= 0) return 0;
  ip = (uint32_t)s.remoteIP(); port = s.remotePort();
  const int n = s.read(buf, sizeof(buf)); s.flush();   // oversized datagram can't strand rx_buffer
  if (sz > (int)sizeof(buf)) { rxOversize++; return -1; }
  return n;
}
static int dnsRecv(uint32_t& ip, uint16_t& port) { return sockRecv(dnsSock, ip, port); }
static int upRecv(uint32_t& ip, uint16_t& port)  { return sockRecv(upSock, ip, port); }
static bool udpSend(bool toClient, uint32_t ip, uint16_t port, const uint8_t* d, int len) {
  WiFiUDP& s = toClient ? dnsSock : upSock;
  s.beginPacket(IPAddress(ip), port); s.write(d, len);
  if (s.endPacket()) return true;
  txFail++; return false;
}
#else
struct QPkt { uint32_t ip; uint16_t port, len; uint8_t data[QPKT_BYTES]; };
struct UPkt { pbuf* p; uint32_t ip; uint16_t port; };
static QPkt qRing[QRING_SLOTS];
static UPkt uRing[URING_SLOTS];
// Single producer (lwIP thread) / single consumer (loop task) rings: the producer only moves
// the head, the consumer only the tail; release/acquire order the slot data around them.
static uint16_t qHead = 0, qTail = 0, uHead = 0, uTail = 0;
static udp_pcb *dnsPcb = nullptr, *upPcb = nullptr;
static inline uint16_t ldAcq(const uint16_t& v) { return __atomic_load_n(&v, __ATOMIC_ACQUIRE); }
static inline void stRel(uint16_t& v, uint16_t x) { __atomic_store_n(&v, x, __ATOMIC_RELEASE); }

static void onQuery(void*, udp_pcb*, pbuf* p, const ip_addr_t* addr, u16_t port) {   // lwIP thread
  if (!p) return;
  const uint16_t h = qHead, next = (uint16_t)((h + 1) % QRING_SLOTS);
  if (!addr || !IP_IS_V4(addr) || p->tot_len > QPKT_BYTES) rxOversize++;
  else if (next == ldAcq(qTail)) rxOverflow++;
  else {
    QPkt& q = qRing[h];
    q.ip = ip4_addr_get_u32(ip_2_ip4(addr)); q.port = port;
    q.len = pbuf_copy_partial(p, q.data, p->tot_len, 0);
    stRel(qHead, next);
  }
  pbuf_free(p);
}
static void onReply(void*, udp_pcb*, pbuf* p, const ip_addr_t* addr, u16_t port) {   // lwIP thread
  if (!p) return;
  const uint16_t h = uHead, next = (uint16_t)((h + 1) % URING_SLOTS);
  if (!addr || !IP_IS_V4(addr) || next == ldAcq(uTail)) { rxOverflow++; pbuf_free(p); return; }
  uRing[h].p = p; uRing[h].ip = ip4_addr_get_u32(ip_2_ip4(addr)); uRing[h].port = port;
  stRel(uHead, next);
}
// Upstream queries leave from a random high port (harder to spoof replies); caller holds the lock.
static bool bindRandomPort(udp_pcb* pcb) {
  for (int i = 0; i < 8; i++)
    if (udp_bind(pcb, IP4_ADDR_ANY, (u16_t)(49152 + rand16() % 16384)) == ERR_OK) return true;
  return udp_bind(pcb, IP4_ADDR_ANY, 0) == ERR_OK;
}
static bool udpStart() {
  LOCK_TCPIP_CORE();
  if (!dnsPcb) dnsPcb = udp_new();
  if (!upPcb)  upPcb  = udp_new();
  const bool ok = dnsPcb && upPcb && udp_bind(dnsPcb, IP4_ADDR_ANY, DNS_PORT) == ERR_OK && bindRandomPort(upPcb);
  if (ok) { udp_recv(dnsPcb, onQuery, nullptr); udp_recv(upPcb, onReply, nullptr); }
  UNLOCK_TCPIP_CORE();
  return ok;
}
// New source port for upstream queries. Replies still on their way to the old port are lost,
// so callers only do this while nothing is pending.
static void upRebind() { if (!upPcb) return; LOCK_TCPIP_CORE(); bindRandomPort(upPcb); UNLOCK_TCPIP_CORE(); }
// Next query -> buf. Returns its length, 0 when the ring is empty.
static int dnsRecv(uint32_t& ip, uint16_t& port) {
  const uint16_t t = qTail;
  if (t == ldAcq(qHead)) return 0;
  const QPkt& q = qRing[t];
  ip = q.ip; port = q.port;
  const int n = q.len; memcpy(buf, q.data, n);
  stRel(qTail, (uint16_t)((t + 1) % QRING_SLOTS));
  return n;
}
// Next upstream reply -> buf. Returns its length, 0 when empty, -1 if it didn't fit buf.
static int upRecv(uint32_t& ip, uint16_t& port) {
  const uint16_t t = uTail;
  if (t == ldAcq(uHead)) return 0;
  const UPkt u = uRing[t];
  stRel(uTail, (uint16_t)((t + 1) % URING_SLOTS));
  ip = u.ip; port = u.port;
  const int tot = u.p->tot_len;
  const int n = tot <= (int)sizeof(buf) ? (int)pbuf_copy_partial(u.p, buf, (u16_t)tot, 0) : -1;
  if (n < 0) rxOversize++;
  LOCK_TCPIP_CORE(); pbuf_free(u.p); UNLOCK_TCPIP_CORE();
  return n;
}
static bool udpSend(bool toClient, uint32_t ip, uint16_t port, const uint8_t* d, int len) {
  udp_pcb* pcb = toClient ? dnsPcb : upPcb;
  if (!pcb || len <= 0 || len > 0xFFFF) return false;
  for (int attempt = 0; attempt < 2; attempt++) {
    err_t e = ERR_MEM;
    LOCK_TCPIP_CORE();
    pbuf* p = pbuf_alloc(PBUF_TRANSPORT, (u16_t)len, PBUF_RAM);
    if (p) {
      memcpy(p->payload, d, len);
      const ip_addr_t a = IPADDR4_INIT(ip);
      e = udp_sendto(pcb, p, &a, port);
      pbuf_free(p);
    }
    UNLOCK_TCPIP_CORE();
    if (e == ERR_OK) { if (toClient) txOk++; return true; }
    if (!attempt) delay(2);             // WiFi TX queue full: let it drain once, then retry
  }
  txFail++;
  return false;
}
#endif

// ---------- watchdog / uptime / deliberate reboots ----------
// ESP32: the loop task is subscribed to the task watchdog with a WDT_TIMEOUT_S timeout and
// fed once per loop() and inside every long-running loop. A real hang -> panic -> reboot.
// ESP8266: the core's own soft/hard watchdogs are always on; yield() keeps them fed.
static void startWdt() {
#if !defined(ESP8266)
  esp_task_wdt_config_t cfg = {};
  cfg.timeout_ms     = WDT_TIMEOUT_S * 1000UL;
  cfg.idle_core_mask = 1;            // keep watching CPU0's idle task, as the Arduino default does
  cfg.trigger_panic  = true;
  if (esp_task_wdt_reconfigure(&cfg) != ESP_OK) esp_task_wdt_init(&cfg);
  wdtOn = esp_task_wdt_add(NULL) == ESP_OK;   // NULL = the calling (loop) task
  Serial.printf("[wdt] loop watchdog %s (%us)\n", wdtOn ? "on" : "FAILED", (unsigned)WDT_TIMEOUT_S);
#endif
}
static inline void feedWdt() {
#if defined(ESP8266)
  yield();
#else
  if (wdtOn) esp_task_wdt_reset();
#endif
}
// millis() wraps after 49.7 days; keep a 64-bit uptime. Called at least once a second.
static uint64_t uptimeMs() {
  static uint32_t hi = 0, last = 0;
  const uint32_t now = millis();
  if (now < last) hi++;
  last = now;
  return ((uint64_t)hi << 32) | now;
}
static const char* REBOOT_NOTE = "/reboot.txt";
static void rebootWith(const char* why) {
  Serial.printf("[health] rebooting: %s\n", why);
  File f = LittleFS.open(REBOOT_NOTE, "w"); if (f) { f.print(why); f.close(); }
  delay(200); ESP.restart();
}
static void loadBootReason() {
#if defined(ESP8266)
  bootReason = ESP.getResetReason();
#else
  switch (esp_reset_reason()) {
    case ESP_RST_POWERON:   bootReason = "power-on";           break;
    case ESP_RST_EXT:       bootReason = "reset pin";          break;
    case ESP_RST_SW:        bootReason = "software restart";   break;
    case ESP_RST_PANIC:     bootReason = "crash (panic)";      break;
    case ESP_RST_INT_WDT:   bootReason = "interrupt watchdog"; break;
    case ESP_RST_TASK_WDT:  bootReason = "task watchdog";      break;
    case ESP_RST_WDT:       bootReason = "watchdog";           break;
    case ESP_RST_DEEPSLEEP: bootReason = "deep sleep";         break;
    case ESP_RST_BROWNOUT:  bootReason = "brownout (power)";   break;
    default:                bootReason = "other (" + String((int)esp_reset_reason()) + ")"; break;
  }
#endif
  File f = LittleFS.open(REBOOT_NOTE, "r");
  if (f) {
    String note = f.readStringUntil('\n'); note.trim(); f.close();
    if (note.length() > 48) note = note.substring(0, 48);
    if (note.length()) bootReason += " - " + note;
    LittleFS.remove(REBOOT_NOTE);    // a note only describes the boot right after it
  }
}

// ---------- query log ----------
// The most recent queries, in RAM only (lost on reboot), shown on the dashboard behind the
// login so ads that slip through can be blocked, and wrongly blocked names allowed, with one
// click. -DQLOG_SLOTS=0 turns it off.
#ifndef QLOG_SLOTS
#define QLOG_SLOTS 100            // 100 x 80 B = 8 KB
#endif
enum : uint8_t {                  // verdict letters, also used by the dashboard
  QS_FWD = 'F',                   // allowed, asked upstream
  QS_CACHE = 'C',                 // allowed, answered from the answer cache
  QS_LIST = 'B',                  // blocked by the blocklist / custom list / DoH host list
  QS_CNAME = 'N',                 // blocked because its CNAME target is listed
  QS_BYPASS = 'D',                // encrypted-DNS opt-out signal answered NXDOMAIN
  QS_BAN = 'X',                   // the client is banned
  QS_LIMIT = 'L',                 // dropped: the device exceeded its upstream rate limit
};
static inline bool qsBlocked(uint8_t st) { return st == QS_LIST || st == QS_CNAME || st == QS_BYPASS || st == QS_BAN; }
#if QLOG_SLOTS > 0
static const int QLOG_NAME = 63;  // longer names are cut (the dashboard marks them)
struct QLog { uint32_t seq, t, ip; uint16_t qtype; uint8_t st; char name[QLOG_NAME + 1]; };
static QLog qlog[QLOG_SLOTS];
static uint32_t qlogNext = 1;     // sequence number of the next row; row s lives in slot s % QLOG_SLOTS
// Adds a row and returns its sequence number (for qlogMark()). The A / AAAA / HTTPS lookups a
// device sends together for one name collapse into one row.
static uint32_t qlogAdd(uint32_t ip, const char* name, uint16_t qtype, uint8_t st) {
  const uint32_t now = (uint32_t)(uptimeMs() / 1000);
  QLog& last = qlog[(qlogNext - 1) % QLOG_SLOTS];
  if (qlogNext > 1 && last.seq == qlogNext - 1 && last.ip == ip && now - last.t <= 2 && strncmp(last.name, name, QLOG_NAME) == 0) {
    if (qsBlocked(st)) last.st = st;
    return last.seq;
  }
  QLog& e = qlog[qlogNext % QLOG_SLOTS];
  e.seq = qlogNext; e.t = now; e.ip = ip; e.qtype = qtype; e.st = st;
  strncpy(e.name, name, QLOG_NAME); e.name[QLOG_NAME] = 0;
  return qlogNext++;
}
static void qlogMark(uint32_t seq, uint8_t st) {       // the verdict changed (CNAME check)
  if (!seq) return;
  QLog& e = qlog[seq % QLOG_SLOTS];
  if (e.seq == seq) e.st = st;
}
#else
static inline uint32_t qlogAdd(uint32_t, const char*, uint16_t, uint8_t) { return 0; }
static inline void qlogMark(uint32_t, uint8_t) {}
#endif

// ---------- top domains ----------
// Approximate "most allowed" / "most blocked" names since boot, in RAM only. Space-Saving
// algorithm: a fixed table; an unseen name replaces the least-counted entry and inherits its
// count, so names that really are frequent can never be pushed out. -DTOP_SLOTS=0 turns it off.
#ifndef TOP_SLOTS
#define TOP_SLOTS 40              // per list: 2 x 40 x 64 B = 5 KB
#endif
#if TOP_SLOTS > 0
static const int TOP_NAME = 55;   // longer names are cut (the dashboard marks them)
struct TopEnt { uint32_t h, n; char name[TOP_NAME + 1]; };
static TopEnt topList[2][TOP_SLOTS];   // [0] allowed, [1] blocked
static int topUsed[2] = {0, 0};
static void topAdd(bool blocked, const char* name) {
  const size_t len = strlen(name);
  if (!len || (len > 5 && strcmp(name + len - 5, ".arpa") == 0)) return;   // reverse lookups of LAN devices: noise
  uint32_t h = 2166136261u;                                   // 32-bit FNV-1a of the full name
  for (size_t i = 0; i < len; i++) { h ^= (uint8_t)name[i]; h *= 16777619u; }
  TopEnt* t = topList[blocked ? 1 : 0];
  int& used = topUsed[blocked ? 1 : 0];
  int m = 0;
  for (int i = 0; i < used; i++) {
    if (t[i].h == h) { t[i].n++; return; }
    if (t[i].n < t[m].n) m = i;
  }
  TopEnt* e;
  if (used < TOP_SLOTS) { e = &t[used++]; e->n = 0; } else e = &t[m];   // full: evict the minimum
  e->h = h; e->n++;
  strncpy(e->name, name, TOP_NAME); e->name[TOP_NAME] = 0;
}
#else
static inline void topAdd(bool, const char*) {}
#endif

// ---------- hashing / matching ----------
static uint64_t fnv40(const char* s, size_t n) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (size_t i = 0; i < n; i++) { h ^= (uint8_t)s[i]; h *= 0x100000001b3ULL; }
  return h & HASH_MASK;
}
static inline uint64_t unpackHash(const uint8_t* b) {
  uint64_t v = 0;
  for (int k = 0; k < HASH_BYTES; k++) v |= (uint64_t)b[k] << (8 * k);
  return v;
}
static inline void packHash(uint64_t h, uint8_t* b) {
  for (int k = 0; k < HASH_BYTES; k++) { b[k] = (uint8_t)h; h >>= 8; }
}

static void buildFlashIndex() {
  memset(cacheValid, 0, sizeof(cacheValid));
  if (!blocklist || numHashes == 0) return;
  for (int i = 0; i < INDEX_ENTRIES; i++) {
    if ((i & 63) == 0) feedWdt();
    uint32_t pos = (uint32_t)((uint64_t)i * (numHashes - 1) / (INDEX_ENTRIES - 1));
    blocklist.seek((uint32_t)pos * HASH_BYTES);
    blocklist.read(blIndex[i], HASH_BYTES);
  }
}

static bool inFlash(uint64_t h) {
  if (!blocklist || numHashes == 0) return false;
  uint64_t first = unpackHash(blIndex[0]);
  uint64_t last  = unpackHash(blIndex[INDEX_ENTRIES - 1]);
  if (h < first || h > last) return false;
  if (h == first || h == last) return true;

  int lo = 0, hi = INDEX_ENTRIES - 2, seg = 0;
  while (lo <= hi) {
    int mid = (lo + hi) >> 1;
    uint64_t midv = unpackHash(blIndex[mid]);
    if (midv < h) {
      seg = mid;
      lo = mid + 1;
    } else if (midv > h) {
      hi = mid - 1;
    } else {
      return true;
    }
  }

  uint32_t startPos = (uint32_t)((uint64_t)seg * (numHashes - 1) / (INDEX_ENTRIES - 1));
  uint32_t endPos   = (uint32_t)((uint64_t)(seg + 1) * (numHashes - 1) / (INDEX_ENTRIES - 1));
  if (endPos >= numHashes) endPos = numHashes - 1;

  blocklist.seek((uint32_t)startPos * HASH_BYTES);
  while (startPos <= endPos) {
    uint32_t chunk = endPos - startPos + 1;
    if (chunk > (uint32_t)MAX_RANGE) chunk = MAX_RANGE;
    int got = blocklist.read(rangeBuf, chunk * HASH_BYTES);
    if (got < HASH_BYTES) break;
    uint32_t count = (uint32_t)got / HASH_BYTES;
    for (uint32_t i = 0; i < count; i++) {
      uint64_t v = unpackHash(rangeBuf + i * HASH_BYTES);
      if (v == h) return true;
      if (v > h) return false;
    }
    startPos += count;
  }
  return false;
}

static bool inCustom(uint64_t h) { for (int i = 0; i < numCustom; i++) if (customHash[i] == h) return true; return false; }

// ---------- encrypted-DNS bypass ----------
// A browser or phone that uses DNS-over-HTTPS/TLS sends its lookups straight to that
// provider, so NONE of the blocking here applies to it. Two counter-measures:
//  1. Documented opt-out signals: answering NXDOMAIN for these names tells the client to
//     stop using its own encrypted resolver on this network and fall back to this one.
//  2. Well-known DoH/DoT endpoint host names are blocked like ads (a subdomain of a listed
//     name matches too), so a browser set to one of them falls back as well.
// Build with -DBLOCK_DNS_BYPASS=0 to turn both off.
#ifndef BLOCK_DNS_BYPASS
#define BLOCK_DNS_BYPASS 1
#endif
static const char* const NX_SIGNALS[] = {
  "use-application-dns.net",                 // Firefox canary domain: disables its automatic DoH
  "mask.icloud.com", "mask-h2.icloud.com",   // Apple iCloud Private Relay: devices fall back
};
static const char* const DOH_HOSTS[] = {
  "dns.google", "dns.google.com",
  "cloudflare-dns.com", "one.one.one.one", "1dot1dot1dot1.cloudflare-dns.com",
  "dns.quad9.net", "dns9.quad9.net", "dns10.quad9.net", "dns11.quad9.net", "dns12.quad9.net",
  "doh.opendns.com", "doh.familyshield.opendns.com", "doh.umbrella.com",
  "dns.nextdns.io", "dns1.nextdns.io", "dns2.nextdns.io",
  "dns.adguard.com", "dns.adguard-dns.com", "unfiltered.adguard-dns.com", "family.adguard-dns.com",
  "doh.cleanbrowsing.org", "doh.dns.sb", "dns.twnic.tw", "dns.mullvad.net", "doh.mullvad.net",
  "ordns.he.net", "dns.alidns.com", "doh.pub", "dot.pub", "doh.360.cn",
  "dns.controld.com", "freedns.controld.com",
};
static const int NUM_DOH = sizeof(DOH_HOSTS) / sizeof(DOH_HOSTS[0]);
static uint64_t dohHash[NUM_DOH];
uint32_t bypassBlocked = 0, cnameBlocked = 0;
// Built-in "never block" apps (src/app_allow.h, generated from tools/allow_apps.txt).
static const int NUM_APP_ALLOW = sizeof(APP_ALLOW_DOMAINS) / sizeof(APP_ALLOW_DOMAINS[0]);
static uint64_t appAllowHash[NUM_APP_ALLOW];
static void initBypass() {
  for (int i = 0; i < NUM_DOH; i++) dohHash[i] = fnv40(DOH_HOSTS[i], strlen(DOH_HOSTS[i]));
  for (int i = 0; i < NUM_APP_ALLOW; i++) appAllowHash[i] = fnv40(APP_ALLOW_DOMAINS[i], strlen(APP_ALLOW_DOMAINS[i]));
}
static bool inAppAllow(uint64_t h) { for (int i = 0; i < NUM_APP_ALLOW; i++) if (appAllowHash[i] == h) return true; return false; }
// True if domain is one of the built-in apps' domains or under one (walks parents, not the TLD).
static bool isAppAllowed(const char* domain) {
  if (!domain || !*domain) return false;
  const char* p = domain;
  size_t len = strlen(domain);
  while (len) {
    if (inAppAllow(fnv40(p, len))) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break;
    len -= (size_t)(next - p);
    p = next;
  }
  return false;
}
static bool inDoh(uint64_t h) {
#if BLOCK_DNS_BYPASS
  for (int i = 0; i < NUM_DOH; i++) if (dohHash[i] == h) return true;
#else
  (void)h;
#endif
  return false;
}
static bool isNxSignal(const char* d) {
#if BLOCK_DNS_BYPASS
  for (const char* s : NX_SIGNALS) if (strcmp(d, s) == 0) return true;
#else
  (void)d;
#endif
  return false;
}

// Only flash results are cached: the flash list only changes via reopenBlocklist(), which
// rebuilds the index and clears the cache. Custom domains change at runtime, so they're
// checked uncached (a short linear scan) to avoid serving stale answers.
static bool isBlockedHash(uint64_t h) {
  if (inCustom(h) || inDoh(h)) return true;
  if (numHashes == 0) return false;
  uint32_t slot = h & (CACHE_SIZE - 1);
  if (cacheValid[slot]) {
    uint8_t want[HASH_BYTES]; packHash(h, want);
    bool same = true;
    for (int k = 0; k < HASH_BYTES; k++) if (cacheKey[slot][k] != want[k]) { same = false; break; }
    if (same) return cacheRes[slot] != 0;
  }
  bool res = inFlash(h);
  cacheValid[slot] = 1;
  cacheRes[slot] = res ? 1 : 0;
  packHash(h, cacheKey[slot]);
  return res;
}

static bool inAllow(uint64_t h) { for (int i = 0; i < numAllow; i++) if (allowHash[i] == h) return true; return false; }

// Walks domain, then each parent (a.b.example.com -> b.example.com -> example.com).
// The first (most specific) name that is on the allowlist or a blocklist decides.
// "www." is matched literally: a list entry www.X blocks www.X but not X. (Queries used to be
// stripped of "www." and the builder turned every www.X entry into X, which blocked whole
// apps such as newsbreak.com and plarium.com that a list only meant to block one host of.)
static bool isBlocked(const char* domain) {
  if (!domain || !*domain) return false;
  if (isAppAllowed(domain)) return false;              // built-in apps: never blocked, by anything
  const char* p = domain;
  size_t len = strlen(domain);
  // An allowlisted X also covers www.X (the dashboard stores "www.x.com" as "x.com"), even
  // when the blocklist names www.X itself.
  if (numAllow && len > 4 && strncmp(domain, "www.", 4) == 0 && inAllow(fnv40(domain + 4, len - 4))) return false;
  while (len) {
    uint64_t h = fnv40(p, len);
    if (numAllow && inAllow(h)) return false;
    if (isBlockedHash(h)) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break;
    len -= (size_t)(next - p);
    p = next;
  }
  return false;
}
// True if domain or one of its parents is on the allowlist.
static bool isAllowedName(const char* domain) {
  if (!numAllow || !domain || !*domain) return false;
  const char* p = domain;
  size_t len = strlen(domain);
  while (len) {
    if (inAllow(fnv40(p, len))) return true;
    const char* dot = strchr(p, '.'); if (!dot) break;
    const char* next = dot + 1; if (!strchr(next, '.')) break;
    len -= (size_t)(next - p);
    p = next;
  }
  return false;
}

// ---------- persistence ----------
// Accepts a bare domain or a pasted URL, strips scheme/path/port/wildcards/www., and rejects
// malformed labels or raw IPv4 literals so stored rules always match real DNS queries.
static String cleanDomain(String d) {
  d.trim(); d.toLowerCase();
  int sc = d.indexOf("://");
  if (sc >= 0) d = d.substring(sc + 3);
  for (char sep : {'/', '?', '#', ':'}) { int p = d.indexOf(sep); if (p >= 0) d = d.substring(0, p); }
  while (d.startsWith(".") || d.startsWith("*")) d.remove(0, 1);
  while (d.endsWith(".")) d.remove(d.length() - 1);
  if (d.startsWith("www.")) d = d.substring(4);
  const int n = d.length();
  if (n < 3 || n > 253 || d.indexOf('.') <= 0) return "";
  bool prevDot = false, lastLabelHasAlpha = false;
  int labelLen = 0;
  for (int i = 0; i < n; i++) {
    const char c = d[i];
    if (c == '.') {
      if (prevDot || labelLen == 0 || labelLen > 63 || d[i - 1] == '-') return "";
      prevDot = true; labelLen = 0; lastLabelHasAlpha = false;
    } else if ((c >= 'a' && c <= 'z') || c == '_' || (c >= '0' && c <= '9') || (c == '-' && labelLen > 0)) {
      if ((c >= 'a' && c <= 'z') || c == '_') lastLabelHasAlpha = true;
      prevDot = false; labelLen++;
    } else return "";
  }
  if (prevDot || labelLen == 0 || labelLen > 63 || d[n - 1] == '-' || !lastLabelHasAlpha) return "";
  return d;
}
// Adds d to the device's own part of a list: in front of the cloud entries, which move up a slot.
static void localInsert(String* dom, uint64_t* hsh, int& n, int& nLocal, const String& d) {
  for (int j = n; j > nLocal; j--) { dom[j] = std::move(dom[j - 1]); hsh[j] = hsh[j - 1]; }
  dom[nLocal] = d; hsh[nLocal] = fnv40(d.c_str(), d.length()); nLocal++; n++;
}
// Removes d from the device's own part (cloud entries are changed in the cloud). true = removed.
static bool localRemove(String* dom, uint64_t* hsh, int& n, int& nLocal, String raw) {
  String d = cleanDomain(raw);
  if (!d.length()) { raw.trim(); raw.toLowerCase(); d = raw; }
  for (int i = 0; i < nLocal; i++) if (dom[i] == d) {
    for (int j = i; j < n - 1; j++) { dom[j] = std::move(dom[j + 1]); hsh[j] = hsh[j + 1]; }
    nLocal--; n--; return true;
  }
  return false;
}
static void loadCustom() {
  numCustom = numCustomLocal = 0; File f = LittleFS.open("/custom.txt", "r"); if (!f) return;
  while (f.available() && numCustom < MAX_CUSTOM) {
    String l = cleanDomain(f.readStringUntil('\n'));
    if (l.length()) { customDom[numCustom] = l; customHash[numCustom] = fnv40(l.c_str(), l.length()); numCustom++; }
  }
  f.close();
  numCustomLocal = numCustom;
}
static void saveCustom() { File f = LittleFS.open("/custom.txt", "w"); if (!f) return; for (int i = 0; i < numCustomLocal; i++) f.println(customDom[i]); f.close(); }
// 0 = added, 1 = invalid, 2 = list full, 3 = already listed (by the device or the cloud)
static int addCustom(String raw) {
  String d = cleanDomain(raw);
  if (!d.length()) return 1;
  for (int i = 0; i < numCustom; i++) if (customDom[i] == d) return 3;
  if (numCustom >= MAX_CUSTOM) return 2;
  localInsert(customDom, customHash, numCustom, numCustomLocal, d); saveCustom();
  cacheFlush();                          // it may be the CNAME target of something already cached
  return 0;
}
static void removeCustom(String raw) {
  // the reload puts back a cloud entry the removed one was hiding, and flushes the cache
  if (localRemove(customDom, customHash, numCustom, numCustomLocal, raw)) { saveCustom(); cloudListsLoad(); }
}
static void loadAllow() {
  numAllow = numAllowLocal = 0; File f = LittleFS.open("/allow.txt", "r"); if (!f) return;
  while (f.available() && numAllow < MAX_ALLOW) {
    String l = cleanDomain(f.readStringUntil('\n'));
    if (l.length()) { allowDom[numAllow] = l; allowHash[numAllow] = fnv40(l.c_str(), l.length()); numAllow++; }
  }
  f.close();
  numAllowLocal = numAllow;
}
static void saveAllow() { File f = LittleFS.open("/allow.txt", "w"); if (!f) return; for (int i = 0; i < numAllowLocal; i++) f.println(allowDom[i]); f.close(); }
// 0 = added, 1 = invalid, 2 = list full, 3 = already listed (by the device or the cloud)
static int addAllow(String raw) {
  String d = cleanDomain(raw);
  if (!d.length()) return 1;
  for (int i = 0; i < numAllow; i++) if (allowDom[i] == d) return 3;
  if (numAllow >= MAX_ALLOW) return 2;
  localInsert(allowDom, allowHash, numAllow, numAllowLocal, d); saveAllow();
  cacheFlush();                          // cached answers were decided without it
  return 0;
}
static void removeAllow(String raw) {
  // the reload puts back a cloud entry the removed one was hiding, and flushes the cache
  // (an allowed CNAME chain may be cached)
  if (localRemove(allowDom, allowHash, numAllow, numAllowLocal, raw)) { saveAllow(); cloudListsLoad(); }
}
static int bannedIndex(uint32_t ip) { for (int i = 0; i < numBanned; i++) if (bannedIP[i] == ip) return i; return -1; }
static bool isBannedIP(uint32_t ip) { return bannedIndex(ip) >= 0; }
static void loadBanned() {
  numBanned = 0; File f = LittleFS.open("/banned.txt", "r"); if (!f) return;
  while (f.available() && numBanned < MAX_BAN) { String l = f.readStringUntil('\n'); l.trim(); IPAddress ip; if (l.length() && ip.fromString(l) && !isBannedIP((uint32_t)ip)) bannedIP[numBanned++] = (uint32_t)ip; }
  f.close();
}
// bannedIP[] is the source of truth (it used to be rebuilt from the client table, which
// silently dropped the ban of any banned IP that was no longer in that table).
static void saveBanned() {
  File f = LittleFS.open("/banned.txt", "w"); if (!f) return;
  for (int i = 0; i < numBanned; i++) { IPAddress ip(bannedIP[i]); f.println(ip.toString()); }
  f.close();
}
static bool toggleBan(uint32_t ip) {   // false only when the ban list is full
  const int k = bannedIndex(ip);
  if (k >= 0) bannedIP[k] = bannedIP[--numBanned];
  else if (numBanned < MAX_BAN) bannedIP[numBanned++] = ip;
  else return false;
  saveBanned(); return true;
}

// ---------- client table ----------
static void getMac(uint32_t ip, uint8_t* mac) {
  memset(mac, 0, 6);
#if !defined(ESP8266)
  ip4_addr_t ipa; ipa.addr = ip;
  struct eth_addr* eth = nullptr; const ip4_addr_t* ipret = nullptr;
  LOCK_TCPIP_CORE();                     // the ARP table belongs to the lwIP thread
  for (struct netif* nif = netif_list; nif; nif = nif->next)
    if (etharp_find_addr(nif, &ipa, &eth, &ipret) >= 0 && eth) { memcpy(mac, eth->addr, 6); break; }
  UNLOCK_TCPIP_CORE();
#else
  (void)ip;   // the ESP8266 exposes no ARP table; clients are identified by IP
#endif
}
// When the table is full, the client seen least recently is recycled (its counters reset),
// so new devices are always tracked instead of silently falling out of the stats.
static Dev* getClient(uint32_t ip) {
  const uint32_t now = millis();
  for (int i = 0; i < numClients; i++) if (clients[i].ip == ip) {
    clients[i].lastSeen = now;
    uint8_t* m = clients[i].mac;
    if (!(m[0] | m[1] | m[2] | m[3] | m[4] | m[5])) getMac(ip, m);
    return &clients[i];
  }
  Dev* c;
  if (numClients < MAX_CLIENTS) c = &clients[numClients++];
  else {
    int old = 0; uint32_t oldAge = 0;
    for (int i = 0; i < numClients; i++) { const uint32_t age = now - clients[i].lastSeen; if (age >= oldAge) { oldAge = age; old = i; } }
    c = &clients[old];
  }
  c->ip = ip; c->blocked = c->allowed = c->limited = 0; c->lastSeen = now;
  c->tokens = UPSTREAM_CLIENT_BURST; c->tokAt = now;
  getMac(ip, c->mac); return c;
}

// Takes one upstream token from the device; false when its bucket is empty.
static bool upstreamToken(Dev* c) {
  if (!c) return true;
  const uint32_t now = millis();
  const uint32_t add = (now - c->tokAt) / (1000 / UPSTREAM_CLIENT_QPS);
  if (add) {
    if (c->tokens + add >= UPSTREAM_CLIENT_BURST) { c->tokens = UPSTREAM_CLIENT_BURST; c->tokAt = now; }
    else { c->tokens += add; c->tokAt += add * (1000 / UPSTREAM_CLIENT_QPS); }
  }
  if (!c->tokens) return false;
  c->tokens--;
  return true;
}

// ---------- upstream resolver ----------
// Allowed lookups are forwarded to one of:
//   built-in (default) - the compile-time UPSTREAM_IP (Cloudflare 1.1.1.2). Independent of the LAN, which
//                        matters because this box is often the BACKUP for a Pi-hole/AdGuard
//                        that the router hands out over DHCP; forwarding there would fail
//                        exactly when the backup is needed.
//   router             - the DNS the router hands out over DHCP (else the gateway), opt-in.
//   custom             - an address set on the dashboard.
// Persisted in /upstream.cfg ("router" or an IPv4 address; absent = built-in).
enum UpstreamMode { UP_BUILTIN, UP_ROUTER, UP_CUSTOM };
static UpstreamMode upstreamMode = UP_BUILTIN;
// Failover: after FAILOVER_TIMEOUTS queries in a row that the current resolver did not answer
// in time (unanswered, or answered only by the hedge), switch to the alternate
// resolver (built-in mode: UPSTREAM_BACKUP; router/custom mode: the built-in UPSTREAM, so a
// dead router or custom DNS can't take the whole LAN down). After ALT_RETRY_MS the preferred
// one is tried again — the old code never switched back, so one WiFi hiccup could leave the
// house on the slow backup for weeks.
static const uint32_t FAILOVER_TIMEOUTS = 8;
static const uint32_t ALT_RETRY_MS      = 30UL * 60 * 1000;
static bool         upAlt            = false;    // currently on the alternate resolver
static uint32_t     altSince         = 0, lastSwitchMs = 0;
static uint32_t     consecTimeouts   = 0;        // unanswered upstream queries in a row
static uint32_t     primaryMiss      = 0;        // ... plus those only the hedge answered (failover)
static uint32_t     lastHealMs       = 0;        // rate-limits the WiFi self-heal kick
static uint32_t     lastQueryRxMs    = 0;        // last DNS query received from the LAN
static uint32_t     lastUpReplyMs    = 0;        // last reply received from an upstream resolver
static IPAddress    upstreamSaved;               // the custom address, when UP_CUSTOM
static IPAddress    dhcpDns0, dhcpDns1;          // router DHCP DNS captured before overriding system DNS
static const char*  upstreamSource = "built-in";
// 0.0.0.0 and 255.255.255.255 parse as valid IPv4 but would silently stop all forwarding.
static bool usableResolver(const IPAddress& ip) { return (uint32_t)ip != 0 && (uint32_t)ip != 0xFFFFFFFF; }
static void captureDhcpDns() { dhcpDns0 = WiFi.dnsIP(0); dhcpDns1 = WiFi.dnsIP(1); }
// Point the device's own lwIP DNS client at upstreamDns so list downloads never query
// this device's own :53 (which would deadlock when DHCP hands out this box as the LAN DNS).
static void syncSystemDns() {
  if (WiFi.status() != WL_CONNECTED) return;
#if defined(ESP8266)
  ip_addr_t d; ip_addr_set_ip4_u32(&d, (uint32_t)upstreamDns); dns_setserver(0, &d);
#else
  WiFi.STA.dnsIP(0, upstreamDns);
#endif
}
// flush = false for a failover switch: cached answers are still valid, keep them.
static void upstreamApply(bool flush = true) {
  if (flush) cacheFlush();               // answers came from the previous upstream
  consecTimeouts = 0; primaryMiss = 0;
  const IPAddress self = WiFi.localIP();
  IPAddress pref = UPSTREAM; const char* src = "built-in";
  if (upstreamMode == UP_CUSTOM) {
    pref = upstreamSaved; src = "custom";
  } else if (upstreamMode == UP_ROUTER) {
    const IPAddress d0 = (uint32_t)dhcpDns0 ? dhcpDns0 : WiFi.dnsIP(0);
    const IPAddress d1 = (uint32_t)dhcpDns1 ? dhcpDns1 : WiFi.dnsIP(1);
    const IPAddress gw = WiFi.gatewayIP();
    if (usableResolver(d0) && d0 != self)      { pref = d0; src = "router (dhcp)"; }
    else if (usableResolver(d1) && d1 != self) { pref = d1; src = "router (dhcp)"; }
    else if (usableResolver(gw) && gw != self) { pref = gw; src = "router (gateway)"; }
  }
  if (!upAlt)                    { upstreamDns = pref; upstreamSource = src; }
  else if (pref == UPSTREAM)     { upstreamDns = UPSTREAM_BACKUP; upstreamSource = "built-in (failover)"; }
  else                           { upstreamDns = UPSTREAM; upstreamSource = "failover"; }
  syncSystemDns();
}
static void upstreamLoad() {
  upstreamMode = UP_BUILTIN; upAlt = false;
  File f = LittleFS.open("/upstream.cfg", "r");
  if (f) {
    String l = f.readStringUntil('\n'); l.trim(); f.close();
    IPAddress ip;
    if (l == "router") upstreamMode = UP_ROUTER;
    else if (l.length() && ip.fromString(l) && usableResolver(ip)) { upstreamSaved = ip; upstreamMode = UP_CUSTOM; }
  }
  upstreamApply();
}
static void upstreamSave() {
  if (upstreamMode == UP_BUILTIN) { LittleFS.remove("/upstream.cfg"); return; }
  File f = LittleFS.open("/upstream.cfg", "w"); if (!f) return;
  f.println(upstreamMode == UP_ROUTER ? String("router") : upstreamSaved.toString()); f.close();
}

// ---------- DNS ----------
static size_t parseQuery(const uint8_t* pkt, int len, char* out, uint16_t* qtype, int* qend) {
  if (len < 13) return 0; int i = 12; size_t o = 0;
  while (i < len) { uint8_t l = pkt[i++]; if (l == 0) break; if (l & 0xC0) return 0;
    if (o + l + 1 >= 250 || i + l > len) return 0; if (o) out[o++] = '.';
    for (uint8_t k = 0; k < l; k++) out[o++] = tolower(pkt[i++]); }
  out[o] = 0; if (i + 4 > len) return 0; *qtype = (pkt[i] << 8) | pkt[i + 1]; *qend = i + 4;
  return o;                        // "www." is kept: matching treats it literally (see isBlocked)
}
static int buildBlocked(int qend, uint16_t qtype) {
  buf[2] = 0x81; buf[3] = 0x80; buf[6] = 0; buf[7] = (qtype == 1) ? 1 : 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  if (qtype != 1) return qend;
  const uint8_t ans[] = {0xC0,0x0C, 0,1, 0,1,
                         (uint8_t)(BLOCKED_TTL_S >> 24), (uint8_t)(BLOCKED_TTL_S >> 16), (uint8_t)(BLOCKED_TTL_S >> 8), (uint8_t)BLOCKED_TTL_S,
                         0,4, 0,0,0,0};
  memcpy(buf + qend, ans, sizeof(ans)); return qend + sizeof(ans);
}
static int buildNx(int qend) {           // NXDOMAIN: question only, RCODE=3
  buf[2] = 0x81; buf[3] = 0x83; buf[6] = 0; buf[7] = 0; buf[8] = 0; buf[9] = 0; buf[10] = 0; buf[11] = 0;
  return qend;
}

// ---------- CNAME cloaking ----------
// Trackers hide behind a first-party name: metrics.shop.example -> CNAME -> shop.tracker.net.
// The name the browser asks for is not on any list, but the CNAME target is. Every allowed
// reply passes through handleUpstream(), so its CNAME targets are checked here too.

// Reads a possibly compressed name at off (lower-cased, dotted) into out. Returns the offset
// just past the name where it is stored, or -1 if the packet is malformed.
static int readName(const uint8_t* pkt, int len, int off, char* out, int outsz) {
  int o = 0, jumps = 0, end = -1;
  while (true) {
    if (off < 0 || off >= len) return -1;
    const uint8_t l = pkt[off];
    if (l == 0) { if (end < 0) end = off + 1; break; }
    if ((l & 0xC0) == 0xC0) {                          // compression pointer
      if (off + 1 >= len || ++jumps > 16) return -1;   // bounded: no pointer loops
      if (end < 0) end = off + 2;
      off = ((l & 0x3F) << 8) | pkt[off + 1];
      continue;
    }
    if (l & 0xC0) return -1;                           // reserved label types
    off++;
    if (off + l > len || o + l + 2 > outsz) return -1;
    if (o) out[o++] = '.';
    for (int k = 0; k < l; k++) out[o++] = tolower(pkt[off + k]);
    off += l;
  }
  out[o] = 0;
  return end;
}
// True if any CNAME in the reply in buf[0..n) points at a blocked name. Also returns where
// the question ends and its type, so the reply can be rewritten as a blocked one.
static bool cnameCloaked(int n, int* qend, uint16_t* qtype) {
  if (n < 12) return false;
  const int qd = (buf[4] << 8) | buf[5], an = (buf[6] << 8) | buf[7];
  if (qd != 1 || an == 0) return false;
  char name[256];
  int off = readName(buf, n, 12, name, sizeof(name));
  if (off < 0 || off + 4 > n) return false;
  if (isAllowedName(name) || isAppAllowed(name)) return false;   // allowlisted / built-in app: no CNAME check
  *qtype = (buf[off] << 8) | buf[off + 1];
  off += 4; *qend = off;
  for (int i = 0; i < an && i < 32; i++) {
    off = readName(buf, n, off, name, sizeof(name));
    if (off < 0 || off + 10 > n) return false;
    const uint16_t type  = (buf[off] << 8) | buf[off + 1];
    const uint16_t rdlen = (buf[off + 8] << 8) | buf[off + 9];
    off += 10;
    if (off + rdlen > n) return false;
    if (type == 5) {                                   // CNAME
      if (readName(buf, n, off, name, sizeof(name)) < 0) return false;
      if (isBlocked(name)) return true;
    }
    off += rdlen;
  }
  return false;
}
// ---------- answer cache ----------
// Allowed lookups that were answered recently are served from RAM (~10 ms instead of an
// upstream round trip). Blocking is always checked BEFORE the cache, so a cached entry can
// never let a blocked name through; the cache is flushed whenever the lists, the pause state
// or the upstream change, so a stale "allowed" answer (e.g. a CNAME-cloaked one) can't linger.

// Offset just past the (possibly compressed) name at off, or -1 if malformed.
static int skipName(const uint8_t* pkt, int len, int off) {
  while (off < len) {
    const uint8_t l = pkt[off];
    if (l == 0) return off + 1;
    if ((l & 0xC0) == 0xC0) return off + 2 <= len ? off + 2 : -1;
    if (l & 0xC0) return -1;
    off += 1 + l;
  }
  return -1;
}
// Walks the question, answer and authority sections. Calls fn(ttlOffset) for every answer /
// authority record and returns the offset where the additional section starts, or -1.
template <typename F> static int walkRRs(const uint8_t* pkt, int len, F fn) {
  if (len < 12) return -1;
  const int qd  = (pkt[4] << 8) | pkt[5];
  const int nrr = ((pkt[6] << 8) | pkt[7]) + ((pkt[8] << 8) | pkt[9]);
  int off = 12;
  for (int i = 0; i < qd; i++) { off = skipName(pkt, len, off); if (off < 0 || off + 4 > len) return -1; off += 4; }
  for (int i = 0; i < nrr; i++) {
    off = skipName(pkt, len, off); if (off < 0 || off + 10 > len) return -1;
    const int rdlen = (pkt[off + 8] << 8) | pkt[off + 9];
    fn(off + 4);
    off += 10 + rdlen; if (off > len) return -1;
  }
  return off;
}
static inline uint32_t rd32(const uint8_t* p) { return ((uint32_t)p[0] << 24) | ((uint32_t)p[1] << 16) | ((uint32_t)p[2] << 8) | p[3]; }
static inline void wr32(uint8_t* p, uint32_t v) { p[0] = v >> 24; p[1] = v >> 16; p[2] = v >> 8; p[3] = v; }

// Key = 64-bit FNV-1a over the question: name lower-cased (DNS names are case-insensitive),
// then QTYPE/QCLASS as-is. pkt[12..qend) is the question section.
static uint64_t dnsCacheKey(const uint8_t* pkt, int qend) {
  uint64_t h = 0xcbf29ce484222325ULL;
  for (int i = 12; i < qend; i++) {
    const uint8_t b = i < qend - 4 ? (uint8_t)tolower(pkt[i]) : pkt[i];
    h ^= b; h *= 0x100000001b3ULL;
  }
  return h;
}
static void cacheInit() {
  for (int i = 0; i < DNS_CACHE_SLOTS; i++) {
    CacheEnt& e = dcache[i];
    e.len = 0;
    if (i < DNS_CACHE_SMALL) { e.data = cachePoolS[i]; e.cap = CACHE_SMALL_BYTES; }
    else                     { e.data = cachePoolL[i - DNS_CACHE_SMALL]; e.cap = CACHE_LARGE_BYTES; }
  }
}
static void cacheFlush() { for (int i = 0; i < DNS_CACHE_SLOTS; i++) dcache[i].len = 0; }
// How long past its TTL an entry may still be served (blocks and negative answers: never).
static inline uint32_t staleMs(const CacheEnt& e) {
  if (e.negative || e.cloaked) return 0;
  return e.ttlMs < SHORT_TTL_MS ? STALE_SHORT_MS : CACHE_STALE_S * 1000UL;
}
static void cacheDrop(uint64_t key) { for (int i = 0; i < DNS_CACHE_SLOTS; i++) if (dcache[i].len && dcache[i].key == key) dcache[i].len = 0; }

// Store the upstream reply in buf[0..n) if it is cacheable.
static void cacheStore(int n, bool cloaked = false) {
  if (n < 12 || (buf[2] & 0x02) || !(buf[2] & 0x01)) return;  // truncated (TC) or non-recursive (RD=0): never cache
  const uint8_t rcode = buf[3] & 0x0F;
  if ((rcode != 0 && rcode != 3) || ((buf[4] << 8) | buf[5]) != 1) return;   // NOERROR/NXDOMAIN, 1 question
  const int qend = skipName(buf, n, 12) + 4;
  if (qend < 17 || qend > n) return;
  uint32_t minTtl = 0xFFFFFFFF; int nrec = 0;
  const int end = walkRRs(buf, n, [&](int t) { const uint32_t v = rd32(buf + t); if (v < minTtl) minTtl = v; nrec++; });
  if (end < 0 || end > CACHE_LARGE_BYTES || nrec == 0 || minTtl == 0) return;   // too big / nothing to time it by
  const bool negative = rcode == 3 || ((buf[6] << 8) | buf[7]) == 0;
  const uint32_t cap = negative ? CACHE_NEG_TTL_S : CACHE_MAX_TTL_S;
  if (minTtl > cap) minTtl = cap;

  const uint64_t key = dnsCacheKey(buf, qend);
  const uint32_t now = millis();
  const bool large = end > CACHE_SMALL_BYTES;
  const int lo = large ? DNS_CACHE_SMALL : 0, hi = large ? DNS_CACHE_SLOTS : DNS_CACHE_SMALL;
  int slot = -1, lru = lo; uint32_t lruAge = 0;
  for (int i = 0; i < DNS_CACHE_SLOTS; i++)                    // the same question may sit in the other size class
    if (dcache[i].len && dcache[i].key == key) { if (i >= lo && i < hi) slot = i; else dcache[i].len = 0; }
  if (slot < 0) {
    for (int i = lo; i < hi; i++) {
      CacheEnt& e = dcache[i];
      if (!e.len || now - e.stored >= e.ttlMs + staleMs(e)) { slot = i; break; }   // empty or past its stale window
      const uint32_t age = now - e.lastUse;
      if (age >= lruAge) { lruAge = age; lru = i; }
    }
    // Full: evict the least recently used entry - but never for a negative answer. A device
    // spamming random names (seen in the 2026-12-04 flood test) otherwise filled every slot with
    // NXDOMAINs and evicted the whole house's real answers.
    if (slot < 0) { if (negative) return; slot = lru; }
  }
  CacheEnt& e = dcache[slot];
  memcpy(e.data, buf, end);
  e.data[10] = 0; e.data[11] = 0;                              // drop the additional section (EDNS OPT etc.):
  e.len = end; e.qlen = qend - 12; e.cloaked = cloaked ? 1 : 0;// it only describes the original exchange
  e.negative = negative ? 1 : 0; e.refreshAt = 0;
  e.key = key; e.stored = e.lastUse = now; e.ttlMs = minTtl * 1000UL;
}
// Answer the query in buf (question ends at qend) from the cache. Returns 0 = miss,
// 1 = allowed answer served, 2 = CNAME-cloaked blocked answer served,
// 3 = stale allowed answer served: the caller sends a background refresh upstream.
static int cacheServe(int qend, uint32_t cip, uint16_t cport) {
  const uint64_t key = dnsCacheKey(buf, qend);
  const uint32_t now = millis();
  for (int i = 0; i < DNS_CACHE_SLOTS; i++) {
    CacheEnt& e = dcache[i];
    if (!e.len || e.key != key || e.qlen != qend - 12) continue;
    const uint32_t age = now - e.stored;
    const bool stale = age >= e.ttlMs;
    if (stale && age >= e.ttlMs + staleMs(e)) { e.len = 0; break; }   // past its stale window
    if (e.cloaked && !blockingOn) break;                        // blocking paused: fetch real answer upstream
    static uint8_t out[CACHE_LARGE_BYTES];
    memcpy(out, e.data, e.len);
    out[0] = buf[0]; out[1] = buf[1];                           // the client's own transaction id...
    memcpy(out + 12, buf + 12, qend - 12);                      // ...and its question, letter case included
    if (stale) {                                                // short TTL: the client asks again soon
      const uint32_t st = e.ttlMs < STALE_SERVE_TTL_S * 1000UL ? (e.ttlMs + 999) / 1000 : STALE_SERVE_TTL_S;
      walkRRs(out, e.len, [&](int t) { wr32(out + t, st); });
    } else {
      const uint32_t elapsed = age / 1000;                      // count TTLs down to what is left
      walkRRs(out, e.len, [&](int t) { const uint32_t v = rd32(out + t); wr32(out + t, v > elapsed + 1 ? v - elapsed : 1); });
    }
    udpSend(true, cip, cport, out, e.len);
    e.lastUse = now;
    if (!stale) { cacheHits++; return e.cloaked ? 2 : 1; }
    cacheStale++;
    if (e.refreshAt && now - e.refreshAt < 5000) return 1;      // a refresh is already on its way
    e.refreshAt = now ? now : 1;
    return 3;
  }
  cacheMisses++;
  return 0;
}

// Non-blocking forwarding. The old code sent a query upstream and then spun for up to 1 s
// waiting for the reply, so ONE slow upstream answer froze every other client's DNS, the
// dashboard and OTA. Now a query is sent with a fresh random txid and remembered in pend[];
// handleUpstream() relays replies as they arrive, from the main loop.
// Issue #10 still holds: a reply is only accepted if its txid, source address/port and
// question section (case-insensitive 64-bit hash) match the query, and the client's txid is restored.
// The resolver a slow query is also asked: the one failover would switch to.
static uint32_t hedgeTarget() { return (uint32_t)(upstreamDns == UPSTREAM ? UPSTREAM_BACKUP : UPSTREAM); }
static void forwardUpstream(int qlen, int qend, uint32_t cip, uint16_t cport, uint32_t lseq) {
  const uint32_t now = millis();
  int slot = -1, oldest = 0; uint32_t oldAge = 0;
  for (int i = 0; i < MAX_PENDING; i++) {
    if (!pend[i].used) { if (slot < 0) slot = i; continue; }
    const uint32_t age = now - pend[i].t0;
    if (age >= oldAge) { oldAge = age; oldest = i; }
  }
  if (slot < 0) { slot = oldest; upDropped++; }          // table full: give up on the oldest
  hedgeFree(pend[slot]); pend[slot].used = false;
  uint16_t wid; bool clash;
  do {                                                   // txid unique among in-flight queries
    wid = rand16(); clash = false;
    for (int i = 0; i < MAX_PENDING; i++) if (pend[i].used && pend[i].wid == wid) { clash = true; break; }
  } while (clash);
  Pend& p = pend[slot];
  p.cid = ((uint16_t)buf[0] << 8) | buf[1];
  p.cip = cip; p.cport = cport; p.t0 = now; p.wid = wid; p.upip = (uint32_t)upstreamDns; p.lseq = lseq;
  p.upip2 = 0; p.hb = 0;
  const int ql = qend - 12;                              // question section (qend = 0 if unparsed)
  p.ql = (ql > 0 && qend <= qlen) ? (uint16_t)ql : 0;
  p.qh = p.ql ? dnsCacheKey(buf, 12 + p.ql) : 0;
  p.used = true;
  buf[0] = wid >> 8; buf[1] = wid & 0xFF;
  // Keep a copy (same txid) for hedging; not for the box's own queries (cip 0).
  if (cip && qlen <= HEDGE_BYTES && hedgeUsed != (uint16_t)((1u << HEDGE_SLOTS) - 1)) {
    int k = 0; while (hedgeUsed & (1u << k)) k++;
    memcpy(hedgeBuf[k], buf, qlen); hedgeLen[k] = (uint8_t)qlen;
    hedgeUsed |= (uint16_t)(1u << k); p.hb = (uint8_t)(k + 1);
  }
  udpSend(false, (uint32_t)upstreamDns, UPSTREAM_PORT, buf, qlen);
}
// Relay upstream replies to the clients waiting for them; expire unanswered queries; fail over.
static bool handleUpstream() {
  bool did = false;
  for (int budget = 0; budget < URING_SLOTS; budget++) {
    uint32_t rip; uint16_t rport;
    const int n = upRecv(rip, rport); if (n == 0) break;
    did = true;
    if (n < 12 || rport != UPSTREAM_PORT) continue;
    const uint16_t wid = ((uint16_t)buf[0] << 8) | buf[1];
    for (int i = 0; i < MAX_PENDING; i++) {
      Pend& p = pend[i];
      if (!p.used || p.wid != wid || (p.upip != rip && p.upip2 != rip)) continue;
      if (p.ql && (n < 12 + p.ql || dnsCacheKey(buf, 12 + p.ql) != p.qh)) break;  // not ours: keep waiting
      lastUpReplyMs = millis();
      int len = n, qe = 0; uint16_t qt = 0;
      const bool internal = p.cip == 0;                  // background refresh of a stale cache entry
      if (blockingOn && cnameCloaked(n, &qe, &qt)) {     // rewrite as a blocked answer
        len = buildBlocked(qe, qt);
        if (p.ql && qt == 1) cacheStore(len, true);      // cache the CNAME-cloaked A block (BLOCKED_TTL_S)
        else if (p.ql) cacheDrop(p.qh);                  // never keep serving a stale answer that is now cloaked
        if (!internal) {
          char qn[256];
          if (readName(buf, n, 12, qn, sizeof(qn)) > 0) topAdd(true, qn);
          cnameBlocked++; totalBlocked++; if (totalAllowed) totalAllowed--;
          Dev* c = getClient(p.cip); if (c) { c->blocked++; if (c->allowed) c->allowed--; }
          qlogMark(p.lseq, QS_CNAME);
        }
      } else if (p.ql) {
        cacheStore(n, false);            // copies buf; the reply below is sent unchanged
      }
      if (!internal) {
        buf[0] = p.cid >> 8; buf[1] = p.cid & 0xFF;
        udpSend(true, p.cip, p.cport, buf, len);
      }
      if (rip == p.upip) primaryMiss = 0;                // the current resolver answered
      else { upHedgeWins++; primaryMiss++; }             // only the other one did (in time)
      hedgeFree(p); p.used = false;
      consecTimeouts = 0;                                // data plane confirmed alive
      break;
    }
  }
  const uint32_t now = millis();
  for (int i = 0; i < MAX_PENDING; i++) {
    Pend& p = pend[i];
    if (!p.used) continue;
    const uint32_t age = now - p.t0;
    if (age > PENDING_TTL_MS) {
      hedgeFree(p); p.used = false;
      upTimeouts++;
      consecTimeouts++; primaryMiss++;
    } else if (p.hb && age >= HEDGE_MS) {               // slow: ask the other resolver as well
      const uint32_t h = hedgeTarget();
      const int k = p.hb - 1;
      if (h != p.upip && udpSend(false, h, UPSTREAM_PORT, hedgeBuf[k], hedgeLen[k])) { p.upip2 = h; upHedged++; }
      hedgeFree(p);                                      // one hedge per query: the copy is done
    }
  }
  // ">=" (the old "== 8" never fired when several queries expired in the same pass, and the
  // box re-kicked its WiFi every 45 s instead of failing over).
  if (primaryMiss >= FAILOVER_TIMEOUTS && now - lastSwitchMs > 15000UL) {
    lastSwitchMs = now; altSince = now;
    upAlt = !upAlt;
    upstreamApply(false);                                // resets the counters, keeps the cache
    Serial.printf("[dns] %u queries in a row not answered in time -> now using %s (%s)\n", (unsigned)FAILOVER_TIMEOUTS,
                  upstreamDns.toString().c_str(), upstreamSource);
  } else if (upAlt && now - altSince > ALT_RETRY_MS) {
    upAlt = false; lastSwitchMs = now;
    upstreamApply(false);
    Serial.printf("[dns] retrying the preferred resolver %s\n", upstreamDns.toString().c_str());
  }
  // Nothing answers at all (both resolvers, or the radio is "connected" but deaf): new upstream
  // port, at most every 5 minutes. Re-associate the WiFi only if the LAN went quiet as well, or
  // no resolver has answered for 10 minutes: while clients' queries keep arriving the radio is
  // fine and the silence is upstream (an outage, or rate limiting after a query flood), and a
  // WiFi kick only cut every device off for a few seconds (seen 2026-12-03).
  if (consecTimeouts >= 3 * FAILOVER_TIMEOUTS && now - lastHealMs > 300000UL) {
    lastHealMs = now;
    consecTimeouts = 0;
    upRebind();
    const bool lanQuiet = now - lastQueryRxMs > 30000UL;
    const bool longSilence = now - lastUpReplyMs > 600000UL;
    Serial.printf("[health] upstream silent -> new UDP port%s\n", (lanQuiet || longSilence) ? " & re-kicking WiFi" : "");
    if ((lanQuiet || longSilence) && WiFi.status() == WL_CONNECTED) WiFi.reconnect();
  }
  return did;
}
// Drain the whole queued burst per call (capped, so web still gets a turn).
// Returns true if any query was handled this call.
static bool handleDns() {
  {
    static uint32_t last = 0;
    const uint32_t n = millis();
    if (last && n - last > dnsGapMs) dnsGapMs = n - last;
    last = n;
  }
  bool did = false;
  for (int budget = 0; budget < QRING_SLOTS; budget++) {
    uint32_t cip; uint16_t cport;
    const int qlen = dnsRecv(cip, cport); if (qlen == 0) break;
    did = true; lastQueryRxMs = millis(); diagClient = cip;
    if (qlen < 13 || (buf[2] & 0x80)) continue;          // ignore short packets and QR=1 responses (anti-loop)
    char domain[256]; uint16_t qtype = 0; int qend = 0;  // qend stays 0 if the question can't be parsed
    size_t dl = parseQuery(buf, qlen, domain, &qtype, &qend);
    Dev* c = getClient(cip);
    if (blockingOn && dl && qend > 12 && isNxSignal(domain) && !isAllowedName(domain)) {   // encrypted-DNS opt-out signal
      bypassBlocked++; totalBlocked++; if (c) c->blocked++;
      qlogAdd(cip, domain, qtype, QS_BYPASS);
      udpSend(true, cip, cport, buf, buildNx(qend));
      continue;
    }
    const bool ban = isBannedIP(cip);
    const bool blocked = ban || (blockingOn && dl && isBlocked(domain));
    if (blocked) {
      totalBlocked++; if (c) c->blocked++;
      if (dl) qlogAdd(cip, domain, qtype, ban ? QS_BAN : QS_LIST);
      if (dl && !ban) topAdd(true, domain);
      if (qend <= 12) continue;                          // unparseable query from a banned client: no reply
      udpSend(true, cip, cport, buf, buildBlocked(qend, qtype));
    } else {
      // Break Router <-> ESP32 forwarding loops automatically: if the router itself sent this
      // query to us while our upstream is set to that same router, switch to built-in DNS.
      if (cip == (uint32_t)upstreamDns) {
        Serial.println("[dns] forwarding loop detected (query from upstream router) -> switching to built-in DNS");
        upstreamMode = UP_BUILTIN; upAlt = false;
        upstreamSave();
        upstreamApply();
      }
      if (qend > 12 && (buf[2] & 0x01)) {
        const int cs = cacheServe(qend, cip, cport);     // answered from RAM
        if (cs == 2) { cnameBlocked++; totalBlocked++; if (c) c->blocked++; if (dl) { qlogAdd(cip, domain, qtype, QS_CNAME); topAdd(true, domain); } continue; }
        if (cs == 1 || cs == 3) {
          totalAllowed++; if (c) c->allowed++;
          if (dl) { qlogAdd(cip, domain, qtype, QS_CACHE); topAdd(false, domain); }
          if (cs == 3) forwardUpstream(qlen, qend, 0, 0, 0);   // stale answer already sent: refresh it quietly
          continue;
        }
      }
      if (!upstreamToken(c)) {                           // this device is flooding: no answer
        upLimited++; if (c) c->limited++;
        if (dl) qlogAdd(cip, domain, qtype, QS_LIMIT);
        continue;
      }
      totalAllowed++; if (c) c->allowed++;
      const uint32_t ls = dl ? qlogAdd(cip, domain, qtype, QS_FWD) : 0;
      if (dl) topAdd(false, domain);
      forwardUpstream(qlen, qend, cip, cport, ls);      // reply is relayed later by handleUpstream()
    }
  }
  return did;
}
// One step of DNS service; safe to call from inside long-running work (blocklist download,
// validation, uploads) so the network keeps resolving while the device is busy.
static bool serviceDns() {
  bool did = handleUpstream();
  did |= handleDns();
  feedWdt();
  return did;
}

// ---------- web ----------
// Chunked JSON writer for /stats.json. The old handler concatenated the whole reply into
// one String (96 clients -> several KB, rebuilt every 3 s while the dashboard is open),
// which fragments the heap over weeks of uptime. This streams it through a fixed buffer.
class JsonOut {
  char b[512]; size_t n = 0;
public:
  void flush() { if (n) { web.sendContent(b, n); n = 0; } }
  void raw(const char* s, size_t l) {
    while (l) {
      if (n == sizeof(b)) flush();
      size_t k = sizeof(b) - n; if (k > l) k = l;
      memcpy(b + n, s, k); n += k; s += k; l -= k;
    }
  }
  void raw(const char* s) { raw(s, strlen(s)); }
  void fmt(const char* f, ...) {
    char t[96]; va_list ap; va_start(ap, f); int l = vsnprintf(t, sizeof(t), f, ap); va_end(ap);
    if (l > 0) raw(t, (size_t)l < sizeof(t) ? (size_t)l : sizeof(t) - 1);
  }
  void str(const char* s) {            // JSON string literal, escaped
    raw("\"", 1);
    for (; *s; s++) {
      const char c = *s;
      if (c == '"' || c == '\\') { const char e[2] = {'\\', c}; raw(e, 2); }
      else if ((uint8_t)c < 0x20) { char e[8]; snprintf(e, sizeof(e), "\\u%04x", (unsigned)(uint8_t)c); raw(e); }
      else raw(&c, 1);
    }
    raw("\"", 1);
  }
  void ip(uint32_t v) { IPAddress a(v); fmt("\"%u.%u.%u.%u\"", a[0], a[1], a[2], a[3]); }
};
// HTML text/attribute escaping for the setup portal. JsonOut::str() covers JSON (stats
// endpoint); the portal builds HTML, and its inputs — a scanned SSID, the
// submitted WiFi name — are attacker-controllable during provisioning (the
// portal AP is open, and a nearby attacker can also broadcast an SSID of their
// choosing). Without escaping both, a crafted SSID/name is reflected script
// into the setup page, the same class as the dashboard XSS fixed earlier.
static String htmlEscape(const String& s) {
  String o; o.reserve(s.length());
  for (char ch : s) {
    switch (ch) {
      case '&':  o += "&amp;";  break;
      case '<':  o += "&lt;";   break;
      case '>':  o += "&gt;";   break;
      case '"':  o += "&quot;"; break;
      case '\'': o += "&#39;";  break;
      default:   o += ch;
    }
  }
  return o;
}

#include "page.h"   // dashboard HTML (PROGMEM) — see issue #6

// Under memory pressure (a query flood) answer dashboard requests with a tiny 503 instead of the
// 12 KB page / big JSON: a stalled large reply holds TCP buffers the radio needs to receive the ACK
// (deadlock, seen 2026-12-04). Requests must still be served, not skipped: unaccepted connections
// pin their own memory, and skipping them kept the heap low forever after a flood.
// During a query flood too: the dashboard's TCP buffers come out of what the radio needs to
// receive, and its client is often the flooded one (its ACKs don't come back).
static bool busyReply() {
  if (!floodNow() && ESP.getFreeHeap() >= 24576) return false;
  web.sendHeader("Retry-After", "5");
  web.send(503, "text/plain", "busy");
  return true;
}
static void handleStats() {
  if (busyReply()) return;
  const uint32_t now = millis();
  const uint32_t up = (uint32_t)(uptimeMs() / 1000);   // 64-bit source: correct past 49.7 days
  const int t10 = (int)lroundf(temperatureRead() * 10.0f);
  const bool ota = otaEnabled;
  const bool defcreds = strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || (ota && strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0);
  int pending = 0; for (int i = 0; i < MAX_PENDING; i++) if (pend[i].used) pending++;
  const int32_t remMs = (!blockingOn && resumeAt) ? (int32_t)(resumeAt - now) : 0;
  const uint32_t resumeIn = remMs > 0 ? (uint32_t)remMs / 1000 : 0;
  static JsonOut o;
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  o.raw("{\"ip\":"); o.ip((uint32_t)WiFi.localIP());
  o.fmt(",\"blocked\":%lu,\"allowed\":%lu,\"domains\":%lu,\"rssi\":%d",
        (unsigned long)totalBlocked, (unsigned long)totalAllowed, (unsigned long)numHashes, (int)WiFi.RSSI());
  o.fmt(",\"temp\":%s%d.%d", t10 < 0 ? "-" : "", abs(t10) / 10, abs(t10) % 10);
  o.fmt(",\"heap\":%lu,\"maxBlock\":%lu", (unsigned long)ESP.getFreeHeap(), (unsigned long)maxAllocHeap());
  o.fmt(",\"uptime\":\"%lu 天 %lu 時 %lu 分\"", (unsigned long)(up / 86400), (unsigned long)((up % 86400) / 3600), (unsigned long)((up % 3600) / 60));
  o.raw(",\"reset\":"); o.str(bootReason.c_str());
  o.fmt(",\"upTimeouts\":%lu,\"upDropped\":%lu,\"pending\":%d", (unsigned long)upTimeouts, (unsigned long)upDropped, pending);
  o.fmt(",\"upHedged\":%lu,\"upHedgeWins\":%lu", (unsigned long)upHedged, (unsigned long)upHedgeWins);
  o.fmt(",\"rxOverflow\":%lu,\"rxOversize\":%lu,\"txFail\":%lu,\"upLimited\":%lu", (unsigned long)rxOverflow,
        (unsigned long)rxOversize, (unsigned long)txFail, (unsigned long)upLimited);
  o.fmt(",\"cnameBlocked\":%lu,\"bypassBlocked\":%lu", (unsigned long)cnameBlocked, (unsigned long)bypassBlocked);
  int cacheUsed = 0; for (int i = 0; i < DNS_CACHE_SLOTS; i++) if (dcache[i].len) cacheUsed++;
  o.fmt(",\"cacheHits\":%lu,\"cacheMisses\":%lu,\"cacheStale\":%lu,\"cacheUsed\":%d,\"cacheSlots\":%d",
        (unsigned long)cacheHits, (unsigned long)cacheMisses, (unsigned long)cacheStale, cacheUsed, DNS_CACHE_SLOTS);
  o.raw(",\"dns\":"); o.ip((uint32_t)upstreamDns);
  o.raw(",\"dnsSource\":"); o.str(upstreamSource);
  o.raw(",\"upurl\":"); o.str(updateUrl.c_str());
  o.fmt(",\"upiv\":%lu", (unsigned long)updateIntervalH);
  o.raw(",\"upat\":"); o.str(fmtHHMM(updateAtMin).c_str());
  {
    struct tm t;
    char tb[20] = "";
    if (getLocalTime(&t, 0) && t.tm_year > 120) strftime(tb, sizeof(tb), "%Y-%m-%d %H:%M", &t);
    o.raw(",\"time\":"); o.str(tb);
  }
  o.raw(",\"upstat\":"); o.str(updateStatus.c_str());
  o.fmt(",\"listChanged\":%ld,\"listChecked\":%ld,\"now\":%ld", (long)listChangedAt, (long)listCheckedAt,
        clockValid() ? (long)time(nullptr) : 0L);
  // custom/allow entries from index customLocal/allowLocal on came from the cloud settings
  o.fmt(",\"customLocal\":%d,\"allowLocal\":%d", numCustomLocal, numAllowLocal);
  if (cloudHash) o.fmt(",\"cloudVer\":\"%08lx\"", (unsigned long)cloudHash); else o.raw(",\"cloudVer\":\"\"");
  o.fmt(",\"cloudAt\":%ld,\"cloudChk\":%ld,\"cloudSecs\":%u,\"cloudFull\":%u,\"cloudBad\":%u", (long)cloudAppliedAt,
        (long)cloudCheckedAt, (unsigned)cloudSecs, (unsigned)cloudFull, (unsigned)cloudBad);
  o.raw(",\"cloudErr\":"); o.str(cloudErr.c_str());
  o.fmt(",\"blocking\":%s,\"resumeIn\":%lu,\"defcreds\":%s,\"ota\":%s", blockingOn ? "true" : "false",
        (unsigned long)resumeIn, defcreds ? "true" : "false", ota ? "true" : "false");
  o.raw(",\"clients\":[");
  const uint32_t nowMs = millis();        // "idle" = seconds since the device last sent a query
  for (int i = 0; i < numClients; i++) {
    const Dev& c = clients[i]; const uint8_t* m = c.mac;
    o.raw(i ? ",{\"ip\":" : "{\"ip\":"); o.ip(c.ip);
    o.fmt(",\"mac\":\"%02x:%02x:%02x:%02x:%02x:%02x\"", m[0], m[1], m[2], m[3], m[4], m[5]);
    o.fmt(",\"blocked\":%lu,\"allowed\":%lu,\"limited\":%lu,\"idle\":%lu,\"banned\":%s}", (unsigned long)c.blocked, (unsigned long)c.allowed, (unsigned long)c.limited,
          (unsigned long)((nowMs - c.lastSeen) / 1000),
          isBannedIP(c.ip) ? "true" : "false");
  }
  o.raw("],\"custom\":[");
  for (int i = 0; i < numCustom; i++) { if (i) o.raw(","); o.str(customDom[i].c_str()); }
  o.raw("],\"allow\":[");
  for (int i = 0; i < numAllow; i++) { if (i) o.raw(","); o.str(allowDom[i].c_str()); }
  o.raw("]}");
  o.flush();
  web.sendContent("");                   // ends the chunked reply
}
// Upstream shipped every state-changing/OTA endpoint with zero authentication —
// anyone on the LAN could reflash firmware or rewrite the blocklist. Gate them.
//
// Basic Auth alone isn't enough here: these are GET endpoints with side effects,
// and browsers auto-attach cached Basic Auth credentials to *any* request to an
// already-authenticated origin — including one triggered by a completely
// unrelated page the victim's browser visits later (e.g. <img src="http://
// c3adblock.local/forgetwifi">). That's CSRF, and it defeats the LAN-attacker
// threat model entirely: the attacker doesn't need network access, just to get
// the victim's browser to fire one request. A custom header can't be attached
// by a plain <img>/<form> CSRF vector (only same-origin fetch() can set it, and
// that's exactly what the dashboard's own JS does), so requiring one blocks the
// drive-by case without needing TLS, cookies, or a token endpoint.
static const char* CSRF_HEADER = "X-Requested-With";
static const char* CSRF_VALUE  = "c3-adblock";
static bool requireAuth() {
  if (web.header(CSRF_HEADER) != CSRF_VALUE) { web.send(403, TXT, "缺少 CSRF 標頭（請從管理頁面操作）"); return false; }
  if (web.authenticate(WEB_USER, WEB_PASS)) return true;
  web.requestAuthentication();
  return false;
}
static void handleBan() {
  if (!requireAuth()) return;
  IPAddress ip;
  if (!ip.fromString(web.arg("ip"))) { web.send(400, TXT, "不是有效的 IPv4 位址"); return; }
  if (!toggleBan((uint32_t)ip)) { web.send(400, TXT, "封鎖名單已滿（最多 32 台）"); return; }
  web.send(200, "text/plain", "ok");
}
// Recent queries, newest first: {"now":uptime_s,"max":slots,"log":[[t,"ip","name",qtype,"V"],...]}.
// Behind the login: it is the household's browsing history.
static void handleLog() {
  if (busyReply()) return;
  if (!requireAuth()) return;
  static JsonOut o;
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  o.fmt("{\"now\":%lu,\"max\":%d,\"log\":[", (unsigned long)(uptimeMs() / 1000), (int)QLOG_SLOTS);
#if QLOG_SLOTS > 0
  bool first = true;
  for (uint32_t s = qlogNext - 1; s >= 1 && qlogNext - s <= (uint32_t)QLOG_SLOTS; s--) {
    const QLog& e = qlog[s % QLOG_SLOTS];
    if (e.seq != s) break;
    o.raw(first ? "[" : ",["); first = false;
    o.fmt("%lu,", (unsigned long)e.t); o.ip(e.ip); o.raw(","); o.str(e.name);
    o.fmt(",%u,\"%c\"]", (unsigned)e.qtype, (char)e.st);
  }
#endif
  o.raw("]}");
  o.flush();
  web.sendContent("");
}
// {"since":uptime_s,"allow":[["name",count],...],"block":[...]}, most frequent first. Behind the login.
static void handleTop() {
  if (busyReply()) return;
  if (!requireAuth()) return;
  static JsonOut o;
  web.setContentLength(CONTENT_LENGTH_UNKNOWN);
  web.send(200, "application/json", "");
  o.fmt("{\"since\":%lu", (unsigned long)(uptimeMs() / 1000));
#if TOP_SLOTS > 0
  for (int k = 0; k < 2; k++) {
    o.raw(k ? ",\"block\":[" : ",\"allow\":[");
    uint8_t idx[TOP_SLOTS]; const int used = topUsed[k];
    for (int i = 0; i < used; i++) idx[i] = (uint8_t)i;
    for (int i = 1; i < used; i++) {                       // insertion sort, most frequent first
      const uint8_t x = idx[i]; int j = i - 1;
      while (j >= 0 && topList[k][idx[j]].n < topList[k][x].n) { idx[j + 1] = idx[j]; j--; }
      idx[j + 1] = x;
    }
    for (int i = 0; i < used; i++) {
      const TopEnt& e = topList[k][idx[i]];
      o.raw(i ? ",[" : "["); o.str(e.name); o.fmt(",%lu]", (unsigned long)e.n);
    }
    o.raw("]");
  }
#else
  o.raw(",\"allow\":[],\"block\":[]");
#endif
  o.raw("}");
  o.flush();
  web.sendContent("");
}

// ---------- settings backup / restore ----------
// Plain-text file with [custom] [allow] [banned] [upstream] [update] sections. Flashing the
// filesystem image (uploadfs) wipes all of these, so the dashboard offers a download first.
// Only the device's own custom/allow entries: the cloud ones come back from the cloud.
static void handleBackup() {
  if (busyReply()) return;
  if (!requireAuth()) return;
  String b; b.reserve(400 + (numCustomLocal + numAllowLocal) * 28);
  b += "# C3 AdBlock settings backup\n[custom]\n";
  for (int i = 0; i < numCustomLocal; i++) { b += customDom[i]; b += '\n'; }
  b += "[allow]\n";
  for (int i = 0; i < numAllowLocal; i++) { b += allowDom[i]; b += '\n'; }
  b += "[banned]\n";
  for (int i = 0; i < numBanned; i++) { b += IPAddress(bannedIP[i]).toString(); b += '\n'; }
  b += "[upstream]\nmode=";
  b += upstreamMode == UP_ROUTER ? "router" : upstreamMode == UP_CUSTOM ? "custom" : "builtin";
  b += "\nip="; if (upstreamMode == UP_CUSTOM) b += upstreamSaved.toString();
  b += "\n[update]\nurl="; b += updateUrl;
  b += "\nhours="; b += String(updateIntervalH);
  b += "\nat="; b += fmtHHMM(updateAtMin); b += '\n';
  web.sendHeader("Content-Disposition", "attachment; filename=c3adblock-backup.txt");
  web.send(200, TXT, b);
}
static void saveUpdateCfg();             // defined with the remote auto-update
// Replaces every section present in the uploaded file; sections it lacks are left alone.
// [custom] / [allow] replace the device's own entries; the cloud entries are re-read afterwards.
static void handleRestore() {
  if (!requireAuth()) return;
  const String body = web.arg("plain");
  if (body.indexOf("[custom]") < 0 && body.indexOf("[allow]") < 0 && body.indexOf("[upstream]") < 0) {
    web.send(400, TXT, "不是這台裝置的備份檔"); return;
  }
  bool hasCustom = false, hasAllow = false, hasBanned = false, hasUp = false, hasUpd = false;
  String sec, mode, ip, url; long hours = -1;
  bool atSeen = false; int16_t atMin = -1;
  int pos = 0;
  const int L = body.length();
  while (pos < L) {
    int nl = body.indexOf('\n', pos); if (nl < 0) nl = L;
    String l = body.substring(pos, nl); pos = nl + 1;
    l.trim();
    if (!l.length() || l[0] == '#') continue;
    if (l[0] == '[') {
      sec = l;
      if (sec == "[custom]" && !hasCustom) { hasCustom = true; numCustom = 0; }
      else if (sec == "[allow]" && !hasAllow) { hasAllow = true; numAllow = 0; }
      else if (sec == "[banned]" && !hasBanned) { hasBanned = true; numBanned = 0; }
      else if (sec == "[upstream]") hasUp = true;
      else if (sec == "[update]") hasUpd = true;
      continue;
    }
    if (sec == "[custom]" || sec == "[allow]") {
      const String d = cleanDomain(l);
      if (!d.length()) continue;
      String* dom = sec == "[custom]" ? customDom : allowDom;
      uint64_t* hsh = sec == "[custom]" ? customHash : allowHash;
      int& n = sec == "[custom]" ? numCustom : numAllow;
      const int cap = sec == "[custom]" ? MAX_CUSTOM : MAX_ALLOW;
      bool dup = false; for (int i = 0; i < n; i++) if (dom[i] == d) { dup = true; break; }
      if (!dup && n < cap) { dom[n] = d; hsh[n] = fnv40(d.c_str(), d.length()); n++; }
    } else if (sec == "[banned]") {
      IPAddress a;
      if (a.fromString(l) && !isBannedIP((uint32_t)a) && numBanned < MAX_BAN) bannedIP[numBanned++] = (uint32_t)a;
    } else if (sec == "[upstream]") {
      if (l.startsWith("mode=")) mode = l.substring(5); else if (l.startsWith("ip=")) ip = l.substring(3);
    } else if (sec == "[update]") {
      if (l.startsWith("url=")) url = l.substring(4); else if (l.startsWith("hours=")) hours = l.substring(6).toInt();
      else if (l.startsWith("at=")) { atSeen = true; atMin = parseHHMM(l.substring(3)); }
    }
  }
  if (hasCustom) { numCustomLocal = numCustom; saveCustom(); }
  if (hasAllow) { numAllowLocal = numAllow; saveAllow(); }
  if (hasCustom || hasAllow) cloudListsLoad(false);   // upstreamApply() below flushes the cache
  if (hasBanned) saveBanned();
  String upMsg = "未變更";
  if (hasUp) {
    IPAddress a;
    if (mode == "router") upstreamMode = UP_ROUTER;
    else if (mode == "custom" && a.fromString(ip) && usableResolver(a) && a != WiFi.localIP()) { upstreamSaved = a; upstreamMode = UP_CUSTOM; }
    else upstreamMode = UP_BUILTIN;
    upAlt = false;
    upstreamSave();
    upMsg = upstreamMode == UP_ROUTER ? "路由器" : upstreamMode == UP_CUSTOM ? upstreamSaved.toString() : "內建預設";
  }
  if (hasUpd) {
    url.replace("\r", ""); updateUrl = url;
    if (hours >= 1) updateIntervalH = hours > (long)MAX_UPDATE_INTERVAL_H ? MAX_UPDATE_INTERVAL_H : (uint32_t)hours;
    if (atSeen) updateAtMin = atMin;
    saveUpdateCfg();
  }
  upstreamApply();                       // also flushes the answer cache
  web.send(200, TXT, "已還原：自訂封鎖 " + String(numCustomLocal) + " 筆、白名單 " + String(numAllowLocal) + " 筆、封鎖的裝置 " +
                     String(numBanned) + " 台、上游 DNS " + upMsg);
}

// ---------- blocklist swap (shared by upload + remote fetch) ----------
// A new list is written to /blocklist.new and only replaces the live list after it
// validates. If the filesystem has room for both, the live list stays in use the whole
// time (and survives a bad/truncated download). Only when space is short is the live
// list freed first; then a rejected download leaves the device fail-open (forwarding,
// no blocking) until the next good update.
// Arduino opens every file with a 4 KB stdio buffer (vfs_api.cpp DEFAULT_FILE_BUFFER_SIZE), so
// each lookup — a seek plus a ~300-byte bucket read — dragged 4 KB through LittleFS: ~2.5 ms,
// which capped the box at ~370 uncached lookups/s (measured 2026-12-03). With a tiny buffer
// fread() goes nearly straight to LittleFS for just the bucket.
static void tuneBlocklistFile() {
#if !defined(ESP8266)
  if (blocklist) blocklist.setBufferSize(64);
#endif
}
static void reopenBlocklist() {
  cacheFlush();                          // new list: earlier "allowed" answers may now be cloaked trackers
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  tuneBlocklistFile();
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  buildFlashIndex();
}
static size_t fsFree() {
#if defined(ESP8266)
  FSInfo i; LittleFS.info(i); return i.totalBytes - i.usedBytes;
#else
  return LittleFS.totalBytes() - LittleFS.usedBytes();
#endif
}
static bool swapKeptLive = false;                    // live list still open during this swap?
static void beginBlocklistSwap(size_t expected) {    // expected = incoming size, 0 if unknown
  LittleFS.remove("/blocklist.new");
  if (!expected && blocklist) expected = blocklist.size();   // unknown: assume similar size
  swapKeptLive = expected && fsFree() > expected + 16384;     // 16 KB littlefs slack
  if (!swapKeptLive) {                               // no room for both: free the old list
    if (blocklist) blocklist.close();
    numHashes = 0;
    LittleFS.remove(BLOCKLIST_PATH);
  }
  Serial.printf("[swap] incoming ~%u B, free %u B -> %s\n", (unsigned)expected, (unsigned)fsFree(),
                swapKeptLive ? "keeping live list during update" : "freed live list first");
}
// onLoop: serve DNS between chunks (the loop task must keep answering); the background list job
// passes false. ix: when open, also writes the INDEX_ENTRIES first-level index entries that
// buildFlashIndex() would read to it, in the same pass (*ixDone = all of them written).
static bool checkListFile(const char* path, size_t expectSize, String& why, uint32_t& hashOut,
                          uint8_t* b, size_t bLen, bool onLoop, File* ix = nullptr, bool* ixDone = nullptr) {
  File f = LittleFS.open(path, "r");
  if (!f) { why = "找不到檔案"; return false; }
  size_t sz = f.size();
  if (!sz || sz % HASH_BYTES) { f.close(); why = "檔案大小 " + String((unsigned)sz) + " 不是 5 的倍數"; return false; }
  if (expectSize && sz != expectSize) { f.close(); why = "下載不完整（" + String((unsigned)sz) + "/" + String((unsigned)expectSize) + " B）"; return false; }
  const uint32_t n = sz / HASH_BYTES;
  uint64_t prev = 0; bool first = true; size_t idx = 0;
  int nextI = 0; uint32_t nextPos = 0;   // index entry nextI sits at list position nextPos
  bool ixErr = false;
  uint32_t fh = 2166136261u;             // FNV-1a of the bytes: did the content change?
  while (f.available()) {
    if (onLoop) serviceDns();            // keep resolving while a ~1 MB file is checked
    int got = f.read(b, bLen); if (got <= 0) break;
    for (int k = 0; k < got; k++) { fh ^= b[k]; fh *= 16777619u; }
    for (int k = 0; k + HASH_BYTES <= got; k += HASH_BYTES, idx++) {
      uint64_t v = unpackHash(b + k);
      if (!first && v <= prev) { f.close(); why = "不是有效的封鎖清單檔（第 " + String((unsigned)idx) + " 筆順序錯誤）"; return false; }
      prev = v; first = false;
      while (ix && nextI < INDEX_ENTRIES && nextPos == idx) {
        if (ix->write(b + k, HASH_BYTES) != HASH_BYTES) ixErr = true;
        nextI++;
        nextPos = (uint32_t)((uint64_t)nextI * (n - 1) / (INDEX_ENTRIES - 1));
      }
    }
  }
  f.close();
  if (ixDone) *ixDone = ix && !ixErr && nextI == INDEX_ENTRIES;
  hashOut = fh;
  return true;
}
// Valid = non-empty, whole 5-byte entries, complete (if the size was announced), and
// strictly ascending. The ordering check rejects HTML error pages, other forks' formats
// and corrupted files, which the old "size % 5 == 0" test let through.
static bool validBlocklistFile(const char* path, size_t expectSize, String& why) {
  static uint8_t b[HASH_BYTES * 100];   // static: this runs deep inside fetch/upload call chains
  return checkListFile(path, expectSize, why, validatedHash, b, sizeof(b), true);
}
static bool clockValid() { return time(nullptr) > 1700000000; }
static void saveListInfo() {
  File f = LittleFS.open("/listinfo.cfg", "w"); if (!f) return;
  f.printf("%08lx\n%ld\n%ld\n", (unsigned long)listHash, (long)listChangedAt, (long)listCheckedAt);
  f.close();
}
static void loadListInfo() {
  File f = LittleFS.open("/listinfo.cfg", "r"); if (!f) return;
  listHash = strtoul(f.readStringUntil('\n').c_str(), nullptr, 16);
  listChangedAt = (time_t)f.readStringUntil('\n').toInt();
  listCheckedAt = (time_t)f.readStringUntil('\n').toInt();
  f.close();
}
static void noteListUpdate(uint32_t h) {
  const time_t now = clockValid() ? time(nullptr) : 0;
  if (h != listHash || !listChangedAt) { listHash = h; listChangedAt = now; }
  listCheckedAt = now;
  saveListInfo();
}
static bool commitNewBlocklist(size_t expectSize, String& why) {   // /blocklist.new -> live
  bool ok = validBlocklistFile("/blocklist.new", expectSize, why);
  if (ok) {
    if (blocklist) blocklist.close();
    LittleFS.remove(BLOCKLIST_PATH);
    LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
    noteListUpdate(validatedHash);
  } else {
    LittleFS.remove("/blocklist.new");
    Serial.printf("[swap] rejected: %s%s\n", why.c_str(), swapKeptLive ? " (kept current list)" : "");
    if (swapKeptLive) return false;                  // live list never left; nothing to reopen
  }
  reopenBlocklist();
  return ok;
}

// State of the background list job (see "background list job" below); the upload handler checks it
// because both write /blocklist.new.
enum : uint8_t { VER_IDLE = 0, VER_BUSY, VER_SAME, VER_CHANGED, VER_ERROR, VER_NONE, VER_STREAM, VER_FAILED };
static volatile uint8_t verState = VER_IDLE;

// ---------- OTA blocklist update (browser upload) ----------
static bool upOk = false;
static bool upWriteErr = false;
static size_t upWritten = 0;
static String upWhy;
static bool upAuthOk = false;
static bool upBusy = false;              // the background list job owns /blocklist.new right now
static File upFile;
static void handleUploadDone() {
  if (!upAuthOk) { web.requestAuthentication(); return; }
  web.send(upOk ? 200 : 500, TXT, upOk ? String("ok") : "已拒絕：" + upWhy);
}
static void handleUpload() {
  HTTPUpload& u = web.upload();
  switch (u.status) {
    case UPLOAD_FILE_START:
      upAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
      if (!upAuthOk) { Serial.println("[ota] blocklist upload: auth/CSRF check failed"); break; }
      upOk = false; upWriteErr = false; upWritten = 0;
      upBusy = verState != VER_IDLE;
      if (upBusy) { upWhy = "清單正在背景更新，請 1 分鐘後再試"; Serial.println("[ota] blocklist upload refused: list job running"); break; }
#if defined(ESP8266)
      beginBlocklistSwap(0);                            // size unknown here: estimated from the live list
#else
      beginBlocklistSwap(web.clientContentLength());
#endif
      upFile = LittleFS.open("/blocklist.new", "w");
      if (!upFile) upWriteErr = true;
      Serial.printf("[ota] receiving %s\n", u.filename.c_str());
      break;
    case UPLOAD_FILE_WRITE:
      if (upAuthOk && !upBusy) {
        if (!upFile || upFile.write(u.buf, u.currentSize) != u.currentSize) upWriteErr = true;
        else upWritten += u.currentSize;
      }
      serviceDns();                      // the whole upload runs inside one handleClient() call
      break;
    case UPLOAD_FILE_END:
      if (!upAuthOk || upBusy) break;
      if (upFile) upFile.close();
      if (upWriteErr || upWritten != u.totalSize) {
        upOk = false;
        upWhy = "儲存空間不足或上傳不完整（" + String((unsigned)upWritten) + "/" + String((unsigned)u.totalSize) + " B）";
        LittleFS.remove("/blocklist.new");
        if (!swapKeptLive) reopenBlocklist();
      } else {
        upOk = commitNewBlocklist(u.totalSize, upWhy);
      }
      Serial.printf("[ota] %s -> %u domains\n", upOk ? "OK" : "REJECTED", numHashes);
      break;
    case UPLOAD_FILE_ABORTED:
      if (!upAuthOk || upBusy) break;
      if (upFile) upFile.close();
      LittleFS.remove("/blocklist.new"); if (!swapKeptLive) reopenBlocklist();
      Serial.println("[ota] aborted");
      break;
  }
}

// ---------- remote blocklist auto-update ----------
// "HH:MM" -> minutes after midnight; "" or invalid -> -1
static int16_t parseHHMM(String v) {
  v.trim();
  const int c = v.indexOf(':');
  if (c < 1) return -1;
  const long h = v.substring(0, c).toInt(), m = v.substring(c + 1).toInt();
  return (h >= 0 && h < 24 && m >= 0 && m < 60) ? (int16_t)(h * 60 + m) : -1;
}
static String fmtHHMM(int16_t v) {
  if (v < 0) return "";
  char b[6]; snprintf(b, sizeof(b), "%02d:%02d", v / 60, v % 60); return b;
}
static void loadUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "r"); if (!f) return;
  updateUrl = f.readStringUntil('\n'); updateUrl.trim();
  String iv = f.readStringUntil('\n'); iv.trim(); if (iv.length()) updateIntervalH = iv.toInt();
  String at = f.readStringUntil('\n'); at.trim();
  if (at.startsWith("at=")) updateAtMin = parseHHMM(at.substring(3));   // older files have no line: keep 05:17
  f.close();
  if (updateIntervalH < 1) updateIntervalH = 1;
  if (updateIntervalH > MAX_UPDATE_INTERVAL_H) updateIntervalH = MAX_UPDATE_INTERVAL_H;
}
static void saveUpdateCfg() {
  File f = LittleFS.open("/update.cfg", "w"); if (!f) return;
  f.println(updateUrl); f.println(updateIntervalH); f.print("at="); f.println(fmtHHMM(updateAtMin)); f.close();
}
// Cheap scheduled check: the cloud build publishes blocklist.ver (FNV-1a of blocklist.bin as 8 hex
// digits, the hash checkListFile() computes) next to the list. Same as the live list = skip
// the 1.2 MB download and the flash rewrite.
// VER_SAME / VER_CHANGED: read a valid .ver. VER_ERROR: network, TLS or memory trouble (try again
// at the next check; never a reason for a 1.2 MB download). VER_NONE: this URL has no .ver.
// VER_STREAM: the job connected to the list and the body is waiting for the loop to read it;
// VER_FAILED: the connection or the request failed (nothing changed on flash).
static uint8_t remoteListCheck(const String& url, bool inTask = false) {
  if (!url.endsWith(".bin")) return VER_NONE;
  const String ver = url.substring(0, url.length() - 4) + ".ver";
  WiFiClientSecure cs; cs.setInsecure();
#if !defined(ESP8266)
  cs.setHandshakeTimeout(15);
#endif
  WiFiClient cl;
  HTTPClient http; http.setTimeout(10000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  if (!(ver.startsWith("https") ? http.begin(cs, ver) : http.begin(cl, ver))) return VER_ERROR;
  if (!inTask) feedWdt();                // the watchdog watches the loop task only
  const int code = http.GET();
  if (!inTask) feedWdt();
  const int len = http.getSize();
  String body = (code == HTTP_CODE_OK && len > 0 && len < 64) ? http.getString() : String();
  http.end();
  if (code == HTTP_CODE_NOT_FOUND) return VER_NONE;
  body.trim();
  if (body.length() != 8) return VER_ERROR;
  return listHash && (uint32_t)strtoul(body.c_str(), nullptr, 16) == listHash ? VER_SAME : VER_CHANGED;
}

// ---------- cloud settings ----------
// The owner edits cloud_settings.txt in the GitHub repository. The cloud workflow checks it
// (tools/build_settings.py) and publishes settings.txt next to the list, plus manifest.txt with the
// FNV-1a hashes of both files. The list job reads manifest.txt instead of blocklist.ver (one small
// file either way), downloads settings.txt only when its hash changed, and the loop applies it:
//   [custom] [allow]   added to the device's own entries and kept apart from them: the dashboard
//                      can't remove them, a backup doesn't contain them, and an entry deleted in the
//                      cloud disappears from every device.
//   [upstream] [update] [pause]   set on every device whenever the cloud file changes. A change made
//                      on the dashboard lasts until the next cloud change. A section the file lacks
//                      stays each device's own setting.
// Least privilege, because the download skips certificate checks like the list does: the cloud
// can't change the list URL (a wrong one would cut the device off for good), may point the
// upstream DNS only at the well-known public resolvers below (never at an arbitrary server), may
// set the check interval to 24 hours at most and pause blocking for 7 days at most.
enum : uint8_t { CS_CUSTOM = 1, CS_ALLOW = 2, CS_UPSTREAM = 4, CS_UPDATE = 8, CS_PAUSE = 16 };
static const size_t CLOUD_MAX_BYTES = 16384;          // tools/build_settings.py refuses bigger files
static const long   MAX_CLOUD_PAUSE_S = 7L * 86400;
// tools/build_settings.py has the same list (a test keeps them equal)
static const uint8_t CLOUD_RESOLVERS[][4] = {
  {1, 1, 1, 1}, {1, 0, 0, 1}, {1, 1, 1, 2}, {1, 0, 0, 2}, {1, 1, 1, 3}, {1, 0, 0, 3},   // Cloudflare
  {8, 8, 8, 8}, {8, 8, 4, 4},                                                           // Google
  {9, 9, 9, 9}, {149, 112, 112, 112},                                                   // Quad9
  {101, 101, 101, 101}, {101, 102, 103, 104},                                           // TWNIC Quad101
  {168, 95, 1, 1}, {168, 95, 192, 1},                                                   // HiNet
};
static bool cloudResolver(const IPAddress& a) {
  for (const auto& r : CLOUD_RESOLVERS) if (a == IPAddress(r[0], r[1], r[2], r[3])) return true;
  return false;
}
static uint16_t cloudBadScalars = 0;     // of cloudBad: [upstream] / [update] values not applied
static time_t   cloudPauseUntil = 0;     // [pause] until=, 0 = none
static bool     cloudPauseCheck = false; // apply cloudPauseUntil once the clock is set
static bool     cloudPaused = false;     // blocking is paused because the cloud said so
static uint8_t cloudSecBit(const String& sec) {
  return sec == "[custom]" ? CS_CUSTOM : sec == "[allow]" ? CS_ALLOW : sec == "[upstream]" ? CS_UPSTREAM
       : sec == "[update]" ? CS_UPDATE : sec == "[pause]" ? CS_PAUSE : 0;
}
static void saveCloudCfg() {
  File f = LittleFS.open("/cloud.cfg", "w"); if (!f) return;
  f.printf("%08lx\n%ld\n%u\n%ld\n", (unsigned long)cloudHash, (long)cloudAppliedAt, (unsigned)cloudBadScalars,
           (long)cloudPauseUntil);
  f.close();
}
// Truncates both lists to the device's own entries, then appends the cloud entries from /cloud.txt
// (a name the device already lists is skipped). Also notes which sections the file has.
static void cloudListsLoad(bool flush) {
  for (int i = numCustomLocal; i < MAX_CUSTOM; i++) customDom[i] = String();   // frees the old ones
  for (int i = numAllowLocal; i < MAX_ALLOW; i++) allowDom[i] = String();
  numCustom = numCustomLocal; numAllow = numAllowLocal;
  cloudSecs = 0; cloudFull = 0; uint16_t bad = 0;
  File f = LittleFS.open("/cloud.txt", "r");
  if (f) {
    uint8_t sec = 0;
    while (f.available()) {
      String l = f.readStringUntil('\n'); l.trim();
      if (!l.length() || l[0] == '#') continue;
      if (l[0] == '[') { sec = cloudSecBit(l); cloudSecs |= sec; continue; }
      if (sec != CS_CUSTOM && sec != CS_ALLOW) continue;
      const String d = cleanDomain(l);
      if (!d.length()) { bad++; continue; }
      const bool c = sec == CS_CUSTOM;
      String* dom = c ? customDom : allowDom; uint64_t* hsh = c ? customHash : allowHash;
      int& n = c ? numCustom : numAllow;
      bool dup = false; for (int i = 0; i < n; i++) if (dom[i] == d) { dup = true; break; }
      if (dup) continue;
      if (n >= (c ? MAX_CUSTOM : MAX_ALLOW)) { cloudFull++; continue; }
      dom[n] = d; hsh[n] = fnv40(d.c_str(), d.length()); n++;
    }
    f.close();
  }
  cloudBad = bad + cloudBadScalars;
  if (flush) cacheFlush();               // answers were decided with the old entries
}
static void loadCloud() {                // boot, after loadCustom() / loadAllow()
  File f = LittleFS.open("/cloud.cfg", "r");
  if (f) {
    cloudHash = strtoul(f.readStringUntil('\n').c_str(), nullptr, 16);
    cloudAppliedAt = (time_t)f.readStringUntil('\n').toInt();
    cloudBadScalars = (uint16_t)f.readStringUntil('\n').toInt();
    cloudPauseUntil = (time_t)f.readStringUntil('\n').toInt();
    f.close();
  }
  cloudPauseCheck = cloudPauseUntil != 0;  // a cloud pause still running resumes after a reboot
  cloudListsLoad(false);
}
// "YYYY-MM-DD HH:MM" in Taiwan time (UTC+8, no DST: LOCAL_TZ) -> epoch; 0 = empty or invalid.
// By hand: sscanf() + mktime() added ~24 KB of flash.
static time_t parseLocalTime(const String& v) {
  if (v.length() != 16 || v[4] != '-' || v[7] != '-' || v[10] != ' ' || v[13] != ':') return 0;
  for (int i : {0, 1, 2, 3, 5, 6, 8, 9, 11, 12, 14, 15}) if (v[i] < '0' || v[i] > '9') return 0;
  const long Y = v.substring(0, 4).toInt(), Mo = v.substring(5, 7).toInt(), D = v.substring(8, 10).toInt();
  const long h = v.substring(11, 13).toInt(), m = v.substring(14, 16).toInt();
  if (Y < 2024 || Mo < 1 || Mo > 12 || D < 1 || D > 31 || h > 23 || m > 59) return 0;
  // days since 1970-01-01 of a proleptic Gregorian date (Howard Hinnant's days_from_civil)
  const long y = Y - (Mo <= 2), era = y / 400, yoe = y - era * 400;
  const long doy = (153 * (Mo + (Mo > 2 ? -3 : 9)) + 2) / 5 + D - 1;
  const long days = era * 146097 + yoe * 365 + yoe / 4 - yoe / 100 + doy - 719468;
  return (time_t)(days * 86400 + h * 3600 + m * 60 - 8 * 3600);
}
// Loop, clock set: pause until cloudPauseUntil (7 days at most), or end a pause the cloud started.
static void cloudPauseApply() {
  const time_t now = time(nullptr);
  if (cloudPauseUntil > now) {
    long secs = (long)(cloudPauseUntil - now);
    if (secs > MAX_CLOUD_PAUSE_S) secs = MAX_CLOUD_PAUSE_S;
    blockingOn = false; resumeAt = millis() + (uint32_t)secs * 1000UL; if (!resumeAt) resumeAt = 1;
    cloudPaused = true;
    Serial.printf("[cloud] blocking paused for %ld s\n", secs);
  } else if (cloudPaused) {
    if (!blockingOn) { blockingOn = true; resumeAt = 0; cacheFlush(); }
    cloudPaused = false;
    Serial.println("[cloud] pause ended");
  }
}
// Loop: /cloud.new (downloaded and hash-checked by the list job) -> /cloud.txt, applied.
static void applyCloudSettings(uint32_t h) {
  File f = LittleFS.open("/cloud.new", "r");
  if (!f) { cloudErr = "無法讀取下載的設定"; return; }
  uint8_t sec = 0, secs = 0;
  String mode, ip, at, until; long hours = -1; bool atSeen = false;
  while (f.available()) {
    String l = f.readStringUntil('\n'); l.trim();
    if (!l.length() || l[0] == '#') continue;
    if (l[0] == '[') { sec = cloudSecBit(l); secs |= sec; continue; }
    if (sec == CS_UPSTREAM) { if (l.startsWith("mode=")) mode = l.substring(5); else if (l.startsWith("ip=")) ip = l.substring(3); }
    else if (sec == CS_UPDATE) {
      if (l.startsWith("hours=")) hours = l.substring(6).toInt();
      else if (l.startsWith("at=")) { atSeen = true; at = l.substring(3); at.trim(); }
    } else if (sec == CS_PAUSE && l.startsWith("until=")) { until = l.substring(6); until.trim(); }
  }
  f.close();
  LittleFS.remove("/cloud.txt");
  if (!LittleFS.rename("/cloud.new", "/cloud.txt")) { cloudErr = "無法寫入儲存空間"; return; }
  uint16_t bad = 0;
  if (secs & CS_UPSTREAM) {
    IPAddress a; mode.trim(); ip.trim();
    bool ok = true;
    if (mode == "router") upstreamMode = UP_ROUTER;
    else if (mode == "builtin") upstreamMode = UP_BUILTIN;
    else if (mode == "custom" && a.fromString(ip) && cloudResolver(a)) { upstreamSaved = a; upstreamMode = UP_CUSTOM; }
    else { ok = false; bad++; }          // keep the device's setting
    if (ok) { upAlt = false; upstreamSave(); }
  }
  if (secs & CS_UPDATE) {
    if (hours >= 1 && hours <= 24) updateIntervalH = (uint32_t)hours; else if (hours != -1) bad++;
    if (atSeen) { const int16_t m = parseHHMM(at); if (m >= 0 || !at.length()) { updateAtMin = m; fetchDay = -1; } else bad++; }
    saveUpdateCfg();
  }
  if (secs & CS_PAUSE) {
    cloudPauseUntil = parseLocalTime(until);
    if (!cloudPauseUntil && until.length()) bad++;
    cloudPauseCheck = true;              // the loop applies it (needs the clock)
  } else cloudPauseUntil = 0;
  cloudHash = h; cloudAppliedAt = clockValid() ? time(nullptr) : 0; cloudErr = ""; cloudBadScalars = bad;
  saveCloudCfg();
  cloudListsLoad(false);
  upstreamApply();                       // also flushes the answer cache
  Serial.printf("[cloud] applied %08lx: sections %02x, custom %d, allow %d, ignored %u, no room %u\n",
                (unsigned long)h, secs, numCustom - numCustomLocal, numAllow - numAllowLocal,
                (unsigned)cloudBad, (unsigned)cloudFull);
}
// URL of another file in the list's folder (the GitHub release): .../blocklist.bin -> .../name
static String siblingUrl(const String& url, const char* name) {
  return url.substring(0, url.lastIndexOf('/') + 1) + name;
}
// List job: read a small body to `out` (manifest) or save it to `path` with its FNV-1a (settings).
// Returns the HTTP status, or < 0 when the connection, the size or the file failed.
static int fetchSmall(const String& url, String* out, const char* path, uint32_t* fnvOut) {
  WiFiClientSecure cs; cs.setInsecure();
#if !defined(ESP8266)
  cs.setHandshakeTimeout(15);
#endif
  WiFiClient cl;
  HTTPClient http; http.setTimeout(10000);
  http.setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  if (!(url.startsWith("https") ? http.begin(cs, url) : http.begin(cl, url))) return -1;
  int code = http.GET();
  const int len = http.getSize();
  if (code == HTTP_CODE_OK && out) {
    if (len > 0 && len < 256) *out = http.getString(); else code = -2;
  } else if (code == HTTP_CODE_OK) {
    File f;
    if (len <= 0 || len > (int)CLOUD_MAX_BYTES || !(f = LittleFS.open(path, "w"))) code = -2;
    else {
      WiFiClient* st = http.getStreamPtr();
      uint8_t b[256]; int got = 0; uint32_t h = 2166136261u, idle = millis();
      while (got < len) {
        const size_t av = st->available();
        if (av) {
          const int n = st->readBytes(b, av < sizeof(b) ? av : sizeof(b));
          if (n <= 0) continue;
          if (f.write(b, n) != (size_t)n) break;
          for (int i = 0; i < n; i++) h = (h ^ b[i]) * 16777619u;
          got += n; idle = millis();
        } else if (!http.connected() || millis() - idle > 10000) break;
        else delay(5);
      }
      f.close();
      *fnvOut = h;
      if (got != len) code = -3;
    }
  }
  http.end();
  return code;
}
// manifest.txt: "list=<8 hex>" and "settings=<8 hex>" lines. VER_SAME = read (a missing line
// leaves 0), VER_NONE = this URL has no manifest (older release, own server), VER_ERROR = try later.
static uint8_t readManifest(const String& url, uint32_t& list, uint32_t& set) {
  list = set = 0;
  if (!url.endsWith(".bin")) return VER_NONE;
  String body;
  const int code = fetchSmall(siblingUrl(url, "manifest.txt"), &body, nullptr, nullptr);
  if (code == HTTP_CODE_NOT_FOUND) return VER_NONE;
  if (code != HTTP_CODE_OK) return VER_ERROR;
  bool any = false;
  int pos = 0;
  while (pos < (int)body.length()) {
    int nl = body.indexOf('\n', pos); if (nl < 0) nl = body.length();
    String l = body.substring(pos, nl); pos = nl + 1; l.trim();
    if (l.length() == 13 && l.startsWith("list=")) { list = strtoul(l.c_str() + 5, nullptr, 16); any = true; }
    else if (l.length() == 17 && l.startsWith("settings=")) { set = strtoul(l.c_str() + 9, nullptr, 16); any = true; }
  }
  return any ? VER_SAME : VER_ERROR;
}

// ---------- list download ----------
// A download has two parts. Connecting (TLS to github.com, then to the CDN it redirects to) is one
// blocking call of ~2 s, so it runs in the background list job (below) and DNS keeps answering.
// The body is then read on the loop with DNS served between chunks, checked in one pass that also
// collects the new 4096-entry flash index, and swapped in: rename + index copy, milliseconds.
// Before (measured 2026-12-05) the connect stalled all DNS ~2 s at the start, and rebuilding the
// index with 4096 seeks stalled it ~2 s at the end.
// Reading the body in the job too was tried the same day and failed: the job's stack on top of
// the ~45 KB TLS session left 3-7 KB of heap, WiFi dropped most packets (76 % of DNS queries lost)
// and the download stalled. Read on the loop, the session costs what the old inline download did.
struct ListConn { WiFiClientSecure* tls = nullptr; WiFiClient* plain = nullptr; HTTPClient* http = nullptr; int len = -1; };
static void closeConn(ListConn& c) {
  if (c.http) { c.http->end(); delete c.http; }
  delete c.tls; delete c.plain;
  c = ListConn();
}
// Connect and send the GET (following the release -> CDN redirect). true = HTTP 200, body ready.
static bool openList(const String& url, ListConn& c, String& why, bool inTask) {
  c.http = new HTTPClient; c.http->setTimeout(20000);
  c.http->setFollowRedirects(HTTPC_STRICT_FOLLOW_REDIRECTS);
  bool ok;
  if (url.startsWith("https")) {
    c.tls = new WiFiClientSecure;
    c.tls->setInsecure();                // blocklist isn't secret -> skip cert pinning
#if defined(ESP8266)
    c.tls->setBufferSizes(8192, 1024);   // trim BearSSL RAM (core default is 16384/512)
#else
    c.tls->setHandshakeTimeout(15);      // seconds; the default (120 s) would outlast the watchdog
#endif
    ok = c.http->begin(*c.tls, url);
  } else {
    c.plain = new WiFiClient;
    ok = c.http->begin(*c.plain, url);
  }
  if (!ok) { closeConn(c); why = "無法連線"; return false; }
  if (!inTask) feedWdt();                // the watchdog watches the loop task only
  const int code = c.http->GET();
  if (!inTask) feedWdt();
  if (code != HTTP_CODE_OK) { closeConn(c); why = "下載失敗（HTTP " + String(code) + "）"; return false; }
  c.len = c.http->getSize();
  return true;
}
// Loop: /blocklist.new -> live list, with the index collected while checking it.
static void installNewList(uint32_t hash, bool ixOk) {
  if (blocklist) blocklist.close();
  LittleFS.remove(BLOCKLIST_PATH);
  LittleFS.rename("/blocklist.new", BLOCKLIST_PATH);
  noteListUpdate(hash);
  cacheFlush();                          // new list: earlier "allowed" answers may now be cloaked trackers
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  tuneBlocklistFile();
  numHashes = blocklist ? blocklist.size() / HASH_BYTES : 0;
  bool ok = ixOk && numHashes;
  if (ok) {                              // one 20 KB read instead of 4096 seeks
    File f = LittleFS.open("/blocklist.idx", "r");
    ok = f && f.size() == sizeof(blIndex) && f.read((uint8_t*)blIndex, sizeof(blIndex)) == sizeof(blIndex);
    if (f) f.close();
  }
  if (ok) {
    memset(cacheValid, 0, sizeof(cacheValid));
    // spot check against the file (9 seeks): any mismatch -> rebuild the classic way
    uint8_t e[HASH_BYTES];
    for (int i = 0; ok && i <= INDEX_ENTRIES; i += INDEX_ENTRIES / 8) {
      const int k = i ? i - 1 : 0;       // entries 0, 511, 1023, ... and the last one
      const uint32_t pos = (uint32_t)((uint64_t)k * (numHashes - 1) / (INDEX_ENTRIES - 1));
      blocklist.seek(pos * HASH_BYTES);
      ok = blocklist.read(e, HASH_BYTES) == HASH_BYTES && !memcmp(e, blIndex[k], HASH_BYTES);
    }
    if (!ok) Serial.println("[remote] collected index did not match the file; rebuilding");
  }
  if (!ok) buildFlashIndex();
  LittleFS.remove("/blocklist.idx");
}
// Loop: read the body into /blocklist.new (DNS served between chunks), check it, swap it in.
// Closes the connection. The live list stays in use unless there is no room for two copies.
static bool receiveList(ListConn& c) {
  const int len = c.len;
  beginBlocklistSwap(len > 0 ? (size_t)len : 0);
  File f = LittleFS.open("/blocklist.new", "w");
  if (!f) { closeConn(c); updateStatus = "無法寫入儲存空間"; if (!swapKeptLive) reopenBlocklist(); return false; }
  // static: keeps ~1 KB off the loop stack, since serviceDns() runs from inside this loop
  static uint8_t b[1024];
  WiFiClient* stream = c.http->getStreamPtr(); size_t total = 0; uint32_t idle = millis();
  bool writeErr = false, timedOut = false;
  const uint32_t t0 = millis();
  size_t shown = 0;
  while (c.http->connected() && (len < 0 || (int)total < len)) {
    serviceDns();                        // the download used to stop all DNS for 10-30 s
    // The dashboard too (it was unreachable for the ~25 s body). Safe here: this runs from the
    // loop, never from a web handler, and the handlers that touch the list files refuse while
    // verState != VER_IDLE (upload: "清單正在背景更新"; 立即下載: busy). Low heap -> busyReply().
    web.handleClient();
    if (len > 0 && total - shown >= (size_t)len / 10) {   // progress for the dashboard, every 10 %
      shown = total;
      updateStatus = "下載新清單中… " + String((unsigned)(total * 100ULL / (size_t)len)) + "%";
    }
    size_t avail = stream->available();
    if (avail) {
      int n = stream->readBytes(b, avail > sizeof(b) ? sizeof(b) : avail);
      if (n > 0) {
        if (f.write(b, n) != (size_t)n) { writeErr = true; break; }
        total += n; idle = millis();
      }
    } else {
      if (millis() - idle > 15000) { timedOut = true; break; }
      delay(2);
    }
  }
  f.close(); closeConn(c);               // TLS memory is back before the index buffer is taken
  const uint32_t t1 = millis();
  String why; bool ok = false;
  if (writeErr) why = "儲存空間不足（已寫入 " + String((unsigned)total) + " B）";
  else if (timedOut) why = "下載逾時中斷（" + String((unsigned)total) + " B）";
  else {
    // The new index goes to a 20 KB file, not RAM: after the download the heap is fragmented
    // (largest free block ~17 KB measured 2026-12-05), so one 20 KB buffer is often refused.
    LittleFS.remove("/blocklist.idx");
    File ixf = LittleFS.open("/blocklist.idx", "w");
    if (ixf) ixf.setBufferSize(512);
    bool ixOk = false; uint32_t h = 0;
    static uint8_t vb[HASH_BYTES * 100];
    ok = checkListFile("/blocklist.new", len > 0 ? (size_t)len : total, why, h, vb, sizeof(vb), true,
                       ixf ? &ixf : nullptr, &ixOk);
    if (ixf) ixf.close();
    const uint32_t t2 = millis();
    if (ok) installNewList(h, ixOk);
    else LittleFS.remove("/blocklist.idx");
    Serial.printf("[remote] body %lu ms, check %lu ms, swap %lu ms, index %s, loop stack left %u B\n",
                  (unsigned long)(t1 - t0), (unsigned long)(t2 - t1), (unsigned long)(millis() - t2),
                  ixOk ? "collected" : "rebuilt", (unsigned)uxTaskGetStackHighWaterMark(nullptr));
  }
  if (!ok) {
    LittleFS.remove("/blocklist.new");
    Serial.printf("[swap] rejected: %s%s\n", why.c_str(), swapKeptLive ? " (kept current list)" : "");
    if (!swapKeptLive) reopenBlocklist();
  }
  updateStatus = ok ? ("成功：" + String(numHashes) + " 個網域")
                    : ("已拒絕：" + why + (swapKeptLive ? "（保留目前清單）" : ""));
  Serial.printf("[remote] %s\n", updateStatus.c_str());
  return ok;
}

// ---------- background list job ----------
// Scheduled checks, the connection for a download they lead to, the 5-minute retry and the
// dashboard's 立即下載 all start here. The job does the blocking network calls (manifest.txt, or
// blocklist.ver where there is no manifest; settings.txt when it changed; the connect + GET of the
// list); the loop applies the settings and reads the list body (see "list download" above).
enum : uint8_t { JOB_SCHEDULED = 0, JOB_RETRY, JOB_MANUAL };
static volatile bool jobDownloaded = false;    // this job connected for a full download
static String verUrl;                          // set by the loop before the task starts
static uint8_t jobKind = JOB_SCHEDULED;
static bool jobAllowFull = false;              // may a URL without .ver be downloaded now?
static String jobWhy;                          // written by the task, read once verState is final
static ListConn jobConn;                       // opened by the task, read and closed by the loop
static uint32_t lastFullFetchMs = 0;           // last full download attempt
enum : uint8_t { SET_NONE = 0, SET_READY, SET_FAILED };
static uint8_t  jobSet = SET_NONE;             // settings.txt: SET_READY = in /cloud.new, hash checked
static uint32_t jobSetHash = 0;                // its hash from the manifest
static int      jobSetCode = 0;                // HTTP status / fetchSmall() error, -9 = hash mismatch
static bool     jobManifest = false;           // the manifest was read

static void listTask(void*) {
  uint32_t mList, mSet;
  const uint8_t man = readManifest(verUrl, mList, mSet);
  jobManifest = man == VER_SAME;
  if (jobManifest && mSet && mSet != cloudHash) {        // the cloud settings changed
    uint32_t h = 0;
    jobSetHash = mSet;
    jobSetCode = fetchSmall(siblingUrl(verUrl, "settings.txt"), nullptr, "/cloud.new", &h);
    if (jobSetCode == HTTP_CODE_OK && h != mSet) jobSetCode = -9;   // e.g. read while being replaced
    jobSet = jobSetCode == HTTP_CODE_OK ? SET_READY : SET_FAILED;
  }
  uint8_t st;
  if (jobKind != JOB_SCHEDULED) st = VER_CHANGED;        // 立即下載 / retry: always download
  else if (man == VER_SAME) st = !mList ? VER_ERROR : listHash && mList == listHash ? VER_SAME : VER_CHANGED;
  else if (man == VER_NONE) st = remoteListCheck(verUrl, true);
  else st = VER_ERROR;
  if (st == VER_CHANGED || (st == VER_NONE && jobAllowFull)) {
    jobDownloaded = true;
    st = openList(verUrl, jobConn, jobWhy, true) ? VER_STREAM : VER_FAILED;
  }
  Serial.printf("[remote] job: state %u, task stack left %u B\n", st, (unsigned)uxTaskGetStackHighWaterMark(nullptr));
  verState = st;                         // last: the loop reads the results only after this
  vTaskDelete(nullptr);
}

// A check skipped for want of memory, or during a flood, is not left for the next slot (for a
// daily update that is tomorrow): pollScheduledFetch() retries it once the flood has been over for
// 60 s. After a flood the WiFi driver can keep the heap at 30-48 KB (largest block 14-17 KB) for
// as long as the box runs - short of a download's 50 KB / 20 KB - and re-associating frees it at
// once (back to ~75 KB within 1 s). The kick costs ~1 s of DNS, so it is done only when a download
// waits for the memory, never just because the heap is low (a kick 2 minutes after every flood
// lost 2.9% of the queries right after it; 2026-12-06 extreme tests).
static bool listWantsMemory = false;
static uint8_t memKicks = 0;             // kicks for one check: at most 3, 10 minutes apart
static uint32_t lastMemKick = 0;
static bool startListJob(const String& url, uint8_t kind) {
  if (verState != VER_IDLE) return false;  // a job is still running or not yet handled
  if (kind != JOB_RETRY) memKicks = 0;
  // TLS needs ~45 KB in total (largest piece ~17 KB) + 8 KB task stack, all returned when the
  // task ends. Normal: ~78 KB free, largest block ~25 KB (measured 2026-12-05; full downloads
  // work there).
  if (ESP.getFreeHeap() < 50000 || ESP.getMaxAllocHeap() < 20000) {
    Serial.printf("[remote] check skipped, heap %u / block %u\n", ESP.getFreeHeap(), ESP.getMaxAllocHeap());
    listWantsMemory = true;
    return false;
  }
  // A query flood: the heap can pass the test above and still fail the handshake a moment later
  // ("BIGNUM - Memory allocation failed", 2026-12-06 stress test), and the TLS buffers then come
  // out of what the WiFi driver needs to receive.
  if (kind != JOB_MANUAL && lastOverflowMs && millis() - lastOverflowMs < 10000UL) {
    Serial.println("[remote] check skipped: query flood");
    listWantsMemory = true;
    return false;
  }
  listWantsMemory = false;
  verUrl = url; verUrl.trim();
  if (!verUrl.length()) { updateStatus = "尚未設定網址"; return false; }
  jobKind = kind;
  jobAllowFull = updateAtMin >= 0 || !lastFullFetchMs || millis() - lastFullFetchMs >= updateIntervalH * 3600000UL;
  jobDownloaded = false; jobWhy = "";
  jobSet = SET_NONE; jobManifest = false;
  verState = VER_BUSY;
  // 8 KB: the job peaked at ~4.3 KB of stack (TLS handshakes; measured 2026-12-05)
  if (xTaskCreate(listTask, "listjob", 8192, nullptr, 1, nullptr) != pdPASS) { verState = VER_IDLE; return false; }
  return true;
}
static void scheduledFetch(const String& url) { startListJob(url, JOB_SCHEDULED); }

// A scheduled download that fails (e.g. it ran while the cloud was replacing the release asset,
// which briefly 404s) is retried once 5 minutes later instead of waiting for the next slot.
static uint32_t fetchRetryAt = 0;
static void applyTxPower();
static void pollScheduledFetch() {         // loop: act on a finished background job
  if (listWantsMemory && !fetchRetryAt && verState == VER_IDLE &&
      !(lastOverflowMs && millis() - lastOverflowMs < 60000UL)) {
    const uint32_t now = millis();
    if (ESP.getFreeHeap() >= 50000 && ESP.getMaxAllocHeap() >= 20000) {
      listWantsMemory = false;
      fetchRetryAt = now | 1;
    } else if (memKicks < 3 && (!lastMemKick || now - lastMemKick > 600000UL)) {
      listWantsMemory = false;
      memKicks++;
      lastMemKick = now;
      Serial.printf("[remote] a download waits for memory (heap %u B, block %u B) -> re-kicking WiFi, retry in 20 s\n",
                    ESP.getFreeHeap(), ESP.getMaxAllocHeap());
      WiFi.reconnect(); applyTxPower();
      fetchRetryAt = (now + 20000UL) | 1;
    }
  }
  if (fetchRetryAt && (int32_t)(millis() - fetchRetryAt) >= 0 && verState == VER_IDLE) {
    fetchRetryAt = 0;
    Serial.println("[remote] retrying the skipped or failed check");
    if (!startListJob(updateUrl, JOB_RETRY) && !listWantsMemory) Serial.println("[remote] retry could not start; next scheduled check");
    return;
  }
  const uint8_t st = verState;
  if (st == VER_BUSY || st == VER_IDLE) return;
  if (jobDownloaded) lastFullFetchMs = millis();
  if (jobManifest) cloudCheckedAt = clockValid() ? time(nullptr) : 0;
  if (jobSet == SET_READY) applyCloudSettings(jobSetHash);
  else if (jobSet == SET_FAILED) {
    LittleFS.remove("/cloud.new");
    cloudErr = jobSetCode == -9 ? String("內容和版本不符，下次檢查再試")
             : "下載失敗（" + (jobSetCode > 0 ? "HTTP " + String(jobSetCode) : String("連線錯誤 ") + String(jobSetCode)) + "），下次檢查再試";
    Serial.printf("[cloud] settings.txt: %s\n", cloudErr.c_str());
  }
  jobSet = SET_NONE;
  const uint8_t kind = jobKind;
  switch (st) {
    case VER_ERROR: Serial.println("[remote] .ver check failed; next check"); break;
    case VER_NONE:  Serial.println("[remote] no .ver at this URL; full download not due yet"); break;
    case VER_SAME:
      listCheckedAt = clockValid() ? time(nullptr) : 0; saveListInfo();
      updateStatus = "已是最新：" + String(numHashes) + " 個網域";
      Serial.printf("[remote] unchanged (%08lx)\n", (unsigned long)listHash);
      break;
    case VER_STREAM:                       // verState stays non-idle while reading: uploads wait
      updateStatus = "下載新清單中…";
      if (!receiveList(jobConn) && kind == JOB_SCHEDULED) fetchRetryAt = (millis() + 300000UL) | 1;
      break;
    default:                               // VER_FAILED: nothing changed on flash
      updateStatus = jobWhy + "（保留目前清單）";
      Serial.printf("[remote] %s\n", updateStatus.c_str());
      if (kind == JOB_SCHEDULED) fetchRetryAt = (millis() + 300000UL) | 1;   // 0 = no retry pending
      break;
  }
  verState = VER_IDLE;
}

// ---------- firmware OTA (browser upload of firmware.bin -> reboot) ----------
static bool fwAuthOk = false;
static bool fwSlotOk = false;
static void handleFwUpdateDone() {
  if (!fwAuthOk) { web.requestAuthentication(); return; }
  if (!fwSlotOk) { web.send(400, TXT, "目前使用單一分區表（大封鎖清單模式），不支援無線韌體更新，請接 USB 燒錄"); return; }
  bool ok = !Update.hasError();
  web.send(ok ? 200 : 500, TXT, ok ? "成功，重新開機中" : "韌體更新失敗");
  if (ok) { delay(300); ESP.restart(); }
}
static void handleFwUpload() {
  HTTPUpload& u = web.upload();
  if (u.status == UPLOAD_FILE_START) {
    fwAuthOk = web.header(CSRF_HEADER) == CSRF_VALUE && web.authenticate(WEB_USER, WEB_PASS);
    if (!fwAuthOk) { Serial.println("[fw-ota] auth/CSRF check failed, rejecting flash"); return; }
    fwSlotOk = hasOtaSlot();
    if (!fwSlotOk) { Serial.println("[fw-ota] single-app partition table: no OTA slot"); return; }
    Serial.printf("[fw-ota] %s\n", u.filename.c_str());
#if defined(ESP8266)
    // The ESP8266 Updater stages the image at (end of sketch space - size) and needs a
    // real size up front: UPDATE_SIZE_UNKNOWN overflows the sector rounding to 0, which
    // would stage the image on top of the LittleFS partition. Use the free sketch
    // space instead, exactly like the core's own WebUpdate example.
    uint32_t sz = (ESP.getFreeSketchSpace() - 0x1000) & 0xFFFFF000;
    if (!Update.begin(sz)) Update.printError(Serial);
#else
    if (!Update.begin(UPDATE_SIZE_UNKNOWN)) Update.printError(Serial);
#endif
  } else if (u.status == UPLOAD_FILE_WRITE) {
    serviceDns();                        // keep DNS resolving + feed WDT even on rejected uploads
    if (!fwAuthOk || !fwSlotOk) return;
    if (Update.write(u.buf, u.currentSize) != u.currentSize) Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_END) {
    if (!fwAuthOk || !fwSlotOk) return;
    if (Update.end(true)) Serial.printf("[fw-ota] %u bytes OK\n", u.totalSize);
    else Update.printError(Serial);
  } else if (u.status == UPLOAD_FILE_ABORTED) {
    if (!fwAuthOk || !fwSlotOk) return;
#if defined(ESP8266)
    Update.end(false);   // the ESP8266 Updater has no abort(): end(false) resets the
                         // updater state without staging the image
#else
    Update.abort();
#endif
    Serial.println("[fw-ota] aborted");
  }
}

// ---------- WiFi provisioning (captive portal) ----------
// Try provisioned NVS creds first, then the compile-time secrets.h creds as a
// fallback (so the maintainer's own device + source builders keep working).
// Newly entered portal credentials start with ok=false so a typo re-opens the portal
// after ~1 minute instead of retrying forever; once connected at least once (ok=true),
// the device retries forever across power outages / router reboots without opening an AP.
static bool hasCreds() {
  prefs.begin("wifi", true); bool nvs = prefs.getString("ssid", "").length() > 0; prefs.end();
  return nvs || (WIFI_SSID && *WIFI_SSID && strcmp(WIFI_SSID, "YOUR_WIFI_SSID") != 0);
}
static bool credsVerified() {
  prefs.begin("wifi", true);
  bool nvs = prefs.getString("ssid", "").length() > 0;
  bool ok  = nvs ? prefs.getBool("ok", true) : true;
  prefs.end();
  return ok;
}
#if CONFIG_IDF_TARGET_ESP32C3 && !defined(WIFI_TX_POWER)
static wifi_power_t c3TxPower = WIFI_POWER_8_5dBm;   // avoids C3 SuperMini 19.5 dBm zombie packet-loss & cold-boot brownout
#endif
static void applyTxPower() {
#if defined(WIFI_TX_POWER) && !defined(ESP8266)
  WiFi.setTxPower((wifi_power_t)WIFI_TX_POWER);
#elif CONFIG_IDF_TARGET_ESP32C3
  WiFi.setTxPower(c3TxPower);
#endif
}
static bool connectWiFi() {
  prefs.begin("wifi", true);
  String ss = prefs.getString("ssid", "");
  String pw = prefs.getString("pass", "");
  prefs.end();
  const char* ssid = ss.length() ? ss.c_str() : WIFI_SSID;
  const char* pass = ss.length() ? pw.c_str() : WIFI_PASS;
  if (!ssid || !*ssid || strcmp(ssid, "YOUR_WIFI_SSID") == 0) return false;  // unconfigured
  Serial.printf("WiFi: connecting to \"%s\"%s\n", ssid, ss.length() ? " (provisioned)" : " (secrets.h)");
  WiFi.mode(WIFI_STA);
  WiFi.setHostname("c3adblock");
  WiFi.setSleep(false);
#if CONFIG_IDF_TARGET_ESP32C3 && !defined(WIFI_TX_POWER)
  // Start at 8.5 dBm first: C3 SuperMini boards at 19.5 dBm often associate (WL_CONNECTED)
  // yet drop >80% of UDP packets from ceramic-antenna reflection / power ripple, freezing
  // the whole LAN right after power-on. Only step up to 13 dBm if 8.5 dBm is out of range.
  c3TxPower = WIFI_POWER_8_5dBm;
  WiFi.begin(ssid, pass);
  applyTxPower();
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 15000) { feedWdt(); delay(250); Serial.print("."); }
  Serial.println();
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("WiFi: 8.5 dBm didn't connect, trying 13 dBm");
    c3TxPower = WIFI_POWER_13dBm;
    WiFi.disconnect(); delay(200); WiFi.begin(ssid, pass); applyTxPower();
    t0 = millis();
    while (WiFi.status() != WL_CONNECTED && millis() - t0 < 20000) { feedWdt(); delay(250); Serial.print("."); }
    Serial.println();
  }
#else
  WiFi.begin(ssid, pass);
  applyTxPower();
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) { feedWdt(); delay(250); Serial.print("."); }
  Serial.println();
#endif
  return WiFi.status() == WL_CONNECTED;
}

static void handlePortalRoot() {
  String html =
    "<!doctype html><html lang=zh-Hant><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
    "<title>C3 廣告封鎖器 設定</title>"
    "<body style='font:16px system-ui,\"Microsoft JhengHei\",\"PingFang TC\",sans-serif;max-width:420px;margin:36px auto;padding:0 16px;background:#0d1117;color:#c9d1d9'>"
    "<h2>&#128737; C3 廣告封鎖器 &mdash; WiFi 設定</h2>"
    "<p style='color:#8b949e'>選擇你的 WiFi 並輸入密碼，裝置會重新開機並連上它。<br>只支援 2.4 GHz WiFi。</p>"
    "<form method=POST action=/wifisave>"
    // A real <select> is usable on every phone; the datalist this used to be
    // renders an affordance in several in-app browsers but no list, so picking
    // a network looked impossible. Typing the name still covers hidden APs.
    "<select name=s style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>" + portalOpts + "</select>"
    "<input name=s2 placeholder='或直接輸入 WiFi 名稱（隱藏網路用）' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<input name=p type=password placeholder='WiFi 密碼' style='width:100%;box-sizing:border-box;padding:11px;margin:6px 0;border-radius:6px;border:1px solid #30363d;background:#161b22;color:#c9d1d9'>"
    "<button style='width:100%;padding:12px;margin-top:8px;border-radius:6px;border:0;background:#3fb950;color:#000;font-weight:600;cursor:pointer'>連線</button>"
    "</form></body>";
  web.send(200, "text/html; charset=utf-8", html);
}
static void handleWifiSave() {
  String ss = web.arg("s2"); ss.trim();          // typed name wins
  if (!ss.length()) ss = web.arg("s");           // ...otherwise the picked one
  String pw = web.arg("p");
  if (!ss.length()) { web.send(400, TXT, "請選擇或輸入 WiFi 名稱"); return; }
  prefs.begin("wifi", false); prefs.putString("ssid", ss); prefs.putString("pass", pw); prefs.putBool("ok", false); prefs.end();
  web.send(200, "text/html; charset=utf-8", "<!doctype html><html lang=zh-Hant><meta charset=utf-8><meta name=viewport content='width=device-width,initial-scale=1'>"
                             "<body style='font:16px system-ui,\"Microsoft JhengHei\",\"PingFang TC\",sans-serif;text-align:center;margin-top:60px;padding:0 16px'>"
                             "&#9989; 已儲存，正在重新開機並連上 <b>" + htmlEscape(ss) + "</b>&hellip;<br><br>"
                             "請把手機切回你平常用的 WiFi，再到 <b>c3adblock.local</b> 打開管理頁面。<br><br>"
                             "<span style='color:#888'>如果約 1 分鐘後又出現 C3-AdBlock 熱點，表示密碼錯誤或連不上，請重新設定。</span></body>");
  delay(900); ESP.restart();
}
// Never returns — blocks in the portal loop until creds are saved (then reboots).
static void startConfigPortal() {
  // Bring the radio up before the first scan. An unconfigured device gets here
  // straight from connectWiFi() without any WiFi call, and the first scan right
  // after boot can come back empty - which left the network list with no
  // entries at all. Start the station, then retry a few times.
  WiFi.mode(WIFI_STA);
  delay(200);
  int n = 0;
  for (int attempt = 1; attempt <= 3 && n <= 0; attempt++) {
    if (attempt > 1) delay(700);
    n = WiFi.scanNetworks();
    Serial.printf("[setup] scan %d/3: %d networks\n", attempt, n);
  }
  portalOpts = "<option value=''>-- 選擇你的 WiFi --</option>";
  String seen[15]; int uniqueCount = 0;
  for (int i = 0; i < n && uniqueCount < 15; i++) {
    const String s = WiFi.SSID(i);
    if (!s.length()) continue;                   // skip hidden (empty) SSIDs
    bool dup = false;
    for (int j = 0; j < uniqueCount; j++) if (seen[j] == s) { dup = true; break; }
    if (dup) continue;
    seen[uniqueCount++] = s;
    const String esc = htmlEscape(s);
    portalOpts += "<option value='" + esc + "'>" + esc + "</option>";
  }
  WiFi.scanDelete();                             // free scan result buffer
  uint8_t mac[6]; WiFi.macAddress(mac);
  char ap[24]; snprintf(ap, sizeof(ap), "C3-AdBlock-%02X%02X", mac[4], mac[5]);
  WiFi.mode(WIFI_AP); WiFi.softAP(ap);
#if !defined(ESP8266)
  WiFi.setTxPower(WIFI_POWER_8_5dBm);          // the phone is right next to it; also avoids the
#endif                                         // C3 SuperMini antenna quirk that hides the AP (#50)
  IPAddress apIP = WiFi.softAPIP();
  dnsPortal.start(53, "*", apIP);              // catch-all -> phones pop the captive portal
  web.on("/", handlePortalRoot);
  web.on("/wifisave", HTTP_POST, handleWifiSave);
  web.onNotFound(handlePortalRoot);            // any captive-portal probe -> the form
  web.begin();
  Serial.printf("\n[setup] No WiFi. Join open network \"%s\" and a setup page pops up (or http://%s)\n",
                ap, apIP.toString().c_str());
  // A configured device that merely failed to join (router rebooting, weak signal) must not
  // get stuck here: if nobody is using the portal, reboot and retry WiFi every 3 minutes.
  const bool configured = hasCreds();
  uint32_t t0 = millis();
  while (true) {
    feedWdt();
    dnsPortal.processNextRequest(); web.handleClient(); delay(2);
    if (WiFi.softAPgetStationNum() > 0) t0 = millis();          // someone is setting it up
    if (configured && millis() - t0 > 180000UL) { Serial.println("[setup] retrying WiFi"); ESP.restart(); }
  }
}

// On-board user LED, driven to its OFF level at boot so the box sits dark next to the router.
// C3 SuperMini: blue LED on GPIO8, active-low -> HIGH is off. On boards with an addressable
// RGB LED on GPIO8 (e.g. ESP32-C3-DevKitM-1) a steady HIGH data line leaves it dark too.
// The red POWER LED on most boards is wired straight to 3.3 V and cannot be switched by
// firmware. -DSTATUS_LED_PIN=-1 leaves the pin alone; -DSTATUS_LED_OFF=LOW for active-high LEDs.
#ifndef STATUS_LED_PIN
#if CONFIG_IDF_TARGET_ESP32C3
#define STATUS_LED_PIN 8
#else
#define STATUS_LED_PIN -1
#endif
#endif
#ifndef STATUS_LED_OFF
#define STATUS_LED_OFF HIGH
#endif

void setup() {
#if STATUS_LED_PIN >= 0
  pinMode(STATUS_LED_PIN, OUTPUT); digitalWrite(STATUS_LED_PIN, STATUS_LED_OFF);
#endif
  Serial.begin(115200);
#if CONFIG_IDF_TARGET_ESP32C3 && ARDUINO_USB_CDC_ON_BOOT
  // Never stall on USB CDC when a host (PC, router USB port) is attached but nobody reads.
  // NOT 0: HWCDC::write() counts its retries down from this value, and 0 - 1 wraps to
  // 4294967295, so with 0 the first print that filled the buffer waited forever — measured
  // 2026-12-03: every boot after an esptool reset hung until the 90 s task watchdog rebooted.
  // 2 ms gives up almost at once and marks the CDC disconnected, so later prints just drop.
  Serial.setTxTimeoutMs(2);
#endif
  delay(400);                            // let 5V/3.3V rails settle after power-on plug bounce before RF/flash init
  Serial.println("\n[c3-adblock] booting");
  startWdt();                            // guard boot/WiFi init too, so a power-on glitch can't hang forever
  // Credentials live in our own "wifi" Preferences namespace; stop the WiFi driver from also
  // writing its config to flash on every WiFi.begin(), since a configured box now retries
  // forever while the router is down.
  WiFi.persistent(false);
#if defined(ESP8266)
  if (!LittleFS.begin()) Serial.println("LittleFS FAILED");  // ESP8266's begin() takes no args and auto-formats
#else
  if (!LittleFS.begin(true)) Serial.println("LittleFS FAILED");
#endif
  loadBootReason();
  Serial.printf("last reset: %s\n", bootReason.c_str());
  blocklist = LittleFS.open(BLOCKLIST_PATH, "r");
  tuneBlocklistFile();
  if (blocklist) {
    numHashes = blocklist.size() / HASH_BYTES;
    Serial.printf("blocklist: %u domains\n", numHashes);
    buildFlashIndex();
  }
  cacheInit();                           // before upstreamLoad(): it flushes the cache
  loadCustom(); loadAllow(); loadCloud(); loadBanned(); loadUpdateCfg(); loadListInfo(); upstreamLoad(); initBypass();
  Serial.printf("custom: %d, banned: %d\n", numCustom, numBanned);
  Serial.printf("[mem] free heap %u bytes\n", (unsigned)ESP.getFreeHeap());

  // Hold BOOT at power-on to wipe saved WiFi and force the setup portal.
#if defined(ESP8266)
  const int BOOT_PIN = 0;     // ESP8266 FLASH button (GPIO0)
#elif CONFIG_IDF_TARGET_ESP32C3
  const int BOOT_PIN = 9;     // C3 BOOT button
#else
  const int BOOT_PIN = 0;     // classic ESP32 BOOT button (GPIO9 is a flash pin there)
#endif
  pinMode(BOOT_PIN, INPUT_PULLUP);
  if (digitalRead(BOOT_PIN) == LOW) { delay(60);
    if (digitalRead(BOOT_PIN) == LOW) { prefs.begin("wifi", false); prefs.clear(); prefs.end();
      Serial.println("[setup] BOOT held -> cleared saved WiFi"); } }

  // The setup portal is ONLY for a device that has never been given WiFi credentials (or had
  // them wiped with the BOOT button above). A configured device keeps retrying until it joins:
  // it used to fall into the portal after ~50 s (e.g. when the router was itself still
  // rebooting) and serve no DNS for 3+ minutes, which took the whole home network down
  // whenever this box is the LAN's DNS server.
  if (!hasCreds()) startConfigPortal();      // never returns: reboots once creds are saved
  const bool verified = credsVerified();
  const uint32_t bootWifiStart = millis();
  for (uint32_t attempt = 1; !connectWiFi(); attempt++) {
    if (!verified) {
      Serial.println("[wifi] new credentials failed to connect -> reopening setup portal");
      WiFi.disconnect();
      startConfigPortal();                   // wrong portal password? bring the AP back as promised
    }
    if (millis() - bootWifiStart > 180000UL) rebootWith("wifi boot timeout");
    Serial.printf("[wifi] attempt %lu failed, retrying in 5 s (hold BOOT at power-on to re-enter setup)\n", (unsigned long)attempt);
    WiFi.disconnect();
    for (int k = 0; k < 20; k++) { feedWdt(); delay(250); }
  }
  if (!verified) { prefs.begin("wifi", false); prefs.putBool("ok", true); prefs.end(); }
  Serial.printf("WiFi up: %s\n", WiFi.localIP().toString().c_str());
  captureDhcpDns();                             // save router DHCP DNS before overriding system DNS
  upstreamApply();                              // DHCP is up now (matters for "router" mode)
  Serial.printf("upstream DNS: %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
#if !defined(ESP8266)
  configTzTime(LOCAL_TZ, "time.cloudflare.com", "pool.ntp.org", "time.google.com");   // for the daily fetch time
#endif
  if (MDNS.begin("c3adblock")) { MDNS.addService("http", "tcp", 80); Serial.println("dashboard: http://c3adblock.local"); }

  otaEnabled = hasOtaSlot();
  const bool ota = otaEnabled;
  if (strcmp(WEB_PASS, "CHANGE_ME_WEB_PASSWORD") == 0 || (ota && strcmp(OTA_PASS, "CHANGE_ME_OTA_PASSWORD") == 0))
    Serial.println("[WARN] secrets.h still has placeholder WEB_PASS/OTA_PASS — those are public "
                    "(they're in the repo's example file). Set real values before trusting this "
                    "device on a network you don't fully control.");

  if (!udpStart()) rebootWith("dns port 53 unavailable");
#if defined(ESP8266)
  web.collectHeaders(CSRF_HEADER);       // ESP8266's collectHeaders is variadic
#else
  { const char* hdrs[] = { CSRF_HEADER }; web.collectHeaders(hdrs, 1); }
#endif  // needed for requireAuth()'s CSRF check
  web.on("/", []() { if (busyReply()) return; web.send_P(200, "text/html; charset=utf-8", PAGE); });
  web.on("/stats.json", handleStats);
  web.on("/ban", handleBan);
  web.on("/log.json", handleLog);
  web.on("/top.json", handleTop);
  web.on("/backup.txt", handleBackup);
  web.on("/restore", HTTP_POST, handleRestore);
  web.on("/addblock", []() {
    if (!requireAuth()) return;
    const int r = addCustom(web.arg("d"));
    if (r == 0) web.send(200, TXT, "ok");
    else if (r == 1) web.send(400, TXT, "不是有效的網域");
    else if (r == 2) web.send(400, TXT, "自訂封鎖已滿（最多 " + String(MAX_CUSTOM) + " 筆）");
    else web.send(400, TXT, "已經在自訂封鎖清單裡");
  });
  web.on("/unblock", []() { if (!requireAuth()) return; removeCustom(web.arg("d")); web.send(200, TXT, "ok"); });
  web.on("/allow", []() {
    if (!requireAuth()) return;
    const int r = addAllow(web.arg("d"));
    if (r == 0) web.send(200, TXT, "ok");
    else if (r == 1) web.send(400, TXT, "不是有效的網域");
    else if (r == 2) web.send(400, TXT, "白名單已滿（最多 " + String(MAX_ALLOW) + " 筆）");
    else web.send(400, TXT, "已經在白名單裡");
  });
  web.on("/unallow", []() { if (!requireAuth()) return; removeAllow(web.arg("d")); web.send(200, TXT, "ok"); });
  web.on("/pause", []() {                    // /pause?s=300  (0 or absent = indefinite)
    if (!requireAuth()) return;
    long s = web.hasArg("s") ? web.arg("s").toInt() : 0;
    if (s > MAX_PAUSE_S) s = MAX_PAUSE_S;  // s * 1000 must not overflow
    blockingOn = false;
    if (s > 0) { resumeAt = millis() + (uint32_t)s * 1000UL; if (!resumeAt) resumeAt = 1; }
    else resumeAt = 0;
    cloudPaused = false;                 // the dashboard's pause: the cloud won't end it
    web.send(200, TXT, "paused");
  });
  web.on("/resume", []() { if (!requireAuth()) return; blockingOn = true; resumeAt = 0; cloudPaused = false; cacheFlush(); web.send(200, TXT, "resumed"); });
  web.on("/forgetwifi", []() { if (!requireAuth()) return; web.send(200, TXT, "已清除 WiFi 設定，正在重新開機進入設定模式（熱點 C3-AdBlock-XXXX）");
    prefs.begin("wifi", false); prefs.clear(); prefs.end(); delay(500); ESP.restart(); });
  web.on("/upload", HTTP_POST, handleUploadDone, handleUpload);      // blocklist OTA (auth inside handleUpload)
  web.on("/update", HTTP_POST, handleFwUpdateDone, handleFwUpload);  // firmware OTA (auth inside handleFwUpload)
  web.on("/fetchnow", []() {             // starts a background download; the result shows in upstat
    if (!requireAuth()) return;
    if (!updateUrl.length()) { web.send(200, TXT, "尚未設定網址"); return; }
    if (startListJob(updateUrl, JOB_MANUAL)) { updateStatus = "背景下載中…"; web.send(200, TXT, "已開始在背景下載，約 30 秒後完成（DNS 照常運作）"); }
    else web.send(200, TXT, verState != VER_IDLE ? "正在檢查或下載中，請稍候再看結果"
                            : listWantsMemory ? "記憶體不足，稍後會自動重試（DNS 照常運作）" : "記憶體不足，請稍後再試");
  });
  web.on("/setupdate", []() {
    if (!requireAuth()) return;
    if (web.hasArg("u")) {
      String u = web.arg("u"); u.replace("\r", ""); u.replace("\n", ""); u.trim();
      updateUrl = u;
    }
    if (web.hasArg("at")) {              // "" = interval mode
      updateAtMin = parseHHMM(web.arg("at"));
      fetchDay = -1;                     // a time later today still fetches today
    }
    if (web.hasArg("h")) {               // 1 h .. 30 days (h * 3600000 must fit a uint32)
      const long h = web.arg("h").toInt();
      updateIntervalH = h < 1 ? 1 : (h > (long)MAX_UPDATE_INTERVAL_H ? MAX_UPDATE_INTERVAL_H : (uint32_t)h);
    }
    saveUpdateCfg(); web.send(200, TXT, "ok");
  });
  web.on("/setdns", []() {               // /setdns?ip=x.x.x.x | ?router=1 | ?reset=1 (built-in)
    if (!requireAuth()) return;
    upAlt = false;                       // a deliberate choice starts on the preferred resolver
    if (web.hasArg("reset")) upstreamMode = UP_BUILTIN;
    else if (web.hasArg("router")) upstreamMode = UP_ROUTER;
    else {
      IPAddress v;
      if (!v.fromString(web.arg("ip"))) { web.send(400, TXT, "不是有效的 IPv4 位址"); return; }
      if (!usableResolver(v)) { web.send(400, TXT, "0.0.0.0 或廣播位址不能當 DNS"); return; }
      if (v == WiFi.localIP()) { web.send(400, TXT, "這是本機的位址，請選擇其他 DNS"); return; }
      upstreamSaved = v; upstreamMode = UP_CUSTOM;
    }
    upstreamSave(); upstreamApply();
    Serial.printf("[dns] upstream -> %s (%s)\n", upstreamDns.toString().c_str(), upstreamSource);
    web.send(200, TXT, upstreamDns.toString());
  });
  web.begin();
  if (ota) {
    ArduinoOTA.setHostname("c3adblock");   // pio run -t upload --upload-port c3adblock.local
    ArduinoOTA.setPassword(OTA_PASS);      // network OTA was unauthenticated upstream
    ArduinoOTA.onStart([]() { if (blocklist) blocklist.close(); LittleFS.end(); });
    ArduinoOTA.onProgress([](unsigned int, unsigned int) { feedWdt(); });   // OTA runs inside one handle() call
    ArduinoOTA.begin();
  }
  Serial.printf("DNS :53 + dashboard :80%s up\n", ota ? " + OTA" : " (single-app, USB fw)");
}

// Once a second: WiFi supervision, expired-cache sweep, and low-memory guard. Recovers the
// cases that used to leave the box up-but-useless until someone power-cycled it.
// Ask the upstream resolver something on the box's own behalf (no client involved). The reply goes
// through handleUpstream() like a background cache refresh and refreshes lastUpReplyMs.
static void probeUpstream() {
  static const uint8_t Q[] = {10,'c','l','o','u','d','f','l','a','r','e',3,'c','o','m',0, 0,1, 0,1};   // cloudflare.com A IN
  memset(buf, 0, 12);
  buf[2] = 0x01; buf[5] = 1;                                   // RD, QDCOUNT = 1
  memcpy(buf + 12, Q, sizeof(Q));
  forwardUpstream(12 + sizeof(Q), 12 + sizeof(Q), 0, 0, 0);
}
static void watchHealth() {
  static uint32_t lastTick = 0, lostAt = 0, lastKick = 0, lowSince = 0;
  static bool wasUp = true;
  const uint32_t now = millis();
  if (now - lastTick < 1000) return;
  lastTick = now;
  uptimeMs();                            // keeps the 64-bit uptime's wrap counter current
  for (int i = 0; i < DNS_CACHE_SLOTS; i++)
    if (dcache[i].len && now - dcache[i].stored >= dcache[i].ttlMs + staleMs(dcache[i])) dcache[i].len = 0;

  const bool upNow = WiFi.status() == WL_CONNECTED;
  if (!upNow) {
    if (wasUp) { lostAt = lastKick = now; Serial.println("[wifi] disconnected"); }
    else if (now - lostAt > WIFI_LOST_REBOOT_S * 1000UL) rebootWith("wifi lost > 5 min");
    else if (now - lastKick > 30000UL) { lastKick = now; Serial.println("[wifi] reconnecting"); WiFi.reconnect(); applyTxPower(); }
  } else if (!wasUp) {
    Serial.printf("[wifi] back after %lus: %s\n", (unsigned long)((now - lostAt) / 1000), WiFi.localIP().toString().c_str());
    applyTxPower();
    captureDhcpDns();
    upAlt = false;                       // timeouts during the outage said nothing about the resolver
    upstreamApply();                     // DHCP may have handed out a different router DNS
  }
  wasUp = upNow;

  // Under load, one [diag] line on the serial port every 5 s (USB, so it still gets out when the
  // WiFi is saturated): queries handled, replies sent, send failures, ring overflows, upstream
  // timeouts, heap, WiFi, and the ARP table (valid entries / the last client's entry present).
  static uint32_t lastOvf = 0, dTick = 0, dQ = 0, dOk = 0, dFail = 0, dOvf = 0, dUpTo = 0, dCut = 0, dRst = 0;
  static uint8_t diagTail = 0;
  if (rxOverflow != lastOvf) { lastOvf = rxOverflow; lastOverflowMs = now ? now : 1; }
  if (++dTick >= 5) {
    dTick = 0;
    const uint32_t q = totalBlocked + totalAllowed;
    const uint32_t dq = q - dQ, dov = rxOverflow - dOvf;
    if (dq > 250 || dov) diagTail = 3;
    if (diagTail) {
      diagTail--;
      int arpN = 0; bool arpC = false;
#if !defined(ESP8266)
      LOCK_TCPIP_CORE();
      for (size_t i = 0; i < ARP_TABLE_SIZE; i++) {
        ip4_addr_t* aip; struct netif* anif; struct eth_addr* aeth;
        if (etharp_get_entry(i, &aip, &anif, &aeth)) { arpN++; if (aip && aip->addr == diagClient) arpC = true; }
      }
      UNLOCK_TCPIP_CORE();
#endif
      Serial.printf("[diag] q %lu sent %lu txfail %lu ovf %lu upto %lu heap %u blk %u wifi %d rssi %d arp %d client %s"
                    " loop %lu dns %lu web %lu cut %lu rst %lu\n",
                    (unsigned long)dq, (unsigned long)(txOk - dOk), (unsigned long)(txFail - dFail), (unsigned long)dov,
                    (unsigned long)(upTimeouts - dUpTo), (unsigned)ESP.getFreeHeap(), (unsigned)maxAllocHeap(),
                    (int)upNow, (int)WiFi.RSSI(), arpN, arpC ? "yes" : "NO", (unsigned long)loopMaxMs, (unsigned long)dnsGapMs,
                    (unsigned long)webMaxMs, (unsigned long)(webCuts - dCut), (unsigned long)(webRsts - dRst));
    }
    dQ = q; dOk = txOk; dFail = txFail; dOvf = rxOverflow; dUpTo = upTimeouts; dCut = webCuts; dRst = webRsts;
    loopMaxMs = 0; dnsGapMs = 0; webMaxMs = 0;   // per 5 s window
  }

  // Every 10 minutes, while nothing is in flight, move upstream queries to a new random source
  // port, so an off-path attacker can't learn one port and spoof replies to it for days.
  static uint32_t lastRebind = 0;
  if (now - lastRebind > 600000UL) {
    bool idle = true;
    for (int i = 0; i < MAX_PENDING && idle; i++) if (pend[i].used) idle = false;
    if (idle) { lastRebind = now; upRebind(); }
  }

  // Zombie WiFi: after a query flood exhausted memory (2026-12-04) the radio stayed "connected"
  // but passed no packets, and nothing noticed, because no query reached the box any more.
  // When neither a LAN query nor an upstream reply has been seen for 90 s, probe the resolver
  // every 30 s; 3 minutes of total silence -> re-associate the WiFi, 10 minutes -> reboot.
  static uint32_t lastProbe = 0, lastSilentKick = 0;
  if (upNow) {
    const uint32_t heard = (int32_t)(lastQueryRxMs - lastUpReplyMs) > 0 ? lastQueryRxMs : lastUpReplyMs;
    const uint32_t silent = now - heard;
    if (silent > 90000UL && now - lastProbe > 30000UL) { lastProbe = now; probeUpstream(); }
    // Fragmented heap (no block big enough for a WiFi receive buffer) + silence = deaf radio:
    // kick after 10 s, not the general 3 minutes (was 45 s: two 45 s outages in the 2026-12-06
    // 30-minute extreme test). Not while a list job runs (it fragments the heap on its own).
    const bool deaf = silent > 10000UL && maxAllocHeap() < 2048 && verState == VER_IDLE;
    // Memory still exhausted after a flood has ended (2026-12-06 30-minute extreme tests): the WiFi
    // driver kept the heap at ~10 KB with no block for a receive buffer, and the radio went deaf -
    // or half-deaf, letting a few queries in, so the silence rules never fired and it limped on for
    // 26 minutes. Re-associating frees it at once (heap back to ~80 KB within 1 s). During a flood
    // a low heap is normal and a kick would only add outages, so: no ring overflow for 10 s, no
    // list job, heap under 16 KB or no block over 4 KB, for 15 s in a row. After 3 kicks that
    // didn't bring the heap back over 40 KB, only every 10 minutes.
    static uint32_t stuckSince = 0;
    static uint8_t stuckKicks = 0;
    const uint32_t heapNow0 = ESP.getFreeHeap(), blkNow0 = maxAllocHeap();
    if (heapNow0 > 40960) stuckKicks = 0;
    const bool stuckLow = verState == VER_IDLE && !(lastOverflowMs && now - lastOverflowMs < 10000UL) &&
                          (heapNow0 < 16384 || blkNow0 < 4096);
    if (!stuckLow) stuckSince = 0;
    else if (!stuckSince) stuckSince = now | 1;
    const bool stuck = stuckSince && now - stuckSince > 15000UL;
    // (A heap that settles at 30-48 KB after a flood is left alone here: the radio works; only a
    // list download needs more, and pollScheduledFetch() frees it when one does.)
    if (silent > 600000UL) rebootWith("network silent 10 min");
    else if ((deaf && now - lastSilentKick > 60000UL) || (silent > 180000UL && now - lastSilentKick > 300000UL) ||
             (stuck && now - lastSilentKick > (stuckKicks < 3 ? 60000UL : 600000UL))) {
      lastSilentKick = now;
      if (stuck) {
        stuckSince = 0;
        if (stuckKicks < 255) stuckKicks++;
        Serial.printf("[health] memory still exhausted after the flood (heap %u B, block %u B) -> re-kicking WiFi\n",
                      (unsigned)heapNow0, (unsigned)blkNow0);
      } else {
        Serial.println(deaf ? "[health] no free block for a receive buffer and 10 s silent -> re-kicking WiFi"
                            : "[health] no LAN query and no upstream reply for 3 min -> re-kicking WiFi");
      }
      WiFi.reconnect(); applyTxPower();
    }
  }

  // Low-memory guards. A query flood makes the WiFi driver and lwIP hold receive buffers for as
  // long as it lasts, and most of the flood is dropped below this code, so it can't be told apart
  // by our own counters (2026-12-04, ~35k queries/s: the old 16 KB / 60 s rule rebooted the box
  // every minute and the outage never ended). Flood-low heap goes up and down; a leak only goes
  // down. So: under 6 KB for 60 s = really exhausted -> reboot; under 16 KB for 30 min = leak.
  static uint32_t critSince = 0, lastHeapLog = 0;
  const uint32_t heapNow = ESP.getFreeHeap();
  if (heapNow < 24576 && now - lastHeapLog >= 10000UL) {
    lastHeapLog = now;
    Serial.printf("[health] heap %u B, largest block %u B\n", (unsigned)heapNow, (unsigned)maxAllocHeap());
  }
  if (heapNow < LOW_HEAP_FLOOD_BYTES) {
    if (!critSince) critSince = now ? now : 1;
    else if (now - critSince > 60000UL) rebootWith("memory exhausted");
  } else critSince = 0;
  if (heapNow < LOW_HEAP_BYTES) {
    if (!lowSince) lowSince = now ? now : 1;
    else if (now - lowSince > 1800000UL) rebootWith("low memory 30 min");
  } else lowSince = 0;
}

void loop() {
  feedWdt();
  {
    static uint32_t loopLast = 0;
    const uint32_t n = millis();
    if (loopLast && n - loopLast > loopMaxMs) loopMaxMs = n - loopLast;
    loopLast = n;
  }
  if (!blockingOn && resumeAt && (int32_t)(millis() - resumeAt) >= 0) { blockingOn = true; resumeAt = 0; cloudPaused = false; cacheFlush(); }   // replies cached while paused skipped the CNAME check
  if (cloudPauseCheck && clockValid()) { cloudPauseCheck = false; cloudPauseApply(); }   // [pause] of the cloud settings
  if (otaEnabled) ArduinoOTA.handle();
#if !defined(ESP8266)
  {
    const bool f = floodNow();             // a reply that can't get out in time is reset
    web.budgetMs = f ? 300 : 20000;
    web.stallMs = f ? 300 : 8000;
  }
#endif
  web.handleClient();                    // heavy replies back off under memory pressure: busyReply()
  bool busy = handleUpstream();
  busy |= handleDns();
  watchHealth();
  pollScheduledFetch();
  if (updateUrl.length()) {               // remote blocklist auto-update
    // Once a second is plenty for minute-granular slots (this ran getLocalTime() twice on every
    // loop pass, ~2,000 times a second when idle).
    const uint32_t now = millis();
    static uint32_t lastSchedTick = 0;
    if (now - lastSchedTick >= 1000) {
      lastSchedTick = now;
      struct tm t;
      const bool clockOk = getLocalTime(&t, 0) && t.tm_year > 120;
      if (updateAtMin >= 0 && clockOk) {
        // Daily at a fixed local time. Booting after today's slot does not fetch at once: the list
        // on flash survives reboots, and the next slot comes tomorrow.
        const int mins = t.tm_hour * 60 + t.tm_min;
        if (fetchDay == -1) fetchDay = mins >= updateAtMin ? t.tm_yday : -2;
        if (t.tm_yday != fetchDay && mins >= updateAtMin) { fetchDay = t.tm_yday; lastCheckMs = now; scheduledFetch(updateUrl); }
      } else if (clockOk) {
        // "Every 1 hour" checks the 9-byte .ver every 15 minutes (at :05 :20 :35 :50): GitHub may
        // run the cloud build late, and whenever it publishes, the device has it within 15
        // minutes. Longer intervals check every N hours at hh:30. A full download happens only
        // when the list changed.
        static long lastSlot = -1;
        const long periodS = updateIntervalH == 1 ? 900 : (long)updateIntervalH * 3600;
        const long slot = (long)((time(nullptr) - (updateIntervalH == 1 ? 300 : 1800)) / periodS);
        if (lastSlot == -1) lastSlot = slot;   // booting: wait for the next slot
        if (slot != lastSlot) { lastSlot = slot; lastCheckMs = now; scheduledFetch(updateUrl); }
      } else {                               // no clock yet: every updateIntervalH hours since boot
        if (lastCheckMs == 0) lastCheckMs = now;   // skip an immediate fetch on boot
        else if (now - lastCheckMs >= updateIntervalH * 3600000UL) { lastCheckMs = now; scheduledFetch(updateUrl); }
      }
    }
  }
  if (!busy) delay(1);   // sleep only when idle: full speed under load, cool when quiet
}
