/* ESP32 side of the WireGuard benchmark.
 *
 * Every network test is done twice in the same run, one right after the other:
 *   "direct"    : plain UDP/TCP straight to the laptop's Wi-Fi IP (no VPN)
 *   "wireguard" : the same packets to 10.8.0.1, so they go through the WireGuard tunnel
 * Same board, same Wi-Fi, same moment, same laptop program: the only difference is the tunnel.
 *
 *   T0  set-up cost before any tunnel can exist: Wi-Fi join, getting the real time (NTP)
 *   T1  speed of the WireGuard library's own crypto on this ESP32 (X25519, ChaCha20-Poly1305)
 *   T2  100 tunnel set-ups (handshakes): time, failures, heap used, heap lost per reconnect
 *   T3  round-trip time, direct vs WireGuard, UDP and TCP, 64 and 1023 bytes
 *   T4  throughput, direct vs WireGuard: TCP upload speed, UDP packet rate and loss
 *   T5  clock dependency: a handshake with a wrong clock, then with the clock fixed
 *   T7  memory and flash
 *
 * Output: "BENCH,id,metric,n,mean,median,p95,std,min,max,unit" lines (same format as the VPN and
 * TLS benchmarks) and "HEAP,..." lines (one per T2 cycle). Save a run with ../capture_esp32_bench.py.
 *
 * Board: ESP32 Dev Module, 240 MHz, arduino-esp32 core 2.0.17 (see README: the WireGuard-ESP32
 * library does not compile on core 3.x).
 */
#include <WiFi.h>
#include <WiFiUdp.h>
#include <time.h>
#include <sys/time.h>
#include "esp_heap_caps.h"
#include "esp_timer.h"
#include "esp_system.h"
#include "esp_arduino_version.h"
#include "config.h"
#include "bench_types.h"
#if WG_ENABLED
#include <WireGuard-ESP32.h>
#include "wg_keys.h"   // made by laptop/setup_wireguard.sh
#endif

#define TASK_STACK_SIZE 32768

#if WG_ENABLED && WG_BENCH_LIB_CRYPTO
// The WireGuard-ESP32 library's own crypto (its crypto/refc/ folder, plain C).
// Declared here so T1 times exactly the code the tunnel uses.
extern "C" {
int  x25519(uint8_t out[32], const uint8_t scalar[32], const uint8_t point[32], int clamp);
void chacha20poly1305_encrypt(uint8_t* dst, const uint8_t* src, size_t src_len, const uint8_t* ad, size_t ad_len,
                              uint64_t nonce, const uint8_t* key);
bool chacha20poly1305_decrypt(uint8_t* dst, const uint8_t* src, size_t src_len, const uint8_t* ad, size_t ad_len,
                              uint64_t nonce, const uint8_t* key);
}
#endif

static IPAddress lanIp, wgIp, espWgIp;
static WiFiUDP   udp;
static uint32_t  probeSeq = 0;
static uint32_t  heapFreeBeforeWireGuard = 0;   // free heap before the first wg.begin()
static float     tunnelHeapCostMedian = 0;      // from T2

#if WG_ENABLED
static WireGuard wg;
static bool      wgOn = false;
#endif

// ============================================================================
// Statistics and output (same format as the VPN and TLS benchmarks)
// ============================================================================
static void reportStats(const char* id, const char* name, const Stats& s, const char* unit) {
  Serial.printf("  %-4s %-40s n=%-4d mean=%9.3f median=%9.3f p95=%9.3f std=%8.3f min=%9.3f max=%9.3f %s\n",
                id, name, s.n, s.mean(), s.median(), s.percentile(95), s.stdev(), s.minv(), s.maxv(), unit);
  Serial.printf("BENCH,%s,%s,%d,%.4f,%.4f,%.4f,%.4f,%.4f,%.4f,%s\n", id, name, s.n, s.mean(), s.median(),
                s.percentile(95), s.stdev(), s.minv(), s.maxv(), unit);
}

static void reportValue(const char* id, const char* name, double value, const char* unit) {
  Serial.printf("  %-4s %-40s %12.3f %s\n", id, name, value, unit);
  Serial.printf("BENCH,%s,%s,1,%.4f,%.4f,%.4f,0,%.4f,%.4f,%s\n", id, name, value, value, value, value, value, unit);
}

static void section(const char* title) {
  Serial.println();
  Serial.println("------------------------------------------------------------------------------");
  Serial.println(title);
  Serial.println("------------------------------------------------------------------------------");
}

static float msSince(int64_t t0) { return (esp_timer_get_time() - t0) / 1000.0f; }

// ============================================================================
// Network helpers. The laptop's echo server answers on every address, so the same helper
// measures the direct path (lanIp) and the WireGuard path (wgIp).
// ============================================================================
static void drainUdp() {
  while (udp.parsePacket() > 0) udp.flush();   // throw away late replies from an earlier message
}

// One UDP echo round trip. The first 4 bytes of msg get a new sequence number, so a late reply
// to an earlier message is never mistaken for this one.
// Returns the round-trip time in ms, -1 if no reply came in time, -2 if the packet could not be sent.
static float udpRoundTrip(const IPAddress& dst, uint8_t* msg, uint8_t* back, size_t size, uint32_t timeoutMs) {
  uint32_t seq = ++probeSeq;
  memcpy(msg, &seq, 4);
  drainUdp();
  int64_t t0 = esp_timer_get_time();
  if (!udp.beginPacket(dst, UDP_ECHO_PORT)) return -2;
  udp.write(msg, size);
  if (!udp.endPacket()) return -2;
  while (msSince(t0) < timeoutMs) {
    int n = udp.parsePacket();
    if (n > 0) {
      int r = udp.read(back, size);
      if (r == (int)size && memcmp(msg, back, size) == 0) return msSince(t0);
    } else {
      delayMicroseconds(50);
    }
  }
  return -1;
}

static bool readExactly(WiFiClient& c, uint8_t* buf, size_t size, unsigned long timeoutMs) {
  size_t got = 0;
  unsigned long start = millis();
  while (got < size && millis() - start < timeoutMs) {
    int a = c.available();
    if (a > 0) got += c.read(buf + got, size - got);
    else if (!c.connected()) return false;
    else delayMicroseconds(50);
  }
  return got == size;
}

static float tcpRoundTrip(WiFiClient& c, const uint8_t* msg, uint8_t* back, size_t size) {
  int64_t t0 = esp_timer_get_time();
  if (c.write(msg, size) != size) return -1;
  if (!readExactly(c, back, size, IO_TIMEOUT_MS)) return -1;
  float ms = msSince(t0);
  return memcmp(msg, back, size) == 0 ? ms : -1;
}

// Upload TCP_BULK_BYTES to the sink and wait for its "OK". Returns goodput in kbit/s, or -1.
static float tcpBulk(const IPAddress& dst) {
  WiFiClient c;
  if (!c.connect(dst, TCP_SINK_PORT, IO_TIMEOUT_MS)) return -1;
  c.setNoDelay(true);
  static uint8_t buf[1024];
  for (int i = 0; i < (int)sizeof(buf); i++) buf[i] = (uint8_t)i;
  uint8_t hdr[4] = { (uint8_t)(TCP_BULK_BYTES >> 24), (uint8_t)(TCP_BULK_BYTES >> 16),
                     (uint8_t)(TCP_BULK_BYTES >> 8), (uint8_t)TCP_BULK_BYTES };
  int64_t t0 = esp_timer_get_time();
  if (c.write(hdr, 4) != 4) { c.stop(); return -1; }
  uint32_t sent = 0;
  while (sent < TCP_BULK_BYTES) {
    size_t chunk = min((uint32_t)sizeof(buf), TCP_BULK_BYTES - sent);
    size_t n = c.write(buf, chunk);
    if (n == 0) {
      if (!c.connected() || msSince(t0) > 30000) { c.stop(); return -1; }
      delay(1);
      continue;
    }
    sent += n;
  }
  uint8_t ok[2];
  bool good = readExactly(c, ok, 2, 10000) && ok[0] == 'O' && ok[1] == 'K';
  float ms = msSince(t0);
  c.stop();
  return good ? TCP_BULK_BYTES * 8.0f / ms : -1;   // bits per ms = kbit/s
}

// Send UDP_BLAST_PACKETS as fast as the stack takes them, then ask the laptop how many arrived.
// When the stack is out of buffers the SAME packet is tried again after 1 ms, so every packet is
// sent and the send rate is the fastest the ESP32 can really go (sendErrors counts the waits).
static bool udpBlast(const IPAddress& dst, BlastResult& r) {
  r = BlastResult();
  static uint8_t pkt[UDP_BLAST_SIZE];
  uint32_t tag = esp_random();
  memset(pkt, 0x5a, sizeof(pkt));
  pkt[0] = 'D';
  memcpy(pkt + 1, &tag, 4);
  drainUdp();
  int64_t t0 = esp_timer_get_time();
  for (uint32_t seq = 0; seq < UDP_BLAST_PACKETS; seq++) {
    memcpy(pkt + 5, &seq, 4);
    int tries = 0;
    while (!(udp.beginPacket(dst, UDP_SINK_PORT) && udp.write(pkt, sizeof(pkt)) == sizeof(pkt) && udp.endPacket())) {
      r.sendErrors++;
      if (++tries > 2000) return false;   // 2 s without a free buffer: give up on this blast
      delay(1);                           // out of buffers: let the radio send some first
    }
    r.sent++;
  }
  r.ms = msSince(t0);
  delay(1500);    // let the queued packets leave and the buffers free up before asking
  uint8_t endMsg[5] = { 'E' };
  memcpy(endMsg + 1, &tag, 4);
  for (int attempt = 0; attempt < 5; attempt++) {
    udp.beginPacket(dst, UDP_SINK_PORT);
    udp.write(endMsg, sizeof(endMsg));
    udp.endPacket();
    int64_t t1 = esp_timer_get_time();
    while (msSince(t1) < 1000) {
      int n = udp.parsePacket();
      if (n >= 9) {
        uint8_t rep[16];
        udp.read(rep, sizeof(rep));
        if (rep[0] == 'C' && memcmp(rep + 1, &tag, 4) == 0) { memcpy(&r.delivered, rep + 5, 4); return true; }
      } else {
        delay(1);
      }
    }
  }
  return false;
}

// ============================================================================
// WireGuard tunnel up / down
// ============================================================================
#if WG_ENABLED
// Starts WireGuard and sends a small UDP probe through it every WG_PROBE_INTERVAL_MS until one comes
// back. The handshake happens in between, inside the library. "Up" = a real packet made the round trip.
static bool tunnelUp(TunnelResult& r, uint32_t timeoutMs) {
  r = TunnelResult();
  r.heapBefore = ESP.getFreeHeap();
  int64_t t0 = esp_timer_get_time();
  bool begun = wg.begin(espWgIp, WG_ESP32_PRIVATE_KEY, SERVER_LAN_IP, WG_SERVER_PUBLIC_KEY, WG_PORT);
  r.beginMs = msSince(t0);
  if (!begun) return false;
  wgOn = true;
  static uint8_t p[16], b[16];
  memset(p, 'p', sizeof(p));
  while (msSince(t0) < timeoutMs) {
    r.probes++;
    float rtt = udpRoundTrip(wgIp, p, b, sizeof(p), WG_PROBE_INTERVAL_MS);
    if (rtt >= 0) {
      r.upMs = msSince(t0);
      r.heapUp = ESP.getFreeHeap();
      r.ok = true;
      return true;
    }
    if (rtt == -2) delay(WG_PROBE_INTERVAL_MS);   // no session keys yet, the library dropped the probe
  }
  return false;
}

static void tunnelDown() {
  if (wgOn) { wg.end(); wgOn = false; }
}
#endif

// ============================================================================
// T0: what has to happen before WireGuard can even start
// ============================================================================
static float wifiJoinMs = 0;

static bool syncClock(float* ms) {
  int64_t t0 = esp_timer_get_time();
  configTime(0, 0, NTP_SERVER);
  while (time(nullptr) < 1700000000 && msSince(t0) < 20000) delay(50);   // 1700000000 = Nov 2023
  *ms = msSince(t0);
  return time(nullptr) >= 1700000000;
}

// ============================================================================
// T1: the WireGuard library's crypto on this ESP32 (no network)
// ============================================================================
#if WG_ENABLED && WG_BENCH_LIB_CRYPTO
static void benchCrypto() {
  char title[120];
  snprintf(title, sizeof(title), "[T1] WIREGUARD LIBRARY CRYPTO SPEED (%d runs each, no network)", BENCH_CRYPTO_RUNS);
  section(title);
  static Stats xBase, xShared, enc64, dec64, enc1k, dec1k;
  xBase.reset(); xShared.reset(); enc64.reset(); dec64.reset(); enc1k.reset(); dec1k.reset();
  static const uint8_t basepoint[32] = { 9 };
  uint8_t a[32], b[32], A[32], B[32], s1[32], s2[32];
  int fails = 0;
  for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
    esp_fill_random(a, 32);
    esp_fill_random(b, 32);
    int64_t t0 = esp_timer_get_time();
    x25519(A, a, basepoint, 1);              // make a key pair (what WireGuard does for each handshake)
    int64_t t1 = esp_timer_get_time();
    x25519(B, b, basepoint, 1);
    int64_t t2 = esp_timer_get_time();
    x25519(s1, a, B, 1);                     // one Diffie-Hellman
    int64_t t3 = esp_timer_get_time();
    x25519(s2, b, A, 1);
    if (memcmp(s1, s2, 32) != 0) { fails++; continue; }   // both sides must get the same secret
    xBase.add((t1 - t0) / 1000.0f);
    xShared.add((t3 - t2) / 1000.0f);
  }
  reportStats("T1", "x25519_keygen", xBase, "ms");
  reportStats("T1", "x25519_shared_secret", xShared, "ms");

  // ChaCha20-Poly1305 is what WireGuard encrypts every packet with
  static uint8_t key[32], pt[1024], ct[1024 + 16], out[1024];
  esp_fill_random(key, sizeof(key));
  esp_fill_random(pt, sizeof(pt));
  const size_t sizes[] = { 64, 1023 };
  for (size_t size : sizes) {
    Stats& e = size == 64 ? enc64 : enc1k;
    Stats& d = size == 64 ? dec64 : dec1k;
    for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
      int64_t t0 = esp_timer_get_time();
      chacha20poly1305_encrypt(ct, pt, size, nullptr, 0, (uint64_t)i, key);
      int64_t t1 = esp_timer_get_time();
      bool ok = chacha20poly1305_decrypt(out, ct, size + 16, nullptr, 0, (uint64_t)i, key);
      int64_t t2 = esp_timer_get_time();
      if (!ok || memcmp(pt, out, size) != 0) { fails++; continue; }
      e.add((t1 - t0) / 1000.0f);
      d.add((t2 - t1) / 1000.0f);
    }
  }
  reportStats("T1", "chacha20poly1305_encrypt_64B", enc64, "ms");
  reportStats("T1", "chacha20poly1305_decrypt_64B", dec64, "ms");
  reportStats("T1", "chacha20poly1305_encrypt_1023B", enc1k, "ms");
  reportStats("T1", "chacha20poly1305_decrypt_1023B", dec1k, "ms");
  reportValue("T1", "crypto_failures", fails, "count");
}
#endif

// ============================================================================
// T2: tunnel set-up (handshake) time, failures, heap, heap lost per reconnect
// ============================================================================
#if WG_ENABLED
static void benchTunnelSetup() {
  char title[140];
  snprintf(title, sizeof(title), "[T2] WIREGUARD TUNNEL SET-UP OVER WI-FI (%d runs, %lu ms apart)",
           BENCH_HANDSHAKES, BENCH_HANDSHAKE_GAP_MS);
  section(title);
  static Stats beginS, upS, probesS, heapCost;
  beginS.reset(); upS.reset(); probesS.reset(); heapCost.reset();
  int failures = 0, good = 0;
  uint32_t firstAfter = 0, lastAfter = 0;
  Serial.println("HEAP,cycle,free_before_begin,free_tunnel_up,free_after_end");
  for (int i = 0; i < BENCH_HANDSHAKES; i++) {
    delay(BENCH_HANDSHAKE_GAP_MS);
    TunnelResult r;
    bool ok = tunnelUp(r, WG_TUNNEL_UP_TIMEOUT_MS);
    tunnelDown();
    delay(50);   // let the library finish freeing
    uint32_t after = ESP.getFreeHeap();
    Serial.printf("HEAP,%d,%u,%u,%u\n", i + 1, (unsigned)r.heapBefore, (unsigned)(ok ? r.heapUp : 0), (unsigned)after);
    if (!ok) { failures++; continue; }
    beginS.add(r.beginMs);
    upS.add(r.upMs);
    probesS.add(r.probes);
    heapCost.add(r.heapBefore > r.heapUp ? r.heapBefore - r.heapUp : 0);
    if (good == 0) firstAfter = after;
    lastAfter = after;
    good++;
    if ((i + 1) % 10 == 0) Serial.printf("  ... %d/%d tunnel set-ups done\n", i + 1, BENCH_HANDSHAKES);
  }
  reportStats("T2", "wg_begin_call", beginS, "ms");
  reportStats("T2", "tunnel_up_time", upS, "ms");
  reportStats("T2", "probes_until_up", probesS, "count");
  reportValue("T2", "handshake_failures", failures, "count");
  reportStats("T2", "tunnel_heap_cost", heapCost, "bytes");
  tunnelHeapCostMedian = heapCost.median();
  // Positive = memory not given back by wg.end(). Wi-Fi buffers make single readings noisy, so look
  // at the trend over all cycles (make_graphs.py draws the HEAP lines).
  reportValue("T2", "heap_lost_per_reconnect", good > 1 ? ((float)firstAfter - (float)lastAfter) / (good - 1) : 0, "bytes");
}
#endif

// ============================================================================
// T3: round-trip time, direct vs WireGuard, measured alternately
// ============================================================================
static void benchLatency() {
  char title[140];
  snprintf(title, sizeof(title), "[T3] ROUND-TRIP TIME: DIRECT vs WIREGUARD, UDP and TCP, %d per size and path",
           BENCH_LATENCY_PAIRS);
  section(title);
  bool up = false;
#if WG_ENABLED
  for (int attempt = 1; attempt <= 3 && !up; attempt++) {
    TunnelResult r;
    up = tunnelUp(r, WG_TUNNEL_UP_TIMEOUT_MS);
    if (!up) { tunnelDown(); delay(2000); }
  }
  if (!up) Serial.println("  Could not bring the tunnel up after 3 tries: only the direct path is measured.");
#endif
  WiFiClient tcpDirect, tcpWg;
  bool haveTcpDirect = tcpDirect.connect(lanIp, TCP_ECHO_PORT, IO_TIMEOUT_MS);
  bool haveTcpWg = up && tcpWg.connect(wgIp, TCP_ECHO_PORT, IO_TIMEOUT_MS);
  if (haveTcpDirect) tcpDirect.setNoDelay(true);
  if (haveTcpWg) tcpWg.setNoDelay(true);

  const size_t sizes[] = { 64, 1023 };
  static uint8_t msg[1024], back[1024];
  static Stats udpD, udpW, tcpD, tcpW;
  for (size_t size : sizes) {
    udpD.reset(); udpW.reset(); tcpD.reset(); tcpW.reset();
    int lostD = 0, lostW = 0, tcpFailD = 0, tcpFailW = 0;
    for (int i = 0; i < BENCH_LATENCY_PAIRS; i++) {
      memset(msg, 'a' + (i % 26), size);
      float rtt = udpRoundTrip(lanIp, msg, back, size, IO_TIMEOUT_MS);
      if (rtt >= 0) udpD.add(rtt); else lostD++;
      if (up) {
        rtt = udpRoundTrip(wgIp, msg, back, size, IO_TIMEOUT_MS);
        if (rtt >= 0) udpW.add(rtt); else lostW++;
      }
      // A TCP reply that does not come in time leaves the stream out of step, so a failure means:
      // count it, then open a fresh connection (not timed) and carry on.
      if (haveTcpDirect) {
        rtt = tcpRoundTrip(tcpDirect, msg, back, size);
        if (rtt >= 0) tcpD.add(rtt);
        else {
          tcpFailD++;
          tcpDirect.stop();
          haveTcpDirect = tcpDirect.connect(lanIp, TCP_ECHO_PORT, IO_TIMEOUT_MS);
          if (haveTcpDirect) tcpDirect.setNoDelay(true);
        }
      }
      if (haveTcpWg) {
        rtt = tcpRoundTrip(tcpWg, msg, back, size);
        if (rtt >= 0) tcpW.add(rtt);
        else {
          tcpFailW++;
          tcpWg.stop();
          haveTcpWg = tcpWg.connect(wgIp, TCP_ECHO_PORT, IO_TIMEOUT_MS);
          if (haveTcpWg) tcpWg.setNoDelay(true);
        }
      }
      delay(10);
    }
    char name[48];
    snprintf(name, sizeof(name), "rtt_udp_direct_%uB", (unsigned)size);     reportStats("T3", name, udpD, "ms");
    snprintf(name, sizeof(name), "udp_lost_direct_%uB", (unsigned)size);    reportValue("T3", name, lostD, "count");
    snprintf(name, sizeof(name), "rtt_tcp_direct_%uB", (unsigned)size);     reportStats("T3", name, tcpD, "ms");
    snprintf(name, sizeof(name), "tcp_timeouts_direct_%uB", (unsigned)size); reportValue("T3", name, tcpFailD, "count");
    if (up) {
      snprintf(name, sizeof(name), "rtt_udp_wireguard_%uB", (unsigned)size);  reportStats("T3", name, udpW, "ms");
      snprintf(name, sizeof(name), "udp_lost_wireguard_%uB", (unsigned)size); reportValue("T3", name, lostW, "count");
      snprintf(name, sizeof(name), "rtt_tcp_wireguard_%uB", (unsigned)size);  reportStats("T3", name, tcpW, "ms");
      snprintf(name, sizeof(name), "tcp_timeouts_wireguard_%uB", (unsigned)size); reportValue("T3", name, tcpFailW, "count");
      if (udpD.n && udpW.n) {
        snprintf(name, sizeof(name), "added_latency_udp_median_%uB", (unsigned)size);
        reportValue("T3", name, udpW.median() - udpD.median(), "ms");
      }
      if (tcpD.n && tcpW.n) {
        snprintf(name, sizeof(name), "added_latency_tcp_median_%uB", (unsigned)size);
        reportValue("T3", name, tcpW.median() - tcpD.median(), "ms");
      }
    }
  }
  tcpDirect.stop();
  tcpWg.stop();
  // the tunnel stays up for T4
}

// ============================================================================
// T4: throughput, direct vs WireGuard, alternating
// ============================================================================
static void benchThroughput() {
  char title[160];
  snprintf(title, sizeof(title), "[T4] THROUGHPUT: DIRECT vs WIREGUARD (%d reps; TCP %lu KB upload; UDP %lu x %d B)",
           BENCH_THROUGHPUT_REPS, (unsigned long)(TCP_BULK_BYTES / 1024), (unsigned long)UDP_BLAST_PACKETS, UDP_BLAST_SIZE);
  section(title);
  bool up = false;
#if WG_ENABLED
  up = wgOn;
  if (!up) { TunnelResult r; up = tunnelUp(r, WG_TUNNEL_UP_TIMEOUT_MS); }
#endif
  static Stats tcpD, tcpW, offD, offW, delD, delW, lossD, lossW, errD, errW;
  Stats* all[] = { &tcpD, &tcpW, &offD, &offW, &delD, &delW, &lossD, &lossW, &errD, &errW };
  for (Stats* s : all) s->reset();
  for (int rep = 0; rep < BENCH_THROUGHPUT_REPS; rep++) {
    float k = tcpBulk(lanIp);
    if (k > 0) tcpD.add(k);
    if (up && (k = tcpBulk(wgIp)) > 0) tcpW.add(k);
    BlastResult r;
    if (udpBlast(lanIp, r) && r.ms > 0) {
      offD.add(r.sent * UDP_BLAST_SIZE * 8.0f / r.ms);
      delD.add(r.delivered * UDP_BLAST_SIZE * 8.0f / r.ms);
      lossD.add(r.sent ? 100.0f * (r.sent - min(r.delivered, r.sent)) / r.sent : 0);
      errD.add(r.sendErrors);
    }
    if (up && udpBlast(wgIp, r) && r.ms > 0) {
      offW.add(r.sent * UDP_BLAST_SIZE * 8.0f / r.ms);
      delW.add(r.delivered * UDP_BLAST_SIZE * 8.0f / r.ms);
      lossW.add(r.sent ? 100.0f * (r.sent - min(r.delivered, r.sent)) / r.sent : 0);
      errW.add(r.sendErrors);
    }
    Serial.printf("  ... %d/%d throughput rounds done\n", rep + 1, BENCH_THROUGHPUT_REPS);
  }
  reportStats("T4", "tcp_goodput_direct", tcpD, "kbps");
  reportStats("T4", "udp_offered_direct", offD, "kbps");
  reportStats("T4", "udp_delivered_direct", delD, "kbps");
  reportStats("T4", "udp_loss_direct", lossD, "percent");
  reportStats("T4", "udp_send_errors_direct", errD, "count");
  if (up) {
    reportStats("T4", "tcp_goodput_wireguard", tcpW, "kbps");
    reportStats("T4", "udp_offered_wireguard", offW, "kbps");
    reportStats("T4", "udp_delivered_wireguard", delW, "kbps");
    reportStats("T4", "udp_loss_wireguard", lossW, "percent");
    reportStats("T4", "udp_send_errors_wireguard", errW, "count");
  }
  // The tunnel is deliberately NOT torn down here. WireGuard-ESP32 0.1.5's end() frees the tunnel's
  // state before removing its network interface; if a TCP connection over the tunnel is still
  // closing, lwIP then sends a reset through the freed tunnel and the ESP32 crashes (LoadProhibited
  // in wireguardif_output, seen in our first full run). So T5 runs before the TCP tests instead.
}

// ============================================================================
// T5: clock dependency. Many small devices have no battery-backed clock. WireGuard puts a
// timestamp in every handshake, and the laptop accepts it only if it is newer than the last
// one it accepted from this device. Here the ESP32's clock is set back to 1970 and a handshake
// is tried; then the clock is put right and it is tried again. Whatever happens is recorded.
// ============================================================================
#if WG_ENABLED
static void benchClockDependency() {
  section("[T5] CLOCK DEPENDENCY: HANDSHAKE WITH A WRONG CLOCK, THEN WITH THE CLOCK FIXED");
  struct timeval saved;
  gettimeofday(&saved, nullptr);
  int64_t mark = esp_timer_get_time();
  struct timeval wrong = { 1000000, 0 };   // 12 Jan 1970, like a device with no clock after a reboot
  settimeofday(&wrong, nullptr);
  delay(BENCH_HANDSHAKE_GAP_MS);
  TunnelResult r;
  bool wrongOk = tunnelUp(r, WG_TUNNEL_UP_TIMEOUT_MS);
  tunnelDown();
  int64_t elapsed = esp_timer_get_time() - mark;   // put the right time back
  struct timeval fixed = { saved.tv_sec + (time_t)(elapsed / 1000000), (suseconds_t)(saved.tv_usec + elapsed % 1000000) };
  if (fixed.tv_usec >= 1000000) { fixed.tv_sec++; fixed.tv_usec -= 1000000; }
  settimeofday(&fixed, nullptr);
  delay(BENCH_HANDSHAKE_GAP_MS);
  TunnelResult r2;
  bool fixedOk = tunnelUp(r2, WG_TUNNEL_UP_TIMEOUT_MS);
  tunnelDown();
  reportValue("T5", "tunnel_up_with_clock_1970", wrongOk ? 1 : 0, "bool");
  reportValue("T5", "tunnel_up_after_clock_fixed", fixedOk ? 1 : 0, "bool");
  Serial.printf("  wrong clock: %s; clock fixed: %s\n", wrongOk ? "tunnel came up" : "NO tunnel within the timeout",
                fixedOk ? "tunnel came up" : "NO tunnel within the timeout");
}
#endif

// ============================================================================
// T7: memory and flash (same metrics as the VPN's B7 and the TLS test's T7)
// ============================================================================
static void benchMemory() {
  section("[T7] MEMORY AND FLASH");
  reportValue("T7", "heap_total", ESP.getHeapSize(), "bytes");
  reportValue("T7", "heap_free_before_wireguard", heapFreeBeforeWireGuard, "bytes");
  reportValue("T7", "heap_peak_used", ESP.getHeapSize() - ESP.getMinFreeHeap(), "bytes");
  reportValue("T7", "heap_free_now", ESP.getFreeHeap(), "bytes");
  reportValue("T7", "heap_largest_free_block", heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT), "bytes");
  reportValue("T7", "task_stack_never_used", uxTaskGetStackHighWaterMark(NULL), "bytes");
  reportValue("T7", "task_stack_used", TASK_STACK_SIZE - uxTaskGetStackHighWaterMark(NULL), "bytes");
  reportValue("T7", "flash_firmware_size", ESP.getSketchSize(), "bytes");
  reportValue("T7", "wireguard_linked", WG_ENABLED, "bool");
}

// ============================================================================
// Main task
// ============================================================================
static void benchTask(void*) {
  Serial.println("\nConnecting to Wi-Fi ...");
  int64_t t0 = esp_timer_get_time();
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(50);
  wifiJoinMs = msSince(t0);
  WiFi.setSleep(false);   // no Wi-Fi power saving: it would add random delays
  Serial.printf("Wi-Fi connected, IP %s, RSSI %d dBm\n", WiFi.localIP().toString().c_str(), (int)WiFi.RSSI());

  lanIp.fromString(SERVER_LAN_IP);
  wgIp.fromString(SERVER_WG_IP);
  espWgIp.fromString(ESP32_WG_IP);
  udp.begin(LOCAL_UDP_PORT);

  float ntpMs = 0;
  bool clockOk = syncClock(&ntpMs);

  Serial.println("\n==============================================================================");
  Serial.printf ("SYSTEM BENCHMARK: %s\n", WG_ENABLED ? "WireGuard vs no VPN (same run)" : "no VPN only (WireGuard not linked)");
  Serial.printf ("Laptop %s (direct) / %s (tunnel) | ESP32 @ %u MHz\n", SERVER_LAN_IP, SERVER_WG_IP,
                 (unsigned)getCpuFrequencyMhz());
  Serial.printf ("META,build,%s %s\n", __DATE__, __TIME__);
  Serial.printf ("META,protocol,WireGuard (Noise_IKpsk2: X25519, ChaCha20-Poly1305, BLAKE2s), no pre-shared key\n");
  Serial.printf ("META,wireguard_library,%s\n", WG_ENABLED ? WG_LIBRARY_NAME : "not linked");
  Serial.printf ("META,arduino_core,%d.%d.%d\n", ESP_ARDUINO_VERSION_MAJOR, ESP_ARDUINO_VERSION_MINOR, ESP_ARDUINO_VERSION_PATCH);
  Serial.printf ("META,esp_idf,%s\n", esp_get_idf_version());
  Serial.printf ("META,chip,%s rev %d, %d cores, CPU %u MHz\n", ESP.getChipModel(), ESP.getChipRevision(),
                 ESP.getChipCores(), (unsigned)getCpuFrequencyMhz());
  Serial.printf ("META,wifi_rssi_dbm,%d\n", (int)WiFi.RSSI());
  Serial.printf ("META,clock_synced,%s\n", clockOk ? "yes" : "NO (WireGuard handshakes may be rejected)");
  Serial.println("==============================================================================");
  Serial.println("BENCH,id,metric,n,mean,median,p95,std,min,max,unit");

  section("[T0] SET-UP BEFORE A TUNNEL CAN EXIST");
  reportValue("T0", "wifi_join_time", wifiJoinMs, "ms");
  reportValue("T0", "ntp_clock_sync_time", ntpMs, "ms");
  reportValue("T0", "ntp_clock_synced", clockOk ? 1 : 0, "bool");

  // Checks first, so a set-up problem is clear before the long tests
  static uint8_t m[16], b[16];
  memset(m, 'c', sizeof(m));
  bool serverOk = false;   // up to 5 tries: on a busy hotspot one UDP packet can be lost
  for (int attempt = 0; attempt < 5 && !serverOk; attempt++) serverOk = udpRoundTrip(lanIp, m, b, sizeof(m), 2000) >= 0;
  if (!serverOk) {
    Serial.printf("ERROR: no UDP echo from %s:%u. Is laptop/echo_server.py running, and the firewall open?\n",
                  SERVER_LAN_IP, (unsigned)UDP_ECHO_PORT);
  } else {
    Serial.println("CHECK,direct path OK (echo server answers)");
  }
  heapFreeBeforeWireGuard = ESP.getFreeHeap();

  bool tunnelOk = !WG_ENABLED;
#if WG_ENABLED
  if (serverOk) {
    TunnelResult r;
    tunnelOk = tunnelUp(r, WG_TUNNEL_UP_TIMEOUT_MS);
    tunnelDown();
    if (tunnelOk) {
      Serial.printf("CHECK,first tunnel OK: up after %.1f ms, %d probes, heap used %u B\n",
                    r.upMs, r.probes, (unsigned)(r.heapBefore - r.heapUp));
    } else {
      Serial.println("ERROR: the WireGuard tunnel did not come up. Check: wg-quick is up on the laptop "
                     "(sudo wg show), the keys in wg_keys.h, SERVER_LAN_IP, UDP port 51820 open, and the clock.");
    }
  }
#endif

  if (serverOk && tunnelOk) {
#if WG_ENABLED && WG_BENCH_LIB_CRYPTO
    benchCrypto();
#endif
#if WG_ENABLED
    benchTunnelSetup();
    benchClockDependency();   // before T3/T4: after TCP has used the tunnel it must not be torn down (see T4)
#endif
    benchLatency();
    benchThroughput();
  }
  benchMemory();

  Serial.println("\n==============================================================================");
  Serial.println("BENCHMARK COMPLETE.");
  Serial.println("==============================================================================");
  vTaskDelete(NULL);
}

void setup() {
  Serial.begin(115200);
  delay(1000);
  xTaskCreatePinnedToCore(benchTask, "WG_Bench", TASK_STACK_SIZE, NULL, 1, NULL, 1);
}

void loop() {
  vTaskDelay(portMAX_DELAY);
}
