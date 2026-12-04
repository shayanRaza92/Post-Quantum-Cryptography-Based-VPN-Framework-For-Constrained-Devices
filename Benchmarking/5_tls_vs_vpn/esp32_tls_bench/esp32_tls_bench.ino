/* ESP32 side of the TLS benchmark: mutual TLS 1.3 (wolfSSL), measured the same way as our VPN
 * in 4_whole_vpn, so the two can be compared.
 *
 *   T1  crypto speed of wolfSSL's own algorithms on this ESP32 (no network)
 *   T2  100 full handshakes over Wi-Fi: time, bytes on the wire, heap used, failures
 *   T3  round-trip time of a TLS message vs. a plain TCP message (64 and 1023 bytes)
 *   T7  memory and flash
 *
 * Output: "BENCH,id,metric,n,mean,median,p95,std,min,max,unit" lines, the same format as the
 * VPN benchmark, so capture_esp32_bench.py can save them. Set the mode in config.h.
 */
#include <WiFi.h>
#include <wolfssl.h>
#include <wolfssl/ssl.h>
#include <wolfssl/wolfcrypt/random.h>
#include <wolfssl/wolfcrypt/curve25519.h>
#include <wolfssl/wolfcrypt/ed25519.h>
#include <wolfssl/wolfcrypt/wc_mlkem.h>
#include <wolfssl/wolfcrypt/wc_mldsa.h>
#include <algorithm>
#include "esp_heap_caps.h"
#include "esp_random.h"
#include "esp_arduino_version.h"
#include "config.h"
#include "certs.h"
#include "bench_types.h"

#define TASK_STACK_SIZE 65536   // same 64 KB task stack as the VPN client

#if TLS_MODE_PQC
static const char* MODE_NAME = "PQC TLS 1.3 (ML-KEM-512 + ML-DSA-44 certificates + AES-256-GCM)";
static const int   GROUP = WOLFSSL_ML_KEM_512;
#define CA_CERT     PQC_CA_CERT
#define CLIENT_CERT PQC_CLIENT_CERT
#define CLIENT_KEY  PQC_CLIENT_KEY
#else
static const char* MODE_NAME = "Classical TLS 1.3 (X25519 + Ed25519 certificates + AES-256-GCM)";
static const int   GROUP = WOLFSSL_ECC_X25519;
#define CA_CERT     CLASSICAL_CA_CERT
#define CLIENT_CERT CLASSICAL_CLIENT_CERT
#define CLIENT_KEY  CLASSICAL_CLIENT_KEY
#endif

// wolfSSL takes its random numbers from the ESP32 hardware generator (see user_settings.h)
extern "C" int fyp_esp32_random_block(unsigned char* output, unsigned int sz) {
  esp_fill_random(output, sz);
  return 0;
}

// ============================================================================
// Statistics and output (same format as the VPN benchmark)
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
// T1: crypto speed of wolfSSL's algorithms on this ESP32 (no network).
// Shows how much of the handshake time is the library's crypto speed, and lets it be
// compared with the libraries our VPN uses (benchmarks 1 and 2).
// ============================================================================
static void benchCrypto() {
  char title[120];
  snprintf(title, sizeof(title), "[T1] WOLFSSL CRYPTO SPEED ON THE ESP32 (%d runs each, no network)", BENCH_CRYPTO_RUNS);
  section(title);
  static Stats a, b, c, d, e;
  a.reset(); b.reset(); c.reset(); d.reset(); e.reset();
  WC_RNG rng;
  wc_InitRng(&rng);
  static uint8_t msg[130];                       // about the size TLS signs in CertificateVerify
  memset(msg, 0x5a, sizeof(msg));
  int fails = 0;

#if TLS_MODE_PQC
  static MlKemKey kem;
  static uint8_t ct[WC_ML_KEM_512_CIPHER_TEXT_SIZE], ss1[WC_ML_KEM_SS_SZ], ss2[WC_ML_KEM_SS_SZ];
  for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
    wc_MlKemKey_Init(&kem, WC_ML_KEM_512, NULL, INVALID_DEVID);
    int64_t t0 = esp_timer_get_time();
    int r1 = wc_MlKemKey_MakeKey(&kem, &rng);
    int64_t t1 = esp_timer_get_time();
    int r2 = wc_MlKemKey_Encapsulate(&kem, ct, ss1, &rng);
    int64_t t2 = esp_timer_get_time();
    int r3 = wc_MlKemKey_Decapsulate(&kem, ss2, ct, sizeof(ct));
    int64_t t3 = esp_timer_get_time();
    wc_MlKemKey_Free(&kem);
    if (r1 || r2 || r3 || memcmp(ss1, ss2, sizeof(ss1))) { fails++; continue; }
    a.add((t1 - t0) / 1000.0f); b.add((t2 - t1) / 1000.0f); c.add((t3 - t2) / 1000.0f);
  }
  reportStats("T1", "mlkem512_keygen", a, "ms");
  reportStats("T1", "mlkem512_encaps", b, "ms");
  reportStats("T1", "mlkem512_decaps", c, "ms");

  static wc_MlDsaKey dsa;
  static uint8_t sig[WC_MLDSA_44_SIG_SIZE];
  wc_MlDsaKey_Init(&dsa, NULL, INVALID_DEVID);
  wc_MlDsaKey_SetParams(&dsa, WC_ML_DSA_44);
  wc_MlDsaKey_MakeKey(&dsa, &rng);
  for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
    word32 sigLen = sizeof(sig);
    int ok = 0;
    msg[0] = (uint8_t)i;                         // a different message each time (signing time varies)
    int64_t t0 = esp_timer_get_time();
    int r1 = wc_MlDsaKey_SignCtx(&dsa, NULL, 0, sig, &sigLen, msg, sizeof(msg), &rng);
    int64_t t1 = esp_timer_get_time();
    int r2 = wc_MlDsaKey_VerifyCtx(&dsa, sig, sigLen, NULL, 0, msg, sizeof(msg), &ok);
    int64_t t2 = esp_timer_get_time();
    if (r1 || r2 || !ok) { fails++; continue; }
    d.add((t1 - t0) / 1000.0f); e.add((t2 - t1) / 1000.0f);
  }
  wc_MlDsaKey_Free(&dsa);
  reportStats("T1", "mldsa44_sign", d, "ms");
  reportStats("T1", "mldsa44_verify", e, "ms");
#else
  static curve25519_key k1, k2;
  static uint8_t s1[32], s2[32];
  for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
    wc_curve25519_init(&k1); wc_curve25519_init(&k2);
    wc_curve25519_make_key(&rng, 32, &k2);       // the "other side", not timed
    int64_t t0 = esp_timer_get_time();
    int r1 = wc_curve25519_make_key(&rng, 32, &k1);
    int64_t t1 = esp_timer_get_time();
    word32 l1 = sizeof(s1), l2 = sizeof(s2);
    int r2 = wc_curve25519_shared_secret(&k1, &k2, s1, &l1);
    int64_t t2 = esp_timer_get_time();
    wc_curve25519_shared_secret(&k2, &k1, s2, &l2);
    wc_curve25519_free(&k1); wc_curve25519_free(&k2);
    if (r1 || r2 || memcmp(s1, s2, 32)) { fails++; continue; }
    a.add((t1 - t0) / 1000.0f); b.add((t2 - t1) / 1000.0f);
  }
  reportStats("T1", "x25519_keygen", a, "ms");
  reportStats("T1", "x25519_shared_secret", b, "ms");

  static ed25519_key ek;
  static uint8_t sig[ED25519_SIG_SIZE];
  wc_ed25519_init(&ek);
  wc_ed25519_make_key(&rng, ED25519_KEY_SIZE, &ek);
  for (int i = 0; i < BENCH_CRYPTO_RUNS; i++) {
    word32 sigLen = sizeof(sig);
    int ok = 0;
    msg[0] = (uint8_t)i;
    int64_t t0 = esp_timer_get_time();
    int r1 = wc_ed25519_sign_msg(msg, sizeof(msg), sig, &sigLen, &ek);
    int64_t t1 = esp_timer_get_time();
    int r2 = wc_ed25519_verify_msg(sig, sigLen, msg, sizeof(msg), &ok, &ek);
    int64_t t2 = esp_timer_get_time();
    if (r1 || r2 || !ok) { fails++; continue; }
    d.add((t1 - t0) / 1000.0f); e.add((t2 - t1) / 1000.0f);
  }
  wc_ed25519_free(&ek);
  reportStats("T1", "ed25519_sign", d, "ms");
  reportStats("T1", "ed25519_verify", e, "ms");
#endif
  reportValue("T1", "crypto_failures", fails, "count");
  wc_FreeRng(&rng);
}

// ============================================================================
// TLS over the Arduino WiFiClient, counting every byte sent and received
// ============================================================================
static WOLFSSL_CTX* ctx = nullptr;

static int ioRecv(WOLFSSL* ssl, char* buf, int sz, void* c) {
  IoCtx* io = (IoCtx*)c;
  unsigned long start = millis();
  while (io->client->available() == 0) {
    if (!io->client->connected()) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
    if (millis() - start > IO_TIMEOUT_MS) return WOLFSSL_CBIO_ERR_TIMEOUT;
    delayMicroseconds(50);
  }
  int n = io->client->read((uint8_t*)buf, sz);
  if (n <= 0) return WOLFSSL_CBIO_ERR_GENERAL;
  io->received += n;
  return n;
}

static int ioSend(WOLFSSL* ssl, char* buf, int sz, void* c) {
  IoCtx* io = (IoCtx*)c;
  size_t n = io->client->write((const uint8_t*)buf, sz);
  if (n == 0) return WOLFSSL_CBIO_ERR_CONN_CLOSE;
  io->sent += n;
  return (int)n;
}

static bool setupTls() {
  wolfSSL_Init();
  ctx = wolfSSL_CTX_new(wolfTLSv1_3_client_method());
  if (!ctx) return false;
  bool ok =
      wolfSSL_CTX_load_verify_buffer(ctx, CA_CERT, sizeof(CA_CERT), WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
      wolfSSL_CTX_use_certificate_buffer(ctx, CLIENT_CERT, sizeof(CLIENT_CERT), WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
      wolfSSL_CTX_use_PrivateKey_buffer(ctx, CLIENT_KEY, sizeof(CLIENT_KEY), WOLFSSL_FILETYPE_ASN1) == WOLFSSL_SUCCESS &&
      wolfSSL_CTX_set_cipher_list(ctx, "TLS13-AES256-GCM-SHA384") == WOLFSSL_SUCCESS;
  int group = GROUP;
  ok = ok && wolfSSL_CTX_set_groups(ctx, &group, 1) == WOLFSSL_SUCCESS;
  wolfSSL_CTX_set_verify(ctx, WOLFSSL_VERIFY_PEER, NULL);   // the server's certificate must check out
  wolfSSL_CTX_SetIORecv(ctx, ioRecv);
  wolfSSL_CTX_SetIOSend(ctx, ioSend);
  return ok;
}

// One full handshake. The timed part starts at wolfSSL_new(), because the client makes its
// key share (X25519 or ML-KEM key pair) there, just like our VPN does inside its handshake.
static WOLFSSL* tlsHandshake(WiFiClient& client, IoCtx& io, float* hsMs, uint32_t* heapUsed, char* err, size_t errLen) {
  io = { &client, 0, 0 };
  heap_caps_monitor_local_minimum_free_size_start();
  size_t freeBefore = heap_caps_get_free_size(MALLOC_CAP_DEFAULT);
  int64_t t0 = esp_timer_get_time();
  WOLFSSL* ssl = wolfSSL_new(ctx);
  int ret = WOLFSSL_FAILURE;
  if (ssl) {
    wolfSSL_SetIOReadCtx(ssl, &io);
    wolfSSL_SetIOWriteCtx(ssl, &io);
    if (wolfSSL_UseKeyShare(ssl, GROUP) == WOLFSSL_SUCCESS) ret = wolfSSL_connect(ssl);
  }
  *hsMs = msSince(t0);
  size_t minFree = heap_caps_get_minimum_free_size(MALLOC_CAP_DEFAULT);
  *heapUsed = freeBefore > minFree ? freeBefore - minFree : 0;
  heap_caps_monitor_local_minimum_free_size_stop();
  if (ret != WOLFSSL_SUCCESS) {
    if (err) {
      if (ssl) wolfSSL_ERR_error_string_n(wolfSSL_get_error(ssl, ret), err, errLen);
      else snprintf(err, errLen, "wolfSSL_new failed");
    }
    if (ssl) wolfSSL_free(ssl);
    return nullptr;
  }
  return ssl;
}

// ============================================================================
// T2: full handshake time over real Wi-Fi (TCP connect + TLS handshake)
// ============================================================================
static void benchHandshake() {
  char title[140];
  snprintf(title, sizeof(title), "[T2] TLS HANDSHAKE TIME OVER WI-FI (%d runs, %lu ms apart)",
           BENCH_HANDSHAKES, BENCH_HANDSHAKE_GAP_MS);
  section(title);
  static Stats tcp, hs, total, heap, sent, recvd;
  tcp.reset(); hs.reset(); total.reset(); heap.reset(); sent.reset(); recvd.reset();
  int failures = 0;
  char err[80] = "";
  for (int i = 0; i < BENCH_HANDSHAKES; i++) {
    delay(BENCH_HANDSHAKE_GAP_MS);
    WiFiClient client;
    IoCtx io;
    int64_t t0 = esp_timer_get_time();
    bool connected = client.connect(SERVER_IP, TLS_PORT);
    float tcpMs = msSince(t0);
    if (!connected) { failures++; continue; }
    client.setNoDelay(true);
    float hsMs;
    uint32_t heapUsed;
    WOLFSSL* ssl = tlsHandshake(client, io, &hsMs, &heapUsed, err, sizeof(err));
    if (!ssl) { failures++; client.stop(); continue; }
    tcp.add(tcpMs); hs.add(hsMs); total.add(tcpMs + hsMs); heap.add(heapUsed);
    sent.add(io.sent); recvd.add(io.received);
    wolfSSL_shutdown(ssl);                        // send close_notify (not timed, not counted)
    wolfSSL_free(ssl);
    client.stop();
    if ((i + 1) % 10 == 0) Serial.printf("  ... %d/%d handshakes done\n", i + 1, BENCH_HANDSHAKES);
  }
  reportStats("T2", "tcp_connect_time", tcp, "ms");
  reportStats("T2", "tls_handshake", hs, "ms");
  reportStats("T2", "connect_plus_handshake_total", total, "ms");
  reportValue("T2", "handshake_failures", failures, "count");
  if (failures) Serial.printf("  last error: %s\n", err);
  reportStats("T2", "handshake_bytes_sent", sent, "bytes");
  reportStats("T2", "handshake_bytes_received", recvd, "bytes");
  if (sent.n) reportValue("T2", "handshake_bytes_on_wire", sent.median() + recvd.median(), "bytes");
  reportStats("T2", "handshake_heap_used", heap, "bytes");
}

// ============================================================================
// T3: round-trip time, TLS message vs. plain TCP message, measured alternately
// ============================================================================
static bool readExactly(WiFiClient& c, uint8_t* buf, size_t size) {
  size_t got = 0;
  unsigned long start = millis();
  while (got < size && millis() - start < 3000) {
    int a = c.available();
    if (a > 0) got += c.read(buf + got, size - got);
    else delayMicroseconds(50);
  }
  return got == size;
}

static float tlsRoundTrip(WOLFSSL* ssl, const uint8_t* msg, uint8_t* back, size_t size) {
  int64_t t0 = esp_timer_get_time();
  if (wolfSSL_write(ssl, msg, size) != (int)size) return -1;
  size_t got = 0;
  while (got < size) {
    int n = wolfSSL_read(ssl, back + got, size - got);
    if (n <= 0) return -1;
    got += n;
  }
  float ms = msSince(t0);
  return memcmp(msg, back, size) == 0 ? ms : -1;
}

static void benchLatency() {
  char title[140];
  snprintf(title, sizeof(title), "[T3] ROUND-TRIP LATENCY: PLAIN TCP vs. TLS, alternating, %d pairs per size",
           BENCH_LATENCY_PAIRS);
  section(title);
  WiFiClient tlsClient, echo;
  IoCtx io;
  float hsMs;
  uint32_t heapUsed;
  WOLFSSL* ssl = nullptr;
  for (int attempt = 1; attempt <= 3 && !ssl; attempt++) {   // up to 3 tries, in case the link had a hiccup
    delay(attempt == 1 ? BENCH_HANDSHAKE_GAP_MS : 5000);
    if (!tlsClient.connect(SERVER_IP, TLS_PORT)) continue;
    tlsClient.setNoDelay(true);
    ssl = tlsHandshake(tlsClient, io, &hsMs, &heapUsed, nullptr, 0);
    if (!ssl) tlsClient.stop();
  }
  if (!ssl) { Serial.println("  Could not open a TLS session after 3 tries."); return; }
  bool haveEcho = echo.connect(SERVER_IP, ECHO_PORT);
  if (haveEcho) echo.setNoDelay(true);
  else Serial.printf("  (No plain echo server on %s:%u -> baseline skipped)\n", SERVER_IP, (unsigned)ECHO_PORT);

  const size_t sizes[] = { 64, 1023 };
  static uint8_t msg[1024], back[1024];
  static Stats plain, tls;
  for (size_t size : sizes) {
    plain.reset(); tls.reset();
    for (int i = 0; i < BENCH_LATENCY_PAIRS; i++) {
      memset(msg, 'a' + (i % 26), size);
      if (haveEcho) {
        int64_t t0 = esp_timer_get_time();
        echo.write(msg, size);
        if (readExactly(echo, back, size)) plain.add(msSince(t0));
      }
      float rtt = tlsRoundTrip(ssl, msg, back, size);
      if (rtt >= 0) tls.add(rtt);
      delay(10);
    }
    char name[48];
    snprintf(name, sizeof(name), "rtt_plain_tcp_%uB", (unsigned)size);
    if (haveEcho) reportStats("T3", name, plain, "ms");
    snprintf(name, sizeof(name), "rtt_tls_encrypted_%uB", (unsigned)size);
    reportStats("T3", name, tls, "ms");
    if (haveEcho && plain.n && tls.n) {
      snprintf(name, sizeof(name), "added_latency_median_%uB", (unsigned)size);
      reportValue("T3", name, tls.median() - plain.median(), "ms");
      snprintf(name, sizeof(name), "added_latency_mean_%uB", (unsigned)size);
      reportValue("T3", name, tls.mean() - plain.mean(), "ms");
    }
  }
  wolfSSL_shutdown(ssl);
  wolfSSL_free(ssl);
  tlsClient.stop();
  echo.stop();
}

// ============================================================================
// T7: memory and flash (same metrics as the VPN's B7)
// ============================================================================
static void benchMemory() {
  section("[T7] MEMORY AND FLASH");
  reportValue("T7", "heap_total", ESP.getHeapSize(), "bytes");
  reportValue("T7", "heap_peak_used", ESP.getHeapSize() - ESP.getMinFreeHeap(), "bytes");
  reportValue("T7", "heap_free_now", ESP.getFreeHeap(), "bytes");
  reportValue("T7", "heap_largest_free_block", heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT), "bytes");
  reportValue("T7", "task_stack_never_used", uxTaskGetStackHighWaterMark(NULL), "bytes");
  reportValue("T7", "task_stack_used", TASK_STACK_SIZE - uxTaskGetStackHighWaterMark(NULL), "bytes");
  reportValue("T7", "flash_firmware_size", ESP.getSketchSize(), "bytes");
}

// ============================================================================
// Main task
// ============================================================================
static void benchTask(void*) {
  Serial.println("\nConnecting to Wi-Fi ...");
  WiFi.mode(WIFI_STA);
  WiFi.begin(WIFI_SSID, WIFI_PASSWORD);
  while (WiFi.status() != WL_CONNECTED) delay(250);
  WiFi.setSleep(false);   // no Wi-Fi power saving: it would add random delays
  Serial.printf("Wi-Fi connected, IP %s, RSSI %d dBm\n", WiFi.localIP().toString().c_str(), (int)WiFi.RSSI());

  Serial.println("\n==============================================================================");
  Serial.printf ("SYSTEM BENCHMARK: %s\n", MODE_NAME);
  Serial.printf ("Server %s:%u | ESP32 @ %u MHz\n", SERVER_IP, (unsigned)TLS_PORT, (unsigned)getCpuFrequencyMhz());
  Serial.printf ("META,build,%s %s\n", __DATE__, __TIME__);
  Serial.printf ("META,protocol,mutual TLS 1.3, one certificate each way, no session resumption\n");
  Serial.printf ("META,wolfssl,%s\n", wolfSSL_lib_version());
  Serial.printf ("META,arduino_core,%s\n", ESP_ARDUINO_VERSION_STR);
  Serial.printf ("META,esp_idf,%s\n", esp_get_idf_version());
  Serial.printf ("META,chip,%s rev %d, %d cores, CPU %u MHz\n", ESP.getChipModel(), ESP.getChipRevision(),
                 ESP.getChipCores(), (unsigned)getCpuFrequencyMhz());
  Serial.printf ("META,wifi_rssi_dbm,%d\n", (int)WiFi.RSSI());
  Serial.printf ("META,heap_free_before_tests,%u bytes, largest free block %u bytes\n",
                 (unsigned)heap_caps_get_free_size(MALLOC_CAP_DEFAULT),
                 (unsigned)heap_caps_get_largest_free_block(MALLOC_CAP_DEFAULT));
#if defined(CURVE25519_SMALL) || defined(ED25519_SMALL)
  Serial.printf ("META,x25519_ed25519_code,small (wolfSSL's slow default on ESP32)\n");
#else
  Serial.printf ("META,x25519_ed25519_code,normal speed (FYP_FAST_25519)\n");
#endif
#if defined(WOLFSSL_MLDSA_SIGN_SMALL_MEM)
  Serial.printf ("META,mldsa_mode,low-memory (WOLFSSL_MLDSA_SIGN_SMALL_MEM)\n");
#else
  Serial.printf ("META,mldsa_mode,fast\n");
#endif
  Serial.printf ("META,cert_sizes_bytes,ca=%u client=%u\n", (unsigned)sizeof(CA_CERT), (unsigned)sizeof(CLIENT_CERT));
  Serial.println("==============================================================================");
  Serial.println("BENCH,id,metric,n,mean,median,p95,std,min,max,unit");

  if (!setupTls()) {
    Serial.println("ERROR: could not load the certificates into wolfSSL (run make_certs.py and re-upload)");
  } else {
    // One checked handshake first, so a setup problem is clear before the long tests
    WiFiClient client;
    IoCtx io;
    float hsMs;
    uint32_t heapUsed;
    char err[80] = "";
    WOLFSSL* ssl = nullptr;
    if (!client.connect(SERVER_IP, TLS_PORT)) {
      Serial.printf("ERROR: Could not connect to %s:%u. Is tls_server running, in the same mode?\n",
                    SERVER_IP, (unsigned)TLS_PORT);
    } else if (!(ssl = tlsHandshake(client, io, &hsMs, &heapUsed, err, sizeof(err)))) {
      Serial.printf("ERROR: first TLS handshake FAILED: %s (is the server in the same mode?)\n", err);
    } else {
      Serial.printf("CHECK,first handshake OK: group %s, cipher %s, %.1f ms, %u B sent, %u B received\n",
                    wolfSSL_get_curve_name(ssl), wolfSSL_get_cipher(ssl), hsMs,
                    (unsigned)io.sent, (unsigned)io.received);
      wolfSSL_shutdown(ssl);
      wolfSSL_free(ssl);
    }
    client.stop();
    if (ssl) {
      benchCrypto();
      benchHandshake();
      benchLatency();
    }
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
  xTaskCreatePinnedToCore(benchTask, "TLS_Bench", TASK_STACK_SIZE, NULL, 1, NULL, 1);
}

void loop() {
  vTaskDelay(portMAX_DELAY);
}
