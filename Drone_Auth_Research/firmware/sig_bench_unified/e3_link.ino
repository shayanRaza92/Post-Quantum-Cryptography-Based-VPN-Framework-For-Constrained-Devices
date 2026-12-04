// e3_link.ino - Step 3 (experiment E3): drone authentication over a real Wi-Fi link.
// Started by sending "W". Needs ENABLE_LINK_TEST 1 (bench_config.h) and the Wi-Fi settings in
// link_config.h. The ground station is tools/gcs_link_test.py on the laptop.
//
// The ESP32 plays the drone. The ground station sends a random challenge; the drone signs
// [header | challenge, drone id, drone clock, data] and sends it back, either as ONE UDP datagram
// (style "udp": the IP layer splits it if it is bigger than a Wi-Fi packet) or cut into
// MAVLink-sized frames of at most 255 payload bytes (style "mav"), or as real MAVLink 2 TUNNEL or
// V2_EXTENSION packets built with the official MAVLink C library (styles "tunnel" and "v2ext").
// The ground station verifies it. Wireshark on the laptop records every packet. Message formats:
// link_protocol.h.
//
// Signing runs in a task with a 64 KB stack on core 1; Wi-Fi runs on core 0. Wi-Fi power
// saving is switched off, so the radio answers at once.
//
// Mutual authentication (CHALLENGE with STYLE_MUTUAL): after its AUTH the drone sends its own
// random challenge (DCHALLENGE); the ground station answers with GCSAUTH, signed with the ground
// station's key, which it registered earlier with GCSKEY; the drone verifies it with that public key
// and reports the verdict and its timings in DRESULT. GCSKEY and GCSAUTH arrive as DF frames or as
// real MAVLink 2 packets (link_protocol.h), because this build cannot reassemble IP fragments.

#include "link_protocol.h"

#if ENABLE_LINK_TEST
#include <WiFi.h>
#include "lwip/sockets.h"
#include "link_config.h"
// Official MAVLink 2 C library (c_library_v2, common dialect), copied unmodified into src/mavlink
#include "src/mavlink/common/mavlink.h"
#include "esp_random.h"

static int s_sock = -1;
static uint8_t s_tx[HDR_LEN + MAX_DATA_LEN + MAX_SIG_BYTES];   // one whole message
static uint8_t s_rx[1500];
static uint8_t s_frame[FRAME_HDR_LEN + MAV_PAYLOAD];
static uint8_t s_mavbuf[MAVLINK_MAX_PACKET_LEN];
static uint8_t s_mavpayload[249];
static mavlink_message_t s_mavmsg;
static int s_cur_alg = -1;
static uint32_t s_send_retries = 0, s_auth_sent = 0, s_accepted = 0, s_rejected = 0;

// ---- mutual authentication state ----
static uint8_t* s_gcs_pk = nullptr;              // registered ground-station public key (heap, MAX_PK_BYTES)
static size_t s_gcs_pklen = 0;
static int s_gcs_pk_alg = -1;                     // algorithm the GCS key belongs to (-1: none)
// Reassembled GCSKEY / GCSAUTH. It shares s_tx: a GCSAUTH only arrives after the drone's own AUTH
// has left, and the ground station sends the next CHALLENGE only after the DRESULT.
static uint8_t* const s_in = s_tx;
static const size_t S_IN_SIZE = sizeof s_tx;
static uint8_t s_in_type = 0, s_in_count = 0;
static uint16_t s_in_seq = 0;
static uint64_t s_in_have = 0;
static size_t s_in_len = 0;
static mavlink_message_t s_inmsg;
static mavlink_status_t s_instatus;
static uint8_t s_inpl[249];
struct PendingMutual { bool active; uint16_t seq; uint8_t alg, style; uint8_t chal[32]; int64_t t_sent; };
static PendingMutual s_pend = {};
static uint32_t s_mutual_ok = 0, s_mutual_fail = 0;

static void put16(uint8_t* p, uint16_t v) { p[0] = (uint8_t)(v >> 8); p[1] = (uint8_t)v; }
static void put32(uint8_t* p, uint32_t v) { for (int i = 0; i < 4; i++) p[i] = (uint8_t)(v >> (24 - 8 * i)); }
static uint16_t get16(const uint8_t* p) { return (uint16_t)((p[0] << 8) | p[1]); }

static void put_header(uint8_t* m, uint8_t type, uint8_t alg, uint8_t style, uint16_t seq, uint16_t dlen,
                       uint16_t slen) {
  m[0] = 'D'; m[1] = 'A'; m[2] = LINK_VERSION; m[3] = type; m[4] = alg; m[5] = style;
  put16(m + 6, seq); put16(m + 8, dlen); put16(m + 10, slen);
}

// sendto, waiting briefly whenever the Wi-Fi driver has no free buffer (counted as a retry)
static int send_datagram(const sockaddr_in* to, const uint8_t* buf, size_t len) {
  for (int attempt = 0; attempt < 500; attempt++) {
    int r = sendto(s_sock, buf, len, 0, (const sockaddr*)to, sizeof(*to));
    if (r == (int)len) return 0;
    s_send_retries++;
    vTaskDelay(1);
  }
  return -1;
}

// Styles tunnel/v2ext: the message in real MAVLink 2 packets (TUNNEL or V2_EXTENSION), one per datagram
static int send_mavlink(const sockaddr_in* to, const uint8_t* msg, size_t len, uint8_t style) {
  const size_t chunk = style == STYLE_TUNNEL ? MAVLINK_TUNNEL_DATA : MAVLINK_V2EXT_DATA;
  uint8_t count = (uint8_t)((len + chunk - 1) / chunk);
  for (uint8_t idx = 0; idx < count; idx++) {
    size_t off = (size_t)idx * chunk;
    size_t n = len - off < chunk ? len - off : chunk;
    memset(s_mavpayload, 0, sizeof s_mavpayload);
    s_mavpayload[0] = msg[6]; s_mavpayload[1] = msg[7];   // sequence of the whole message
    s_mavpayload[2] = idx; s_mavpayload[3] = count; s_mavpayload[4] = (uint8_t)n;
    memcpy(s_mavpayload + MAVLINK_FRAG_HDR, msg + off, n);
    if (style == STYLE_TUNNEL)
      mavlink_msg_tunnel_pack(MAV_SYSID_DRONE, MAV_COMPID_DRONE, &s_mavmsg, MAV_SYSID_GCS, MAV_COMPID_GCS,
                              MAVLINK_LOCAL_TYPE, (uint8_t)(MAVLINK_FRAG_HDR + n), s_mavpayload);
    else
      mavlink_msg_v2_extension_pack(MAV_SYSID_DRONE, MAV_COMPID_DRONE, &s_mavmsg, 0, MAV_SYSID_GCS,
                                    MAV_COMPID_GCS, MAVLINK_LOCAL_TYPE, s_mavpayload);
    uint16_t blen = mavlink_msg_to_send_buffer(s_mavbuf, &s_mavmsg);
    if (send_datagram(to, s_mavbuf, blen) != 0) return -1;
  }
  return 0;
}

static int send_message(const sockaddr_in* to, const uint8_t* msg, size_t len, uint8_t style) {
  if (style == STYLE_UDP) return send_datagram(to, msg, len);
  if (style == STYLE_TUNNEL || style == STYLE_V2EXT) return send_mavlink(to, msg, len, style);
  uint8_t count = (uint8_t)((len + MAV_PAYLOAD - 1) / MAV_PAYLOAD);
  for (uint8_t idx = 0; idx < count; idx++) {
    size_t off = (size_t)idx * MAV_PAYLOAD;
    size_t n = len - off < MAV_PAYLOAD ? len - off : MAV_PAYLOAD;
    s_frame[0] = 'D'; s_frame[1] = 'F'; s_frame[2] = msg[3]; s_frame[3] = msg[4];
    s_frame[4] = msg[6]; s_frame[5] = msg[7];             // sequence of the whole message
    s_frame[6] = idx; s_frame[7] = count;
    put16(s_frame + 8, (uint16_t)n);
    memcpy(s_frame + FRAME_HDR_LEN, msg + off, n);
    if (send_datagram(to, s_frame, FRAME_HDR_LEN + n) != 0) return -1;
  }
  return 0;
}

// Make the key for one algorithm (after its known-answer test) and send the public key
static void handle_getkey(const sockaddr_in* from, uint8_t alg, uint16_t seq) {
  if (alg >= ALGORITHM_COUNT) return;
  if (s_cur_alg >= 0) ALGORITHMS[s_cur_alg]->free_bench_key();
  s_cur_alg = -1;
  s_gcs_pk_alg = -1;                                // a new algorithm needs a new GCS key
  s_pend.active = false;
  const SigAlgorithm* a = ALGORITHMS[alg];
  bool kat = a->kat();
  Serial.printf("KAT,%s,%s\n", a->name, kat ? "PASS" : "FAIL");
  if (!kat || a->make_bench_key() != 0) {
    Serial.printf("ERROR,%s,known-answer test or key generation failed\n", a->name);
    return;
  }
  s_cur_alg = alg;
  size_t pklen = a->export_pk(s_tx + HDR_LEN, MAX_SIG_BYTES);
  put_header(s_tx, MSG_PUBKEY, alg, 0, seq, 0, (uint16_t)pklen);
  send_datagram(from, s_tx, HDR_LEN + pklen);
  Serial.printf("KEY,%s,public_key_bytes=%u\n", a->name, (unsigned)pklen);
}

// Answer one challenge: build the data, sign it, send it, then send the drone-side timings
static void handle_challenge(const sockaddr_in* from, const uint8_t* rx, int n) {
  uint8_t alg = rx[4], style = rx[5] & STYLE_MASK;
  bool mutual = (rx[5] & STYLE_MUTUAL) != 0;
  uint16_t seq = get16(rx + 6), dlen = get16(rx + 8);
  if (alg != s_cur_alg || n < HDR_LEN + 32 || dlen < MIN_DATA_LEN || dlen > MAX_DATA_LEN || style > STYLE_V2EXT) return;
  int64_t t_rx = esp_timer_get_time();
  const SigAlgorithm* a = ALGORITHMS[alg];

  // data = challenge (32) | drone id (16) | drone clock in us (8) | data bytes up to dlen
  uint8_t* d = s_tx + HDR_LEN;
  memcpy(d, rx + HDR_LEN, 32);
  memset(d + 32, 0, 16);
  strncpy((char*)d + 32, LINK_DRONE_ID, 16);
  uint64_t clk = (uint64_t)t_rx;
  for (int i = 0; i < 8; i++) d[48 + i] = (uint8_t)(clk >> (56 - 8 * i));
  e2_fill(d + MIN_DATA_LEN, dlen - MIN_DATA_LEN);      // stands in for telemetry / sensor data

  // Signed: the header with the signature-length field set to 0, followed by the data
  put_header(s_tx, MSG_AUTH, alg, style, seq, dlen, 0);
  size_t siglen = 0;
  uint32_t c0 = cycles();
  int rc = a->sign(s_tx, HDR_LEN + dlen, s_tx + HDR_LEN + dlen, &siglen);
  uint32_t sign_cycles = cycles() - c0;
  if (rc != 0) return;
  put16(s_tx + 10, (uint16_t)siglen);

  uint32_t retries_before = s_send_retries;
  send_message(from, s_tx, HDR_LEN + dlen + siglen, style);
  int64_t t_sent = esp_timer_get_time();
  s_auth_sent++;

  // Drone-side timings (measurement only, not part of the protocol)
  uint8_t st[HDR_LEN + 16];
  put_header(st, MSG_STAT, alg, style, seq, 16, 0);
  put32(st + HDR_LEN, (uint32_t)(sign_cycles / CPU_MHZ));             // signing time, us
  put32(st + HDR_LEN + 4, (uint32_t)(t_sent - t_rx));                 // challenge in -> last byte out, us
  put32(st + HDR_LEN + 8, s_send_retries - retries_before);           // waits for a Wi-Fi buffer
  put32(st + HDR_LEN + 12, (uint32_t)ESP.getFreeHeap());
  send_datagram(from, st, sizeof st);

  // Mutual authentication: now the drone challenges the ground station
  if (mutual && s_gcs_pk_alg == (int)alg) {
    uint8_t dc[HDR_LEN + 32];
    put_header(dc, MSG_DCHALLENGE, alg, style, seq, 32, 0);
    esp_fill_random(dc + HDR_LEN, 32);
    s_pend.active = true; s_pend.seq = seq; s_pend.alg = alg; s_pend.style = style;
    memcpy(s_pend.chal, dc + HDR_LEN, 32);
    s_pend.t_sent = esp_timer_get_time();
    send_datagram(from, dc, sizeof dc);
  }
}

// ---- receiving messages from the ground station that arrive in pieces ----------------------
// Returns true when all fragments of one message are in s_in (its length in s_in_len).
static bool reasm_add(uint8_t type, uint16_t seq, uint8_t idx, uint8_t count, const uint8_t* p, size_t n,
                      size_t chunk) {
  if (count == 0 || count > 64 || idx >= count) return false;
  if (type != s_in_type || seq != s_in_seq || count != s_in_count) {   // a new message starts
    s_in_type = type; s_in_seq = seq; s_in_count = count; s_in_have = 0; s_in_len = 0;
  }
  size_t off = (size_t)idx * chunk;
  if (off + n > S_IN_SIZE) return false;
  memcpy(s_in + off, p, n);
  s_in_have |= 1ULL << idx;
  if (idx == count - 1) s_in_len = off + n;
  uint64_t all = count == 64 ? ~0ULL : ((1ULL << count) - 1);
  return s_in_have == all;
}

// GCSKEY complete: store the ground station's public key for the current algorithm
static void handle_gcskey(const sockaddr_in* from) {
  uint8_t alg = s_in[4];
  uint16_t seq = get16(s_in + 6), klen = get16(s_in + 10);
  bool ok = s_in_len >= (size_t)HDR_LEN + klen && (int)alg == s_cur_alg && alg < ALGORITHM_COUNT &&
            klen == ALGORITHMS[alg]->pk_bytes && klen <= MAX_PK_BYTES && s_gcs_pk != nullptr;
  if (ok) {
    memcpy(s_gcs_pk, s_in + HDR_LEN, klen);
    s_gcs_pklen = klen;
    // Load the key once (parsing; RSA / ECDSA key set-up), as a drone that keeps it would
    ok = ALGORITHMS[alg]->set_peer_pk && ALGORITHMS[alg]->set_peer_pk(s_gcs_pk, klen) == 0;
    s_gcs_pk_alg = ok ? alg : -1;
  }
  uint8_t r[HDR_LEN + 1];
  put_header(r, MSG_GCSKEY_OK, alg, 0, seq, 1, 0);
  r[HDR_LEN] = ok ? 1 : 0;
  send_datagram(from, r, sizeof r);
  Serial.printf("GCSKEY,%s,bytes=%u,%s\n", alg < ALGORITHM_COUNT ? ALGORITHMS[alg]->name : "?", (unsigned)klen,
                ok ? "stored" : "REJECTED");
}

// GCSAUTH complete: check it answers our challenge and verify it with the registered GCS key
static void handle_gcsauth(const sockaddr_in* from) {
  int64_t t_done = esp_timer_get_time();
  uint8_t alg = s_in[4];
  uint16_t seq = get16(s_in + 6), dlen = get16(s_in + 8), slen = get16(s_in + 10);
  if (!s_pend.active || seq != s_pend.seq || alg != s_pend.alg) return;
  if (s_in_len < (size_t)HDR_LEN + dlen + slen || dlen < 32 || dlen > GCSAUTH_MAX_DATA) return;
  bool fresh = memcmp(s_in + HDR_LEN, s_pend.chal, 32) == 0;
  const uint8_t* sig = s_in + HDR_LEN + dlen;
  put16(s_in + 10, 0);                              // signed with the signature-length field set to 0
  uint32_t c0 = cycles();
  int rc = (s_gcs_pk_alg == (int)alg && ALGORITHMS[alg]->verify_peer)
               ? ALGORITHMS[alg]->verify_peer(s_in, HDR_LEN + dlen, sig, slen) : -1;
  uint32_t verify_cycles = cycles() - c0;
  int64_t t_verified = esp_timer_get_time();
  bool ok = fresh && rc == 0;
  (ok ? s_mutual_ok : s_mutual_fail)++;
  s_pend.active = false;
  uint8_t r[HDR_LEN + 16] = {};
  put_header(r, MSG_DRESULT, alg, s_pend.style, seq, 16, 0);
  r[HDR_LEN] = ok ? 1 : 0;
  put32(r + HDR_LEN + 4, (uint32_t)(verify_cycles / CPU_MHZ));          // drone verification, us
  put32(r + HDR_LEN + 8, (uint32_t)(t_done - s_pend.t_sent));           // DCHALLENGE out -> GCSAUTH in, us
  put32(r + HDR_LEN + 12, (uint32_t)(t_verified - s_pend.t_sent));      // DCHALLENGE out -> verified, us
  send_datagram(from, r, sizeof r);
}

// A DF frame from the ground station (GCSKEY, or GCSAUTH in styles udp / mav)
static void handle_frame_in(const sockaddr_in* from, int n) {
  uint8_t type = s_rx[2], idx = s_rx[6], count = s_rx[7];
  uint16_t seq = get16(s_rx + 4), plen = get16(s_rx + 8);
  if (n < FRAME_HDR_LEN + plen) return;
  size_t chunk;
  if (type == MSG_GCSKEY) chunk = GCS_UDP_CHUNK;
  else if (type == MSG_GCSAUTH) chunk = s_pend.style == STYLE_MAV ? MAV_PAYLOAD : GCS_UDP_CHUNK;
  else return;
  if (!reasm_add(type, seq, idx, count, s_rx + FRAME_HDR_LEN, plen, chunk)) return;
  if (type == MSG_GCSKEY) handle_gcskey(from);
  else handle_gcsauth(from);
}

// Real MAVLink 2 packets from the ground station (GCSAUTH in styles tunnel / v2ext)
static void handle_mavlink_in(const sockaddr_in* from, int n) {
  for (int i = 0; i < n; i++) {
    if (!mavlink_parse_char(MAVLINK_COMM_1, s_rx[i], &s_inmsg, &s_instatus)) continue;
    size_t chunk, flen;
    if (s_inmsg.msgid == MAVLINK_MSG_ID_V2_EXTENSION) {
      mavlink_msg_v2_extension_get_payload(&s_inmsg, s_inpl);
      chunk = MAVLINK_V2EXT_DATA;
    } else if (s_inmsg.msgid == MAVLINK_MSG_ID_TUNNEL) {
      mavlink_msg_tunnel_get_payload(&s_inmsg, s_inpl);
      chunk = MAVLINK_TUNNEL_DATA;
    } else {
      continue;
    }
    flen = s_inpl[4];
    if (flen > chunk) continue;
    if (reasm_add(MSG_GCSAUTH, get16(s_inpl), s_inpl[2], s_inpl[3], s_inpl + MAVLINK_FRAG_HDR, flen, chunk))
      handle_gcsauth(from);
  }
}

static void e3_server_task(void*) {
  sockaddr_in bcast = {};
  bcast.sin_family = AF_INET;
  bcast.sin_port = htons(LINK_PORT);
  bcast.sin_addr.s_addr = htonl(INADDR_BROADCAST);
  bool gcs_known = false;
  uint32_t last_hello = 0;
  while (true) {
    if (!gcs_known && millis() - last_hello > 1000) {
      uint8_t h[HDR_LEN + 16] = {};
      put_header(h, MSG_HELLO, (uint8_t)ALGORITHM_COUNT, 0, 0, 16, 0);
      strncpy((char*)h + HDR_LEN, LINK_DRONE_ID, 16);
      sendto(s_sock, h, sizeof h, 0, (const sockaddr*)&bcast, sizeof bcast);
      last_hello = millis();
    }
    sockaddr_in from = {};
    socklen_t flen = sizeof from;
    int n = recvfrom(s_sock, s_rx, sizeof s_rx, 0, (sockaddr*)&from, &flen);
    if (n <= 0) continue;
    if (s_rx[0] == 0xFD) { handle_mavlink_in(&from, n); continue; }                       // MAVLink 2
    if (n >= FRAME_HDR_LEN && s_rx[0] == 'D' && s_rx[1] == 'F') { handle_frame_in(&from, n); continue; }
    if (n < HDR_LEN || s_rx[0] != 'D' || s_rx[1] != 'A' || s_rx[2] != LINK_VERSION) continue;
    if (!gcs_known) {
      gcs_known = true;
      Serial.printf("LINK,ground station %s\n", inet_ntoa(from.sin_addr));
    }
    uint8_t type = s_rx[3];
    if (type == MSG_GETKEY) handle_getkey(&from, s_rx[4], get16(s_rx + 6));
    else if (type == MSG_CHALLENGE) handle_challenge(&from, s_rx, n);
    else if (type == MSG_RESULT) (s_rx[HDR_LEN] == 1 ? s_accepted : s_rejected)++;
    else if (type == MSG_DONE) break;
  }
  if (s_cur_alg >= 0) ALGORITHMS[s_cur_alg]->free_bench_key();
}

void run_e3() {
  print_meta_common();
  Serial.printf("META,link,udp port %d, MAVLink-sized frames of %d payload bytes\n", LINK_PORT, MAV_PAYLOAD);
  Serial.printf("META,mavlink,c_library_v2 common dialect (built %s), wire protocol %s, TUNNEL %d B and "
                "V2_EXTENSION %d B of message per packet\n", MAVLINK_BUILD_DATE, MAVLINK_WIRE_PROTOCOL_VERSION,
                MAVLINK_TUNNEL_DATA, MAVLINK_V2EXT_DATA);
  WiFi.mode(WIFI_STA);
  WiFi.setSleep(false);
  WiFi.begin(LINK_WIFI_SSID, LINK_WIFI_PASSWORD);
  Serial.printf("PROGRESS,link,connecting to Wi-Fi \"%s\"\n", LINK_WIFI_SSID);
  uint32_t t0 = millis();
  while (WiFi.status() != WL_CONNECTED && millis() - t0 < 30000) delay(200);
  if (WiFi.status() != WL_CONNECTED) {
    Serial.println("ERROR,link,could not connect to Wi-Fi (check link_config.h)");
    Serial.println("### END LINK_TEST");
    return;
  }
  Serial.printf("META,drone_ip,%s\n", WiFi.localIP().toString().c_str());
  Serial.printf("META,wifi_rssi_dbm,%d\n", (int)WiFi.RSSI());
  Serial.printf("META,wifi_channel,%d\n", (int)WiFi.channel());

  if (!s_gcs_pk) s_gcs_pk = (uint8_t*)malloc(MAX_PK_BYTES);
  s_sock = socket(AF_INET, SOCK_DGRAM, IPPROTO_UDP);
  int yes = 1;
  setsockopt(s_sock, SOL_SOCKET, SO_BROADCAST, &yes, sizeof yes);
  timeval tv = {1, 0};
  setsockopt(s_sock, SOL_SOCKET, SO_RCVTIMEO, &tv, sizeof tv);
  sockaddr_in me = {};
  me.sin_family = AF_INET;
  me.sin_port = htons(LINK_PORT);
  me.sin_addr.s_addr = htonl(INADDR_ANY);
  if (s_sock < 0 || bind(s_sock, (const sockaddr*)&me, sizeof me) != 0) {
    Serial.println("ERROR,link,could not open the UDP socket");
    Serial.println("### END LINK_TEST");
    return;
  }
  Serial.println("PROGRESS,link,waiting for the ground station (start tools/gcs_link_test.py)");
  Serial.flush();
  int64_t t_start = esp_timer_get_time();
  run_in_task_stack(e3_server_task, nullptr, 64 * 1024, nullptr);
  close(s_sock);
  Serial.printf("LINKSUM,auth_sent=%u,accepted=%u,rejected=%u,send_retries=%u,mutual_ok=%u,mutual_fail=%u\n",
                (unsigned)s_auth_sent, (unsigned)s_accepted, (unsigned)s_rejected, (unsigned)s_send_retries,
                (unsigned)s_mutual_ok, (unsigned)s_mutual_fail);
  Serial.printf("META,total_seconds,%.1f\n", (esp_timer_get_time() - t_start) / 1e6);
  Serial.println("### END LINK_TEST");
  WiFi.disconnect(true);
  WiFi.mode(WIFI_OFF);
}

#else   // ENABLE_LINK_TEST == 0: Wi-Fi is not built in

void run_e3() {
  Serial.println("ERROR,link,Step 3 is not built in. Set ENABLE_LINK_TEST to 1 in bench_config.h "
                 "and the Wi-Fi settings in link_config.h, then upload again.");
  Serial.println("### END LINK_TEST");
}

#endif
