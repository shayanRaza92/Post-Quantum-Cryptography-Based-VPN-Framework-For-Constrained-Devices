#pragma once
// Types used by esp32_wg_bench.ino. They live in a header because the Arduino IDE adds
// function declarations near the top of the .ino, before any type defined in it.
#include <Arduino.h>
#include <algorithm>

// Statistics helper (mean / median / 95th percentile / std / min / max), same as the VPN and TLS benchmarks
static const int MAX_SAMPLES = 256;

struct Stats {
  float v[MAX_SAMPLES];
  int   n = 0;
  void  reset() { n = 0; }
  void  add(float x) { if (n < MAX_SAMPLES) v[n++] = x; }
  float mean() const { double s = 0; for (int i = 0; i < n; i++) s += v[i]; return n ? s / n : 0; }
  float stdev() const {
    if (n < 2) return 0;
    double m = mean(), s = 0;
    for (int i = 0; i < n; i++) s += (v[i] - m) * (v[i] - m);
    return sqrt(s / (n - 1));
  }
  float minv() const { float m = n ? v[0] : 0; for (int i = 1; i < n; i++) m = min(m, v[i]); return m; }
  float maxv() const { float m = n ? v[0] : 0; for (int i = 1; i < n; i++) m = max(m, v[i]); return m; }
  float percentile(float p) const {
    if (n == 0) return 0;
    static float tmp[MAX_SAMPLES];
    memcpy(tmp, v, n * sizeof(float));
    std::sort(tmp, tmp + n);
    float rank = p / 100.0f * (n - 1);
    int lo = (int)rank, hi = lo + 1 < n ? lo + 1 : lo;
    return tmp[lo] + (tmp[hi] - tmp[lo]) * (rank - lo);
  }
  float median() const { return percentile(50); }
};

// One WireGuard tunnel set-up (T2)
struct TunnelResult {
  bool     ok = false;
  float    beginMs = 0;      // time spent inside wg.begin()
  float    upMs = 0;         // wg.begin() called -> first packet came back through the tunnel
  uint32_t heapBefore = 0;   // free heap just before wg.begin()
  uint32_t heapUp = 0;       // free heap with the tunnel up
  int      probes = 0;       // probe packets sent before one came back
};

// One UDP blast (T4)
struct BlastResult {
  uint32_t sent = 0;         // packets the ESP32 handed to the network stack
  uint32_t sendErrors = 0;   // packets the stack refused (out of buffers)
  uint32_t delivered = 0;    // packets the laptop says it received
  float    ms = 0;           // time to send them all
};
