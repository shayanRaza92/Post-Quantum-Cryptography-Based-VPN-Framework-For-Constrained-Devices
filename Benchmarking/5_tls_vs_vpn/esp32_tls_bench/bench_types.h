#pragma once
// Types used by esp32_tls_bench.ino. They live in a header because the Arduino IDE adds
// function declarations near the top of the .ino, before any type defined in it.
#include <Arduino.h>
#include <WiFi.h>
#include <algorithm>

// Statistics helper (mean / median / 95th percentile / std / min / max), same as the VPN benchmark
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

// TLS over the Arduino WiFiClient: the connection, and the bytes sent and received on it
struct IoCtx {
  WiFiClient* client;
  uint32_t sent, received;
};
