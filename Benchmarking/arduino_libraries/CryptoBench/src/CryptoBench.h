// CryptoBench.h - one measuring method for every FYP benchmark (signatures and key exchange).
//
// The method is the one of the drone study (Drone_Auth_Research/firmware/sig_bench_unified),
// made general so that the authentication and the key-exchange sketches measure in exactly
// the same way:
//   * CPU fixed at 240 MHz (checked), Wi-Fi and Bluetooth never started
//   * every measurement runs in a fresh FreeRTOS task on core 1, priority 5
//   * timing with the CPU cycle counter; operations that can pass 17 s (RSA key generation)
//     use esp_timer. Nothing is printed while a timed loop runs.
//   * 5 untimed warm-up runs, then CB_RUNS timed runs (1,000 by default)
//   * every run uses different input (a different 64-byte message, a fresh key pair)
//   * a known-answer test against an independent reference must pass before timing
//   * every single sample is printed (RAW lines) so the laptop works out the statistics
//   * stack: each operation runs once more ALONE in a fresh task; the stack used by an empty
//     task is subtracted. The meter is checked with a 16,384-byte array.
//   * heap: the lowest free heap while the operation runs (ESP-IDF local minimum monitor),
//     so every allocation counts, whatever library makes it. Checked with a 4,096-byte malloc.
//
// Use: in the sketch, #define CB_SKETCH_NAME (and optionally CB_RUNS ...), include the algorithm
// headers (cb_sig_algs.h / cb_kex_algs.h), list the algorithms in CB_ALGS[], then call cb_main().
//
// Output (115200 baud): "### BEGIN BENCH", machine-readable lines (META, KAT, RAW, SUM, SIZE,
// STACK, HEAP, LEAK), "### END BENCH", a readable table and "BENCHMARK COMPLETE".
// Save it with capture_esp32_bench.py and analyse it with tools/analyze_bench.py.
#pragma once

#include <Arduino.h>
#include <math.h>
#include <esp_heap_caps.h>
#include <esp_timer.h>
#include <esp_system.h>
#include <esp_arduino_version.h>

// ---- Settings (a sketch may #define any of these before including this file) -------------
#ifndef CB_RUNS
#define CB_RUNS 1000            // timed runs per operation
#endif
#ifndef CB_WARMUP
#define CB_WARMUP 5             // untimed runs before each timed loop
#endif
#ifndef CB_MSG_SIZE
#define CB_MSG_SIZE 64          // bytes signed per run
#endif
#ifndef CB_CPU_MHZ
#define CB_CPU_MHZ 240
#endif
#ifndef CB_CORE
#define CB_CORE 1
#endif
#ifndef CB_PRIORITY
#define CB_PRIORITY 5           // above the Arduino loop task (priority 1)
#endif
#ifndef CB_STACK_BYTES
#define CB_STACK_BYTES (64 * 1024)   // stack of every measurement task
#endif
#ifndef CB_RAW_PER_LINE
#define CB_RAW_PER_LINE 20
#endif
#ifndef CB_SKETCH_NAME
#define CB_SKETCH_NAME "unnamed"
#endif

#define CB_MAX_OPS 3
#define CB_MAX_LOOPS 2

// ---- How an algorithm is described --------------------------------------------------------
// An algorithm has one or two timed loops. Each run of a loop:
//   prepare(i)  untimed: builds the input of run i (a message, a key to answer ...)
//   ops[0..n)   each one timed on its own, one after the other
//   check()     untimed: was the run correct? (signature accepted, both sides got the same key)
// Signatures: loop 1 = {keygen}, loop 2 = {sign, verify} on message i.
// Key exchange: loop 1 = {keygen, respond, finish} with a fresh key pair every run.
struct CbOp {
  const char* name;
  int (*run)();                 // the timed operation; 0 = success
};

struct CbLoop {
  int runs;                     // timed runs (CB_RUNS, or fewer for very slow operations)
  bool slow;                    // true: timed with esp_timer (operation can pass 17 s)
  int (*setup)();               // once before the loop (e.g. the key used for all signatures)
  int (*prepare)(uint32_t i);   // untimed, before run i (may be nullptr)
  int (*check)();               // untimed, after each run; 0 = correct (may be nullptr)
  int nops;
  CbOp ops[CB_MAX_OPS];
};

struct CbAlg {
  const char* name;             // e.g. "ML-KEM-512"
  const char* kind;             // "sig" or "kex"
  const char* library;
  const char* security;
  bool (*kat)();                // known-answer test; true = pass
  void (*print_sizes)();        // prints the SIZE line
  void (*teardown)();           // frees keys at the end (may be nullptr)
  int nloops;
  CbLoop loops[CB_MAX_LOOPS];
};

// The sketch defines these two
extern const CbAlg* const CB_ALGS[];
extern const int CB_ALG_COUNT;

// ---- Small helpers -------------------------------------------------------------------------
static inline uint32_t cb_cycles() {
  uint32_t c;
  __asm__ __volatile__("rsr %0, ccount" : "=a"(c));
  return c;
}

// The i-th test message, the same for every algorithm and every sketch: a 4-byte run number
// followed by 60 pseudo-random bytes (xorshift32). Same function as in the drone study.
static void cb_make_message(uint32_t i, uint8_t* m) {
  uint32_t x = 0x9E3779B9u ^ (i * 0x85EBCA6Bu);
  for (int k = 0; k < CB_MSG_SIZE; k++) {
    x ^= x << 13; x ^= x >> 17; x ^= x << 5;
    m[k] = (uint8_t)x;
  }
  m[0] = (uint8_t)i; m[1] = (uint8_t)(i >> 8); m[2] = (uint8_t)(i >> 16); m[3] = (uint8_t)(i >> 24);
}

[[maybe_unused]] static bool cb_hex_to_bytes(const char* hex, uint8_t* out, size_t n) {
  if (strlen(hex) != 2 * n) return false;
  for (size_t i = 0; i < n; i++) {
    unsigned v;
    if (sscanf(hex + 2 * i, "%2x", &v) != 1) return false;
    out[i] = (uint8_t)v;
  }
  return true;
}

// ---- Samples (static, so they never sit on a measured stack) --------------------------------
static uint64_t cb_samples[CB_MAX_OPS][CB_RUNS];

struct CbStats {
  int n, fails;
  double min_us, median_us, mean_us, p95_us, p99_us, max_us, std_us;
};

struct CbResult {
  bool kat, done;
  CbStats st[CB_MAX_LOOPS][CB_MAX_OPS];
  uint32_t stack[CB_MAX_LOOPS][CB_MAX_OPS];
  int32_t heap[CB_MAX_LOOPS][CB_MAX_OPS];
};
static CbResult cb_results[12];

static int cb_cmp_u64(const void* a, const void* b) {
  uint64_t x = *(const uint64_t*)a, y = *(const uint64_t*)b;
  return (x > y) - (x < y);
}

// Sorts the samples in place: print the RAW lines first.
static CbStats cb_stats(uint64_t* s, int n, int fails) {
  CbStats r = {n, fails, 0, 0, 0, 0, 0, 0, 0};
  if (n <= 0) return r;
  qsort(s, n, sizeof(uint64_t), cb_cmp_u64);
  const double per_us = (double)CB_CPU_MHZ;
  double sum = 0;
  for (int i = 0; i < n; i++) sum += s[i];
  r.mean_us = sum / n / per_us;
  double var = 0;
  for (int i = 0; i < n; i++) {
    double d = s[i] / per_us - r.mean_us;
    var += d * d;
  }
  r.std_us = n > 1 ? sqrt(var / (n - 1)) : 0;
  r.min_us = s[0] / per_us;
  r.max_us = s[n - 1] / per_us;
  r.median_us = (n % 2 ? s[n / 2] : (s[n / 2 - 1] + s[n / 2]) / 2.0) / per_us;
  int i95 = (int)ceil(0.95 * n) - 1, i99 = (int)ceil(0.99 * n) - 1;   // nearest rank
  r.p95_us = s[i95 < 0 ? 0 : i95] / per_us;
  r.p99_us = s[i99 < 0 ? 0 : i99] / per_us;
  return r;
}

static void cb_print_raw(const char* alg, const char* op, const uint64_t* s, int n) {
  for (int i = 0; i < n; i += CB_RAW_PER_LINE) {
    Serial.printf("RAW,%s,%s,%d,", alg, op, i);
    for (int k = i; k < n && k < i + CB_RAW_PER_LINE; k++) Serial.printf(k == i ? "%llu" : " %llu", s[k]);
    Serial.println();
  }
}

static void cb_print_stats(const char* alg, const char* op, const CbStats& s) {
  Serial.printf("SUM,%s,%s,n=%d,fail=%d,min_us=%.3f,median_us=%.3f,mean_us=%.3f,p95_us=%.3f,"
                "p99_us=%.3f,max_us=%.3f,std_us=%.3f\n",
                alg, op, s.n, s.fails, s.min_us, s.median_us, s.mean_us, s.p95_us, s.p99_us, s.max_us, s.std_us);
}

// ---- Running a function in a fresh task -------------------------------------------------------
// FreeRTOS fills a new task's stack with a known byte, so the high-water mark after the
// function returns tells how much stack it really used (ESP-IDF counts it in bytes).
struct CbJob {
  void (*fn)(void*);
  void* arg;
  SemaphoreHandle_t done;
  UBaseType_t free_min;
};

static void cb_job_entry(void* p) {
  CbJob* j = (CbJob*)p;
  j->fn(j->arg);
  j->free_min = uxTaskGetStackHighWaterMark(NULL);
  xSemaphoreGive(j->done);
  vTaskDelete(NULL);
}

static uint32_t cb_stack_bytes = CB_STACK_BYTES;
static uint32_t cb_stack_baseline = 0;

static bool cb_run_in_task(void (*fn)(void*), void* arg, uint32_t* stack_used) {
  CbJob j = {fn, arg, xSemaphoreCreateBinary(), 0};
  if (j.done == NULL) return false;
  if (xTaskCreatePinnedToCore(cb_job_entry, "measure", cb_stack_bytes, &j, CB_PRIORITY, NULL, CB_CORE) != pdPASS) {
    Serial.printf("ERROR,task,could not create a task with %u bytes of stack\n", (unsigned)cb_stack_bytes);
    vSemaphoreDelete(j.done);
    return false;
  }
  xSemaphoreTake(j.done, portMAX_DELAY);
  vSemaphoreDelete(j.done);
  delay(20);                                     // let the idle task free the finished task's stack
  if (stack_used) *stack_used = cb_stack_bytes - (uint32_t)(j.free_min * sizeof(StackType_t));
  return true;
}

// ---- Peak heap of one operation ---------------------------------------------------------------
// Free heap just before the operation minus the lowest free heap while it ran. This counts every
// allocation (mbedTLS, libsodium, anything), including the allocator's few bytes of bookkeeping.
static volatile int32_t cb_probe_heap = 0;
static volatile int cb_probe_rc = 0;

static inline void cb_heap_start(size_t* free_before) {
  heap_caps_monitor_local_minimum_free_size_start();
  *free_before = heap_caps_get_free_size(MALLOC_CAP_8BIT);
}
static inline int32_t cb_heap_stop(size_t free_before) {
  size_t min_free = heap_caps_get_minimum_free_size(MALLOC_CAP_8BIT);
  heap_caps_monitor_local_minimum_free_size_stop();
  return (int32_t)free_before - (int32_t)min_free;
}

// ---- The timed loops of one algorithm (inside a measurement task) -----------------------------
static const CbAlg* cb_cur = nullptr;
static int cb_cur_idx = 0;

static void cb_bench_task(void*) {
  const CbAlg* a = cb_cur;
  CbResult& r = cb_results[cb_cur_idx];

  r.kat = a->kat();
  Serial.printf("KAT,%s,%s\n", a->name, r.kat ? "PASS" : "FAIL");
  Serial.flush();
  if (!r.kat) return;

  for (int L = 0; L < a->nloops; L++) {
    const CbLoop& lp = a->loops[L];
    if (lp.setup && lp.setup() != 0) {
      Serial.printf("ERROR,%s,set-up of loop %d failed\n", a->name, L);
      return;
    }
    int fails[CB_MAX_OPS] = {0, 0, 0}, check_fails = 0;
    Serial.printf("PROGRESS,%s,timing %d runs of", a->name, lp.runs);
    for (int k = 0; k < lp.nops; k++) Serial.printf(" %s", lp.ops[k].name);
    Serial.println();
    Serial.flush();

    int warm = lp.slow ? 1 : CB_WARMUP;          // warm-up inputs are not in the timed set
    for (int w = 0; w < warm; w++) {
      if (lp.prepare) lp.prepare(CB_RUNS + w);
      for (int k = 0; k < lp.nops; k++) lp.ops[k].run();
    }
    for (int i = 0; i < lp.runs; i++) {
      if (lp.prepare && lp.prepare(i) != 0) fails[0]++;
      vTaskDelay(1);                             // same start conditions for every run
      for (int k = 0; k < lp.nops; k++) {
        int rc;
        if (lp.slow) {
          int64_t t0 = esp_timer_get_time();
          rc = lp.ops[k].run();
          cb_samples[k][i] = (uint64_t)(esp_timer_get_time() - t0) * CB_CPU_MHZ;   // stored as cycles
        } else {
          uint32_t t0 = cb_cycles();
          rc = lp.ops[k].run();
          cb_samples[k][i] = cb_cycles() - t0;
        }
        if (rc != 0) fails[k]++;
      }
      if (lp.check && lp.check() != 0) check_fails++;
    }
    for (int k = 0; k < lp.nops; k++) cb_print_raw(a->name, lp.ops[k].name, cb_samples[k], lp.runs);
    for (int k = 0; k < lp.nops; k++) {
      r.st[L][k] = cb_stats(cb_samples[k], lp.runs, fails[k]);
      cb_print_stats(a->name, lp.ops[k].name, r.st[L][k]);
    }
    if (lp.check) Serial.printf("CHECK,%s,loop%d,%d_runs,%d_wrong\n", a->name, L, lp.runs, check_fails);
    Serial.flush();
  }
  a->print_sizes();
  r.done = true;
  Serial.flush();
}

// ---- Stack and heap of one operation, alone in a fresh task ------------------------------------
static int cb_probe_loop = 0, cb_probe_op = 0;

static void cb_probe_prereq(void*) {             // untimed, unmeasured: the inputs of the operation
  const CbLoop& lp = cb_cur->loops[cb_probe_loop];
  if (lp.prepare) lp.prepare(0);
  for (int k = 0; k < cb_probe_op; k++) lp.ops[k].run();
}
static void cb_probe_op_task(void*) {
  const CbLoop& lp = cb_cur->loops[cb_probe_loop];
  size_t before;
  cb_heap_start(&before);
  cb_probe_rc = lp.ops[cb_probe_op].run();
  cb_probe_heap = cb_heap_stop(before);
}
static void cb_probe_empty(void*) {}
static const int CB_CAL_STACK = 16384, CB_CAL_HEAP = 4096;
static void cb_probe_cal_stack(void*) {
  volatile uint8_t buf[CB_CAL_STACK];
  for (int i = 0; i < CB_CAL_STACK; i++) buf[i] = (uint8_t)(i * 7 + 1);
  (void)buf[CB_CAL_STACK / 2];
}
static void cb_probe_cal_heap(void*) {
  size_t before;
  cb_heap_start(&before);
  volatile uint8_t* p = (volatile uint8_t*)malloc(CB_CAL_HEAP);
  if (p) { p[0] = 1; p[CB_CAL_HEAP - 1] = 2; }
  free((void*)p);
  cb_probe_heap = cb_heap_stop(before);
}

static void cb_measure_memory() {
  const CbAlg* a = cb_cur;
  CbResult& r = cb_results[cb_cur_idx];
  for (int L = 0; L < a->nloops; L++) {
    for (int k = 0; k < a->loops[L].nops; k++) {
      cb_probe_loop = L;
      cb_probe_op = k;
      uint32_t used = 0;
      cb_run_in_task(cb_probe_prereq, nullptr, nullptr);
      cb_probe_rc = 0;
      cb_probe_heap = 0;
      if (!cb_run_in_task(cb_probe_op_task, nullptr, &used)) return;
      r.stack[L][k] = used > cb_stack_baseline ? used - cb_stack_baseline : 0;
      r.heap[L][k] = cb_probe_heap;
      const char* op = a->loops[L].ops[k].name;
      Serial.printf("STACK,%s,%s,%u\n", a->name, op, (unsigned)r.stack[L][k]);
      Serial.printf("HEAP,%s,%s,%d%s\n", a->name, op, (int)r.heap[L][k], cb_probe_rc == 0 ? "" : ",ERROR");
    }
  }
}

static void cb_teardown_task(void*) {
  if (cb_cur->teardown) cb_cur->teardown();
}

// ---- Readable table -------------------------------------------------------------------------
static void cb_print_table() {
  Serial.println();
  Serial.println("==============================================================================================");
  Serial.println(" Algorithm      | operation | median ms |   p99 ms |   max ms |  CV %  | stack B | heap B | fail");
  Serial.println("----------------------------------------------------------------------------------------------");
  for (int x = 0; x < CB_ALG_COUNT; x++) {
    const CbAlg* a = CB_ALGS[x];
    const CbResult& r = cb_results[x];
    if (!r.done) {
      Serial.printf(" %-14s | KAT %s, not measured\n", a->name, r.kat ? "PASS" : "FAIL");
      continue;
    }
    for (int L = 0; L < a->nloops; L++)
      for (int k = 0; k < a->loops[L].nops; k++) {
        const CbStats& s = r.st[L][k];
        Serial.printf(" %-14s | %-9s | %9.3f | %8.3f | %8.3f | %6.2f | %7u | %6d | %d\n", a->name,
                      a->loops[L].ops[k].name, s.median_us / 1000, s.p99_us / 1000, s.max_us / 1000,
                      s.mean_us > 0 ? 100.0 * s.std_us / s.mean_us : 0.0, (unsigned)r.stack[L][k],
                      (int)r.heap[L][k], s.fails);
      }
  }
  Serial.println("==============================================================================================");
  Serial.println("Medians, p99 and max from the ESP32; the laptop (analyze_bench.py) adds 95% confidence intervals.");
}

// ---- Entry point ----------------------------------------------------------------------------
// extra_meta: the sketch prints its own META lines (library versions) here.
static void cb_main(void (*extra_meta)()) {
  Serial.begin(115200);
  setCpuFrequencyMhz(CB_CPU_MHZ);
  delay(2000);                                   // time for the laptop to open the port
  Serial.println();
  Serial.println("### BEGIN BENCH");
  if (getCpuFrequencyMhz() != CB_CPU_MHZ) {
    Serial.printf("ERROR,cpu,clock is %u MHz, expected %d. Set CPU Frequency to 240 MHz.\n",
                  (unsigned)getCpuFrequencyMhz(), CB_CPU_MHZ);
    Serial.println("### END BENCH");
    Serial.println("BENCHMARK COMPLETE");
    return;
  }
  size_t largest = heap_caps_get_largest_free_block(MALLOC_CAP_INTERNAL | MALLOC_CAP_8BIT);
  if (largest < cb_stack_bytes + 16384) cb_stack_bytes = ((largest - 16384) / 4096) * 4096;
  cb_run_in_task(cb_probe_empty, nullptr, &cb_stack_baseline);

  Serial.printf("META,sketch,%s\n", CB_SKETCH_NAME);
  Serial.printf("META,build,%s %s\n", __DATE__, __TIME__);
  Serial.printf("META,arduino_core,%s\n", ESP_ARDUINO_VERSION_STR);
  Serial.printf("META,esp_idf,%s\n", esp_get_idf_version());
  if (extra_meta) extra_meta();
  Serial.printf("META,chip,%s rev %d, %d cores\n", ESP.getChipModel(), ESP.getChipRevision(), ESP.getChipCores());
  Serial.printf("META,cpu_mhz,%u\n", (unsigned)getCpuFrequencyMhz());
  Serial.printf("META,sketch_bytes,%u\n", (unsigned)ESP.getSketchSize());
  Serial.printf("META,free_heap,%u\n", (unsigned)ESP.getFreeHeap());
  Serial.println("META,radio,Wi-Fi and Bluetooth never started");
  Serial.printf("META,runs,%d (warm-up %d)\n", CB_RUNS, CB_WARMUP);
  Serial.printf("META,message_bytes,%d\n", CB_MSG_SIZE);
  Serial.printf("META,core,%d (priority %d)\n", CB_CORE, CB_PRIORITY);
  Serial.printf("META,stack_bytes,%u (empty task uses %u, subtracted from STACK values)\n",
                (unsigned)cb_stack_bytes, (unsigned)cb_stack_baseline);
  Serial.println("META,timer,CPU cycle counter (slow loops: esp_timer us x 240). RAW values are CPU cycles");
  Serial.println("META,heap,free heap before minus lowest free heap during the operation (all allocations)");

  uint32_t cal = 0;
  cb_run_in_task(cb_probe_cal_stack, nullptr, &cal);
  Serial.printf("STACK,_calibration,%d_byte_array,%u\n", CB_CAL_STACK,
                (unsigned)(cal > cb_stack_baseline ? cal - cb_stack_baseline : 0));
  cb_run_in_task(cb_probe_cal_heap, nullptr, nullptr);
  Serial.printf("HEAP,_calibration,%d_byte_malloc,%d\n", CB_CAL_HEAP, (int)cb_probe_heap);

  int64_t t_start = esp_timer_get_time();
  for (int x = 0; x < CB_ALG_COUNT; x++) {
    cb_cur = CB_ALGS[x];
    cb_cur_idx = x;
    memset(&cb_results[x], 0, sizeof(CbResult));
    Serial.printf("PROGRESS,%s,start (%s; %s; %s)\n", cb_cur->name, cb_cur->kind, cb_cur->library, cb_cur->security);
    size_t free_before = ESP.getFreeHeap();
    cb_run_in_task(cb_bench_task, nullptr, nullptr);
    if (cb_results[x].done) cb_measure_memory();
    cb_run_in_task(cb_teardown_task, nullptr, nullptr);
    Serial.printf("LEAK,%s,free_before=%u,free_after=%u\n", cb_cur->name, (unsigned)free_before,
                  (unsigned)ESP.getFreeHeap());
  }
  Serial.printf("META,total_seconds,%.1f\n", (esp_timer_get_time() - t_start) / 1e6);
  Serial.println("### END BENCH");
  cb_print_table();
  Serial.println("BENCHMARK COMPLETE");
}
