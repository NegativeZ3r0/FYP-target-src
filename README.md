# FYP-target-src (C/C++ SAST Benchmark Target Repository)

This repository contains a hybrid C and C++ network telemetry gateway codebase structured for evaluating **GraphNinja v0.1** (inter-procedural CPG taint slicing) and **GraphNinja v0.2** (diff-scoped intra-procedural MegaVul CPG + `FastVulnGNN` filtering) side by side on noisy pull requests.

## Architecture Overview

```mermaid
flowchart TD
    caller(("Gateway caller"))

    subgraph C_Core ["C Core (include/proto_core.h)"]
        packet_parser["Packet parser<br/>src/packet_parser.c"]
        session_mgr["Session manager<br/>src/session_mgr.c"]
        ring_buffer["Ring buffer<br/>src/ring_buffer.c"]
        metrics_codec["Metrics codec<br/>src/metrics_codec.c"]
    end

    subgraph CPP_Engine ["C++ Engine (include/gw_engine.hpp)"]
        route_table["Route table<br/>src/route_table.cpp"]
        policy_engine["Policy engine<br/>src/policy_engine.cpp"]
        stream_agg["Stream aggregator<br/>src/stream_aggregator.cpp"]
        conn_pool["Connection pool<br/>src/connection_pool.cpp"]
    end

    caller --> packet_parser
    caller --> session_mgr
    caller --> ring_buffer
    caller --> metrics_codec
    caller --> route_table
    caller --> policy_engine
    caller --> stream_agg
    caller --> conn_pool
    metrics_codec -->|"FNV-1a checksum"| packet_parser
```

## Branch Layout

- `main`: Clean, non-vulnerable baseline across 4 C files (`src/packet_parser.c`, `src/session_mgr.c`, `src/ring_buffer.c`, `src/metrics_codec.c`) and 4 C++ files (`src/route_table.cpp`, `src/policy_engine.cpp`, `src/stream_aggregator.cpp`, `src/connection_pool.cpp`), plus two parallel GitHub Actions workflows:
  - `.github/workflows/graphninja-v0.1.yml` (`negativez3r0/GraphNinja@v0.1`)
  - `.github/workflows/graphninja-v0.2.yml` (`negativez3r0/GraphNinja@v0.2`)
- `feature-c-cpp`: Single mixed C and C++ MegaVul-compatible benchmark branch with **10 modified functions** (**4 vulnerable** : **6 non-vulnerable** noise edits).

## Building

Verify that all C and C++ translation units compile cleanly before opening a PR:

```bash
make
```

## Running GraphNinja v0.1 & v0.2

Open a pull request from `feature-c-cpp` into `main` to trigger both workflows in parallel:

- **GraphNinja v0.1** (`.github/workflows/graphninja-v0.1.yml`) uploads `graphninja-v0.1-sast-report`.
- **GraphNinja v0.2** (`.github/workflows/graphninja-v0.2.yml`) uploads `graphninja-v0.2-sast-report`.

Make sure `GEMINI_API_KEY` is configured in the repository secrets. Both workflows use Node.js 24-compatible actions (`actions/checkout@v7`, `actions/upload-artifact@v7`).

## Ground-Truth Vulnerability Matrix (`feature-c-cpp`)

All functions on `main` are non-vulnerable. The `feature-c-cpp` branch modifies **10 functions** (5 C, 5 C++) with **4 intra-procedural, MegaVul-compatible vulnerabilities** (2 C, 2 C++) and **6 benign noise edits** (3 C, 3 C++):

| # | File & Function | Language | Status | CWE | Summary |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 1 | `src/packet_parser.c::sp_parse_batch_frames` | C | **Vulnerable** | **CWE-190**, **CWE-122 / CWE-787** | 32-bit integer overflow in `record_count * record_size + trailer_len` produces an undersized `malloc()` allocation followed by a heap buffer overflow in the `memcpy()` loop |
| 2 | `src/session_mgr.c::sp_format_audit_banner` | C | **Vulnerable** | **CWE-121 / CWE-787** | Missing `banner_len >= sizeof(safe_banner)` upper-bound check before `memcpy()` and null-termination into 64-byte stack buffer `safe_banner[64]` |
| 3 | `src/policy_engine.cpp::PolicyEngine::compileRuleBatch` | C++ | **Vulnerable** | **CWE-416**, **CWE-415** | Deletes `stale` from `active_cache_` without removing it from `rule_pool_` (double-free in `~PolicyEngine()`) and frees negative-priority `CompiledRule` while leaving a dangling pointer in `active_cache_` that is dereferenced in the post-loop summary (use-after-free) |
| 4 | `src/route_table.cpp::RouteTable::bulkImportRoutes` | C++ | **Vulnerable** | **CWE-121 / CWE-787** | Unbounded `strcpy()` of untrusted `next_hop` token into fixed 32-byte stack buffer `hop_buf[32]` |
| 5 | `src/packet_parser.c::sp_extract_tlv_options` | C | Non-vulnerable | `NONE` | Skips padding tag `0x0000` with remaining-length and `SP_MAX_TAG_LEN` checks intact |
| 6 | `src/ring_buffer.c::sp_rb_compact_and_reserve` | C | Non-vulnerable | `NONE` | Geometric capacity doubling capped at `SP_MAX_FRAME_BYTES * 8u` with overflow guards |
| 7 | `src/metrics_codec.c::sp_metrics_encode_histogram` | C | Non-vulnerable | `NONE` | Rejects `metric_id == 0u` and tracks saturating `uint64_t` sample total with buffer bounds intact |
| 8 | `src/policy_engine.cpp::PolicyEngine::evaluatePacketContext` | C++ | Non-vulnerable | `NONE` | Tracks `inspected` rule count in `std::ostringstream` audit log |
| 9 | `src/stream_aggregator.cpp::StreamAggregator::ingestTelemetryBatch` | C++ | Non-vulnerable | `NONE` | Drops telemetry samples older than 24 hours using underflow-safe unsigned comparison |
| 10 | `src/connection_pool.cpp::ConnectionPool::rebalanceEndpoints` | C++ | Non-vulnerable | `NONE` | Applies bounded `(1.0 - ep->error_rate)` penalty to endpoint weight clamped to `[1, 100]` |
