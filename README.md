# FYP-target-src (C/C++ SAST Benchmark Target Repository)

This repository provides a hybrid C and C++ network telemetry gateway codebase used to test and benchmark diff-scoped **Agentic SAST** across pull requests.

**New to this repo?** Instead of a real production app, this codebase acts as a controlled test target. It includes a clean baseline on `main` and dedicated feature branches (`feature-c`, `feature-cpp`, `feature-c-cpp`) that mix safe changes with seeded vulnerable functions so you can measure true positives, false positives, and PR diff scoping.

## Benchmark Overview

```mermaid
flowchart LR
  base[("main<br/>Clean Baseline<br/>(4 C + 4 C++ files)")] --> fc["feature-c<br/>5 C changes<br/>(1 vuln : 4 safe)"]
  base --> fcpp["feature-cpp<br/>5 C++ changes<br/>(1 vuln : 4 safe)"]
  base --> fmix["feature-c-cpp<br/>5 C & C++ changes<br/>(1 vuln : 4 safe)"]
  fc --> sast["Agentic SAST<br/>(Diff-Scoped Scan)"]
  fcpp --> sast
  fmix --> sast
```

## Branch Layout

- `main`: Clean, non-vulnerable baseline implementation across 4 C files (`src/packet_parser.c`, `src/session_mgr.c`, `src/ring_buffer.c`, `src/metrics_codec.c`) and 4 C++ files (`src/route_table.cpp`, `src/policy_engine.cpp`, `src/stream_aggregator.cpp`, `src/connection_pool.cpp`), plus `.github/workflows/agentic-sast.yml`.
- `feature-c`: 5 C function changes across C files (1 vulnerable : 4 non-vulnerable).
- `feature-cpp`: 5 C++ function changes across C++ files (1 vulnerable : 4 non-vulnerable).
- `feature-c-cpp`: 5 mixed C and C++ function changes across both C and C++ files (1 vulnerable : 4 non-vulnerable).

## Building

Compile the C and C++ sources to verify they build cleanly before running static analysis:

```bash
make
```

## Testing with Agentic SAST

Create an output directory (`out/`) and run the Agentic SAST pipeline against a chosen branch (`BASE_SHA=main` to `HEAD_SHA=feature-c`, `feature-cpp`, or `feature-c-cpp`):

```bash
mkdir -p out && chmod 777 out
TARGET_REPO_PATH=/path/to/streamproto-gw \
BASE_SHA=main \
HEAD_SHA=feature-c \
GNN_THRESHOLD=0.32 \
docker compose up --abort-on-container-exit
```

- Swap `HEAD_SHA=feature-c` for `feature-cpp` or `feature-c-cpp` to test C++-only or mixed C/C++ pull requests.
- Adjust `GNN_THRESHOLD` (for example, `0.32` in the test command above) to see how sensitivity affects which candidate functions get forwarded for LLM triage.
