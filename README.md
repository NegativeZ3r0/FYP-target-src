# streamproto-gw (C/C++ SAST Benchmark Target Repository)

This repository contains a hybrid C and C++ network telemetry gateway codebase structured for diff-scoped Agentic SAST evaluation across pull requests.

## Branch Layout

- `main`: Clean, non-vulnerable baseline implementation across 4 C files (`src/packet_parser.c`, `src/session_mgr.c`, `src/ring_buffer.c`, `src/metrics_codec.c`) and 4 C++ files (`src/route_table.cpp`, `src/policy_engine.cpp`, `src/stream_aggregator.cpp`, `src/connection_pool.cpp`), plus `.github/workflows/agentic-sast.yml`.
- `feature-c`: 5 C function changes across C files (1 vulnerable : 4 non-vulnerable).
- `feature-cpp`: 5 C++ function changes across C++ files (1 vulnerable : 4 non-vulnerable).
- `feature-c-cpp`: 5 mixed C and C++ function changes across both C and C++ files (1 vulnerable : 4 non-vulnerable).

## Building

```bash
make
```

## Testing with Agentic SAST

```bash
mkdir -p out && chmod 777 out
TARGET_REPO_PATH=/path/to/streamproto-gw \
BASE_SHA=main \
HEAD_SHA=feature-c \
GNN_THRESHOLD=0.32 \
docker compose up --abort-on-container-exit
```
