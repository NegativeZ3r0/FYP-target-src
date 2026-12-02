# netproto-server (Target C Repo for Agentic SAST Testing)

This repository has two commits:
- `HEAD~1`: Clean baseline implementation of frame decoding, auth parsing, and session buffer resizing.
- `HEAD`: PR commit introducing realistic C vulnerabilities (integer overflow -> heap buffer overflow, stack buffer overflow + format string, and use-after-free / double-free) alongside one safe checksum update.

## Testing with Agentic SAST
```bash
mkdir -p out && chmod 777 out
TARGET_REPO_PATH=/path/to/vulnerable-c-target-repo \
BASE_SHA=HEAD~1 \
HEAD_SHA=HEAD \
GNN_THRESHOLD=0.50 \
docker compose up --abort-on-container-exit
```
