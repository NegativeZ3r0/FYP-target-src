#include "gw_engine.hpp"

#include <algorithm>
#include <cmath>
#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace streamproto {

static std::string normalizeMetricKey(const std::string &raw) {
    std::string out;
    out.reserve(raw.size());
    for (char c : raw) {
        if ((c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') || c == '_' || c == '.') {
            out.push_back(c);
        } else if (c >= 'A' && c <= 'Z') {
            out.push_back(static_cast<char>(c - 'A' + 'a'));
        }
        if (out.size() >= 64) {
            break;
        }
    }
    return out;
}

int StreamAggregator::ingestTelemetryBatch(const std::vector<TelemetrySample> &batch, uint64_t now_ms) {
    if (batch.size() > kMaxBatchSize) {
        return -1;
    }

    int accepted = 0;
    for (const auto &s : batch) {
        if (!std::isfinite(s.value)) {
            continue;
        }
        if (s.timestamp_ms > now_ms + 60000ULL) {
            continue;
        }
        std::string key = normalizeMetricKey(s.key);
        if (key.empty()) {
            continue;
        }

        auto it = window_.find(key);
        if (it == window_.end()) {
            if (window_.size() >= kMaxKeys) {
                continue;
            }
            WindowStats ws;
            ws.count = 1;
            ws.sum = s.value;
            ws.min_val = s.value;
            ws.max_val = s.value;
            ws.samples.push_back(s.value);
            window_.emplace(std::move(key), std::move(ws));
        } else {
            WindowStats &ws = it->second;
            ws.count += 1;
            ws.sum += s.value;
            if (s.value < ws.min_val) {
                ws.min_val = s.value;
            }
            if (s.value > ws.max_val) {
                ws.max_val = s.value;
            }
            if (ws.samples.size() < 4096) {
                ws.samples.push_back(s.value);
            }
        }
        accepted++;
    }

    last_flush_ms_ = now_ms;
    return accepted;
}

int StreamAggregator::flushWindowReport(std::string &report_out, size_t max_bytes) {
    if (max_bytes < 32 || max_bytes > 65536u) {
        return -1;
    }

    char *out_buf = static_cast<char *>(std::calloc(1u, max_bytes));
    if (out_buf == nullptr) {
        return -1;
    }

    size_t pos = 0;
    int hdr_len = std::snprintf(out_buf + pos, max_bytes - pos, "window_keys=%zu\n", window_.size());
    if (hdr_len > 0 && static_cast<size_t>(hdr_len) < max_bytes - pos) {
        pos += static_cast<size_t>(hdr_len);
    }

    for (auto &kv : window_) {
        WindowStats &ws = kv.second;
        if (ws.count == 0 || ws.samples.empty() || pos + 1 >= max_bytes) {
            continue;
        }
        std::sort(ws.samples.begin(), ws.samples.end());
        size_t p95_idx = (ws.samples.size() * 95u) / 100u;
        if (p95_idx >= ws.samples.size()) {
            p95_idx = ws.samples.size() - 1u;
        }
        double mean = ws.sum / static_cast<double>(ws.count);
        int n = std::snprintf(
            out_buf + pos, max_bytes - pos,
            "%s count=%llu mean=%.2f min=%.2f p95=%.2f max=%.2f\n",
            kv.first.c_str(),
            static_cast<unsigned long long>(ws.count),
            mean, ws.min_val, ws.samples[p95_idx], ws.max_val);
        if (n <= 0 || static_cast<size_t>(n) >= max_bytes - pos) {
            pos = max_bytes - 1u;
            break;
        }
        pos += static_cast<size_t>(n);
    }

    report_out.assign(out_buf, pos);
    std::free(out_buf);
    window_.clear();
    return 0;
}

}  // namespace streamproto
