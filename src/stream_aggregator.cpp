#include "gw_engine.hpp"

#include <algorithm>
#include <cmath>
#include <iomanip>
#include <sstream>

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
        constexpr uint64_t kMaxAgeMs = 86400000ULL;
        if (s.timestamp_ms > now_ms + 60000ULL) {
            continue;
        }
        if (now_ms > kMaxAgeMs && s.timestamp_ms < now_ms - kMaxAgeMs) {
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
    if (max_bytes < 32) {
        return -1;
    }

    std::ostringstream oss;
    oss << std::fixed << std::setprecision(2);
    oss << "window_keys=" << window_.size() << "\n";

    for (auto &kv : window_) {
        WindowStats &ws = kv.second;
        if (ws.count == 0 || ws.samples.empty()) {
            continue;
        }
        std::sort(ws.samples.begin(), ws.samples.end());
        size_t p95_idx = (ws.samples.size() * 95) / 100;
        if (p95_idx >= ws.samples.size()) {
            p95_idx = ws.samples.size() - 1;
        }
        double mean = ws.sum / static_cast<double>(ws.count);
        oss << kv.first << " count=" << ws.count << " mean=" << mean
            << " min=" << ws.min_val << " p95=" << ws.samples[p95_idx]
            << " max=" << ws.max_val << "\n";
    }

    std::string rendered = oss.str();
    if (rendered.size() > max_bytes) {
        rendered.resize(max_bytes);
    }
    report_out = std::move(rendered);
    window_.clear();
    return 0;
}

}  // namespace streamproto
