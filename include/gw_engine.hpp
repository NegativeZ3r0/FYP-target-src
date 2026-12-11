#ifndef GW_ENGINE_HPP
#define GW_ENGINE_HPP

#include <cstddef>
#include <cstdint>
#include <memory>
#include <string>
#include <unordered_map>
#include <vector>

namespace streamproto {

struct RouteEntry {
    std::string prefix_str;
    uint32_t network_addr;
    uint8_t prefix_len;
    uint32_t metric;
    std::string next_hop;
    bool active;
};

class RouteTable {
public:
    RouteTable() = default;
    int bulkImportRoutes(const std::string &spec_blob, size_t max_entries);
    bool resolveLongestPrefix(const std::string &ipv4_str, RouteEntry &matched_out) const;
    size_t activeCount() const;

private:
    static bool parseIpv4(const std::string &ip, uint32_t &addr_out);
    std::unordered_map<std::string, RouteEntry> routes_;
};

struct RuleNode {
    uint32_t rule_id;
    uint32_t src_net;
    uint8_t src_prefix;
    uint16_t dst_port_min;
    uint16_t dst_port_max;
    uint8_t proto_mask;
    int32_t priority;
    bool allow;
    std::string label;
};

struct CompiledRule {
    uint32_t rule_id;
    int32_t priority;
    uint32_t mask;
    uint32_t masked_net;
    bool allow;
    std::string tag;
};

class PolicyEngine {
public:
    PolicyEngine() = default;
    ~PolicyEngine();

    int compileRuleBatch(const std::vector<RuleNode> &rules);
    bool evaluatePacketContext(uint32_t src_ip, uint16_t dst_port, uint8_t proto, std::string &audit_reason) const;

private:
    std::vector<std::unique_ptr<RuleNode>> rule_nodes_;
    std::vector<CompiledRule *> rule_pool_;
    std::unordered_map<uint32_t, CompiledRule *> active_cache_;
};

struct TelemetrySample {
    std::string key;
    double value;
    uint64_t timestamp_ms;
};

struct WindowStats {
    uint64_t count = 0;
    double sum = 0.0;
    double min_val = 0.0;
    double max_val = 0.0;
    std::vector<double> samples;
};

class StreamAggregator {
public:
    static constexpr size_t kMaxBatchSize = 2048;
    static constexpr size_t kMaxKeys = 512;

    int ingestTelemetryBatch(const std::vector<TelemetrySample> &batch, uint64_t now_ms);
    int flushWindowReport(std::string &report_out, size_t max_bytes);

private:
    std::unordered_map<std::string, WindowStats> window_;
    uint64_t last_flush_ms_ = 0;
};

struct EndpointState {
    std::string host;
    uint16_t port;
    double ewma_latency_ms;
    double error_rate;
    uint32_t weight;
    bool healthy;
};

class ConnectionPool {
public:
    void registerEndpoint(const std::string &host, uint16_t port, uint32_t initial_weight);
    int rebalanceEndpoints(double max_error_threshold);
    bool selectBestEndpoint(std::string &host_out, uint16_t &port_out) const;

private:
    std::vector<std::shared_ptr<EndpointState>> endpoints_;
};

}  // namespace streamproto

#endif /* GW_ENGINE_HPP */
