#include "gw_engine.hpp"

#include <sstream>

namespace streamproto {

bool RouteTable::parseIpv4(const std::string &ip, uint32_t &addr_out) {
    std::istringstream iss(ip);
    std::string seg;
    uint32_t parts[4] = {0, 0, 0, 0};
    int idx = 0;

    while (std::getline(iss, seg, '.')) {
        if (idx >= 4 || seg.empty() || seg.size() > 3) {
            return false;
        }
        uint32_t val = 0;
        for (char c : seg) {
            if (c < '0' || c > '9') {
                return false;
            }
            val = val * 10u + static_cast<uint32_t>(c - '0');
        }
        if (val > 255u) {
            return false;
        }
        parts[idx++] = val;
    }
    if (idx != 4) {
        return false;
    }
    addr_out = (parts[0] << 24) | (parts[1] << 16) | (parts[2] << 8) | parts[3];
    return true;
}

int RouteTable::bulkImportRoutes(const std::string &spec_blob, size_t max_entries) {
    if (spec_blob.empty() || max_entries == 0) {
        return -1;
    }

    std::unordered_map<std::string, RouteEntry> staged = routes_;
    std::istringstream lines(spec_blob);
    std::string line;
    size_t imported = 0;

    while (std::getline(lines, line)) {
        if (line.empty() || line[0] == '#') {
            continue;
        }
        if (imported >= max_entries) {
            break;
        }
        std::istringstream row(line);
        std::string cidr;
        std::string next_hop;
        uint32_t metric = 0;
        if (!(row >> cidr >> next_hop >> metric)) {
            continue;
        }

        auto slash = cidr.find('/');
        if (slash == std::string::npos || slash == 0 || slash + 1 >= cidr.size()) {
            continue;
        }

        std::string ip_part = cidr.substr(0, slash);
        std::string plen_part = cidr.substr(slash + 1);
        uint32_t net_addr = 0;
        if (!parseIpv4(ip_part, net_addr)) {
            continue;
        }

        int plen = 0;
        bool plen_ok = !plen_part.empty() && plen_part.size() <= 2;
        for (char c : plen_part) {
            if (c < '0' || c > '9') {
                plen_ok = false;
                break;
            }
            plen = plen * 10 + (c - '0');
        }
        if (!plen_ok || plen < 0 || plen > 32) {
            continue;
        }

        RouteEntry entry;
        entry.prefix_str = cidr;
        entry.network_addr = net_addr;
        entry.prefix_len = static_cast<uint8_t>(plen);
        entry.metric = metric;
        if (next_hop.size() > 64 || metric > 65535u) {
            continue;
        }
        entry.next_hop = next_hop;
        entry.active = (metric < 65535u);
        staged[cidr] = entry;
        imported++;
    }

    routes_.swap(staged);
    return static_cast<int>(imported);
}

bool RouteTable::resolveLongestPrefix(const std::string &ipv4_str, RouteEntry &matched_out) const {
    uint32_t dst_addr = 0;
    if (!parseIpv4(ipv4_str, dst_addr)) {
        return false;
    }

    bool found = false;
    uint8_t best_prefix = 0;
    uint32_t best_metric = 0xFFFFFFFFu;

    for (const auto &kv : routes_) {
        const RouteEntry &r = kv.second;
        if (!r.active || r.prefix_len > 32) {
            continue;
        }
        uint32_t mask = (r.prefix_len == 0) ? 0u : (~0u << (32u - r.prefix_len));
        if ((dst_addr & mask) == (r.network_addr & mask)) {
            if (!found || r.prefix_len > best_prefix ||
                (r.prefix_len == best_prefix && r.metric < best_metric)) {
                found = true;
                best_prefix = r.prefix_len;
                best_metric = r.metric;
                matched_out = r;
            }
        }
    }
    return found;
}

size_t RouteTable::activeCount() const {
    size_t count = 0;
    for (const auto &kv : routes_) {
        if (kv.second.active) {
            count++;
        }
    }
    return count;
}

}  // namespace streamproto
