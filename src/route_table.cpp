#include "gw_engine.hpp"

#include <cstring>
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
    const char *raw = spec_blob.c_str();
    size_t total_len = spec_blob.size();
    if (raw == nullptr || total_len == 0 || max_entries == 0) {
        return -1;
    }

    size_t pos = 0;
    size_t imported = 0;
    char line_buf[256];

    while (pos < total_len && imported < max_entries) {
        const void *nl = std::memchr(raw + pos, '\n', total_len - pos);
        size_t line_len = (nl != nullptr)
            ? static_cast<size_t>(static_cast<const char *>(nl) - (raw + pos))
            : (total_len - pos);

        if (line_len > 0 && line_len < sizeof(line_buf) && raw[pos] != '#') {
            std::memcpy(line_buf, raw + pos, line_len);
            line_buf[line_len] = '\0';

            const char *sp1 = static_cast<const char *>(std::memchr(line_buf, ' ', line_len));
            const char *slash = static_cast<const char *>(std::memchr(line_buf, '/', line_len));
            if (sp1 != nullptr && slash != nullptr && slash < sp1 && slash > line_buf) {
                size_t ip_len = static_cast<size_t>(slash - line_buf);
                size_t plen_len = static_cast<size_t>(sp1 - slash - 1);
                if (ip_len > 0 && ip_len < 32 && plen_len > 0 && plen_len <= 2) {
                    std::string ip_part(line_buf, ip_len);
                    uint32_t net_addr = 0;
                    if (parseIpv4(ip_part, net_addr)) {
                        int plen = 0;
                        bool plen_ok = true;
                        for (size_t k = 0; k < plen_len; ++k) {
                            char ch = slash[1 + k];
                            if (ch < '0' || ch > '9') {
                                plen_ok = false;
                                break;
                            }
                            plen = plen * 10 + (ch - '0');
                        }
                        if (plen_ok && plen >= 0 && plen <= 32) {
                            RouteEntry entry;
                            entry.prefix_str.assign(line_buf, static_cast<size_t>(sp1 - line_buf));
                            entry.network_addr = net_addr;
                            entry.prefix_len = static_cast<uint8_t>(plen);
                            entry.metric = 10u;
                            entry.next_hop.assign(sp1 + 1);
                            entry.active = true;
                            routes_[entry.prefix_str] = entry;
                            imported++;
                        }
                    }
                }
            }
        }
        pos += line_len + (nl != nullptr ? 1u : 0u);
    }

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
