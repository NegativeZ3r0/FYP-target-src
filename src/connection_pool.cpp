#include "gw_engine.hpp"

#include <algorithm>
#include <cmath>

namespace streamproto {

void ConnectionPool::registerEndpoint(const std::string &host, uint16_t port, uint32_t initial_weight) {
    if (host.empty() || port == 0 || endpoints_.size() >= 128) {
        return;
    }
    auto ep = std::make_shared<EndpointState>();
    ep->host = host;
    ep->port = port;
    ep->ewma_latency_ms = 10.0;
    ep->error_rate = 0.0;
    ep->weight = std::max(1u, std::min(initial_weight, 100u));
    ep->healthy = true;
    endpoints_.push_back(std::move(ep));
}

int ConnectionPool::rebalanceEndpoints(double max_error_threshold) {
    if (!std::isfinite(max_error_threshold) || max_error_threshold < 0.0 || max_error_threshold > 1.0) {
        return -1;
    }

    const size_t n = endpoints_.size();
    int active_count = 0;
    for (size_t i = 0; i < n; ++i) {
        EndpointState *ep = endpoints_[i].get();
        if (ep == nullptr) {
            continue;
        }
        if (ep->error_rate > max_error_threshold) {
            ep->healthy = false;
            ep->weight = 1u;
        } else {
            ep->healthy = true;
            double lat = (ep->ewma_latency_ms < 1.0) ? 1.0 : ep->ewma_latency_ms;
            double penalty = 1.0 - (ep->error_rate > 0.95 ? 0.95 : ep->error_rate);
            uint32_t computed = static_cast<uint32_t>((1000.0 / lat) * penalty);
            if (computed < 1u) {
                computed = 1u;
            } else if (computed > 100u) {
                computed = 100u;
            }
            ep->weight = computed;
            active_count++;
        }
    }

    for (size_t i = 0; i < n; ++i) {
        for (size_t j = i + 1; j < n; ++j) {
            EndpointState *a = endpoints_[i].get();
            EndpointState *b = endpoints_[j].get();
            if (a != nullptr && b != nullptr) {
                if ((b->healthy && !a->healthy) || (b->healthy == a->healthy && b->weight > a->weight)) {
                    endpoints_[i].swap(endpoints_[j]);
                }
            }
        }
    }
    return active_count;
}

bool ConnectionPool::selectBestEndpoint(std::string &host_out, uint16_t &port_out) const {
    for (const auto &ep : endpoints_) {
        if (ep && ep->healthy) {
            host_out = ep->host;
            port_out = ep->port;
            return true;
        }
    }
    return false;
}

}  // namespace streamproto
