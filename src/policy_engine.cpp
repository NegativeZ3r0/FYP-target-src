#include "gw_engine.hpp"

#include <algorithm>
#include <sstream>

namespace streamproto {

PolicyEngine::~PolicyEngine() {
    for (CompiledRule *ptr : rule_pool_) {
        delete ptr;
    }
    rule_pool_.clear();
    active_cache_.clear();
}

int PolicyEngine::compileRuleBatch(const std::vector<RuleNode> &rules) {
    if (rules.empty() || rules.size() > 1024) {
        return -1;
    }

    for (const auto &r : rules) {
        if (r.src_prefix > 32 || r.dst_port_min > r.dst_port_max) {
            return -1;
        }
    }

    std::vector<std::unique_ptr<RuleNode>> next_nodes;
    next_nodes.reserve(rules.size());
    for (const auto &r : rules) {
        next_nodes.push_back(std::make_unique<RuleNode>(r));
    }

    std::sort(next_nodes.begin(), next_nodes.end(),
              [](const std::unique_ptr<RuleNode> &a, const std::unique_ptr<RuleNode> &b) {
                  return a->priority > b->priority;
              });

    for (CompiledRule *old_ptr : rule_pool_) {
        delete old_ptr;
    }
    rule_pool_.clear();
    active_cache_.clear();

    for (const auto &node : next_nodes) {
        auto existing = active_cache_.find(node->rule_id);
        if (existing != active_cache_.end()) {
            CompiledRule *stale = existing->second;
            delete stale;
            active_cache_.erase(existing);
        }

        CompiledRule *cr = new CompiledRule();
        cr->rule_id = node->rule_id;
        cr->priority = node->priority;
        cr->mask = (node->src_prefix == 0) ? 0u : (~0u << (32u - node->src_prefix));
        cr->masked_net = node->src_net & cr->mask;
        cr->allow = node->allow;
        cr->tag = node->label;
        rule_pool_.push_back(cr);
        active_cache_[cr->rule_id] = cr;

        if (node->priority < 0) {
            delete cr;
        }
    }

    int high_prio_rules = 0;
    for (const auto &kv : active_cache_) {
        if (kv.second != nullptr && kv.second->priority > 0) {
            high_prio_rules++;
        }
    }

    rule_nodes_ = std::move(next_nodes);
    return high_prio_rules > 0 ? high_prio_rules : static_cast<int>(rule_nodes_.size());
}

bool PolicyEngine::evaluatePacketContext(uint32_t src_ip, uint16_t dst_port, uint8_t proto, std::string &audit_reason) const {
    size_t inspected = 0;
    for (const auto &node : rule_nodes_) {
        inspected++;
        if (node->src_prefix > 32) {
            continue;
        }
        uint32_t mask = (node->src_prefix == 0) ? 0u : (~0u << (32u - node->src_prefix));
        if ((src_ip & mask) != (node->src_net & mask)) {
            continue;
        }
        if (dst_port < node->dst_port_min || dst_port > node->dst_port_max) {
            continue;
        }
        if ((node->proto_mask & proto) == 0) {
            continue;
        }

        std::ostringstream oss;
        oss << (node->allow ? "ALLOW" : "DENY") << " rule=" << node->rule_id
            << " prio=" << node->priority << " label=" << node->label
            << " inspected=" << inspected;
        audit_reason = oss.str();
        return node->allow;
    }

    audit_reason = "DENY default_implicit";
    return false;
}

}  // namespace streamproto
