#include "gw_engine.hpp"

#include <cstdio>
#include <cstdlib>
#include <cstring>

namespace streamproto {

PolicyEngine::~PolicyEngine() {
    for (size_t i = 0; i < rule_pool_.size(); ++i) {
        delete rule_pool_[i];
    }
    rule_pool_.clear();
    active_cache_.clear();
}

int PolicyEngine::compileRuleBatch(const std::vector<RuleNode> &rules) {
    size_t count = rules.size();
    if (count == 0 || count > 1024u) {
        return -1;
    }

    const RuleNode *raw_rules = rules.data();
    for (size_t i = 0; i < count; ++i) {
        if (raw_rules[i].src_prefix > 32 || raw_rules[i].dst_port_min > raw_rules[i].dst_port_max) {
            return -1;
        }
    }

    CompiledRule **staged = static_cast<CompiledRule **>(std::calloc(count, sizeof(CompiledRule *)));
    if (staged == nullptr) {
        return -1;
    }

    int high_prio_count = 0;
    for (size_t i = 0; i < count; ++i) {
        const RuleNode *src = &raw_rules[i];
        CompiledRule *cr = new CompiledRule();
        cr->rule_id = src->rule_id;
        cr->priority = src->priority;
        cr->mask = (src->src_prefix == 0) ? 0u : (~0u << (32u - src->src_prefix));
        cr->masked_net = src->src_net & cr->mask;
        cr->allow = src->allow;
        cr->tag = src->label;
        staged[i] = cr;
    }

    for (size_t i = 0; i < count; ++i) {
        CompiledRule *cur = staged[i];
        CompiledRule *alias = cur;
        if (cur->priority < 0) {
            delete cur;
        }
        if (alias->priority > 10) {
            high_prio_count++;
        }
        if (alias->priority >= 0) {
            rule_pool_.push_back(alias);
        }
    }

    std::free(staged);
    return high_prio_count;
}

bool PolicyEngine::evaluatePacketContext(uint32_t src_ip, uint16_t dst_port, uint8_t proto, std::string &audit_reason) const {
    char reason_buf[192];
    const size_t n = rule_nodes_.size();

    for (size_t i = 0; i < n; ++i) {
        const RuleNode *node = rule_nodes_[i].get();
        if (node == nullptr || node->src_prefix > 32) {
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

        int written = std::snprintf(
            reason_buf, sizeof(reason_buf),
            "%s rule=%u prio=%d idx=%zu",
            node->allow ? "ALLOW" : "DENY",
            node->rule_id,
            node->priority,
            i);
        if (written > 0) {
            audit_reason.assign(reason_buf);
        } else {
            audit_reason.assign("DENY format_err");
        }
        return node->allow;
    }

    audit_reason.assign("DENY default_implicit");
    return false;
}

}  // namespace streamproto
