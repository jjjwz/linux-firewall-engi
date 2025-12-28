#include "nat_module.h"
#include <arpa/inet.h>
#include <ctime>
#include <sstream>
#include <algorithm>
#include <iostream> // 用于日志

// --- 【V2 修正】从 firewall_engine.cpp 移入的辅助函数 ---

// 辅助函数：重新计算 IP 校验和
static uint16_t calculateIpChecksum(struct ip* ip_header) {
    ip_header->ip_sum = 0;
    uint32_t sum = 0;
    uint16_t* ptr = (uint16_t*)ip_header;
    int len = ip_header->ip_hl * 4; // IP 头部长度（字节）

    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) sum += *(uint8_t*)ptr;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

// 辅助函数：重新计算 TCP/UDP 校验和（伪头部参与计算）
static uint16_t calculateTransportChecksum(const struct ip* ip_header, const u_char* transport_header, int transport_len) {
    struct pseudo_header {
        uint32_t src_ip;
        uint32_t dst_ip;
        uint8_t reserved;
        uint8_t protocol;
        uint16_t transport_len;
    } pseudo_hdr;

    // 填充伪头部
    pseudo_hdr.src_ip = ip_header->ip_src.s_addr;
    pseudo_hdr.dst_ip = ip_header->ip_dst.s_addr;
    pseudo_hdr.reserved = 0;
    pseudo_hdr.protocol = ip_header->ip_p;
    pseudo_hdr.transport_len = htons(transport_len);

    // 计算校验和
    uint32_t sum = 0;
    uint16_t* ptr = (uint16_t*)&pseudo_hdr;
    for (int i = 0; i < sizeof(pseudo_hdr) / 2; i++) sum += *ptr++;

    ptr = (uint16_t*)transport_header;
    int len = transport_len;
    while (len > 1) {
        sum += *ptr++;
        len -= 2;
    }
    if (len > 0) sum += *(uint8_t*)ptr;
    while (sum >> 16) sum = (sum & 0xffff) + (sum >> 16);
    return ~sum;
}

// 检查 IP 是否属于内部网段（简化版 CIDR 匹配）
static bool isInternalIp(const std::string& ip, const std::string& cidr) {
    if (cidr.empty() || ip.empty()) return false;
    
    // 简化版 CIDR 匹配 (例如 192.168.1.0/24)
    // 找到最后一个 '.' 之前的部分
    size_t last_dot_cidr = cidr.find_last_of('.');
    if (last_dot_cidr == std::string::npos) return false;
    std::string cidr_prefix = cidr.substr(0, last_dot_cidr); // "192.168.1"
    
    size_t last_dot_ip = ip.find_last_of('.');
    if (last_dot_ip == std::string::npos) return false;
    std::string ip_prefix = ip.substr(0, last_dot_ip); // "192.168.1"

    return ip_prefix == cidr_prefix;
}

// --- NatModule 类实现 ---

void NatModule::configure(const std::string& public_ip, const std::string& internal_cidr) {
    std::lock_guard<std::mutex> lock(mutex_);
    public_ip_ = public_ip;
    internal_cidr_ = internal_cidr;
    std::cout << "[NAT] 配置更新: Public IP = " << public_ip_ << ", Internal CIDR = " << internal_cidr_ << std::endl;
}

std::string NatModule::get_public_ip() const {
    std::lock_guard<std::mutex> lock(mutex_);
    return public_ip_;
}

bool NatModule::is_internal_ip(const std::string& ip) {
    std::lock_guard<std::mutex> lock(mutex_);
    return isInternalIp(ip, internal_cidr_);
}

void NatModule::cleanup_expired_entries() {
    time_t now = time(nullptr);
    auto it = mappings_.begin();
    while (it != mappings_.end()) {
        if (it->second.expire_time < now) {
            it = mappings_.erase(it);
        } else {
            ++it;
        }
    }
}

bool NatModule::translate_outbound(struct ip* ip_header, void* transport_header) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (!transport_header) return false;

    std::string src_ip = inet_ntoa(ip_header->ip_src);
    std::string dst_ip = inet_ntoa(ip_header->ip_dst);

    // 【修改】仅在配置了动态NAT时检查 CIDR；如果是静态NAT，则跳过此检查，直接匹配规则
    if (!public_ip_.empty()) {
         // 仅处理内部→外部流量
        if (!isInternalIp(src_ip, internal_cidr_) || isInternalIp(dst_ip, internal_cidr_)) {
            return false;
        }
    } else {
        // 如果未配置动态NAT (public_ip为空)，我们允许静态NAT规则生效
        // 但为了安全，我们还是要做一个基本的检查：源IP不能是回环
        if (src_ip == "127.0.0.1") return false;
    }

    cleanup_expired_entries();

    std::string proto;
    uint16_t* src_port_ptr = nullptr;
    uint16_t original_port;
    int transport_len = ntohs(ip_header->ip_len) - ip_header->ip_hl * 4;

    // 识别协议并获取端口
    if (ip_header->ip_p == IPPROTO_TCP) {
        proto = "TCP";
        auto* tcp = (struct tcphdr*)transport_header;
        src_port_ptr = &tcp->source;
        original_port = ntohs(tcp->source);
    } else if (ip_header->ip_p == IPPROTO_UDP) {
        proto = "UDP";
        auto* udp = (struct udphdr*)transport_header;
        src_port_ptr = &udp->source;
        original_port = ntohs(udp->source);
    } else {
        return false; // 仅支持TCP/UDP
    }

    // 【新增】优先检查静态 SNAT 规则
    for (const auto& rule : rules_) {
        // 匹配条件：类型为SNAT
        if (rule.type != NAT_SNAT) continue;

        // IP 匹配逻辑优化：
        // 1. 如果规则 IP 以 ".0" 结尾，视为网段匹配 (简化版 /24)
        // 2. 否则视为单 IP 精确匹配
        bool ip_match = false;
        if (rule.orig_ip.length() > 2 && rule.orig_ip.substr(rule.orig_ip.length() - 2) == ".0") {
            // 网段匹配 (例如 192.168.1.0)
            std::string prefix = rule.orig_ip.substr(0, rule.orig_ip.length() - 2); // "192.168.1"
            if (src_ip.find(prefix) == 0) { // src_ip 以 prefix 开头
                ip_match = true;
            }
        } else {
            // 精确匹配
            if (rule.orig_ip == src_ip) {
                ip_match = true;
            }
        }

        // 端口匹配：0表示匹配所有端口
        if (ip_match && (rule.orig_port == 0 || rule.orig_port == original_port)) {
            // 应用静态 SNAT
            struct in_addr trans_in_addr;
            inet_pton(AF_INET, rule.trans_ip.c_str(), &trans_in_addr);
            ip_header->ip_src.s_addr = trans_in_addr.s_addr;
            ip_header->ip_sum = calculateIpChecksum(ip_header);

            // 如果转换端口为0，保持原端口；否则使用指定端口
            if (rule.trans_port != 0) {
                *src_port_ptr = htons(rule.trans_port);
            }
            
            if (proto == "TCP") {
                auto* tcp = (struct tcphdr*)transport_header;
                tcp->check = 0;
                tcp->check = calculateTransportChecksum(ip_header, (u_char*)tcp, transport_len);
            } else if (proto == "UDP") {
                auto* udp = (struct udphdr*)transport_header;
                udp->check = 0;
                udp->check = calculateTransportChecksum(ip_header, (u_char*)udp, transport_len);
            }
            return true;
        }
    }

    // 分配公网端口并记录映射（有效期5分钟）
    // 【修改】如果没有配置动态 NAT (public_ip 为空)，则不进行动态 NAT 转换，直接返回 false
    if (public_ip_.empty()) {
        return false;
    }

    uint16_t public_port = next_port_++;
    if (next_port_ > 65535 || next_port_ < 10240) next_port_ = 10240;

    std::string key = proto + ":" + std::to_string(public_port);
    mappings_[key] = {
        src_ip,
        original_port,
        time(nullptr) + 300
    };

    // 修改IP头部（源IP改为公网IP）
    struct in_addr public_in_addr;
    inet_pton(AF_INET, public_ip_.c_str(), &public_in_addr);
    ip_header->ip_src.s_addr = public_in_addr.s_addr;
    ip_header->ip_sum = calculateIpChecksum(ip_header);

    // 修改传输层端口
    *src_port_ptr = htons(public_port);
    if (proto == "TCP") {
        auto* tcp = (struct tcphdr*)transport_header;
        tcp->check = 0; 
        tcp->check = calculateTransportChecksum(ip_header, (u_char*)tcp, transport_len);
    } else if (proto == "UDP") {
        auto* udp = (struct udphdr*)transport_header;
        udp->check = 0;
        udp->check = calculateTransportChecksum(ip_header, (u_char*)udp, transport_len);
    }

    return true;
}

bool NatModule::translate_inbound(struct ip* ip_header, void* transport_header) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (public_ip_.empty() || !transport_header) return false;

    std::string src_ip = inet_ntoa(ip_header->ip_src);
    std::string dst_ip = inet_ntoa(ip_header->ip_dst);

    // 仅处理外部→内部流量（目的IP为公网IP）
    if (isInternalIp(src_ip, internal_cidr_) || dst_ip != public_ip_) {
        return false;
    }

    cleanup_expired_entries();

    std::string proto;
    uint16_t* dst_port_ptr = nullptr;
    uint16_t target_port;
    int transport_len = ntohs(ip_header->ip_len) - ip_header->ip_hl * 4;

    // 识别协议并获取端口
    if (ip_header->ip_p == IPPROTO_TCP) {
        proto = "TCP";
        auto* tcp = (struct tcphdr*)transport_header;
        dst_port_ptr = &tcp->dest;
        target_port = ntohs(tcp->dest);
    } else if (ip_header->ip_p == IPPROTO_UDP) {
        proto = "UDP";
        auto* udp = (struct udphdr*)transport_header;
        dst_port_ptr = &udp->dest;
        target_port = ntohs(udp->dest);
    } else {
        return false;
    }

    // 【新增】优先检查静态 DNAT 规则
    for (const auto& rule : rules_) {
        // 对于 DNAT，orig_ip 是目的 IP (公网IP)，orig_port 是目的端口（0表示匹配所有端口）
        if (rule.type == NAT_DNAT && rule.orig_ip == dst_ip && 
            (rule.orig_port == 0 || rule.orig_port == target_port)) {
            // 应用静态 DNAT (转换目的地址为内部地址)
            struct in_addr trans_in_addr;
            inet_pton(AF_INET, rule.trans_ip.c_str(), &trans_in_addr);
            ip_header->ip_dst.s_addr = trans_in_addr.s_addr;
            ip_header->ip_sum = calculateIpChecksum(ip_header);

            // 如果转换端口为0，保持原端口；否则使用指定端口
            if (rule.trans_port != 0) {
                *dst_port_ptr = htons(rule.trans_port);
            }

            if (proto == "TCP") {
                auto* tcp = (struct tcphdr*)transport_header;
                tcp->check = 0;
                tcp->check = calculateTransportChecksum(ip_header, (u_char*)tcp, transport_len);
            } else if (proto == "UDP") {
                auto* udp = (struct udphdr*)transport_header;
                udp->check = 0;
                udp->check = calculateTransportChecksum(ip_header, (u_char*)udp, transport_len);
            }
            return true;
        }
    }

    // 查找映射
    std::string key = proto + ":" + std::to_string(target_port);
    auto it = mappings_.find(key);
    if (it == mappings_.end()) {
        return false;
    }

    // 修改IP头部（目的IP改为内部IP）
    struct in_addr internal_in_addr;
    inet_pton(AF_INET, it->second.internal_ip.c_str(), &internal_in_addr);
    ip_header->ip_dst.s_addr = internal_in_addr.s_addr;
    ip_header->ip_sum = calculateIpChecksum(ip_header);

    // 修改传输层端口
    *dst_port_ptr = htons(it->second.internal_port);
    if (proto == "TCP") {
        auto* tcp = (struct tcphdr*)transport_header;
        tcp->check = 0;
        tcp->check = calculateTransportChecksum(ip_header, (u_char*)tcp, transport_len);
    } else if (proto == "UDP") {
        auto* udp = (struct udphdr*)transport_header;
        udp->check = 0;
        udp->check = calculateTransportChecksum(ip_header, (u_char*)udp, transport_len);
    }

    return true;
}

std::map<std::string, NatEntry> NatModule::get_mappings() {
    std::lock_guard<std::mutex> lock(mutex_);
    cleanup_expired_entries();
    return mappings_;
}

// --- 静态 NAT 规则管理 ---
std::vector<NatRule> NatModule::get_rules() {
    std::lock_guard<std::mutex> lock(mutex_);
    return rules_;
}

void NatModule::add_rule(const NatRule& rule) {
    std::lock_guard<std::mutex> lock(mutex_);
    rules_.push_back(rule);
    std::cout << "[NAT] Added Rule: " << (rule.type == NAT_SNAT ? "SNAT" : "DNAT") 
              << " " << rule.orig_ip << ":" << rule.orig_port 
              << " -> " << rule.trans_ip << ":" << rule.trans_port << std::endl;
}

void NatModule::del_rule(int index) {
    std::lock_guard<std::mutex> lock(mutex_);
    if (index >= 0 && index < rules_.size()) {
        rules_.erase(rules_.begin() + index);
        std::cout << "[NAT] Deleted Rule Index: " << index << std::endl;
    }
}
