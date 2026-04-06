//firewall_state.cpp
#include "firewall_state.h"
#include <iostream>
#include <cstring>
#include <cerrno>

FirewallState::FirewallState() {
    // 初始化默认规则
    std::lock_guard<std::mutex> lock(rule_mutex_);
    acl_rules_.push_back({"*", "*", PORT_ANY, "ICMP", "BLOCK", -1, -1});
    
    // NAT 初始化已移至 NatModule
}

FirewallState::~FirewallState() {
    if (geoip_ready_) {
        MMDB_close(&mmdb_);
        geoip_ready_ = false;
    }
}

// --- 日志管理 ---

void FirewallState::addLog(std::string log) {
    // 1. 存入普通日志
    {
        std::lock_guard<std::mutex> lock(log_mutex_);
        log_buffer_.push_back(log);
        if (log_buffer_.size() > MAX_LOGS) log_buffer_.pop_front();
    }
    
    // 2. 如果是告警日志或重要日志，额外存入告警区
    // 包括：阻断(🚫)、欺骗(💀)、扫描(🚨)、NAT(🎯)
    if (log.find("🚫") != std::string::npos || log.find("💀") != std::string::npos || 
        log.find("🚨") != std::string::npos || log.find("🎯") != std::string::npos ||
        log.find("[NAT") != std::string::npos) {  // 额外检查 [NAT 标签
        std::lock_guard<std::mutex> lock(alert_mutex_);
        alert_buffer_.push_back(log);
        if (alert_buffer_.size() > MAX_ALERTS) alert_buffer_.pop_front();
    }
    
    std::cout << log << std::endl;
}

std::vector<std::string> FirewallState::getLogs() {
    std::lock_guard<std::mutex> lock(log_mutex_);
    return std::vector<std::string>(log_buffer_.begin(), log_buffer_.end());
}

std::vector<std::string> FirewallState::getAlerts() {
    std::lock_guard<std::mutex> lock(alert_mutex_);
    return std::vector<std::string>(alert_buffer_.begin(), alert_buffer_.end());
}

// --- 安全检查 ---

bool FirewallState::checkMacSecurity(const std::string& src_ip, const std::string& src_mac) {
    std::lock_guard<std::mutex> lock(mac_mutex_);
    for (const auto& binding : mac_bindings_) {
        if (binding.ip == src_ip) {
            if (binding.mac != src_mac) return false; 
        }
    }
    return true;
}

bool FirewallState::checkAcl(const std::string& src, const std::string& dst, const std::string& proto, int dport) {
    std::lock_guard<std::mutex> lock(rule_mutex_);
    
    std::time_t now = std::time(nullptr);
    std::tm* local_tm = std::localtime(&now);
    int current_min = local_tm->tm_hour * 60 + local_tm->tm_min;

    for (const auto& rule : acl_rules_) {
        if (rule.protocol != "*" && rule.protocol != proto) continue;
        if (rule.src_ip != "*" && rule.src_ip != src) continue;
        if (rule.dst_ip != "*" && rule.dst_ip != dst) continue;
        if (rule.port != PORT_ANY && rule.port != dport) continue;
        
        if (rule.time_start_min != -1) {
            if (current_min < rule.time_start_min || current_min > rule.time_end_min) {
                continue; 
            }
        }
        if (rule.action == "BLOCK") return false;
        if (rule.action == "ALLOW") return true;
    }
    return true; 
}

bool FirewallState::checkUrlBlacklist(const std::string& host) {
    std::lock_guard<std::mutex> lock(url_mutex_);
    
    std::string host_lower = host;
    std::transform(host_lower.begin(), host_lower.end(), host_lower.begin(),
                   [](unsigned char c){ return std::tolower(c); });

    for (const auto& blocked_host : url_blacklist_) {
        std::string blocked_host_lower = blocked_host;
        std::transform(blocked_host_lower.begin(), blocked_host_lower.end(), blocked_host_lower.begin(),
                       [](unsigned char c){ return std::tolower(c); });

        if (host_lower.length() >= blocked_host_lower.length() && 
            host_lower.rfind(blocked_host_lower) == (host_lower.length() - blocked_host_lower.length())) {
            return false;
        }
    }
    return true;
}

std::string FirewallState::checkSession(const ConnectionKey& key, const ConnectionKey& reverse_key) {
    std::lock_guard<std::mutex> lock(session_mutex_);
    time_t now = std::time(nullptr);
    
    // 检查是否存在会话
    if (session_table_.count(key) || session_table_.count(reverse_key)) {
        // 更新时间戳
        if (session_table_.count(key)) {
            session_table_[key].state = "ESTABLISHED";
            session_table_[key].last_seen = now;
        }
        if (session_table_.count(reverse_key)) {
            session_table_[reverse_key].last_seen = now;
        }
        return "ESTABLISHED";
    } else {
        // 创建新会话
        session_table_[key] = {"ESTABLISHED", now};
        return "NEW";
    }
}

// 清理过期会话（超过5分钟未活动）
void FirewallState::cleanupExpiredSessions() {
    std::lock_guard<std::mutex> lock(session_mutex_);
    time_t now = std::time(nullptr);
    const int SESSION_TIMEOUT = 300; // 5分钟
    
    auto it = session_table_.begin();
    while (it != session_table_.end()) {
        if (now - it->second.last_seen > SESSION_TIMEOUT) {
            it = session_table_.erase(it);
        } else {
            ++it;
        }
    }
}

// --- IDS 检测 ---
bool FirewallState::checkPortScan(const std::string& src_ip, int dst_port) {
    std::lock_guard<std::mutex> lock(ids_mutex_);
    time_t now = time(nullptr);
    
    // 1. 获取或创建追踪记录
    auto& tracker = scan_trackers_[src_ip];
    
    // 2. 检查窗口过期，过期则重置 (2秒窗口)
    if (now - tracker.start_time > 2) { 
        tracker.start_time = now;
        tracker.visited_ports.clear();
    }
    
    // 3. 记录端口
    tracker.visited_ports.insert(dst_port);
    
    // 4. 判定是否超标 (20个端口)
    // 仅在刚达到阈值时返回 true，避免刷屏
    if (tracker.visited_ports.size() == 21) { 
        return true; 
    }
    return false;
}

// --- API - 带宽控制 ---
std::vector<RateLimitRule> FirewallState::getRateLimitRules() {
    std::lock_guard<std::mutex> lock(rate_mutex_);
    std::vector<RateLimitRule> rules;
    for (const auto& kv : rate_limits_) {
        rules.push_back(kv.second);
    }
    return rules;
}

void FirewallState::addRateLimitRule(const std::string& ip, long long limit_kbps) {
    std::lock_guard<std::mutex> lock(rate_mutex_);
    RateLimitRule rule;
    rule.ip = ip;
    rule.limit_bytes_per_sec = limit_kbps * 1024; // KB/s -> B/s
    rule.current_bytes = 0;
    rule.last_reset_time = std::time(nullptr);
    rate_limits_[ip] = rule;
}

void FirewallState::delRateLimitRule(const std::string& ip) {
    std::lock_guard<std::mutex> lock(rate_mutex_);
    rate_limits_.erase(ip);
}

bool FirewallState::checkRateLimit(const std::string& ip, int packet_len) {
    std::lock_guard<std::mutex> lock(rate_mutex_);
    auto it = rate_limits_.find(ip);
    if (it == rate_limits_.end()) {
        return true; // 没有规则，允许通过
    }

    RateLimitRule& rule = it->second;
    time_t now = std::time(nullptr);

    // 每秒重置计数器
    if (now > rule.last_reset_time) {
        rule.current_bytes = 0;
        rule.last_reset_time = now;
    }

    // 检查是否超出限制
    if (rule.current_bytes + packet_len > rule.limit_bytes_per_sec) {
        return false; // 超出限制，丢弃
    }

    rule.current_bytes += packet_len;
    return true; // 允许通过
}

// --- API - 流量统计 ---
void FirewallState::updateTrafficStats(long bytes, bool is_tx, const std::string& protocol) {
    if (is_tx) {
        total_tx_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    } else {
        total_rx_bytes_.fetch_add(bytes, std::memory_order_relaxed);
    }

    if (protocol == "TCP") {
        tcp_packets_.fetch_add(1, std::memory_order_relaxed);
    } else if (protocol == "UDP") {
        udp_packets_.fetch_add(1, std::memory_order_relaxed);
    } else if (protocol == "ICMP") {
        icmp_packets_.fetch_add(1, std::memory_order_relaxed);
    } else {
        other_packets_.fetch_add(1, std::memory_order_relaxed);
    }
}

FirewallState::TrafficStats FirewallState::getTrafficStats() {
    return {
        total_rx_bytes_.load(std::memory_order_relaxed),
        total_tx_bytes_.load(std::memory_order_relaxed),
        tcp_packets_.load(std::memory_order_relaxed),
        udp_packets_.load(std::memory_order_relaxed),
        icmp_packets_.load(std::memory_order_relaxed),
        other_packets_.load(std::memory_order_relaxed)
    };
}

// --- API - ACL ---

std::vector<AclRule> FirewallState::getAclRules() {
    std::lock_guard<std::mutex> lock(rule_mutex_);
    return acl_rules_;
}

void FirewallState::addAclRule(const AclRule& rule) {
    std::lock_guard<std::mutex> lock(rule_mutex_);
    acl_rules_.push_back(rule);
}

void FirewallState::delAclRule(int index) {
    std::lock_guard<std::mutex> lock(rule_mutex_);
    if (index >= 0 && index < (int)acl_rules_.size()) {
        acl_rules_.erase(acl_rules_.begin() + index);
    }
}

// --- API - MAC ---

std::vector<MacBinding> FirewallState::getMacBindings() {
    std::lock_guard<std::mutex> lock(mac_mutex_);
    return mac_bindings_;
}

void FirewallState::addMacBinding(const MacBinding& binding) {
    std::lock_guard<std::mutex> lock(mac_mutex_);
    mac_bindings_.push_back(binding);
}

void FirewallState::delMacBinding(int index) {
    std::lock_guard<std::mutex> lock(mac_mutex_);
    if (index >= 0 && index < (int)mac_bindings_.size()) {
        mac_bindings_.erase(mac_bindings_.begin() + index);
    }
}

// --- API - URL ---

std::vector<std::string> FirewallState::getUrlBlacklist() {
    std::lock_guard<std::mutex> lock(url_mutex_);
    return url_blacklist_;
}

void FirewallState::addUrl(const std::string& host) {
    std::lock_guard<std::mutex> lock(url_mutex_);
    url_blacklist_.push_back(host);
}

void FirewallState::delUrl(int index) {
    std::lock_guard<std::mutex> lock(url_mutex_);
    if (index >= 0 && index < (int)url_blacklist_.size()) {
        url_blacklist_.erase(url_blacklist_.begin() + index);
    }
}

// --- API - P2P ---

bool FirewallState::getP2pBlockingStatus() {
    return block_p2p_.load(std::memory_order_relaxed); // 原子读取
}

void FirewallState::setP2pBlocking(bool status) {
    block_p2p_.store(status, std::memory_order_relaxed); // 原子写入
}

bool FirewallState::getQqBlockingStatus() {
    return qq_blocking_enabled_.load(std::memory_order_relaxed);
}

void FirewallState::setQqBlocking(bool status) {
    qq_blocking_enabled_.store(status, std::memory_order_relaxed);
}

// --- API - GeoIP ---

bool FirewallState::initGeoIP(const std::string& db_path) {
    int status = MMDB_open(db_path.c_str(), MMDB_MODE_MMAP, &mmdb_);
    if (status != MMDB_SUCCESS) {
        std::cerr << "Can't open MMDB: " << MMDB_strerror(status) << std::endl;
        if (status == MMDB_IO_ERROR) {
            std::cerr << "IO Error: " << std::strerror(errno) << std::endl;
        }
        geoip_ready_ = false;
        return false;
    }
    geoip_ready_ = true;
    std::cout << "GeoIP Database loaded successfully." << std::endl;
    return true;
}

std::string FirewallState::getCountryCode(const std::string& ip) {
    if (!geoip_ready_) return "Unknown";

    int gai_error, mmdb_error;
    MMDB_lookup_result_s result = MMDB_lookup_string(&mmdb_, ip.c_str(), &gai_error, &mmdb_error);

    if (gai_error != 0 || mmdb_error != MMDB_SUCCESS) {
        return "Unknown";
    }

    if (!result.found_entry) {
        return "Unknown";
    }

    MMDB_entry_data_s entry_data;
    int status = MMDB_get_value(&result.entry, &entry_data, "country", "iso_code", NULL);

    if (status != MMDB_SUCCESS || !entry_data.has_data) {
        return "Unknown";
    }

    if (entry_data.type == MMDB_DATA_TYPE_UTF8_STRING) {
        return std::string(entry_data.utf8_string, entry_data.data_size);
    }

    return "Unknown";
}

bool FirewallState::isCountryBlocked(const std::string& country_code) {
    std::lock_guard<std::mutex> lock(geoip_mutex_);
    return blocked_countries_.count(country_code) > 0;
}

void FirewallState::addBlockedCountry(const std::string& country_code) {
    std::lock_guard<std::mutex> lock(geoip_mutex_);
    blocked_countries_.insert(country_code);
    addLog("[GeoIP] Blocked country added: " + country_code);
}

void FirewallState::removeBlockedCountry(const std::string& country_code) {
    std::lock_guard<std::mutex> lock(geoip_mutex_);
    blocked_countries_.erase(country_code);
    addLog("[GeoIP] Blocked country removed: " + country_code);
}

std::set<std::string> FirewallState::getBlockedCountries() {
    std::lock_guard<std::mutex> lock(geoip_mutex_);
    return blocked_countries_;
}
