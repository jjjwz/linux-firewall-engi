// firewall_state.h
#ifndef FIREWALL_STATE_H
#define FIREWALL_STATE_H

#include <string>
#include <vector>
#include <deque>
#include <map>
#include <mutex>
#include <memory>
#include <ctime>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <cctype>
#include <atomic>
#include <set>
#include <maxminddb.h>

// --- 常量定义 ---
const int PORT_ANY = 65536;

// --- 结构体定义 ---
struct ConnectionKey {
    std::string src_ip, dst_ip;
    uint16_t src_port, dst_port;
    std::string protocol;
    bool operator<(const ConnectionKey& other) const {
        if (src_ip != other.src_ip) return src_ip < other.src_ip;
        if (dst_ip != other.dst_ip) return dst_ip < other.dst_ip;
        if (src_port != other.src_port) return src_port < other.src_port;
        if (dst_port != other.dst_port) return dst_port < other.dst_port;
        return protocol < other.protocol;
    }
};

struct AclRule {
    std::string src_ip, dst_ip;
    int port;
    std::string protocol, action;
    int time_start_min; 
    int time_end_min;
};

struct MacBinding {
    std::string ip;
    std::string mac;
};

// IDS 端口扫描追踪器
struct PortScanTracker {
    time_t start_time;
    std::set<int> visited_ports;
};

// 带宽控制规则
struct RateLimitRule {
    std::string ip;
    long long limit_bytes_per_sec; // 限制速率 (B/s)
    long long current_bytes;       // 当前秒累积的字节数
    time_t last_reset_time;        // 上次重置计数器的时间
};

// --- NAT 相关结构体已移至 nat_module.h ---

// --- 防火墙状态管理类 ---
class FirewallState {
public:
    FirewallState();
    ~FirewallState();

    // 日志管理
    void addLog(std::string log);
    std::vector<std::string> getLogs();
    std::vector<std::string> getAlerts();

    // 安全检查
    bool checkMacSecurity(const std::string& src_ip, const std::string& src_mac);
    bool checkAcl(const std::string& src, const std::string& dst, const std::string& proto, int dport);
    bool checkUrlBlacklist(const std::string& host);
    std::string checkSession(const ConnectionKey& key, const ConnectionKey& reverse_key);
    void cleanupExpiredSessions(); // 新增：清理过期会话

    // API - ACL 规则管理
    std::vector<AclRule> getAclRules();
    void addAclRule(const AclRule& rule);
    void delAclRule(int index);

    // API - MAC 绑定管理
    std::vector<MacBinding> getMacBindings();
    void addMacBinding(const MacBinding& binding);
    void delMacBinding(int index);

    // API - URL 黑名单管理
    std::vector<std::string> getUrlBlacklist();
    void addUrl(const std::string& host);
    void delUrl(int index);

    // API - P2P 切换
    bool getP2pBlockingStatus();
    void setP2pBlocking(bool status);

    // API - QQ 切换
    bool getQqBlockingStatus();
    void setQqBlocking(bool status);

    // API - GeoIP
    bool initGeoIP(const std::string& db_path);
    std::string getCountryCode(const std::string& ip);
    bool isCountryBlocked(const std::string& country_code);
    void addBlockedCountry(const std::string& country_code);
    void removeBlockedCountry(const std::string& country_code);
    std::set<std::string> getBlockedCountries();

    // IDS 检测
    bool checkPortScan(const std::string& src_ip, int dst_port);

    // API - 带宽控制
    std::vector<RateLimitRule> getRateLimitRules();
    void addRateLimitRule(const std::string& ip, long long limit_kbps);
    void delRateLimitRule(const std::string& ip);
    bool checkRateLimit(const std::string& ip, int packet_len);

    // API - 流量统计
    void updateTrafficStats(long bytes, bool is_tx, const std::string& protocol);
    struct TrafficStats {
        long long total_rx_bytes;
        long long total_tx_bytes;
        long long tcp_packets;
        long long udp_packets;
        long long icmp_packets;
        long long other_packets;
    };
    TrafficStats getTrafficStats();

private:
    // GeoIP
    MMDB_s mmdb_;
    bool geoip_ready_ = false;
    std::set<std::string> blocked_countries_;
    std::mutex geoip_mutex_;

    // 日志相关
    std::deque<std::string> log_buffer_;
    std::mutex log_mutex_;
    std::deque<std::string> alert_buffer_;
    std::mutex alert_mutex_;
    const int MAX_LOGS = 100;
    const int MAX_ALERTS = 100;

    // 状态表（新增时间戳）
    struct SessionEntry {
        std::string state;
        time_t last_seen;
    };
    std::map<ConnectionKey, SessionEntry> session_table_;
    std::mutex session_mutex_;

    // 规则表
    std::vector<AclRule> acl_rules_;
    std::mutex rule_mutex_;
    std::vector<MacBinding> mac_bindings_;
    std::mutex mac_mutex_;
    std::vector<std::string> url_blacklist_;
    std::mutex url_mutex_;

    // 应用层开关
    std::atomic<bool> block_p2p_{false};
    std::atomic<bool> qq_blocking_enabled_{false}; // 新增 QQ 状态变量，默认开启方便演示

    // IDS 状态表
    std::map<std::string, PortScanTracker> scan_trackers_;
    std::mutex ids_mutex_;

    // 带宽限制表
    std::map<std::string, RateLimitRule> rate_limits_;
    std::mutex rate_mutex_;

    // 流量统计原子变量
    std::atomic<long long> total_rx_bytes_{0};
    std::atomic<long long> total_tx_bytes_{0};
    std::atomic<long long> tcp_packets_{0};
    std::atomic<long long> udp_packets_{0};
    std::atomic<long long> icmp_packets_{0};
    std::atomic<long long> other_packets_{0};

    // --- NAT 相关成员已移至 NatModule ---
};

#endif // FIREWALL_STATE_H
