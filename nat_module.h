#ifndef NAT_MODULE_H
#define NAT_MODULE_H

#include <string>
#include <map>
#include <mutex>
#include <cstdint>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <vector>

// NAT 规则类型
enum NatType {
    NAT_SNAT,
    NAT_DNAT
};

// NAT 规则结构体
struct NatRule {
    NatType type;
    std::string orig_ip;
    uint16_t orig_port;
    std::string trans_ip;
    uint16_t trans_port;
};

// NAT映射表条目
struct NatEntry {
    std::string internal_ip;   // 内部IP
    uint16_t internal_port;    // 内部端口
    time_t expire_time;        // 过期时间（秒）
};

class NatModule {
public:
    NatModule() : public_ip_(""), internal_cidr_(""), next_port_(10240) {}

    // 配置NAT参数
    void configure(const std::string& public_ip, const std::string& internal_cidr);
    
    // 获取公网IP（供 engine 调用）
    std::string get_public_ip() const;

    // 获取内部网段（新增）
    std::string get_internal_cidr() const { return internal_cidr_; }

    // 判断IP是否为内部网络
    bool is_internal_ip(const std::string& ip);

    // 出站NAT转换（内部→外部）
    bool translate_outbound(struct ip* ip_header, void* transport_header);

    // 入站NAT转换（外部→内部）
    bool translate_inbound(struct ip* ip_header, void* transport_header);

    // 获取当前映射表（用于Web展示）
    std::map<std::string, NatEntry> get_mappings();

    // --- 静态 NAT 规则管理 ---
    std::vector<NatRule> get_rules();
    void add_rule(const NatRule& rule);
    void del_rule(int index);

private:
    // 清理过期映射
    void cleanup_expired_entries();

    std::string public_ip_;               // 公网IP
    std::string internal_cidr_;           // 内部网段（如192.168.1.0/24）
    uint16_t next_port_;                  // 下一个可用的公网端口
    std::map<std::string, NatEntry> mappings_;  // 映射表（key: proto:public_port）
    std::vector<NatRule> rules_;          // 静态 NAT 规则列表
    mutable std::mutex mutex_;            // 线程安全锁
};

#endif // NAT_MODULE_H