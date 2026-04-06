#include "firewall_engine.h"
#include <iostream>
#include <sstream>
#include <iomanip>
#include <algorithm>
#include <netinet/ip.h>
#include <netinet/tcp.h>
#include <netinet/udp.h>
#include <netinet/in.h>
#include <arpa/inet.h>
#include <net/ethernet.h>
#include <cstring>
#include <pcap/pcap.h>

// 辅助函数：MAC 地址转字符串
static std::string mac_to_string(const u_char* mac) {
    std::stringstream ss;
    for(int i = 0; i < 6; ++i) {
        ss << std::hex << std::uppercase << std::setw(2) << std::setfill('0') << (int)mac[i];
        if(i < 5) ss << ":";
    }
    return ss.str();
}

// 辅助函数：判断是否为私有 IP 地址 (RFC 1918)
static bool is_private_ip(const std::string& ip_str) {
    struct in_addr ip_addr;
    if (inet_pton(AF_INET, ip_str.c_str(), &ip_addr) != 1) return false;
    
    // 注意：网络字节序通常是大端，但 ntohl 转换为主机字节序后比较更直观
    // 这里我们直接操作字节或转换
    uint32_t ip = ntohl(ip_addr.s_addr);

    // 10.0.0.0/8      -> 10.0.0.0 - 10.255.255.255
    if ((ip & 0xFF000000) == 0x0A000000) return true;
    
    // 172.16.0.0/12   -> 172.16.0.0 - 172.31.255.255
    if ((ip & 0xFFF00000) == 0xAC100000) return true;
    
    // 192.168.0.0/16  -> 192.168.0.0 - 192.168.255.255
    if ((ip & 0xFFFF0000) == 0xC0A80000) return true;
    
    return false;
}

// 【修改】构造函数
FirewallEngine::FirewallEngine(std::shared_ptr<FirewallState> state, std::shared_ptr<NatModule> nat_module) 
    : state_(state), nat_module_(nat_module), pcap_handle_(nullptr) {}

FirewallEngine::~FirewallEngine() {
    stop();
}

void FirewallEngine::start() {
    char err[PCAP_ERRBUF_SIZE];
    
    const char *dev = "ens33";    //修改网卡名
    
    std::cout << "Firewall Engine Started on: " << dev << std::endl;
    pcap_handle_ = pcap_open_live(dev, 65535, 1, 1000, err);

    if (!pcap_handle_) {
        std::cerr << "pcap_open_live failed: " << err << std::endl;
        return;
    }

    int link_type = pcap_datalink(pcap_handle_);
    
    // 【V3 修复】现在我们只关心 DLT_EN10MB (以太网)，因为 "ens33" 保证是这个类型
    if (link_type != DLT_EN10MB) {
        std::cerr << "不支持的数据链路层类型: " << link_type << " (需要 DLT_EN10MB)" << std::endl;
        pcap_close(pcap_handle_);
        return;
    }
    
    pcap_loop(pcap_handle_, -1, pcapCallback, reinterpret_cast<u_char*>(this));
}

void FirewallEngine::stop() {
    if (pcap_handle_) {
        pcap_breakloop(pcap_handle_);
        pcap_close(pcap_handle_);
        pcap_handle_ = nullptr;
    }
}

// 静态回调函数 (Trampoline)
void FirewallEngine::pcapCallback(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    FirewallEngine* engine = reinterpret_cast<FirewallEngine*>(user);
    engine->handlePacket(pkthdr, packet);
}

// --- NAT 辅助函数已全部移除，它们现在在 nat_module.cpp 中 ---

// 成员函数：真正的数据包处理逻辑
void FirewallEngine::handlePacket(const struct pcap_pkthdr *pkthdr, const u_char *packet) {
    
    // 【修复】定期清理过期会话（每1000个包清理一次）
    static int packet_count = 0;
    if (++packet_count >= 1000) {
        state_->cleanupExpiredSessions();
        packet_count = 0;
    }
    
    struct ip *ip_header = nullptr;
    std::string src_mac = "N/A";
    
    int link_type = pcap_datalink(pcap_handle_);
    
    // 【V3 修复】由于我们现在监听 ens33，link_type 必然是 DLT_EN10MB
    if (link_type == DLT_EN10MB) { // 是以太网 (如 ens33)
        if (pkthdr->caplen < sizeof(struct ether_header)) return; 
        struct ether_header *eth_header = (struct ether_header *)packet;
        src_mac = mac_to_string(eth_header->ether_shost);
        if (ntohs(eth_header->ether_type) != ETHERTYPE_IP) return;
        ip_header = (struct ip *)(packet + sizeof(struct ether_header));
    } else {
        // 移除了 DLT_LINUX_SLL 和 DLT_LOOP 的处理逻辑，因为它们不会被触发
        return; 
    }

    if (ip_header == nullptr) return;
    
    char src[INET_ADDRSTRLEN], dst[INET_ADDRSTRLEN];
    inet_ntop(AF_INET, &(ip_header->ip_src), src, INET_ADDRSTRLEN);
    inet_ntop(AF_INET, &(ip_header->ip_dst), dst, INET_ADDRSTRLEN);

    // --- 检查 GeoIP ---
    std::string country = state_->getCountryCode(src);
    if (state_->isCountryBlocked(country)) {
        state_->addLog("[GeoIP Block🚫] IP: " + std::string(src) + " (" + country + ") -> Blocked");
        return; // 丢弃包
    }

    // --- 检查 1: MAC 安全 ---
    // 【V3 修复】现在 src_mac != "N/A" 将为 true，checkMacSecurity 会被执行
    if (src_mac != "N/A" && !state_->checkMacSecurity(src, src_mac)) {
        state_->addLog("[SPOOF💀] IP Spoofing! " + std::string(src) + " belongs to " + src_mac);
        return;
    }

    std::string proto = "OTHER";
    uint16_t sport = 0, dport = 0;
    int ip_header_len = ip_header->ip_hl * 4;

    const u_char* transport_header = ((const u_char*)ip_header) + ip_header_len;

    if (ip_header->ip_p == IPPROTO_TCP) {
        proto = "TCP";
        struct tcphdr *tcp = (struct tcphdr *)transport_header;
        sport = ntohs(tcp->source);
        dport = ntohs(tcp->dest);
    } else if (ip_header->ip_p == IPPROTO_UDP) {
        proto = "UDP";
        struct udphdr *udp = (struct udphdr *)transport_header;
        sport = ntohs(udp->source);
        dport = ntohs(udp->dest);
    } else if (ip_header->ip_p == IPPROTO_ICMP) {
        proto = "ICMP";
    } else return;

    std::string info = std::string(src) + ":" + std::to_string(sport) + " -> " + std::string(dst) + ":" + std::to_string(dport);

    // --- IDS: 端口扫描检测 ---
    bool is_scan_packet = false;
    if (proto == "TCP") {
         struct tcphdr *tcp = (struct tcphdr *)transport_header;
         // 仅检测 SYN 包 (发起连接)
         if ((tcp->th_flags & TH_SYN) && !(tcp->th_flags & TH_ACK)) {
             is_scan_packet = true;
         }
    } else if (proto == "UDP") {
        is_scan_packet = true;
    }

    if (is_scan_packet) {
        if (state_->checkPortScan(src, dport)) {
            state_->addLog("[IDS-SCAN🚨] Port Scan Detected! IP: " + std::string(src) + " (Scanning...)");
            return; // 丢弃
        }
    }

    // --- 流量统计 ---
    // 简单判断：如果 src 是内网 IP 且 dst 不是，则认为是 TX (出站)
    bool is_tx = false;
    
    // 优先使用 NAT 配置判断 (如果已配置)
    if (!nat_module_->get_internal_cidr().empty()) {
         if (nat_module_->is_internal_ip(src) && !nat_module_->is_internal_ip(dst)) {
             is_tx = true;
         }
    } 
    // 否则使用通用私有 IP 判断 (默认 fallback)
    else {
        bool src_private = is_private_ip(src);
        bool dst_private = is_private_ip(dst);
        
        // 如果源是私有地址，目的是公网地址，判定为上传(TX)
        if (src_private && !dst_private) {
            is_tx = true; 
        }
        // 特殊情况：如果都是私有地址，但源地址是 192.168.x.x (常见家用网段)，也可视为内网发起的
        // 这里简单处理：只要 src 是私有且 dst 不是私有，就算 TX。
        // 如果都是私有 (内网互访)，或者都是公网 (非NAT环境)，默认为 RX
    }

    state_->updateTrafficStats(pkthdr->len, is_tx, proto);

    // --- 带宽控制 ---
    // 检查源 IP (上传流量) 是否超出带宽限制
    if (!state_->checkRateLimit(src, pkthdr->len)) {
        state_->addLog("[LIMIT🚫] Upload Bandwidth Exceeded! IP: " + std::string(src));
        return; // 丢弃包
    }
    // 检查目的 IP (下载流量) 是否超出带宽限制
    if (!state_->checkRateLimit(dst, pkthdr->len)) {
        state_->addLog("[LIMIT🚫] Download Bandwidth Exceeded! IP: " + std::string(dst));
        return; // 丢弃包
    }

    // --- 检查 2: ACL 规则（NAT前检查）---
    if (!state_->checkAcl(src, dst, proto, dport)) {
        state_->addLog("[BLOCK🚫] [" + proto + "] " + info + " | Action: Dropped");
        return;
    }

    // --- 检查 3: URL 过滤 (HTTP DPI) ---
    if (proto == "TCP" && dport == 80) { 
        struct tcphdr *tcp = (struct tcphdr *)transport_header;
        int tcp_header_len = tcp->doff * 4;
        const u_char *payload = transport_header + tcp_header_len;
        int payload_len = ntohs(ip_header->ip_len) - ip_header_len - tcp_header_len;
        
        if (payload_len > 10) { 
            std::string http_data(reinterpret_cast<const char*>(payload), std::min(payload_len, 1024));
            std::string http_data_lower = http_data;
            std::transform(http_data_lower.begin(), http_data_lower.end(), http_data_lower.begin(),
                           [](unsigned char c){ return std::tolower(c); });
            
            std::string host_key_lower = "host: ";
            size_t host_start_pos = http_data_lower.find(host_key_lower);

            if (host_start_pos != std::string::npos) {
                host_start_pos += host_key_lower.length();
                while (host_start_pos < http_data.length() && (http_data[host_start_pos] == ' ' || http_data[host_start_pos] == '\t')) {
                    host_start_pos++;
                }
                size_t host_end_pos = http_data.find("\r\n", host_start_pos);
                if (host_end_pos != std::string::npos) {
                    std::string host = http_data.substr(host_start_pos, host_end_pos - host_start_pos);
                    if (!state_->checkUrlBlacklist(host)) {
                        state_->addLog("[BLOCK-URL🚫] [" + proto + "] " + info + " (Host: " + host + ") | Action: Dropped");
                        return;
                    }
                }
            }
        }
    }

    // --- 检查 4: P2P 协议 (BitTorrent) ---
    if ((proto == "TCP" || proto == "UDP") && state_->getP2pBlockingStatus()) {
        bool is_p2p_port = (sport >= 6881 && sport <= 6999) || (dport >= 6881 && dport <= 6999);
        if (is_p2p_port) {
            state_->addLog("[BLOCK-P2P🚫] [" + proto + "] " + info + " (P2P Port Range) | Action: Dropped");
            return;
        }
    }

    // --- 检查 5: QQ 协议 (OICQ) ---
    if ((proto == "UDP" || proto == "TCP") && state_->getQqBlockingStatus()) {
        // 1. 端口检查：扩充常用端口范围
        bool is_qq_port = (sport >= 8000 && sport <= 8010) || (dport >= 8000 && dport <= 8010) ||
                          (sport >= 4000 && sport <= 4010) || (dport >= 4000 && dport <= 4010) ||
                          (sport == 8888 || dport == 8888) || (sport == 5300 || dport == 5300); // 增加 5300
        
        // 2. 特征检查
        bool is_qq_signature = false;
        
        // 获取 Payload
        const u_char *payload = nullptr;
        int payload_len = 0;
        
        if (proto == "UDP") {
            int udp_header_len = 8;
            payload_len = ntohs(ip_header->ip_len) - ip_header_len - udp_header_len;
            if (payload_len > 0) {
                 payload = transport_header + udp_header_len;
            }
        } else if (proto == "TCP") {
             struct tcphdr *tcp = (struct tcphdr *)transport_header;
             int tcp_header_len = tcp->doff * 4;
             payload_len = ntohs(ip_header->ip_len) - ip_header_len - tcp_header_len;
             if (payload_len > 0) {
                 payload = transport_header + tcp_header_len;
             }
        }

        if (payload && payload_len > 0) {
            // A. 经典 OICQ 头部 0x02
            if (payload[0] == 0x02) {
                is_qq_signature = true;
            }
            // B. 现代 QQ 常用 0x00 开头 (长度字段) 或者是 0x03
            else if (payload[0] == 0x00 && payload_len > 3) {
                 // 简单的启发式：如果是 00 开头，且不是 HTTP/TLS (通常 TLS Client Hello 是 0x16)
                 // 且端口很大，极大概率是私有协议
                 is_qq_signature = true; 
            }
        }
        
        // 3. 激进模式已移除，以减少误报
        // 仅依赖端口和 Payload 特征进行判断

        if (is_qq_port || is_qq_signature) {
            std::string reason = "Unknown";
            if (is_qq_port) reason = "Port";
            else if (is_qq_signature) reason = "Signature";
            
            state_->addLog("[BLOCK-QQ🚫] [" + proto + "] " + info + " (" + reason + ") | Action: Dropped");
            return;
        }
    }

    // --- NAT 转换逻辑 ---
    // 将 NAT 逻辑委托给 NatModule 处理
    bool nat_translated = false;
    
    // 【修改】直接调用 translate_outbound，让 NatModule 内部判断是否需要转换
    // 不再依赖 firewall_engine 层的 is_internal_ip 检查，因为静态 NAT 不需要配置 CIDR
    if (nat_module_->translate_outbound(ip_header, (void*)transport_header)) {
        // 注意：translate_outbound 内部已经修改了 ip_header，所以此时获取的是转换后的 IP
        char trans_ip[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_header->ip_src), trans_ip, INET_ADDRSTRLEN);
        state_->addLog("[NAT-S🎯] " + info + " -> " + std::string(trans_ip));
        nat_translated = true;
    } else if (nat_module_->get_public_ip() != "" && std::string(dst) == nat_module_->get_public_ip()) {
        // 入站 (DNAT) - 仅在配置了动态NAT时生效
        if (nat_module_->translate_inbound(ip_header, (void*)transport_header)) {
            state_->addLog("[NAT-D🎯] " + info);
            nat_translated = true;
        }
    }
    
    // 如果执行了 NAT，需要重新获取 IP 和端口用于日志和重新检查ACL
    if (nat_translated) {
        char new_src[INET_ADDRSTRLEN], new_dst[INET_ADDRSTRLEN];
        inet_ntop(AF_INET, &(ip_header->ip_src), new_src, INET_ADDRSTRLEN);
        inet_ntop(AF_INET, &(ip_header->ip_dst), new_dst, INET_ADDRSTRLEN);

        if (proto == "TCP") {
            sport = ntohs(((struct tcphdr *)transport_header)->source);
            dport = ntohs(((struct tcphdr *)transport_header)->dest);
        } else if (proto == "UDP") {
            sport = ntohs(((struct udphdr *)transport_header)->source);
            dport = ntohs(((struct udphdr *)transport_header)->dest);
        }
        info = std::string(new_src) + ":" + std::to_string(sport) + " -> " + std::string(new_dst) + ":" + std::to_string(dport);
        
        // 【修复】NAT后重新检查ACL规则（基于转换后的地址）
        if (!state_->checkAcl(new_src, new_dst, proto, dport)) {
            state_->addLog("[BLOCK🚫] [" + proto + "] " + info + " | Action: Dropped");
            return;
        }
        
        // 更新src和dst为转换后的地址，用于后续的会话检查
        strcpy(src, new_src);
        strcpy(dst, new_dst);
    }
    
    // --- 检查 5: 状态检测 ---
    ConnectionKey key = {src, dst, sport, dport, proto};
    ConnectionKey reverse_key = {dst, src, dport, sport, proto};
    std::string state_str = state_->checkSession(key, reverse_key);

    std::string log_prefix = (state_str == "NEW") ? "[NEW🔥] " : "[EST💚] ";
    // 只在有实际国家代码时显示（不显示 Unknown）
    std::string country_info = (country != "Unknown" && country != "") ? " [GeoIP:" + country + "]" : "";
    state_->addLog(log_prefix + "[" + proto + "] MAC:" + src_mac + " | " + info + country_info);
}