// firewall_engine.h
#ifndef FIREWALL_ENGINE_H
#define FIREWALL_ENGINE_H

#include <string>
#include <memory>
#include <pcap.h>
#include "firewall_state.h"
#include "nat_module.h" // 【新增】

class FirewallEngine {
public:
    // 【修改】构造函数接收 NatModule
    FirewallEngine(std::shared_ptr<FirewallState> state, std::shared_ptr<NatModule> nat_module);
    ~FirewallEngine();
    void start(); // 查找设备并开始抓包
    void stop();

private:
    // pcap_loop 的 C 风格回调函数
    static void pcapCallback(u_char *user, const struct pcap_pkthdr *pkthdr, const u_char *packet);
    
    // 真正的 C++ 成员函数
    void handlePacket(const struct pcap_pkthdr *pkthdr, const u_char *packet);

    std::shared_ptr<FirewallState> state_;
    std::shared_ptr<NatModule> nat_module_; // 【新增】
    pcap_t *pcap_handle_;
};

#endif // FIREWALL_ENGINE_H