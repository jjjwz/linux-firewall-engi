#include <iostream>
#include <cassert>
#include <memory>
#include <vector>
#include "firewall_state.h"

void test_acl() {
    std::cout << "[TEST] Running ACL Test..." << std::endl;
    FirewallState state;
    
    // 默认规则是 BLOCK ICMP (在构造函数中)
    // 检查默认规则: * * * ICMP BLOCK
    assert(state.checkAcl("192.168.1.1", "1.1.1.1", "ICMP", 0) == false);
    assert(state.checkAcl("192.168.1.1", "1.1.1.1", "TCP", 80) == true); // 默认允许其他

    // 添加一条规则: BLOCK TCP 192.168.1.5 -> * : 80
    AclRule rule;
    rule.src_ip = "192.168.1.5";
    rule.dst_ip = "*";
    rule.port = 80;
    rule.protocol = "TCP";
    rule.action = "BLOCK";
    rule.time_start_min = -1;
    rule.time_end_min = -1;
    state.addAclRule(rule);

    assert(state.checkAcl("192.168.1.5", "8.8.8.8", "TCP", 80) == false);
    assert(state.checkAcl("192.168.1.6", "8.8.8.8", "TCP", 80) == true); // IP 不匹配
    assert(state.checkAcl("192.168.1.5", "8.8.8.8", "TCP", 81) == true); // 端口不匹配
    assert(state.checkAcl("192.168.1.5", "8.8.8.8", "UDP", 80) == true); // 协议不匹配

    std::cout << "[PASS] ACL Test Passed" << std::endl;
}

void test_url_blacklist() {
    std::cout << "[TEST] Running URL Blacklist Test..." << std::endl;
    FirewallState state;

    state.addUrl("www.badsite.com");
    
    // 注意：checkUrlBlacklist 返回 false 表示命中黑名单（被拦截），返回 true 表示通过
    assert(state.checkUrlBlacklist("www.badsite.com") == false);
    assert(state.checkUrlBlacklist("WWW.BADSITE.COM") == false); // 大小写不敏感
    assert(state.checkUrlBlacklist("www.goodsite.com") == true);
    
    // 测试子域名或部分匹配逻辑
    assert(state.checkUrlBlacklist("sub.www.badsite.com") == false);
    
    std::cout << "[PASS] URL Blacklist Test Passed" << std::endl;
}

void test_mac_security() {
    std::cout << "[TEST] Running MAC Security Test..." << std::endl;
    FirewallState state;

    MacBinding binding;
    binding.ip = "192.168.1.10";
    binding.mac = "AA:BB:CC:DD:EE:FF";
    state.addMacBinding(binding);

    assert(state.checkMacSecurity("192.168.1.10", "AA:BB:CC:DD:EE:FF") == true);
    assert(state.checkMacSecurity("192.168.1.10", "AA:BB:CC:DD:EE:00") == false); // MAC 不匹配
    assert(state.checkMacSecurity("192.168.1.11", "AA:BB:CC:DD:EE:00") == true); // IP 未绑定，默认通过

    std::cout << "[PASS] MAC Security Test Passed" << std::endl;
}

void test_logs() {
    std::cout << "[TEST] Running Log Test..." << std::endl;
    FirewallState state;

    state.addLog("Normal log");
    state.addLog("🚫 Blocked log");

    auto logs = state.getLogs();
    assert(logs.size() == 2);
    
    auto alerts = state.getAlerts();
    assert(alerts.size() == 1); // 只有带特殊符号的才进 alerts
    assert(alerts[0] == "🚫 Blocked log");

    std::cout << "[PASS] Log Test Passed" << std::endl;
}

int main() {
    test_acl();
    test_url_blacklist();
    test_mac_security();
    test_logs();
    
    std::cout << "\nALL TESTS PASSED!" << std::endl;
    return 0;
}
