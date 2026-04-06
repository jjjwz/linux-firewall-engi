#include <iostream>
#include <vector>
#include <string>
#include <thread>
#include <memory>
#include "firewall_state.h"
#include "web_server.h"
#include "firewall_engine.h"
#include "nat_module.h" // 【新增】

int main() {
    // 1. 创建共享的状态中心
    auto state = std::make_shared<FirewallState>();
    
    // 2. 【新增】创建 NAT 模块
    auto nat_module = std::make_shared<NatModule>();
    
    // 2.1 NAT 模块默认不配置，需要通过 Web 界面手动配置
    // 用户可以在 Web 界面的 "NAT 配置" 中设置公网IP和内网段
    std::cout << "[INFO] NAT module created (not configured, use Web UI to configure)" << std::endl;

    // 2.5 初始化 GeoIP（优先尝试 build 目录，然后上级目录）
    if (!state->initGeoIP("GeoLite2-Country.mmdb")) {
        if (!state->initGeoIP("../GeoLite2-Country.mmdb")) {
            if (!state->initGeoIP("/usr/share/GeoIP/GeoLite2-Country.mmdb")) {
                std::cerr << "⚠️  Warning: GeoIP database not found, country detection disabled." << std::endl;
            }
        }
    }
    // 默认屏蔽一些国家进行测试 (可选)
    // state->addBlockedCountry("CN"); // 警告：这会屏蔽所有国内流量

    // 3. 【修改】初始化 Web 服务器和防火墙引擎，都传入 state 和 nat_module
    WebServer server(state, nat_module);
    FirewallEngine engine(state, nat_module);

    // 4. 在一个新线程中启动 Web 服务器 (非阻塞)
    std::thread server_thread([&]() {
        server.start(8080); // 监听 8080 端口
    });
    
    // 5. 在主线程中启动防火墙引擎 (阻塞)
    engine.start();

    // --- 程序即将退出 ---
    
    // 6. 停止 Web 服务器并等待其线程结束
    server.stop();
    server_thread.join();

    std::cout << "Firewall shutdown." << std::endl;
    return 0;
}
