#ifndef WEB_SERVER_H
#define WEB_SERVER_H

#include <memory>
#include "firewall_state.h"
#include "nat_module.h" // 【新增】
#include "httplib.h"

class WebServer {
public:
    // 【修改】构造函数接收 NatModule
    WebServer(std::shared_ptr<FirewallState> state, std::shared_ptr<NatModule> nat_module);
    void start(int port);
    void stop();

private:
    // 辅助函数
    int time_to_min(const std::string& time_str);
    std::string min_to_time(int min_val);

    std::shared_ptr<FirewallState> state_;
    std::shared_ptr<NatModule> nat_module_; // 【新增】
    httplib::Server svr_;
};

#endif // WEB_SERVER_H