#include "web_server.h"
#include "firewall_state.h"
#include <fstream>
#include <sstream>
#include <iomanip>
#include <iostream>

// 【修改】构造函数
WebServer::WebServer(std::shared_ptr<FirewallState> state, std::shared_ptr<NatModule> nat_module) 
    : state_(state), nat_module_(nat_module) {}

void WebServer::stop() {
    svr_.stop();
}

// --- 时间转换辅助函数 (仅 Web API 使用) ---
int WebServer::time_to_min(const std::string& time_str) {
    if (time_str == "-1" || time_str.empty()) return -1;
    try {
        int hour = std::stoi(time_str.substr(0, 2));
        int min = std::stoi(time_str.substr(3, 2));
        return hour * 60 + min;
    } catch (...) {
        return -1; 
    }
}

std::string WebServer::min_to_time(int min_val) {
    if (min_val == -1) return "-1";
    std::stringstream ss;
    ss << std::setw(2) << std::setfill('0') << (min_val / 60) << ":"
       << std::setw(2) << std::setfill('0') << (min_val % 60);
    return ss.str();
}

// --- Web 服务器启动 ---
void WebServer::start(int port) {

    svr_.Get("/", [](const httplib::Request&, httplib::Response& res) {
        // 尝试从多个路径加载 index.html
        std::ifstream f("index.html"); 
        if (!f.is_open()) {
            f.open("../index.html");
        }
        
        if (f.is_open()) {
            std::stringstream b; b << f.rdbuf();
            res.set_header("Cache-Control", "no-cache, no-store, must-revalidate");
            res.set_header("Pragma", "no-cache");
            res.set_header("Expires", "0");
            res.set_content(b.str(), "text/html; charset=utf-8");
        } else {
            res.set_content("<h1>Error: index.html not found!</h1><p>Please check your working directory.</p>", "text/html; charset=utf-8");
        }
    });

    // --- 日志 API ---
    svr_.Get("/api/logs", [this](const httplib::Request&, httplib::Response& res) {
        auto logs = state_->getLogs();
        std::string json = "[";
        for (size_t i = 0; i < logs.size(); ++i) {
            json += "\"" + logs[i] + "\"";
            if (i < logs.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Get("/api/alerts", [this](const httplib::Request&, httplib::Response& res) {
        auto alerts = state_->getAlerts();
        std::string json = "[";
        for (size_t i = 0; i < alerts.size(); ++i) {
            json += "\"" + alerts[i] + "\"";
            if (i < alerts.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    // --- 流量统计 API ---
    svr_.Get("/api/traffic_stats", [this](const httplib::Request&, httplib::Response& res) {
        auto stats = state_->getTrafficStats();
        std::string json = "{";
        json += "\"total_rx\":" + std::to_string(stats.total_rx_bytes) + ",";
        json += "\"total_tx\":" + std::to_string(stats.total_tx_bytes) + ",";
        json += "\"tcp_count\":" + std::to_string(stats.tcp_packets) + ",";
        json += "\"udp_count\":" + std::to_string(stats.udp_packets) + ",";
        json += "\"icmp_count\":" + std::to_string(stats.icmp_packets) + ",";
        json += "\"other_count\":" + std::to_string(stats.other_packets);
        json += "}";
        res.set_content(json, "application/json");
    });

    // --- GeoIP API ---
    svr_.Get("/api/geoip_blocked", [this](const httplib::Request&, httplib::Response& res) {
        auto blocked = state_->getBlockedCountries();
        std::string json = "[";
        int i = 0;
        for (const auto& code : blocked) {
            json += "\"" + code + "\"";
            if (i < blocked.size() - 1) json += ",";
            i++;
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Post("/api/add_geoip_block", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("code")) {
            std::string code = req.get_param_value("code");
            state_->addBlockedCountry(code);
            std::cout << "[DEBUG] WebServer: Added GeoIP block for " << code << std::endl;
        } else {
            std::cout << "[DEBUG] WebServer: Failed to add GeoIP block, missing 'code' param" << std::endl;
        }
        res.set_content("OK", "text/plain");
    });

    svr_.Post("/api/del_geoip_block", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("code")) {
            state_->removeBlockedCountry(req.get_param_value("code"));
        }
        res.set_content("OK", "text/plain");
    });

    // --- MAC 绑定 API ---
    svr_.Get("/api/mac_bindings", [this](const httplib::Request&, httplib::Response& res) {
        auto bindings = state_->getMacBindings();
        std::string json = "[";
        for (size_t i = 0; i < bindings.size(); ++i) {
            json += "{\"ip\":\"" + bindings[i].ip + "\",\"mac\":\"" + bindings[i].mac + "\"}";
            if (i < bindings.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Post("/api/add_mac", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("ip") && req.has_param("mac")) {
            state_->addMacBinding({req.get_param_value("ip"), req.get_param_value("mac")});
        }
        res.set_content("OK", "text/plain");
    });

    svr_.Post("/api/del_mac", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("index")) {
            state_->delMacBinding(std::stoi(req.get_param_value("index")));
        }
        res.set_content("OK", "text/plain");
    });

    // --- ACL 规则 API ---
    svr_.Get("/api/rules", [this](const httplib::Request&, httplib::Response& res) {
        auto rules = state_->getAclRules();
        std::string json = "[";
        for (size_t i = 0; i < rules.size(); ++i) {
            json += "{";
            json += "\"src_ip\":\"" + rules[i].src_ip + "\",";
            json += "\"dst_ip\":\"" + rules[i].dst_ip + "\",";
            json += "\"port\":" + std::to_string(rules[i].port) + ",";
            json += "\"protocol\":\"" + rules[i].protocol + "\",";
            json += "\"time_start\":\"" + min_to_time(rules[i].time_start_min) + "\",";
            json += "\"time_end\":\"" + min_to_time(rules[i].time_end_min) + "\",";
            json += "\"action\":\"" + rules[i].action + "\"";
            json += "}";
            if (i < rules.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    }); 

    svr_.Post("/api/add_rule", [this](const httplib::Request& req, httplib::Response& res) {
        AclRule rule;
        rule.src_ip = req.has_param("src_ip") ? req.get_param_value("src_ip") : "*";
        rule.dst_ip = req.has_param("dst_ip") ? req.get_param_value("dst_ip") : "*";
        rule.protocol = req.has_param("proto") ? req.get_param_value("proto") : "*";
        rule.action = req.has_param("action") ? req.get_param_value("action") : "BLOCK";
        
        std::string p_str = req.get_param_value("port");
        //【V2 修正】 修复前端传 '65536' 字符串的问题
        if (p_str == "ALL" || p_str == "65536" || p_str == "*") {
             rule.port = PORT_ANY;
        } else {
             rule.port = std::stoi(p_str);
        }
        
        rule.time_start_min = time_to_min(req.get_param_value("time_start"));
        rule.time_end_min = time_to_min(req.get_param_value("time_end"));
        if (rule.time_start_min == -1) rule.time_end_min = -1;

        state_->addAclRule(rule);
        res.set_content("OK", "text/plain");
    });

    svr_.Post("/api/del_rule", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("index")) {
            state_->delAclRule(std::stoi(req.get_param_value("index")));
        }
        res.set_content("OK", "text/plain");
    });

    // --- URL 黑名单 API ---
    svr_.Get("/api/url_blacklist", [this](const httplib::Request&, httplib::Response& res) {
        auto list = state_->getUrlBlacklist();
        std::string json = "[";
        for (size_t i = 0; i < list.size(); ++i) {
            json += "\"" + list[i] + "\"";
            if (i < list.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Post("/api/add_url", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("host")) {
            state_->addUrl(req.get_param_value("host"));
        }
        res.set_content("OK", "text/plain");
    });

    svr_.Post("/api/del_url", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("index")) {
            state_->delUrl(std::stoi(req.get_param_value("index")));
        }
        res.set_content("OK", "text/plain");
    });

    // --- P2P 切换 API ---
    svr_.Get("/api/p2p_status", [this](const httplib::Request&, httplib::Response& res) {
        bool status = state_->getP2pBlockingStatus();
        res.set_content(status ? "true" : "false", "text/plain");
    });

    svr_.Post("/api/toggle_p2p", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("status")) {
            bool status = req.get_param_value("status") == "true";
            state_->setP2pBlocking(status);
        }
        res.set_content("OK", "text/plain");
    });

    // --- QQ 切换 API ---
    svr_.Get("/api/qq_status", [this](const httplib::Request&, httplib::Response& res) {
        bool status = state_->getQqBlockingStatus();
        res.set_content(status ? "true" : "false", "text/plain");
    });

    svr_.Post("/api/toggle_qq", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("status")) {
            bool status = req.get_param_value("status") == "true";
            state_->setQqBlocking(status);
        }
        res.set_content("OK", "text/plain");
    });

    // --- 【V2 修正】NAT 配置 API ---
    // (重写 API，使其调用 nat_module_ 而不是 state_)
    svr_.Post("/api/nat_config", [this](const httplib::Request& req, httplib::Response& res) {
        std::string public_ip = req.get_param_value("public_ip");
        std::string cidr = req.get_param_value("internal_cidr");
        nat_module_->configure(public_ip, cidr);
        res.set_content("OK", "text/plain");
    });

    svr_.Get("/api/nat_mappings", [this](const httplib::Request&, httplib::Response& res) {
        auto mappings = nat_module_->get_mappings(); // 返回 std::map<string, NatEntry>
        std::string json = "[";
        auto it = mappings.begin();
        while (it != mappings.end()) {
            // it->first 是 "proto:public_port", it->second 是 NatEntry
            const auto& entry = it->second;
            
            // 从 key 中解析 proto 和 public_port
            std::string proto;
            std::string public_port_str;
            size_t colon_pos = it->first.find(':');
            if (colon_pos != std::string::npos) {
                proto = it->first.substr(0, colon_pos);
                public_port_str = it->first.substr(colon_pos + 1);
            }

            json += "{\"proto\":\"" + proto + "\","
                "\"public_port\":" + public_port_str + ","
                "\"internal_ip\":\"" + entry.internal_ip + "\","
                "\"internal_port\":" + std::to_string(entry.internal_port) + "}";
            
            ++it;
            if (it != mappings.end()) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    // --- 静态 NAT 规则 API ---
    svr_.Get("/api/nat_rules", [this](const httplib::Request&, httplib::Response& res) {
        auto rules = nat_module_->get_rules();
        std::string json = "[";
        for (size_t i = 0; i < rules.size(); ++i) {
            json += "{";
            json += "\"type\":\"" + std::string(rules[i].type == NAT_SNAT ? "SNAT" : "DNAT") + "\",";
            json += "\"orig_ip\":\"" + rules[i].orig_ip + "\",";
            json += "\"orig_port\":" + std::to_string(rules[i].orig_port) + ",";
            json += "\"trans_ip\":\"" + rules[i].trans_ip + "\",";
            json += "\"trans_port\":" + std::to_string(rules[i].trans_port);
            json += "}";
            if (i < rules.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Post("/api/add_nat_rule", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("type") && req.has_param("orig_ip") && req.has_param("orig_port") && 
            req.has_param("trans_ip") && req.has_param("trans_port")) {
            
            NatRule rule;
            std::string type_str = req.get_param_value("type");
            rule.type = (type_str == "DNAT") ? NAT_DNAT : NAT_SNAT;
            rule.orig_ip = req.get_param_value("orig_ip");
            rule.orig_port = std::stoi(req.get_param_value("orig_port"));
            rule.trans_ip = req.get_param_value("trans_ip");
            rule.trans_port = std::stoi(req.get_param_value("trans_port"));
            
            nat_module_->add_rule(rule);
            res.set_content("OK", "text/plain");
        } else {
            res.status = 400;
            res.set_content("Missing parameters", "text/plain");
        }
    });

    svr_.Post("/api/del_nat_rule", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("index")) {
            nat_module_->del_rule(std::stoi(req.get_param_value("index")));
        }
        res.set_content("OK", "text/plain");
    });

    // --- 带宽控制 API ---
    svr_.Get("/api/ratelimit_rules", [this](const httplib::Request&, httplib::Response& res) {
        auto rules = state_->getRateLimitRules();
        std::string json = "[";
        for (size_t i = 0; i < rules.size(); ++i) {
            json += "{";
            json += "\"ip\":\"" + rules[i].ip + "\",";
            json += "\"limit_kbps\":" + std::to_string(rules[i].limit_bytes_per_sec / 1024);
            json += "}";
            if (i < rules.size() - 1) json += ",";
        }
        json += "]";
        res.set_content(json, "application/json");
    });

    svr_.Post("/api/add_ratelimit", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("ip") && req.has_param("limit")) {
            std::string ip = req.get_param_value("ip");
            long long limit = std::stoll(req.get_param_value("limit"));
            state_->addRateLimitRule(ip, limit);
        }
        res.set_content("OK", "text/plain");
    });

    svr_.Post("/api/del_ratelimit", [this](const httplib::Request& req, httplib::Response& res) {
        if (req.has_param("ip")) {
            std::string ip = req.get_param_value("ip");
            state_->delRateLimitRule(ip);
        }
        res.set_content("OK", "text/plain");
    });

    std::cout << "Web Interface running on port " << port << "..." << std::endl;
    svr_.listen("0.0.0.0", port);
}