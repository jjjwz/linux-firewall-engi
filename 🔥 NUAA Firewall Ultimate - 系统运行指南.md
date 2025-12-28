🔥 MyFirewall 终极运行与测试指南 (最终修正版)
项目简介： 这是一个基于 C++17 和 libpcap 开发的高性能状态检测防火墙。它具备 L3/L4 访问控制、L7 应用层过滤（HTTP/P2P/QQ）、IDS 入侵检测（端口扫描/ARP欺骗）、QoS 带宽监测 以及 GeoIP 地理位置识别功能。

1. 环境与部署
在开始演示前，确保环境干净且依赖已安装。

1.1 安装依赖
(如果在该虚拟机上已经运行过，可跳过此步)

Bash

sudo apt update
sudo apt install build-essential cmake gdb libpcap-dev libmaxminddb-dev libssl-dev net-tools python3 -y
1.2 编译项目
进入项目根目录：

Bash

# 1. 创建构建目录
mkdir -p build
cd build

# 2. 清理旧缓存
rm -rf *

# 3. 编译
cmake ..
make
1.3 准备文件 (数据库与脚本)
非常重要： 请确保 GeoIP 数据库和测试脚本都在 build 目录下。

复制数据库：

Bash

cp ../GeoLite2-Country.mmdb .
准备测试脚本： 确保你已经创建了 qq_login.py, p2p_test.py, port_scan.py, traffic_gen.py (带宽测试用) 这四个文件，并赋予执行权限：

Bash

chmod +x *.py
2. 启动与停止
2.1 启动防火墙
防火墙需要底层网卡权限，必须使用 sudo。

Bash

sudo ./MyFirewall
成功标志：

终端显示：Firewall Engine Started on: ens33 (或 eth0)

终端显示：Web Interface running on port 8080...

终端显示：GeoIP Database loaded successfully.

2.2 进入 Web 控制台
在 Windows (宿主机) 浏览器访问： 👉 URL: http://192.168.23.134:8080 (请根据实际 IP 调整)

2.3 停止防火墙
在运行防火墙的终端窗口，按快捷键 Ctrl + C 安全退出。

3. 全功能测试案例 (使用自动化脚本)
演示建议： 请按照以下顺序进行。每做完一个测试，建议删除刚才的规则或关闭开关，以免影响下一个测试。

🧪 测试 1：基础 ACL 访问控制 (Ping 拦截)
目标： 演示最基础的防火墙“切断”能力。

准备： 在 Windows CMD 中开始持续 Ping。

DOS

ping 192.168.23.134 -t
(此时状态：正常回复)

操作：

Web 点击 “规则管理”。

添加规则：源IP:*, 目的IP:*, 协议:ICMP, 动作:BLOCK。

现象：

Windows CMD 瞬间变 “请求超时”。

Web “实时日志” 滚动红色 [BLOCK] ICMP。

恢复： 删除该规则，Ping 恢复正常。

🧪 测试 2：L7 URL 过滤 (禁止百度)
目标： 演示应用层深度包检测 (DPI)。

操作：

Web 点击 “URL 过滤”。

输入 www.baidu.com -> 点击 “添加黑名单”。

验证： 在虚拟机终端执行（设置 3 秒超时）：

Bash

curl -I -m 3 http://www.baidu.com
现象：

终端：卡顿 3 秒后报错 curl: (28) Connection timed out。

Web 日志：显示红色 [BLOCK-URL🚫] ... Host: www.baidu.com。

对比： 执行 curl -I http://www.qq.com，瞬间成功 (200 OK)。

🧪 测试 3：IDS 端口扫描检测
目标： 演示防火墙如何发现黑客的扫描行为。

操作： 不需要 Web 配置，IDS 默认开启。

模拟攻击： 运行我们准备好的 Python 脚本（模拟对 1.1.1.1 进行高速端口扫描）：

Bash

python3 port_scan.py
现象：

脚本输出：显示正在扫描 80-120 端口。

Web 日志：弹出骷髅头图标 💀 警告。

内容：[PORT SCAN DETECTED] IP: ... scanned 21 ports in 1s。

🧪 测试 4：IP-MAC 绑定 (防欺骗)
目标： 演示防止 ARP 欺骗或 IP 盗用。

准备： 查看你的真实 MAC (ip addr 查看 ens33)。

操作：

Web 点击 “MAC 绑定”。

添加绑定：IP: 192.168.23.134 -> MAC: 00:11:22:33:44:55 (故意填假 MAC)。

验证： 在虚拟机终端随便发个包：

Bash

ping 8.8.8.8 -c 2
现象：

Web 日志：疯狂刷新红色 [SPOOFING ALERT] IP-MAC mismatch!。

注意： 测试完务必删除此绑定，否则后续测试全是告警。

🧪 测试 5：P2P 协议阻断 (BitTorrent)
目标： 演示拦截下载流量。

操作：

Web 点击 “应用层控制”。

打开 “P2P 阻断” 开关 -> ON。

验证： 运行 P2P 模拟脚本（发送 BitTorrent 握手包）：

Bash

./p2p_test.py
现象：

脚本输出：[BLOCKED] 连接超时 或 连接被重置。

Web 日志：显示红色 [P2P DROP] BitTorrent activity detected。

🧪 测试 6：QQ 登录拦截
目标： 演示特定应用协议识别（OICQ）。

操作：

Web 打开 “QQ 阻断” 开关 -> ON。

验证： 运行 QQ 模拟登录脚本：

Bash

./qq_login.py
根据提示输入任意账号密码（回车即可）。

现象：

脚本输出：[ERROR] Login Failed: Connection Timed Out。

Web 日志：显示红色 [QQ DROP] OICQ Protocol detected。

🧪 测试 7：GeoIP 地理位置识别
目标： 演示防火墙“看见”流量来自哪个国家。

验证： 在虚拟机终端 Ping 美国的 DNS：

Bash

ping 8.8.8.8 -c 4
```

现象：

- 观察 Web “实时日志”（白字普通日志）。
- 应显示：Packet: ... 8.8.8.8 [GeoIP:US] ...。
- 这里的 `[GeoIP:US]` 证明 MaxMind 数据库解析成功。

**测试 7.1：测试中国 IP**
目标：验证国内 IP 识别。

验证：

```bash
ping 114.114.114.114 -c 4
```

现象：
- Web 日志应显示：`... 114.114.114.114 [GeoIP:CN] ...`。

🧪 测试 8：带宽阈值告警 (模拟超限)
目标： 演示当某个 IP 流量速率超过设定值时，防火墙的检测与告警能力。

操作：

Web 点击 “带宽控制”。

添加规则：目标 IP: 192.168.23.134 (本机)，限制速率: 100 (KB/s)。

验证： 运行流量生成脚本（瞬间发送高速 UDP 流量）：

Bash

python3 traffic_gen.py
现象：

脚本输出： 显示平均发送速率远超 100 KB/s（例如 5000+ KB/s）。

Web 日志： 滚动出现红色或黄色的告警日志： [BANDWIDTH] Rate limit exceeded for 192.168.23.134 (Current: xxxx KB/s > Limit: 100 KB/s)

🧪 测试 9：NAT 流量转换 (SNAT)
目标： 验证静态 SNAT 规则是否生效（前端配置 -> 后端执行）。

操作步骤：

1.  **前端配置**：
    *   进入 Web 界面 -> "NAT 配置"。
    *   添加一条 **SNAT** 规则：
        *   **原始 IP**: 你的本机 IP (例如 `192.168.23.134`) 或网段 (例如 `192.168.23.0`)。
        *   **原始端口**: `0` (表示所有端口)。
        *   **转换后 IP**: `1.2.3.4` (或任意你想模拟的公网 IP)。
        *   **转换后端口**: `0`。
    *   点击 "添加规则"。

2.  **运行验证脚本**：
    在终端运行我们提供的纯净测试脚本（它只会发送 UDP 包，不会修改任何配置）：

    ```bash
    python3 manual_nat_test.py
    ```

3.  **观察结果**：
    *   **脚本输出**：显示数据包已发送。
    *   **Web 日志**：查看实时日志，你应该能看到紫色的 NAT 日志，且目标 IP 已被转换：
        `[NAT-S🎯] ... -> 1.2.3.4`

    *(注：如果之前使用了 nat_test_v2.py 或 nat_test.py，请先重启防火墙以清除可能残留的动态 NAT 状态)*


4. 故障排查 (FAQ)
Q: 脚本显示 Permission denied？ A: 忘记给脚本加执行权限了。运行：chmod +x *.py。

Q: 脚本运行报错 ModuleNotFoundError？ A: 脚本只依赖标准库，如果报错，请确保使用 python3 运行，而不是 python (python2)。

Q: 拦截没生效？ A:

检查 Web 界面开关是否打开。

确保没有残留的 ALLOW 规则。

如果是 P2P/QQ 测试，确保脚本里的目标 IP (默认为 1.1.1.1 或 114.114.114.114) 是可达的公网 IP。

Q: 8080 端口被占用？ A: 运行 sudo killall MyFirewall 清理旧进程。