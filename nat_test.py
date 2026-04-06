#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import sys

def test_nat_traffic(target_ip="8.8.8.8", target_port=53):
    print(f"[*] 🚀 开始 NAT 规则触发测试")
    print(f"[*] 正在向外网 {target_ip}:{target_port} 发送 UDP 数据包...")
    
    # 获取本机 IP (用于提示)
    try:
        # 创建一个伪连接获取本机IP
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        print(f"[*] 本机 IP: {local_ip}")
    except:
        local_ip = "127.0.0.1"

    # 发送数据包
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        msg = b"This is a NAT test packet"
        sock.sendto(msg, (target_ip, target_port))
        sock.close()
        
        print(f"[*] ✅ 数据包已发送！")
        print(f"[*] 👉 请立即查看 Web 控制台日志。")
        print(f"[*] 预期日志应包含: [NAT] SNAT ... {local_ip} -> (你设置的转换IP)")
        
    except Exception as e:
        print(f"[!] 发送失败: {e}")

if __name__ == "__main__":
    test_nat_traffic()