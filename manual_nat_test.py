#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import sys
import time
import requests # 假设系统安装了 requests，如果没有就用 curl
import os

WEB_API_URL = "http://localhost:8080"

def check_logs(target_ip):
    """尝试从 Web API 获取日志并检查是否包含目标 IP"""
    try:
        cmd = f"curl -s {WEB_API_URL}/api/logs"
        logs = os.popen(cmd).read()
        
        # 检查日志中是否有 [NAT-S🎯] 和 目标IP
        # 日志格式: [NAT-S🎯] ... -> target_ip
        
        # 由于日志是 JSON 格式的字符串数组，我们简单搜索字符串
        if f"-> {target_ip}" in logs and "[NAT-S🎯]" in logs:
            return True, logs
        return False, logs
    except Exception as e:
        return False, str(e)

def test_static_nat(target_ip="8.8.8.8", target_port=53):
    print(f"[*] 🚀 开始静态 NAT 规则验证")
    print(f"[*] 请确保您已经在 Web 前端手动添加了 SNAT 规则")
    
    # 获取并打印本机 IP
    local_ip = "Unknown"
    try:
        s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        s.connect(("8.8.8.8", 80))
        local_ip = s.getsockname()[0]
        s.close()
        print(f"[*] 本机 IP: {local_ip} (请确保规则源 IP 匹配此 IP 或其网段)")
    except:
        print("[!] 无法获取本机 IP")
    
    # 发送多个包以确保触发
    for i in range(3):
        try:
            sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            msg = b"Static NAT Test Packet"
            sock.sendto(msg, (target_ip, target_port))
            sock.close()
            time.sleep(0.5)
        except Exception as e:
            print(f"[!] 发送失败: {e}")
            
    print(f"[*] ✅ 已发送 3 个 UDP 数据包 -> {target_ip}:{target_port}")
    print(f"[*] ⏳ 正在等待日志刷新...")
    time.sleep(2)
    
    print(f"[*] 👉 请手动查看 Web 日志。如果您在前端配置了转换后的 IP，日志中应该显示该 IP。")

if __name__ == "__main__":
    test_static_nat()
