#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import sys
import time
import struct

def simulate_qq_login(target_ip="114.114.114.114", target_port=8000):
    print(f"[*] 正在启动 QQ 模拟登陆客户端...")
    print(f"[*] 目标服务器: {target_ip}:{target_port}")
    
    # 模拟用户输入（为了看起来像真的客户端）
    try:
        user = input("请输入 QQ 账号: ")
        pwd = input("请输入 QQ 密码: ")
    except KeyboardInterrupt:
        print("\n取消")
        return

    print(f"[*] 正在尝试登录 ({user})...")

    # 创建 UDP 套接字 (OICQ 主要是 UDP)
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        sock.settimeout(3) # 3秒超时
        
        # 构造一个伪造的 OICQ 0825 请求包
        # 0x02: 头部
        # 0x1d 0x08: 版本号
        # ... 填充数据
        # 0x03: 尾部
        oicq_packet = b'\x02\x1d\x08\x00\x01\x12\x34\x56\x78\x00\x00\x00\x00\x00\x00\x00\x00\x03'
        
        # 发送多次以确保被捕获
        for i in range(3):
            sock.sendto(oicq_packet, (target_ip, target_port))
            time.sleep(0.5)
            
        print("[*] 登录数据包已发送，等待服务器响应...")
        
        # 尝试接收数据
        data, addr = sock.recvfrom(1024)
        print(f"[SUCCESS] 收到服务器响应! (防火墙未拦截)")
        
    except socket.timeout:
        print("\n[ERROR] Login Failed: Connection Timed Out")
        print("🔴 登录超时！如果防火墙开启了 'QQ 阻断'，说明拦截成功。")
    except Exception as e:
        print(f"[ERROR] 发生错误: {e}")
    finally:
        sock.close()

if __name__ == "__main__":
    # 默认连接公网 IP，因为本地回环可能不走防火墙
    simulate_qq_login()