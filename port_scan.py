#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import time
import threading

def scan_port(ip, port):
    try:
        sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        sock.settimeout(0.5)
        result = sock.connect_ex((ip, port))
        sock.close()
    except:
        pass

def run_ids_test(target_ip="1.1.1.1"):
    print(f"[*] 启动高速端口扫描模拟攻击 -> {target_ip}")
    print("[*] 正在短时间内发起大量连接...")

    threads = []
    # 瞬间扫描 80 到 120 端口 (40个端口)
    # 这应该足以触发 IDS 阈值 (通常阈值设为 1秒内 15-20 个)
    start_time = time.time()
    
    for port in range(80, 120):
        t = threading.Thread(target=scan_port, args=(target_ip, port))
        threads.append(t)
        t.start()
        
    for t in threads:
        t.join()
        
    duration = time.time() - start_time
    print(f"[*] 扫描完成！耗时: {duration:.2f} 秒")
    print("👉 请查看 Web 控制台日志，应该会出现 💀 [PORT SCAN DETECTED] 告警。")

if __name__ == "__main__":
    # 使用一个公网IP作为扫描目标，这样流量会经过网卡
    run_ids_test("1.1.1.1")