#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import time
import os

def generate_traffic(target_ip="1.1.1.1", target_port=80, duration=5):
    """
    向目标发送大量 UDP 垃圾包，模拟高带宽占用
    """
    print(f"[*] 🚀 开始流量发生器 (Traffic Generator)")
    print(f"[*] 目标: {target_ip}:{target_port}")
    print(f"[*] 持续时间: {duration} 秒")
    print(f"[*] 目的: 触发防火墙的【带宽超限】告警日志")
    print("-" * 40)

    # 创建 UDP 套接字
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    
    # 生成 1KB 的垃圾数据
    payload = os.urandom(1024) 
    
    start_time = time.time()
    packets_sent = 0
    bytes_sent = 0

    try:
        while True:
            # 检查时间是否结束
            if time.time() - start_time > duration:
                break
            
            # 发送数据
            sock.sendto(payload, (target_ip, target_port))
            packets_sent += 1
            bytes_sent += 1024

            # 为了不把 CPU 跑死，极短的 sleep (可选，如果防火墙反应慢可以去掉)
            # time.sleep(0.001) 

    except KeyboardInterrupt:
        print("\n[*] 用户停止")
    except Exception as e:
        print(f"\n[!] 发送出错: {e}")
    finally:
        sock.close()

    end_time = time.time()
    total_time = end_time - start_time
    
    # 计算统计信息
    mb_sent = bytes_sent / (1024 * 1024)
    kb_sent = bytes_sent / 1024
    speed_kbs = kb_sent / total_time

    print("-" * 40)
    print(f"[*] ✅ 发送完成！")
    print(f"[*] 总流量: {mb_sent:.2f} MB")
    print(f"[*] 耗时: {total_time:.2f} 秒")
    print(f"[*] 平均速率: {speed_kbs:.2f} KB/s")
    print("-" * 40)
    
    if speed_kbs > 100:
        print("💡 提示：当前的发送速率远超 100 KB/s。")
        print("👉 请立即检查 Web 控制台，应该会有 [BANDWIDTH] 或类似的红色/黄色告警日志！")
    else:
        print("⚠️ 发送速率过低，可能无法触发阈值，请检查虚拟机网络。")

if __name__ == "__main__":
    # 发送给 1.1.1.1 (Cloudflare DNS)，这只是为了产生出站流量
    generate_traffic()