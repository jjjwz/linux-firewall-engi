#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import socket
import sys

def test_bittorrent_handshake(target_ip="1.1.1.1", port=6881):
    print(f"[*] 开始 P2P (BitTorrent) 协议测试")
    print(f"[*] 连接目标: {target_ip}:{port}")
    
    # BitTorrent 握手协议特征:
    # 长度 19 (0x13) + 字符串 "BitTorrent protocol"
    bt_handshake = b"\x13BitTorrent protocol" + b"\x00"*8 + b"HASH_ID" + b"PEER_ID"

    try:
        # 创建 TCP 连接
        s = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        s.settimeout(3) # 3秒超时
        s.connect((target_ip, port))
        
        print(f"[*] TCP 连接建立，正在发送握手数据...")
        s.send(bt_handshake)
        
        print(f"[*] 数据已发送，等待回包...")
        data = s.recv(1024)
        
        print(f"[WARNING] 收到数据，连接未被阻断！")
        
    except socket.timeout:
        print("\n[BLOCKED] 连接超时 (Timeout)！")
        print("🟢 P2P 流量似乎已被防火墙丢弃。")
    except ConnectionResetError:
        print("\n[BLOCKED] 连接被重置 (RST)！")
        print("🟢 防火墙发送了 TCP RST 包阻断连接。")
    except Exception as e:
        print(f"\n[INFO] 连接失败: {e}")
        print("🟢 流量可能已被阻断。")
    finally:
        s.close()

if __name__ == "__main__":
    test_bittorrent_handshake()