#!/usr/bin/env python3
# -*- coding: utf-8 -*-
import os
import sys

WEB_API_URL = "http://localhost:8080"

def clear_nat_config():
    print("🧹 正在清除 NAT 配置...")
    
    # 将 Public IP 设置为空，Internal CIDR 设置为空，即可关闭动态 NAT
    cmd = f'curl -s -X POST -d "public_ip=&internal_cidr=" {WEB_API_URL}/api/nat_config'
    res = os.system(cmd)
    
    if res == 0:
        print("✅ NAT 配置已清除！(后续流量将不再触发 NAT)")
    else:
        print("❌ 清除失败，请检查防火墙是否运行")

if __name__ == "__main__":
    clear_nat_config()
