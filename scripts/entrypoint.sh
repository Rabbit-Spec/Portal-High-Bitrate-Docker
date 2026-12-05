#!/bin/sh
set -e

mkdir -p "${PORTAL_DATA_DIR:-/data}/logs" /var/run/syspulse-portal

# 兼容群晖 DSM 7 / 极空间 / 绿联等旧版内核的 iptables-legacy 自动软链检测
if ! nft list tables >/dev/null 2>&1; then
    if ! iptables -L -n >/dev/null 2>&1 && command -v iptables-legacy >/dev/null 2>&1; then
        if iptables-legacy -L -n >/dev/null 2>&1; then
            ln -sf /sbin/iptables-legacy /usr/local/bin/iptables 2>/dev/null || true
        fi
    fi
fi

# 检查二层原始套接字权限（CAP_NET_RAW）
if ! python3 -c "import socket; s=socket.socket(socket.AF_PACKET, socket.SOCK_RAW, 0); s.close()" 2>/dev/null; then
    echo "======================================================================"
    echo "[警告] 当前容器缺少二层原始网络权限 (CAP_NET_RAW / CAP_NET_ADMIN)！"
    echo "  - 极空间 / 绿联 / 飞牛 / 群晖 GUI：请在容器设置中开启「特权模式 (Privileged)」"
    echo "    或在「能力 (Capabilities)」中勾选 NET_RAW 与 NET_ADMIN。"
    echo "  - Docker CLI / Compose：请在配置中添加 privileged: true。"
    echo "======================================================================"
fi

exec python3 /opt/syspulse-portal/app/portal_manager.py "$@"
