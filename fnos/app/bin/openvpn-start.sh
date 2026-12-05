#!/bin/bash
# OpenVPN 普通版数据通道启动包装（v1.2.0）
# supervisor(package 用户) 经 sudo 调用本脚本；脚本以 root 身份设置随包库路径后
# exec openvpn。openvpn 再按 server.conf 的 user/group 行自行降权。
set -e
BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
export LD_LIBRARY_PATH="${BIN_DIR}/../lib:${LD_LIBRARY_PATH:-}"
exec "${BIN_DIR}/openvpn" "$@"
