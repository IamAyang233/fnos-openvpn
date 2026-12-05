#!/bin/bash
# OpenVPN 普通版权限授权脚本（v1.2.0）
# 用法（在 NAS SSH 里执行）：sudo bash /vol1/@appcenter/openvpn/bin/grant-privilege.sh
#
# 作用：为应用包用户 openvpn 配置 sudoers 白名单，使其能执行本应用 helper
# 与防火墙工具（nft/iptables），从而创建 TUN 设备、加载 NAT 规则。
# 权限面收窄到固定命令，不是完整 root。执行后回到 Web 界面点「重新检测」即可。
set -e

APP_USER="openvpn"
SUDOERS="/etc/sudoers.d/openvpn"

if [ "$(id -u)" != "0" ]; then
    echo "错误：必须用 sudo 执行：sudo bash $0" >&2
    exit 1
fi

# 确认包用户存在
if ! id -u "$APP_USER" >/dev/null 2>&1; then
    echo "错误：未找到应用用户 $APP_USER，请确认已安装 OpenVPN 普通版。" >&2
    exit 1
fi

# 安全（上架合规）：sudoers 白名单中的脚本位于 bin/。必须把 bin/ 及其内容锁定为
# root:root 0755，确保应用用户不能替换这些脚本再 sudo 执行提权。数据目录不受影响。
APP_BIN=""
for cand in /var/apps/openvpn/target/bin /vol*/@appcenter/openvpn/bin; do
    [ -d "$cand" ] && { APP_BIN="$cand"; break; }
done
if [ -n "$APP_BIN" ]; then
    chown -R root:root "$APP_BIN" 2>/dev/null || true
    find "$APP_BIN" -maxdepth 1 -type f -exec chmod 0755 {} + 2>/dev/null || true
    echo "已锁定程序目录属主：$APP_BIN (root:root 0755)"
fi

# 路径通配：卷号 n 不固定，用 /vol*/@appcenter/openvpn/bin 匹配物理路径，
# 同时包含 /var/apps/openvpn/target/bin（标准 symlink 路径）。
cat > "$SUDOERS" <<EOF
# openvpn: 普通版 Web 后端(package 用户)特权操作白名单（由 grant-privilege.sh 生成）
# 注意：bin/ 已锁定为 root:root，应用用户不可替换白名单脚本。
Defaults:$APP_USER env_keep += "LD_LIBRARY_PATH"
$APP_USER ALL=(root) NOPASSWD: /var/apps/openvpn/target/bin/ovpn-helper.sh, /vol*/@appcenter/openvpn/bin/ovpn-helper.sh
# 数据通道启动包装（内部设置随包 LD_LIBRARY_PATH 后 exec openvpn）
$APP_USER ALL=(root) NOPASSWD: /var/apps/openvpn/target/bin/openvpn-start.sh, /vol*/@appcenter/openvpn/bin/openvpn-start.sh
$APP_USER ALL=(root) NOPASSWD: /var/apps/openvpn/target/bin/openvpn, /vol*/@appcenter/openvpn/bin/openvpn
$APP_USER ALL=(root) NOPASSWD: /usr/sbin/iptables, /usr/sbin/iptables-legacy, /usr/sbin/iptables-nft, /usr/sbin/ip6tables, /usr/sbin/ip6tables-legacy, /usr/sbin/ip6tables-nft, /usr/sbin/nft
EOF
chmod 440 "$SUDOERS"

# 校验语法（visudo -c 检查全部；-f 检查单文件）
if command -v visudo >/dev/null 2>&1; then
    if ! visudo -cf "$SUDOERS" >/dev/null 2>&1; then
        echo "错误：生成的 sudoers 语法校验失败，已回滚。" >&2
        rm -f "$SUDOERS"
        exit 1
    fi
fi

echo "授权完成：已写入 $SUDOERS"
echo "请回到 OpenVPN Web 管理界面，点击「重新检测」确认权限状态。"
echo "如需撤销：sudo rm -f $SUDOERS"
