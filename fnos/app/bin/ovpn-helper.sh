#!/bin/bash
# OpenVPN FPK 证书/客户端生成辅助脚本
# 替代原 docker-entrypoint.sh 的调用，去除 docker 依赖，
# 适配纯 FPK（二进制与 easyrsa/jq 均随包内置在 app/bin）。
set -e

# 脚本自身所在目录 = app/bin
APP_BIN_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"

# 所有数据都在 OVPN_DATA 下（指向数据卷 etc/）。
# 优先级：显式环境变量 > TRIM_PKGVAR（fnOS 生命周期注入）> 官方 /var/apps/{app}/var symlink > 脚本路径自推断 > 默认。
# 关键：Web 后端以 nobody 降权运行后通过 sudo 调用本脚本，sudo 默认清空环境变量
# （env_reset，TRIM_PKGVAR 不在 env_keep），故必须能自推断 OVPN_DATA，不能只依赖环境变量。
# 官方规范（framework.md）：/var/apps/{app}/var → /vol{n}/@appdata/{app}（卷号 n 由 fnOS 决定，
# 可用 appcenter-cli default-volume 配置，不一定是 vol2！）。此前默认写死 /vol2 是 bug：
# 任何用户默认卷非 vol2（x86/ARM 均可能）时 jq 读 config.json 必然失败。v1.0.68 修复。
if [ -z "${OVPN_DATA:-}" ]; then
    if [ -n "${TRIM_PKGVAR:-}" ]; then
        OVPN_DATA="${TRIM_PKGVAR}/etc"
    elif [ -d "/var/apps/openvpn/var" ]; then
        # 官方数据目录 symlink（sudo 后仍可访问，跨卷正确）
        OVPN_DATA="/var/apps/openvpn/var/etc"
    else
        # sudo 的 env_reset 会清空 TRIM_*；从脚本真实路径推导卷号，兼容 vol1/vol2/vol3…（不再写死 vol2）。
        APP_REAL="$(cd "${APP_BIN_DIR}/.." && pwd -P 2>/dev/null)"
        VOL_NUM="$(echo "${APP_REAL}" | sed -n 's|^/vol\([0-9][0-9]*\)/.*|\1|p')"
        if [ -z "${VOL_NUM}" ]; then
            # 真实路径未落在 /volN/ 下时，扫描所有卷定位本应用数据目录
            for v in /vol*/@appdata/openvpn; do
                [ -d "${v}" ] || continue
                VOL_NUM="$(echo "${v}" | sed -n 's|^/vol\([0-9][0-9]*\)/.*|\1|p')"
                break
            done
        fi
        if [ -n "${VOL_NUM}" ] && [ -d "/vol${VOL_NUM}/@appdata/openvpn" ]; then
            OVPN_DATA="/vol${VOL_NUM}/@appdata/openvpn/etc"
        else
            # 兜底：默认主数据卷 vol1（不再写死 vol2）
            OVPN_DATA="/vol1/@appdata/openvpn/etc"
        fi
    fi
fi
export OVPN_DATA
SYSTEM_CONFIG="$OVPN_DATA/config.json"
export EASYRSA_PKI="$OVPN_DATA/pki"
export EASYRSA="$APP_BIN_DIR"
# PATH 补 /usr/sbin:/sbin：nobody 降权环境默认 PATH 不含系统管理目录，
# 而 ensure_nat() 依赖 nft/iptables（位于 /usr/sbin、/sbin），缺了会导致
# "no nft/iptables" 误判 → 网关模式 NAT/FORWARD 规则永远加载不上。
export PATH="$APP_BIN_DIR:/usr/sbin:/sbin:$PATH"

# v1.2.0：OpenVPN 数据通道降权目标 = 数据目录属主。
# root 版 supervisor 把 ETC chown 成 nobody:nogroup → 降权 nobody（原行为）；
# package 版数据目录属主是包用户 openvpn → 降权 openvpn（授权后 sudo root 启动 openvpn 时仍能读写）。
# 从文件系统读属主而非写死，避免 sudo env_reset 清掉 TRIM_USERNAME 导致判断失效。
OVPN_DROP_USER="$(stat -c '%U' "$OVPN_DATA" 2>/dev/null || echo nobody)"
OVPN_DROP_GROUP="$(stat -c '%G' "$OVPN_DATA" 2>/dev/null || echo nogroup)"
[ -z "$OVPN_DROP_USER" ] && OVPN_DROP_USER=nobody
[ -z "$OVPN_DROP_GROUP" ] && OVPN_DROP_GROUP=nogroup

init_pki() {
	SERVER_NAME=$(jq -r '.system.base.server_name // ""' "$SYSTEM_CONFIG")
	SERVER_CN=$(jq -r '.system.base.server_cn // ""' "$SYSTEM_CONFIG")
	cd "$OVPN_DATA" && easyrsa init-pki

	cat <<EOF >"$EASYRSA_PKI/vars"
set_var EASYRSA $APP_BIN_DIR
set_var EASYRSA_CA_EXPIRE 365
set_var EASYRSA_CERT_EXPIRE 365
set_var EASYRSA_CRL_DAYS 365
set_var EASYRSA_ALGO ec
set_var EASYRSA_CURVE prime256v1
EOF

	easyrsa --batch --req-cn="$SERVER_CN" build-ca nopass
	easyrsa --batch build-server-full "$SERVER_NAME" nopass
	easyrsa gen-crl
	openvpn --genkey secret "$EASYRSA_PKI/tc.key"
	# root 跑完归 nobody：supervisor 的 chown 在 init 之前执行，init 建的 pki 是 root 700，
	# web(nobody) 读证书统计/CRL 会 permission denied（v1.0.55 降权后遗漏）。
	chown -R $OVPN_DROP_USER:$OVPN_DROP_GROUP "$EASYRSA_PKI" 2>/dev/null || true
}

init_config() {
	SERVER_NAME=$(jq -r '.system.base.server_name // ""' "$SYSTEM_CONFIG")
	OVPN_PORT=$(jq -r '.openvpn.ovpn_port // "1194"' "$SYSTEM_CONFIG")
	OVPN_PROTO=$(jq -r '.openvpn.ovpn_proto // "udp"' "$SYSTEM_CONFIG")
	OVPN_MAXCLIENTS=$(jq -r '.openvpn.ovpn_maxclients // "200"' "$SYSTEM_CONFIG")
	OVPN_MANAGEMENT=$(jq -r '.openvpn.ovpn_management // "127.0.0.1:7505"' "$SYSTEM_CONFIG")
	OVPN_IPV6=$(jq -r '.openvpn.ovpn_ipv6 // "false"' "$SYSTEM_CONFIG")
	OVPN_IPV6_LISTEN=$(jq -r '.openvpn.ovpn_ipv6_listen // "false"' "$SYSTEM_CONFIG")
	OVPN_GATEWAY=$(jq -r '.openvpn.ovpn_gateway // "false"' "$SYSTEM_CONFIG")
	OVPN_SUBNET=$(jq -r '.openvpn.ovpn_subnet // "10.8.0.0/24"' "$SYSTEM_CONFIG")
	OVPN_SUBNET6=$(jq -r '.openvpn.ovpn_subnet6 // "fdaf:f178:e916:6dd0::/64"' "$SYSTEM_CONFIG")
	WEB_PORT=$(jq -r '.system.base.web_port // "8833"' "$SYSTEM_CONFIG")
	# 网关模式推送的 DNS（国内默认，避免 Google DNS 不可达导致"连上但无法上网"）
	OVPN_DNS1=$(jq -r '.openvpn.ovpn_push_dns1 // "223.5.5.5"' "$SYSTEM_CONFIG")
	OVPN_DNS2=$(jq -r '.openvpn.ovpn_push_dns2 // "114.114.114.114"' "$SYSTEM_CONFIG")
	# v1.1.7：认证开关权威状态存独立文件 .auth_mode（true/false）。
	# 不用 config.json 键——冷启动时 helper 读 config.json 时该键可能尚未写入（raw=MISSING），
	# 且 web 与 helper 读取存在时序差，导致 NAS 重启后认证开关被恢复默认。
	AUTH_MODE_FILE="$OVPN_DATA/.auth_mode"
	if [ -f "$AUTH_MODE_FILE" ]; then
		AUTH_USER_PASS="$(tr -d ' \t\r\n' <"$AUTH_MODE_FILE")"
	else
		# v1.1.8：无权威文件时，按当前 server.conf 的认证行解析（尊重用户在线编辑的手改）。
		# 宽松匹配：兼容 "# auth-user-pass-verify"（# 后带空格）、"## auth"、行首空白等写法。
		# 取第一条认证行：未注释=true，注释=false；解析不到才回退 config.json。
		auth_line=$(grep -m1 -E '^[[:space:]]*[#;]*[[:space:]]*auth-user-pass-verify' "$OVPN_DATA/server.conf" 2>/dev/null || true)
		# 去掉行首空白后判断首字符：#/; 表示注释
		auth_trim="${auth_line#"${auth_line%%[![:space:]]*}"}"
		case "$auth_trim" in
			\#*|\;*) AUTH_USER_PASS="false" ;;
			*) AUTH_USER_PASS="true" ;;
		esac
		[ -z "$auth_line" ] && AUTH_USER_PASS=$(jq -r '.system.base.auth_user_pass // "true"' "$SYSTEM_CONFIG")
		printf '%s' "$AUTH_USER_PASS" >"$AUTH_MODE_FILE" 2>/dev/null || true
		chown $OVPN_DROP_USER:$OVPN_DROP_GROUP "$AUTH_MODE_FILE" 2>/dev/null || true
	fi
	[ "$AUTH_USER_PASS" != "false" ] && AUTH_USER_PASS="true"

	# v1.0.69：IPv6 直连监听开启 → proto 加 6 后缀（tcp6/udp6 双栈，bindv6only=0 时同时收 v4+v6）
	if [ "$OVPN_IPV6_LISTEN" = "true" ]; then
		OVPN_PROTO="${OVPN_PROTO}6"
	fi
	# v1.2.0：增量继承——先保留磁盘上现有的 server.conf，模板重建后把「不受
	# config.json 管控」的用户自定义行追加回去。此前模板用 `cat >` 整文件覆盖，
	# 用户在 Web UI 里手写的 route/push 等自定义配置每次冷启动都被抹掉
	# （由 supervisor 每次启动调用 ensure_server 触发）。
	# 管控指令集 = 模板中会写出的指令（由 config.json 驱动，必须以 config.json 为准，
	# 否则会出现"改了 proto/port 不生效"）。这些行丢弃旧值；其余行原样继承。
	local conf_file="$OVPN_DATA/server.conf"
	local prev_conf=""
	[ -f "$conf_file" ] && prev_conf="$(mktemp)" && cp "$conf_file" "$prev_conf"

	cat <<EOF >"$OVPN_DATA/server.conf"
port $OVPN_PORT
proto $OVPN_PROTO
dev tun
persist-key
persist-tun
keepalive 10 60
topology subnet
tun-mtu 1400
mssfix 1360
# v1.0.91: 无条件设置隧道 MTU 与 MSS，避免加密后 UDP 数据报超过物理 MTU(1500) 导致分片/丢包，
# 表现为访问局域网其它设备(SMB/HTTP)时大块 TCP 传输吞吐雪崩。mssfix 改写 TCP MSS 选项从源头抑制分片。
$([[ "$OVPN_IPV6" == "true" ]] && echo -e "server $(getsubnet $OVPN_SUBNET)\nserver-ipv6 $OVPN_SUBNET6" || echo "server $(getsubnet $OVPN_SUBNET)")
$([[ "$OVPN_GATEWAY" == "true" ]] && echo -e "push \"dhcp-option DNS $OVPN_DNS1\"\npush \"dhcp-option DNS $OVPN_DNS2\"\npush \"redirect-gateway def1 ipv6 bypass-dhcp\"" || echo -e "#push \"dhcp-option DNS $OVPN_DNS1\"\n#push \"dhcp-option DNS $OVPN_DNS2\"\n#push \"redirect-gateway def1 ipv6 bypass-dhcp\"")
dh none
tls-groups prime256v1
tls-crypt $EASYRSA_PKI/tc.key
crl-verify $EASYRSA_PKI/crl.pem
ca $EASYRSA_PKI/ca.crt
cert $EASYRSA_PKI/issued/$SERVER_NAME.crt
key $EASYRSA_PKI/private/$SERVER_NAME.key
auth SHA256
cipher AES-128-GCM
data-ciphers AES-128-GCM
tls-server
tls-version-min 1.2
tls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
$([[ "$AUTH_USER_PASS" == "true" ]] && echo "auth-user-pass-verify $APP_BIN_DIR/openvpn-auth via-env" || echo "#auth-user-pass-verify $APP_BIN_DIR/openvpn-auth via-env")
client-disconnect $APP_BIN_DIR/ovpn-helper.sh
client-connect $APP_BIN_DIR/ovpn-helper.sh
script-security 3
status $OVPN_DATA/openvpn-status.log
client-config-dir $OVPN_DATA/ccd
duplicate-cn
client-to-client
max-clients $OVPN_MAXCLIENTS
management ${OVPN_MANAGEMENT/:/ }
# 权限合规：数据通道降权到数据目录属主（root 版=nobody，package 版=openvpn 包用户）。
user $OVPN_DROP_USER
group $OVPN_DROP_GROUP
verb 2
$([[ "$OVPN_PROTO" =~ "udp" ]] && echo "explicit-exit-notify 1")
setenv ovpn_data ${OVPN_DATA:-/data}
setenv auth_api http://127.0.0.1:$WEB_PORT/login
setenv ovpn_auth_api http://127.0.0.1:$WEB_PORT/ovpn/login
setenv ovpn_history_api http://127.0.0.1:$WEB_PORT/ovpn/history
EOF

	# 把用户自定义行追加回文件末尾（仅追加非管控指令，避免与 config.json 冲突）
	if [ -n "$prev_conf" ] && [ -f "$prev_conf" ]; then
		append_custom_conf "$prev_conf" "$OVPN_DATA/server.conf"
		rm -f "$prev_conf"
	fi
}

# append_custom_conf <旧配置> <新配置>
# 把旧配置里不属于「模板管控指令集」的行追加到新配置末尾，保留用户手工修改。
# 管控指令由 config.json 驱动（port/proto/server/push/…），必须以 config.json 为准；
# 其余指令（如手写 route 192.168.x.0）原样继承。追加前去重，避免重复累积。
append_custom_conf() {
	local prev="$1" cur="$2"
	[ -f "$prev" ] || return 0
	# 管控指令集：模板会写出的所有指令 token
	local managed=" port proto dev dev-type topology persist-key persist-tun keepalive
		server server-ipv6 push dh tls-groups tls-crypt crl-verify ca cert key auth
		cipher data-ciphers tls-server tls-version-min tls-cipher
		auth-user-pass-verify client-disconnect client-connect script-security status
		client-config-dir duplicate-cn client-to-client max-clients management user
		group verb explicit-exit-notify setenv tun-mtu mssfix "
	local tok line
	while IFS= read -r line || [ -n "$line" ]; do
		# 跳过空行与注释行：模板注释随配置变化，继承旧注释易产生误导性残留
		tok="$(printf '%s' "$line" | awk '{print $1}')"
		[ -z "$tok" ] && continue
		case "$tok" in \#* | ';'*) continue ;; esac
		# 管控指令：以 config.json 为准，丢弃旧行
		case "$managed" in *" $tok "*) continue ;; esac
		# 去重：新配置中已有完全相同的行则跳过
		grep -qxF "$line" "$cur" && continue
		printf '%s\n' "$line" >>"$cur"
	done <"$prev"
}

ensure_server() {
	SERVER_NAME=$(jq -r '.system.base.server_name // ""' "$SYSTEM_CONFIG")
	if [ ! -f "$EASYRSA_PKI/issued/$SERVER_NAME.crt" ]; then
		easyrsa --batch build-server-full "$SERVER_NAME" nopass
	fi
	# 每次启动确保 nft 表存在（限速/拉黑依赖 openvpn-nft 表；表是内存态，重启即失）
	load_nftconfig
	# 网关模式 NAT/IP 转发也是内存态，重启后必须重建
	ensure_nat
	init_config
	# root 跑完归 nobody：server.conf 需 web(nobody) 手动编辑保存（main.go OpenFile O_TRUNC），
	# pki 需 web 读证书统计（v1.0.55 降权后遗漏，同 init_pki）。
	chown -R $OVPN_DROP_USER:$OVPN_DROP_GROUP "$EASYRSA_PKI" 2>/dev/null || true
	chown $OVPN_DROP_USER:$OVPN_DROP_GROUP "$OVPN_DATA/server.conf" 2>/dev/null || true
}

# 确保 NAT(MASQUERADE) 与 IP 转发：让 VPN 客户端流量能经服务端出公网/访问内网。
# iptables/nft 规则均为内存态，NAS 重启后全部丢失，故每次启动/开关变更时重建。
# 双保险：nft 表 + iptables（兼容 fnOS 底层 legacy/nft 两种防火墙），并放行 FORWARD 转发。
# NAT 规则按 -s $SUBNET 限定，仅作用于 VPN 客户端出站流量，故始终安装（不再受全局网关开关门控）。
ensure_nat() {
	set +e
	command -v nft >/dev/null 2>&1 && NFT=1 || NFT=0
	command -v iptables >/dev/null 2>&1 && IPT=1 || IPT=0
	[ "$NFT" = "0" ] && [ "$IPT" = "0" ] && { echo "ensure_nat: no nft/iptables" >&2; set -e; return 0; }
	GATEWAY=$(jq -r '.openvpn.ovpn_gateway // "false"' "$SYSTEM_CONFIG")
	IPV6_LISTEN=$(jq -r '.openvpn.ovpn_ipv6_listen // "false"' "$SYSTEM_CONFIG")
	SUBNET=$(jq -r '.openvpn.ovpn_subnet // "10.8.0.0/24"' "$SYSTEM_CONFIG")
	SUBNET6=$(jq -r '.openvpn.ovpn_subnet6 // ""' "$SYSTEM_CONFIG")
	OVPN_PORT=$(jq -r '.openvpn.ovpn_port // "1194"' "$SYSTEM_CONFIG")

	# 幂等清理：先删后建，避免规则翻倍/残留
	if [ "$NFT" = "1" ]; then
		nft delete table ip openvpn-nat 2>/dev/null
		nft delete table ip6 openvpn-nat 2>/dev/null
	fi
	if [ "$IPT" = "1" ]; then
		# 清理 openvpn 相关 iptables 规则：
		#  ① 带 openvpn 注释标记的（v1.0.53+ 新增规则）；
		#  ② 所有 -s 10.0.0.0/8 私有段规则（OpenVPN 专用段，docker 网桥只用 172.x，
		#     不会误伤）——覆盖早期无注释的存量规则与改子网后的旧子网残留。
		iptables -t nat -S POSTROUTING 2>/dev/null | grep -E 'comment.*openvpn|-s 10\.' | while read -r line; do
			rule="${line#-A POSTROUTING }"
			iptables -t nat -D POSTROUTING $rule 2>/dev/null
		done
		iptables -S FORWARD 2>/dev/null | grep -E 'comment.*openvpn|-s 10\.' | while read -r line; do
			rule="${line#-A FORWARD }"
			iptables -D FORWARD $rule 2>/dev/null
		done
		# RELATED,ESTABLISHED 放行：仅清带 openvpn 注释的（docker 的在 DOCKER 链，不在此层）
		iptables -S FORWARD 2>/dev/null | grep 'comment.*openvpn' | grep 'RELATED,ESTABLISHED' | while read -r line; do
			rule="${line#-A FORWARD }"
			iptables -D FORWARD $rule 2>/dev/null
		done
	fi

	# IPv6 直连监听（v1.0.69）：放行 IPv6 1194 INPUT（公网 IPv6 客户端连入）
	# + IPv6 隧道段 FORWARD（客户端 v6 互访/上网）。ip6tables 双保险，幂等添加。
	if [ "$IPV6_LISTEN" = "true" ]; then
		ip6tables -C INPUT -p tcp --dport "$OVPN_PORT" -j ACCEPT 2>/dev/null || ip6tables -A INPUT -p tcp --dport "$OVPN_PORT" -j ACCEPT 2>/dev/null
		ip6tables -C INPUT -p udp --dport "$OVPN_PORT" -j ACCEPT 2>/dev/null || ip6tables -A INPUT -p udp --dport "$OVPN_PORT" -j ACCEPT 2>/dev/null
		if [ -n "$SUBNET6" ]; then
			ip6tables -C FORWARD -s "$SUBNET6" -j ACCEPT 2>/dev/null || ip6tables -I FORWARD -s "$SUBNET6" -j ACCEPT 2>/dev/null
		fi
		ip6tables -C FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null || ip6tables -I FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT 2>/dev/null
		echo "ensure_nat: ipv6 listen firewall ok" >&2
	fi

	# NAT / MASQUERADE 始终安装（不再受全局网关开关门控）：
	# 规则按 -s $SUBNET 限定，仅作用于 VPN 客户端出站流量，常驻安全、无副作用。
	# 修复 v1.0.89：此前仅全局网关(ovpn_gateway=true)时安装 NAT，
	# 导致「全局网关关 + 分组勾选全局代理(redirect-gateway)」时服务端缺 NAT，
	# 分组全隧道只能访问局域网、无法访问互联网；同时「访问内网网段(route)」
	# 的 LAN 回包也依赖该 MASQUERADE，一并受益。
		if [ "$NFT" = "1" ]; then
			{
				echo "table ip openvpn-nat {"
				echo "	chain postrouting {"
				echo "		type nat hook postrouting priority srcnat; policy accept;"
				echo "		ip saddr $SUBNET masquerade"
				echo "	}"
				echo "}"
				if [ -n "$SUBNET6" ]; then
					echo "table ip6 openvpn-nat {"
					echo "	chain postrouting {"
					echo "		type nat hook postrouting priority srcnat; policy accept;"
					echo "		ip6 saddr $SUBNET6 masquerade"
					echo "	}"
					echo "}"
				fi
			} >"$OVPN_DATA/openvpn-nat.nft"
			if nft -f "$OVPN_DATA/openvpn-nat.nft"; then
				echo "ensure_nat: nft NAT loaded for $SUBNET" >&2
			else
				echo "ensure_nat: nft load failed" >&2
			fi
		fi
		if [ "$IPT" = "1" ]; then
			# iptables 双保险（fnOS 防火墙可能走 legacy 链路）。
			# 规则带 -m comment --comment openvpn 标记，ensure_nat 清理时按标记精确删除，
			# 绝不误伤 docker 网桥的 172.x 规则（改子网后旧规则可被彻底清除）。
			iptables -t nat -C POSTROUTING -s "$SUBNET" -j MASQUERADE -m comment --comment openvpn 2>/dev/null || iptables -t nat -A POSTROUTING -s "$SUBNET" -j MASQUERADE -m comment --comment openvpn
			# 放行 VPN 子网转发（插最前，绕过系统防火墙 FORWARD drop）
			iptables -I FORWARD -s "$SUBNET" -j ACCEPT -m comment --comment openvpn 2>/dev/null
			iptables -I FORWARD -m state --state RELATED,ESTABLISHED -j ACCEPT -m comment --comment openvpn 2>/dev/null
			echo "ensure_nat: iptables NAT+FORWARD ok" >&2
		fi
		# IP 转发（sysctl 与 /proc 双路兜底，OpenVPN 启动时也会自行开启）
		echo 1 >/proc/sys/net/ipv4/ip_forward 2>/dev/null
		sysctl -w net.ipv4.ip_forward=1 >/dev/null 2>&1
		echo 1 >/proc/sys/net/ipv6/conf/all/forwarding 2>/dev/null
		sysctl -w net.ipv6.conf.all.forwarding=1 >/dev/null 2>&1
	set -e
}

renew_cert() {
	SERVER_NAME=$(jq -r '.system.base.server_name // ""' "$SYSTEM_CONFIG")
	easyrsa --batch --days=$1 renew "$SERVER_NAME"
	easyrsa --batch revoke-renewed "$SERVER_NAME"
	easyrsa --batch --days=$1 gen-crl
	# root 跑完归 nobody（同 genclient，见上）
	chown -R $OVPN_DROP_USER:$OVPN_DROP_GROUP "$EASYRSA_PKI" 2>/dev/null || true
}

auth() {
	local want="$1"
	# 宽松匹配：兼容 "# auth-user-pass-verify"（# 后有空格）、"##auth"、行首空白。
	if [ "$want" = "true" ]; then
		sed -i -E 's/^[[:space:]]*[#;]+[[:space:]]*auth-user-pass-verify/auth-user-pass-verify/' "$OVPN_DATA/server.conf"
	else
		sed -i -E 's/^([[:space:]]*)auth-user-pass-verify/\1#auth-user-pass-verify/' "$OVPN_DATA/server.conf"
	fi
	# v1.1.7：权威状态写独立文件 .auth_mode（冷启动无时序问题），同时兼容写 config.json。
	printf '%s' "$([ "$want" = "true" ] && echo true || echo false)" >"$OVPN_DATA/.auth_mode" 2>/dev/null || true
	chown $OVPN_DROP_USER:$OVPN_DROP_GROUP "$OVPN_DATA/.auth_mode" 2>/dev/null || true
	if [ -f "$SYSTEM_CONFIG" ]; then
		local tmp="${SYSTEM_CONFIG}.authfix"
		jq --argjson v "$([ "$want" = "true" ] && echo true || echo false)" \
			'.system.base.auth_user_pass = $v' "$SYSTEM_CONFIG" >"$tmp" 2>/dev/null \
			&& mv -f "$tmp" "$SYSTEM_CONFIG" \
			&& chown nobody:nogroup "$SYSTEM_CONFIG" 2>/dev/null \
			&& chmod 600 "$SYSTEM_CONFIG" 2>/dev/null || rm -f "$tmp" 2>/dev/null
	fi
}

getsubnet() {
	ip=$(echo $1 | cut -d'/' -f1)
	prefix=$(echo $1 | cut -d'/' -f2)

	mask=""
	for i in {1..4}; do
		if [ $prefix -ge 8 ]; then
			mask+="255"
			prefix=$((prefix - 8))
		else
			mask+=$((256 - 2 ** (8 - prefix)))
			prefix=0
		fi

		if [ $i -lt 4 ]; then
			mask+="."
		fi
	done

	# v1.0.78：OpenVPN --server 第一个参数必须是网段地址（主机位全 0）。
	# 用户可能在设置里填网关 IP（如 192.168.31.1/24），直接 echo $ip 会生成
	# `server 192.168.31.1 255.255.255.0` → Options error: network/netmask combination is invalid
	# → openvpn 启动即退出（7505 永不监听 → 框架报启动失败）。
	# 这里把 IP 与掩码按位与，归零主机位：192.168.31.1 & 255.255.255.0 = 192.168.31.0。
	a=$(echo "$ip" | cut -d. -f1); b=$(echo "$ip" | cut -d. -f2)
	c=$(echo "$ip" | cut -d. -f3); d=$(echo "$ip" | cut -d. -f4)
	m1=$(echo "$mask" | cut -d. -f1); m2=$(echo "$mask" | cut -d. -f2)
	m3=$(echo "$mask" | cut -d. -f3); m4=$(echo "$mask" | cut -d. -f4)
	echo "$((a & m1)).$((b & m2)).$((c & m3)).$((d & m4)) $mask"
}

genclient() {
	SERVER_NAME=$(jq -r '.system.base.server_name // ""' "$SYSTEM_CONFIG")
	# 宽松判断服务端认证行是否启用（兼容 "# auth-user-pass-verify" 带空格写法）
	local _auth_line _auth_trim
	_auth_line=$(grep -m1 -E '^[[:space:]]*[#;]*[[:space:]]*auth-user-pass-verify' "$OVPN_DATA/server.conf" 2>/dev/null || true)
	_auth_trim="${_auth_line#"${_auth_line%%[![:space:]]*}"}"
	case "$_auth_trim" in \#*|\;*) CLIENT_AUTH_LINE='#auth-user-pass' ;; *) CLIENT_AUTH_LINE='auth-user-pass' ;; esac
	OVPN_PROTO=$(jq -r '.openvpn.ovpn_proto // "udp"' "$SYSTEM_CONFIG")
	OVPN_PORT=$(jq -r '.openvpn.ovpn_port // "1194"' "$SYSTEM_CONFIG")
	OVPN_IPV6=$(jq -r '.openvpn.ovpn_ipv6 // "false"' "$SYSTEM_CONFIG")
	OVPN_IPV6_LISTEN=$(jq -r '.openvpn.ovpn_ipv6_listen // "false"' "$SYSTEM_CONFIG")
	SERVER_ADDR=$(jq -r '.system.base.server_addr // ""' "$SYSTEM_CONFIG")

	# v1.0.96：key 或证书任一缺失都要重签。此前只查 key——revoke 保留 private key
	# （easyrsa revoke 不删私钥），同名重建时误以为证书还在，跳过 build-client-full，
	# issued/ 无 crt → .ovpn <cert> 空块连不上、仪表盘分母 0/0。
	if [ ! -f "$EASYRSA_PKI/private/$1.key" ] || [ ! -f "$EASYRSA_PKI/issued/$1.crt" ]; then
		easyrsa --batch build-client-full "$1" nopass || exit 1
	fi
	mkdir -p "$OVPN_DATA/clients"
	# v1.0.69：remote 地址处理放在 heredoc 外（函数体），heredoc 内只引用结果。
	REMOTE_ADDR="${2:-${SERVER_ADDR:-}}"
	if [ -z "$REMOTE_ADDR" ]; then
		# 自动检测：IPv6 直连监听开启时优先公网 IPv6，否则 IPv4
		if [ "$OVPN_IPV6_LISTEN" = "true" ]; then
			REMOTE_ADDR=$(ip -6 route get 2001:4860:4860::8888 2>/dev/null | grep -oP 'src \K\S+')
		else
			REMOTE_ADDR=$(ip -4 route get 8.8.8.8 2>/dev/null | grep -oP 'src \K\S+')
		fi
	fi
	# IPv6 地址必须加 []（OpenVPN 客户端语法），IPv4 不受影响
	case "$REMOTE_ADDR" in
		*:*) REMOTE_ADDR="[$REMOTE_ADDR]" ;;
	esac
	cat <<EOF >"$OVPN_DATA/clients/$1.ovpn"
client
proto $OVPN_PROTO
remote $REMOTE_ADDR ${3:-$OVPN_PORT}
dev tun
resolv-retry infinite
nobind
persist-key
persist-tun
remote-cert-tls server
verify-x509-name $SERVER_NAME name
auth SHA256
$CLIENT_AUTH_LINE
cipher AES-128-GCM
tls-client
tls-version-min 1.2
tls-cipher TLS-ECDHE-ECDSA-WITH-AES-128-GCM-SHA256
verb 3
tun-mtu 1400
mssfix 1360   # v1.0.91: 与 server.conf 一致，确保隧道两端 MTU 协商一致，消除跨隧道路径分片
$([[ "$OVPN_PROTO" =~ "udp" ]] && echo "explicit-exit-notify")
$([[ "$5" == "true" ]] && echo 'static-challenge "Enter MFA code" 1')

## Custom configuration ##
$(echo -e "$4")
## end ##

<ca>
$(cat "$EASYRSA_PKI/ca.crt")
</ca>
<cert>
$(openssl x509 -in "$EASYRSA_PKI/issued/$1.crt" 2>/dev/null || {
	echo "genclient: $EASYRSA_PKI/issued/$1.crt 缺失或不可解析" >&2
	exit 1
})
</cert>
<key>
$(cat "$EASYRSA_PKI/private/$1.key")
</key>
<tls-crypt>
$(cat "$EASYRSA_PKI/tc.key")
</tls-crypt>
EOF

    # root 跑完证书操作后归 nobody：web 后端以 nobody 降权运行，要读 pki
    # 统计证书/CRL（main.go 证书列表、添加客户端后刷新）。不 chown 则产物 root 700，
    # nobody 读不到 → 添加客户端后列表加载 permission denied（v1.0.55 降权后 bug）。
    chown -R $OVPN_DROP_USER:$OVPN_DROP_GROUP "$EASYRSA_PKI" 2>/dev/null || true
    chown $OVPN_DROP_USER:$OVPN_DROP_GROUP "$OVPN_DATA/clients/$1.ovpn" 2>/dev/null || true
}

# ---- 以下为 openvpn 脚本钩子（client-connect / client-disconnect / learn-address）----
set_ovip() {
	cc_file="$1"
	ip_file="$ovpn_data/.ovip"
	if [ -f "$ip_file" ]; then
		ipaddr=$(cat "$ip_file")
		if [ -n "$ipaddr" ]; then
			echo "ifconfig-push $ipaddr $ifconfig_netmask" >"$cc_file"
			rm -rf "$ip_file"
		fi
	fi
}

set_ovconfig() {
	cc_file="$1"
	ovc_file="$ovpn_data/.ovc"
	if [ -f "$ovc_file" ]; then
		ovconfig=$(cat "$ovc_file")
		if [ -n "$ovconfig" ]; then
			# v1.0.84：分组配置含 DNS/路由等 push 时，先 push-reset 清空 server.conf
			# 的全局 push（含网关模式默认 DNS 223.5.5.5/114.114.114.114），再下发分组配置，
			# 使分组 DNS 优先于全局默认 DNS 生效（否则客户端优先采用全局首个 DNS）。
			if echo "$ovconfig" | grep -qi "dhcp-option DNS\|push \"route\|^route "; then
				echo "push-reset" >>"$cc_file"
				# v1.0.87：push-reset 会清空全局 push 列表（含 server 模式自动下推的
				# topology subnet），导致 ovpn3 移动端客户端收不到拓扑、回退 net30，
				# 报 "ifconfig addresses are not in the same /30 subnet"。复位后重新下发拓扑。
				echo 'push "topology subnet"' >>"$cc_file"
				# v1.0.92(补)：push-reset 同时清空 server 自动下推的 route-gateway 与 tun-ipv6。
				# route-gateway 缺失 → 客户端隧道网关变 UNSPEC → OpenVPN Connect 报
				# "error parsing tunnel_addresses[0].gateway IP address 'UNSPEC'" → 400 Bad Request 连上；tun-ipv6 缺失 → IPv6 隧道不通。
				# 两者必须补回（服务端隧道 IP = server 网段 +1）。
				srv_net=$(grep -m1 '^server ' "$ovpn_data/server.conf" 2>/dev/null | awk '{print $2}')
				if [ -n "$srv_net" ]; then
					gw_ip=$(echo "$srv_net" | awk -F. '{printf "%d.%d.%d.%d", $1,$2,$3,$4+1}')
					echo "push \"route-gateway $gw_ip\"" >>"$cc_file"
				fi
				if grep -q '^server-ipv6 ' "$ovpn_data/server.conf" 2>/dev/null; then
					echo 'push "tun-ipv6"' >>"$cc_file"
				fi

				# v1.0.92：push-reset 同时会清空 server.conf 全局下推的 redirect-gateway
				# 默认路由与全局 DNS。若这些由全局（网关模式）下发、且本分组未自带覆盖，
				# 则必须补回，否则「全局网关开 + 分组只配 route」时客户端丢掉默认路由/DNS，
				# 上了 VPN 却上不了网（本次 issue 的根因）。
				if echo "$ovconfig" | grep -qi "redirect-gateway"; then
					: # 分组自带全隧道（含 redirect-gateway），无需补全局默认路由
				else
					gw=$(grep -m1 '^push "redirect-gateway' "$ovpn_data/server.conf" 2>/dev/null) || true
					[ -n "$gw" ] && echo "$gw" >>"$cc_file"
				fi
				if echo "$ovconfig" | grep -qi "dhcp-option DNS"; then
					: # 分组自带 DNS，保持分组优先、不补全局 DNS（v1.0.84 初衷）
				else
					grep '^push "dhcp-option DNS' "$ovpn_data/server.conf" 2>/dev/null >>"$cc_file" || true
				fi
			fi
			echo "$ovconfig" >>"$cc_file"
			rm -rf "$ovc_file"
		fi
	fi
}

client_connect() {
	set_ovip "$1"
	set_ovconfig "$1"
	add_history connect
}

set_firewall() {
	set +e
	WEB_PORT=$(jq -r '.system.base.web_port // "8833"' "$ovpn_data/config.json")
	TOKEN=$(jq -r '.system.base.token // ""' "$ovpn_data/config.json")
	ovpn_firewall_api="http://127.0.0.1:$WEB_PORT/ovpn/firewall?a=add_ovips"
	# v1.0.98：改用 --data-urlencode 逐字段编码。此前用 -d "vip=..&username=$username"
	# 原样拼接，$username 来自 OpenVPN 环境变量，含 & 或 = 即可注入额外参数
	# （例如把自己的 vip 改写成别人的地址）。
	curl -w "%{http_code}" --connect-timeout 5 -s -X POST -o /dev/null \
		--data-urlencode "vip=$ifconfig_pool_remote_ip" \
		--data-urlencode "vip6=$ifconfig_pool_remote_ip6" \
		--data-urlencode "username=$username" \
		"$ovpn_firewall_api" -H "O-Token: $TOKEN" >/dev/null
	set -e
}

delete_firewall() {
	set +e
	WEB_PORT=$(jq -r '.system.base.web_port // "8833"' "$ovpn_data/config.json")
	TOKEN=$(jq -r '.system.base.token // ""' "$ovpn_data/config.json")
	ovpn_firewall_api="http://127.0.0.1:$WEB_PORT/ovpn/firewall?a=delete_ovips"
	curl -w "%{http_code}" --connect-timeout 5 -s -X POST -o /dev/null \
		--data-urlencode "vip=$ifconfig_pool_remote_ip" \
		--data-urlencode "vip6=$ifconfig_pool_remote_ip6" \
		--data-urlencode "username=$username" \
		"$ovpn_firewall_api" -H "O-Token: $TOKEN" >/dev/null
	set -e
}

client_disconnect() {
	delete_firewall
	add_history disconnect
}

add_history() {
	set +e
	local action="${1:-disconnect}"
	# connect 时 OpenVPN 未必下发 time_unix（为空→存 0）；兜底为当前时间戳，避免连接记录时间列显示「—」
	if [ "$action" = "connect" ]; then
		time_unix="${time_unix:-$(date +%s)}"
	else
		time_unix="${time_unix:-0}"
	fi
	TOKEN=$(jq -r '.system.base.token // ""' "$ovpn_data/config.json")
	# v1.0.98：改用 --data-urlencode 逐字段编码（同上，防 &/= 参数注入），
	# 且 curl 默认按 & 分隔，多个 --data-urlencode 会自动拼接。
	status=$(curl -w "%{http_code}" --connect-timeout 5 -s -X POST -o /dev/null \
		--data-urlencode "action=$action" \
		--data-urlencode "vip=$ifconfig_pool_remote_ip" \
		--data-urlencode "vip6=$ifconfig_pool_remote_ip6" \
		--data-urlencode "rip=$trusted_ip" \
		--data-urlencode "rip6=$trusted_ip6" \
		--data-urlencode "common_name=$common_name" \
		--data-urlencode "username=$username" \
		--data-urlencode "bytes_received=$bytes_received" \
		--data-urlencode "bytes_sent=$bytes_sent" \
		--data-urlencode "time_unix=$time_unix" \
		--data-urlencode "time_duration=${time_duration:-0}" \
		"$ovpn_history_api" -H "O-Token: $TOKEN")
	set -e
}

load_nftconfig() {
	command -v nft >/dev/null 2>&1 || return 0
	NFT_CONFIG="$OVPN_DATA/openvpn.nft"
	TABLE=$(jq -r '.system.base.nft_table_name // "openvpn-nft"' "$SYSTEM_CONFIG")

	[ ! -f "$NFT_CONFIG" ] && cat <<EOF >"$NFT_CONFIG"
table inet $TABLE {
	set blacklist_v4 {
		type ipv4_addr
	}
	set blacklist_v6 {
		type ipv6_addr
	}
	chain forward {
		type filter hook forward priority filter; policy accept;
		ip saddr @blacklist_v4 drop
		ip6 saddr @blacklist_v6 drop
	}
	chain upload {
		type filter hook postrouting priority filter; policy accept;
	}
	chain download {
		type filter hook prerouting priority filter; policy accept;
	}
}
EOF
	# 幂等加载：nft -f 对已存在的表是「追加规则」语义（不是替换）。
	# openvpn-web 重启（升级/自愈）时 openvpn 主进程可能未重启、表还在，
	# 直接 -f 会让 forward 规则翻倍累积（曾实测累积到 48 条）。先删表再加载。
	nft delete table inet "$TABLE" 2>/dev/null || true
	nft -f "$NFT_CONFIG"
}

check_config() {
	config="$OVPN_DATA/server.conf"
	grep -q "^client-connect" "$config" || echo "client-connect $APP_BIN_DIR/ovpn-helper.sh" >>"$config"
	grep -q "^client-disconnect" "$config" || echo "client-disconnect $APP_BIN_DIR/ovpn-helper.sh" >>"$config"
	grep -q "^learn-address" "$config" || echo "learn-address $APP_BIN_DIR/ovpn-helper.sh" >>"$config"
}

# v1.2.0：特权状态自检。供 Web /ovpn/privilege 接口调用，判断 VPN 通道所需特权是否就绪。
# 输出：第一行 READY 或 NOTREADY:<原因代码>，随后 key=value 明细。稳定格式便于 Go 解析。
check_privilege() {
	local euid reasons=""
	euid="$(id -u 2>/dev/null || echo 999)"
	# 1) TUN 设备节点（只检查存在与字符设备类型；不 open —— fnOS 上 open /dev/net/tun 可能挂起）
	if [ ! -c /dev/net/tun ]; then
		reasons="${reasons}tun_missing,"
	elif [ "$euid" != "0" ]; then
		# 非 root 时能否open取决于授权后的能力，这里不实际探测，交由 nft 权限间接反映
		:
	fi
	# 2) nft / iptables（列出规则不需要真的改，能列说明有权限）
	if command -v nft >/dev/null 2>&1; then
		nft list tables >/dev/null 2>&1 || reasons="${reasons}nft_denied,"
	else
		reasons="${reasons}nft_missing,"
	fi
	if command -v iptables >/dev/null 2>&1; then
		iptables -L -n -t nat >/dev/null 2>&1 || reasons="${reasons}iptables_denied,"
	fi
	# 3) 数据目录可写
	[ -w "$OVPN_DATA" ] || reasons="${reasons}data_readonly,"
	if [ -n "$reasons" ]; then
		echo "NOTREADY:${reasons%,}"
	else
		echo "READY"
	fi
	echo "euid=$euid"
	echo "user=$(id -un 2>/dev/null)"
	echo "tun=$([ -c /dev/net/tun ] && echo yes || echo no)"
}

# ---- 入口 ----
case $1 in
"check-privilege")
	check_privilege
	exit 0
	;;
# v1.2.0：package 普通版未授权时的降级入口——只做纯文件操作，不碰 nft/iptables/TUN。
"init_config_only")
	init_config
	check_config
	exit 0
	;;
"init_no_nat")
	mkdir -p "$OVPN_DATA/ccd"
	init_pki
	init_config
	check_config
	exit 0
	;;
"init")
	mkdir -p "$OVPN_DATA/ccd"
	init_pki
	init_config
	load_nftconfig
	ensure_nat
	check_config
	exit 0
	;;
"genclient")
	# 安全加固（v1.0.98）：$2 未加引号时，参数含空格会报 [: too many arguments，
	# 且 $2 为空会退化成 `[ -z ]`（恒真/异常）。统一加引号。
	if [ -z "$2" ]; then
		echo "请输入生成客户端名称！"
		exit 1
	fi
	if [ -n "$6" ]; then
		echo -e "$6" >"$OVPN_DATA/ccd/$2"
	fi
	genclient "$2" "$3" "$4" "$5" "$7"
	exit 0
	;;
"auth")
	auth $2
	exit 0
	;;
"ensure_server")
	ensure_server
	exit 0
	;;
"ensure_nat")
	ensure_nat
	exit 0
	;;
"revoke")
	# 吊销客户端证书 + 重建 CRL + pki 归 nobody（v1.0.69）。
	# 此前 web 直接 sudo easyrsa revoke，但 sudoers 白名单只授权 helper/iptables/chown，
	# easyrsa 不被授权 → revoke 静默失败 → 证书残留 → 客户端计数虚高。
	# 统一走 helper（sudoers 已授权），helper 内部以 root 调 easyrsa 并 chown 回 nobody。
	# 安全加固（v1.0.98）：$2 未加引号，空值与含空格参数都会误判（同上 genclient）
	if [ -z "$2" ]; then
		echo "请输入吊销客户端名称！"
		exit 1
	fi
	easyrsa --batch revoke "$2" || exit 1
	easyrsa gen-crl || exit 1
	# v1.0.96: 同步删除私钥。easyrsa revoke 只移走证书不删 key，残留的
	# private/$2.key 会让同名重建误判"证书还在"而跳过签发（<cert> 空块、计数 0/0）。
	rm -f "${EASYRSA_PKI}/private/$2.key"
	# v1.0.94: 清理残留 req（easyrsa 吊销不删 reqs/<name>.req，残留会导致
	# 同名客户端重建时 build-client-full 报 "Request file already exists" 直接 abort）
	rm -f "${EASYRSA_PKI}/reqs/$2.req"
	chown -R $OVPN_DROP_USER:$OVPN_DROP_GROUP "${OVPN_DATA}/pki" 2>/dev/null || true
	exit 0
	;;
"renewcert")
	renew_cert $2
	exit 0
	;;
esac

case "$script_type" in
client-connect)
	client_connect "$@"
	exit 0
	;;
client-disconnect)
	client_disconnect "$@"
	exit 0
	;;
learn-address)
	[ "$1" == "add" ] && set_firewall "$@"
	exit 0
	;;
esac

exec "$@"
