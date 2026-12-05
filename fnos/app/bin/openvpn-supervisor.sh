#!/bin/bash
# 诊断版 supervisor —— 每个 marker 都携带 RUN_ID，以便区分多次运行，
# 彻底规避"上一轮残留 marker 误导当前观测"的悖论。
RUN_ID="$(date +%s)-$$"
mark() {
    touch "${TRIM_PKGVAR:-/vol1/@appdata/openvpn}/${1}.${RUN_ID}.marker" 2>/dev/null || true
}
mark "RUN_START"
# 注意：不再在启动时 rm 旧 marker。
# 原因：(1) RUN_ID 已能区分各次运行；(2) rm 在 fnOS noacl 卷上可能挂起(seccomp 类)，
# 会导致脚本卡在启动早期、进程长期存活而被框架记为 "start" 不前进。
mark "AFTER_RM"

: "${TRIM_APPNAME:=openvpn}"
# v1.0.76：TRIM_PKGVAR 兜底自推断（防框架未注入时落死 /vol2，导致非 vol2 部署机器用不了）。
# 优先级：保持框架注入值 > 脚本真实路径推导（pwd -P 取卷号）→ 最后才回退 /vol1（兼容 vol1/vol2/vol3…）。
# 正常由 fnOS 框架注入 TRIM_PKGVAR（= /vol{n}/@appdata/openvpn），此分支仅作防御性兜底。
if [ -z "${TRIM_PKGVAR:-}" ]; then
    _SB="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd -P 2>/dev/null)"
    _VOL="$(echo "${_SB}" | sed -n 's|^/vol\([0-9][0-9]*\)/.*|\1|p')"
    if [ -z "${_VOL}" ]; then
        # 真实路径未落在 /volN/ 下时，扫描所有卷定位本应用数据目录
        for v in /vol*/@appdata/openvpn; do
            [ -d "${v}" ] || continue
            _VOL="$(echo "${v}" | sed -n 's|^/vol\([0-9][0-9]*\)/.*|\1|p')"
            break
        done
    fi
    if [ -n "${_VOL}" ] && [ -d "/vol${_VOL}/@appdata/openvpn" ]; then
        TRIM_PKGVAR="/vol${_VOL}/@appdata/openvpn"
    else
        # 兜底：默认主数据卷 vol1（不再写死 vol2）
        TRIM_PKGVAR="/vol1/@appdata/openvpn"
    fi
fi
: "${TRIM_APPDEST:=/var/apps/openvpn}"

ETC="${TRIM_PKGVAR}/etc"
CONF="${ETC}/server.conf"
LOG="${TRIM_PKGVAR}/${TRIM_APPNAME}.log"
# v1.0.68：不再写死 /vol2（数据装 vol1 的机器 ROOT_DIR 指向不存在路径）。
# TRIM_PKGVAR 即 fnOS 注入的运行时数据目录（= /vol{n}/@appdata/openvpn）。
ROOT_DIR="${TRIM_PKGVAR}"

mark "BOOT"
trap 'ec=$?; mark "DIED_${ec}"' EXIT

APP_BIN_DIR="${TRIM_APPDEST}/bin"
APP_LIB_DIR="${TRIM_APPDEST}/lib"
mark "PATHS"

export OVPN_DATA="${ETC}"
export EASYRSA_PKI="${ETC}/pki"
export PATH="${APP_BIN_DIR}:${PATH}"
export LD_LIBRARY_PATH="${APP_LIB_DIR}${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
# 双模式（端口 + 统一网关）：openvpn-web 同时监听 TCP 8833 与 ${TRIM_APPDEST}/app.sock。
# 网关 socket 放 target 根目录（官方规范 gatewaySocket 只填文件名 app.sock）。
export SOCKET_PATH="${TRIM_APPDEST}/app.sock"
# OVPN_HELPER 绝对路径：web(nobody) 经 sudo 执行 helper 时，sudo secure_path 不含 app/bin，
# 相对路径 "ovpn-helper.sh" 会 sudoers 不匹配 → 添加客户端 500（v1.0.56 坑）。
# v1.0.69：固定用 /var/apps/openvpn/target/bin（框架必建 symlink target -> /vol{n}/@appcenter/openvpn，
# target/bin/ovpn-helper.sh 必然存在；/var/apps/openvpn/bin 本身不存在！）。
# 避免 TRIM_APPDEST 注入形式（symlink/物理）机器间不一致导致 sudoers 不匹配（revoke 报 password required）。
# sudoers 白名单已同时包含 target 路径与 /vol*/@appcenter/openvpn/bin 通配。
export OVPN_HELPER="/var/apps/openvpn/target/bin/ovpn-helper.sh"
export GATEWAY_PREFIX="/app/openvpn"

# v1.2.0 双变体：root 完整版（本进程 root，web 降权 nobody，数据属主 nobody）；
# package 普通版（本进程即包用户 openvpn，web 不再二次降权，数据属主=包用户）。
# 一切按当前 euid 判断，避免 sudo env_reset 清环境变量后判断失效。
if [ "$(id -u)" = "0" ]; then
    IS_ROOT=1
    DATA_OWNER="nobody:nogroup"
else
    IS_ROOT=0
    DATA_OWNER="$(id -un):$(id -gn)"
fi
mark "ENV"

mkdir -p "${ETC}" "${ETC}/ccd" "${ETC}/clients"
# 权限合规（上架要求）：server.conf 已配置 user nobody/group nogroup 降权数据通道。
# openvpn(nobody) 需要可写 status 文件；openvpn-auth / 钩子(nobody) 需要读取 config.json。
# 幂等执行（每次启动都跑，防升级/重装后属主变化）。
touch "${ETC}/openvpn-status.log" 2>/dev/null || true
chown ${DATA_OWNER} "${ETC}/openvpn-status.log" 2>/dev/null || true
# config.json 600：含 token(O-Token)/secret_key(AES 密钥)，644 会被其他系统用户读取（v1.0.61 安全审计）；
# openvpn-auth 钩子以 nobody 运行，600(nobody owner) 即可读取。
chmod 600 "${ETC}/config.json" 2>/dev/null || true
# Web 后端（nobody 降权运行，上架合规）需要在 target 根目录创建统一网关 socket（app.sock），
# 故 TRIM_APPDEST 根目录需 nobody 可写；socket 文件本身权限 0666 由 umask 控制，网关可连接。
chown ${DATA_OWNER} "${TRIM_APPDEST}" 2>/dev/null || true
# 安全：bin/ 的属主由 grant-privilege.sh（用户 sudo 执行）锁定为 root:root，
# 防止应用用户替换 sudoers 白名单脚本提权。此处不再改动 bin/ 属主。
mark "MKDIR"

# 清理上一轮残留的孤儿进程。
# 背景：保活循环用 `cmd &` 起子进程，框架 stop 时只杀掉循环子 shell，
# 真正的 openvpn-web / openvpn 会变孤儿继续占用 8833 / 1194，
# 导致新版本二进制起不来（端口被占 → 反复退出），页面还是旧版。
# 这里在启动最早期用纯 /proc 扫描（不依赖 pkill/procps）清干净。
# 温和终止：先 SIGTERM 给进程清理机会（保存状态/释放 socket），超时再 SIGKILL。
# 上架合规：避免直接 kill -9 造成状态文件损坏或误杀瞬态进程。
term_then_kill() {
    local pid="$1"
    [ -z "$pid" ] && return 0
    kill -TERM "$pid" 2>/dev/null || return 0
    local i
    for i in 1 2 3 4 5; do
        kill -0 "$pid" 2>/dev/null || return 0
        sleep 0.2
    done
    kill -KILL "$pid" 2>/dev/null || true
}

kill_stale() {
    local self=$$ pid cmd
    for p in /proc/[0-9]*; do
        pid="${p#/proc/}"
        [ "$pid" = "$self" ] && continue
        cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null) || continue
        [ -z "$cmd" ] && continue
        case "$cmd" in
            *openvpn-supervisor.sh*)
                # 不再跳过：更新/重叠启动时旧 supervisor 可能残留，它会不断复活 openvpn
                # 抢占 1194，使新进程反复 "Address already in use"。当前 supervisor 已在上方
                # [ "$pid" = "$self" ] 处被排除，此处只会杀到残留的旧实例。
                mark "KILL_STALE_SUP_${pid}"
                term_then_kill "$pid"
                continue ;;
            */bin/openvpn-web*|*openvpn-web\ *|*openvpn-web)
                mark "KILL_STALE_WEB_${pid}"
                term_then_kill "$pid"
                ;;
            */bin/openvpn\ --config*)
                mark "KILL_STALE_VPN_${pid}"
                term_then_kill "$pid"
                ;;
        esac
    done
    # 兜底：cmdline 没匹配到的残留（旧版本/路径差异、或 UDP 端口）按监听端口强杀（含 UDP）
    kill_by_port 1194 7505
}
kill_stale
mark "STALE_CLEANED"

# 日志防爆：web_out.log 是追加模式永不截断，长期运行撑爆磁盘 → sqlite 写失败
# （"web 改东西失败"的真正来源）。vpn_out.log 虽每次重启截断，也统一保护。
# 超过 10MB 截断；截断后属主不变，运行中的进程 fd 仍可继续写入。
trim_log() {
    local f="$1" max="${2:-10485760}"
    [ -f "$f" ] || return 0
    [ "$(stat -c %s "$f" 2>/dev/null || echo 0)" -gt "$max" ] && : > "$f" 2>/dev/null || true
}

# 关键自检：openvpn-web 二进制是否可执行存在（缺失会触发 code 127）
if [ -x "${APP_BIN_DIR}/openvpn-web" ]; then
    mark "BIN_OK"
else
    mark "BIN_MISSING"
fi
if [ -f "${ETC}/config.json" ]; then
    mark "CONFIG_PRESENT"
else
    mark "CONFIG_ABSENT"
fi
if [ -f "${EASYRSA_PKI}/ca.crt" ]; then
    mark "CA_PRESENT"
else
    mark "CA_ABSENT"
fi

last_line_marker() {
    tail -n1 "$1" 2>/dev/null | tr -c 'A-Za-z0-9_=.:/-' '_' | cut -c1-120
}

# 1) Web 管理后端保活循环
run_web() {
    # 权限合规（上架要求）：Web 管理后端以 nobody 降权运行（root 仅用于特权准备）。
    # 数据目录先归 nobody：web 要写 config.json(pki/证书/客户端配置/ovpn.db)，读取 openvpn-auth 的 token。
    # 特权操作（iptables/nft → ovpn-helper.sh）通过 service_postinst 配置的 sudoers 白名单以 root 执行。
    chown -R ${DATA_OWNER} "${ETC}" 2>/dev/null || true
    chmod 600 "${ETC}/config.json" 2>/dev/null || true
    # web_out.log 需数据属主可写（重定向目标）
    touch "${ETC}/web_out.log" 2>/dev/null || true
    chown ${DATA_OWNER} "${ETC}/web_out.log" "${ETC}/web.pid" 2>/dev/null || true
    while true; do
        mark "WEBLOOP_TICK"
        trim_log "${ETC}/web_out.log"
        if [ "$IS_ROOT" = "1" ]; then
            # root 完整版：降权 nobody 运行 web（上架合规）
            runuser -u nobody --preserve-environment -- "${APP_BIN_DIR}/openvpn-web" >>"${ETC}/web_out.log" 2>&1 &
        else
            # package 普通版：本进程已是包用户，直接运行，不再二次降权
            "${APP_BIN_DIR}/openvpn-web" >>"${ETC}/web_out.log" 2>&1 &
        fi
        local pid=$!
        echo "$pid" > "${ETC}/web.pid"
        local i
        for i in $(seq 1 30); do
            if ! kill -0 "$pid" 2>/dev/null; then break; fi
            sleep 1
        done
        wait "$pid"; local code=$?
        local last; last=$(last_line_marker "${ETC}/web_out.log")
        mark "WEB_EXIT_${code}"
        [ -n "$last" ] && mark "WEBERR_${code}_${last}"
        sleep 3
    done
}

# 3) OpenVPN 守护进程保活循环
run_vpn() {
    while true; do
        mark "VPNLOOP_TICK"
        # v1.2.0：package 普通版未授权时没有建 TUN/改 nft 的特权，直接跑 openvpn 会
        # 无限退出刷屏。用 sudoers 白名单内的命令探测（sudo -n true 会因 true 不在
        # 白名单而误判未授权）——授权脚本放行的是 nft/helper。
        if [ "$IS_ROOT" = "0" ] && ! sudo -n /usr/sbin/nft list tables >/dev/null 2>&1; then
            mark "VPN_WAIT_PRIV"
            sleep 20
            continue
        fi
        trim_log "${ETC}/vpn_out.log"
        if [ "$IS_ROOT" = "1" ]; then
            "${APP_BIN_DIR}/openvpn" --config "${CONF}" >"${ETC}/vpn_out.log" 2>&1 &
        else
            # package 普通版：包用户无 CAP_NET_ADMIN 建 TUN，必须经 sudo 白名单以 root 启动；
            # openvpn 随后按 server.conf 的 user/group 行自行降权到数据通道用户。
            sudo -n "${APP_BIN_DIR}/openvpn-start.sh" --config "${CONF}" >"${ETC}/vpn_out.log" 2>&1 &
        fi
        local pid=$!
        echo "$pid" > "${ETC}/vpn.pid"
        local i
        for i in $(seq 1 30); do
            if ! kill -0 "$pid" 2>/dev/null; then break; fi
            sleep 1
        done
        wait "$pid"; local code=$?
        local last; last=$(last_line_marker "${ETC}/vpn_out.log")
        mark "VPN_EXIT_${code}"
        [ -n "$last" ] && mark "VPNERR_${code}_${last}"
        # v1.0.77：把 openvpn 启动失败的上下文写入 helper_out.log，
        # 使 Bug 反馈诊断（仅收集 web_out/helper_out）也能看到真正原因，
        # 不必再专门去翻 vpn_out.log。
        {
            echo "=== [$(date '+%F %T')] openvpn 退出 code=${code}，vpn_out.log 末 40 行 ==="
            tail -n 40 "${ETC}/vpn_out.log" 2>/dev/null
        } >>"${ETC}/helper_out.log" 2>&1
        sleep 5
    done
}

# 按本地监听端口反查并强杀占用进程（兜底 kill_stale 的 cmdline 匹配漏网：
# 如旧版本 openvpn 启动参数/路径不同、或 fnOS 升级后残留，导致新 openvpn
# 绑 1194 失败 → 反复退出 → 7505 永不监听 → 框架报"启动失败"）。
kill_by_port() {
    local port hex local_addr st inode p fd ln
    for port in "$@"; do
        hex=$(printf '%04X' "$port" | tr 'A-F' 'a-f')
        inode=""
        for f in /proc/net/tcp /proc/net/tcp6 /proc/net/udp /proc/net/udp6; do
            [ -r "$f" ] || continue
            while read -r ln; do
                set -- $ln
                local_addr=${2##*:}; local_addr=${local_addr,,}
                st=$4
                # inode 取第 12 列（sl local rem st ... uid timeout inode）：现代内核 /proc/net/udp 末列是 drops，
                # 故不能用末列 ${!#}（会取到 drops 而非 inode）；必须用 ${12}（带花括号，bash 中 $12 会被当成 $1+2）。
                # 用末列 ${!#} 取最稳妥，避免不同内核字段数差异导致取到 uid。
                inode=${12}
                case "$inode" in (*[!0-9]*) inode="" ;; esac
                # UDP 监听套接字在 /proc/net/udp 中状态为 07（非 TCP 的 0A），
                # 必须按文件类型区分，否则 UDP 端口（如 1194）永远匹配不到，
                # 遗留 openvpn 无法被强杀 → 新进程 "Address already in use"。
                case "$f" in
                    *udp*) need="07" ;;
                    *)     need="0A" ;;
                esac
                [ "$local_addr" = "$hex" ] && [ "$st" = "$need" ] && [ -n "$inode" ] && break 2
                inode=""
            done < "$f"
        done
        [ -z "$inode" ] && continue
        for p in /proc/[0-9]*; do
            pid=${p##*/}
            [ "$pid" = "$$" ] && continue
            for fd in "$p"/fd/*; do
                ln=$(readlink "$fd" 2>/dev/null) || continue
                case "$ln" in
                    socket:\["$inode"\])
                        mark "KILL_PORT_${port}_${pid}"
                        term_then_kill "$pid"
                        ;;
                esac
            done
        done
    done
}

mark "BEFORE_RUNWEB"
run_web & WEBLOOP=$!
mark "AFTER_RUNWEB"

# 等待 config.json 生成（最多 30s）
for i in $(seq 1 30); do
    [ -f "${ETC}/config.json" ] && break
    sleep 1
done
mark "CONFIG_WAIT_DONE"

# config.json 生成后再修权限：openvpn-web(viper) 创建文件时强制 0600（root 专属），
# 而 openvpn-auth 认证钩子以 nobody 运行需读取 token；若 openvpn 先于 web 生成配置
# 或 viper 重写配置，需在此处兜底 chmod 644（幂等）。
chmod 600 "${ETC}/config.json" 2>/dev/null || true

if [ ! -f "${ETC}/config.json" ]; then
    mark "REASON_CONFIG_TIMEOUT"
    kill "${WEBLOOP}" 2>/dev/null
    exit 1
fi

# 兜底管理员密码：避免「未初始化死锁」
# 场景：pki/ca.crt 残留、而 config.json 被重建（卸载重装、配置损坏等），
# 此时走 ensure_server 跳过 init → admin_password 恒为空，登不进；
# 而 AuthMiddleWare 对未登录只放行 / 与 /login，初始化向导的 /settings 被 302 拦掉，
# 结果既登不进、也完不成初始化 —— 应用彻底卡死。
#
# v1.0.98 修正：此前这里**每次启动**都写入固定的 admin/admin 哈希，
# 管理员改密后一旦 config.json 被重写/损坏，密码会静默回退到 admin/admin 且无任何提示
# ——等于给外网留了一扇默认凭据的门。现改为：
#   ① 只在密码【为空】（真正的死锁）时介入，非空一律不动；
#   ② 生成随机一次性密码（不再固定 admin），并写入 helper_out.log 供管理员查看；
#   ③ 立即在 UI 强制提示改密（见 .force_change_pwd 标记文件，登录页读取）。
# 这样既不卡死，也不会退回众所周知的默认口令。
if [ "$(jq -r '.system.base.admin_password // ""' "${ETC}/config.json" 2>/dev/null)" = "" ]; then
    mark "FIX_EMPTY_ADMIN_PASSWORD"
    # 随机 16 位口令（/dev/urandom，剔除易混淆字符 0/O/1/l/I）
    ONETIME_PWD="$(tr -dc 'A-HJ-NP-Za-km-z2-9' < /dev/urandom 2>/dev/null | head -c 16)"
    [ -z "${ONETIME_PWD}" ] && ONETIME_PWD="Ovpn$(date +%s%N 2>/dev/null | tail -c 9)x"

    # bcrypt(cost 12) 哈希：依次尝试 python3 / python（都在函数内实际执行验证，
    # 避免 Windows 风格存根或 Python2 这类"存在但不可用"的情况）。
    # 两者都不可用时**绝不回退 admin/admin**——那等于给外网留一扇众所周知的后门。
    gen_bcrypt_hash() {
        local pwd="$1" h=""
        for PY in python3 python; do
            command -v "$PY" >/dev/null 2>&1 || continue
            h="$("$PY" -c 'import bcrypt,sys;print(bcrypt.hashpw(sys.argv[1].encode(),bcrypt.gensalt(12)).decode())' "$pwd" 2>/dev/null)"
            if [ -n "$h" ]; then printf '%s' "$h"; return 0; fi
        done
        return 1
    }
    ONETIME_HASH="$(gen_bcrypt_hash "${ONETIME_PWD}")"

    # 无可用 bcrypt 时：不写任何口令（保持为空，登录会被拒），
    # 但把人工修复步骤写进日志 + 置强制改密标记，避免"卡死且无提示"。
    if [ -z "${ONETIME_HASH}" ]; then
        mark "NO_BCRYPT_AVAILABLE"
        {
            echo "=== [$(date '+%F %T')] 严重：管理员密码为空，且本机无可用 bcrypt（python3/python 均不可用或缺少 bcrypt 模块）==="
            echo "    为安全起见未写入任何默认口令（绝不使用 admin/admin）。"
            echo "    请手工重置：在数据目录 ${ETC} 下创建 .resetpw 文件，内容为新密码，重启应用即可生效。"
        } >>"${ETC}/helper_out.log" 2>&1
        echo "1" > "${ETC}/.force_change_pwd" 2>/dev/null || true
        chown ${DATA_OWNER} "${ETC}/.force_change_pwd" 2>/dev/null || true
        chmod 600 "${ETC}/config.json" 2>/dev/null || true
        chown ${DATA_OWNER} "${ETC}/config.json" 2>/dev/null || true
    else
        jq --arg h "${ONETIME_HASH}" '.system.base.admin_password = $h' \
            "${ETC}/config.json" > "${ETC}/config.json.fix" 2>/dev/null \
            && mv -f "${ETC}/config.json.fix" "${ETC}/config.json"
        # viper 创建的文件为 0600 且属主 nobody（web 以 nobody 运行），改后须还原
        chown ${DATA_OWNER} "${ETC}/config.json" 2>/dev/null || true
        chmod 600 "${ETC}/config.json" 2>/dev/null || true
        # 记录一次性密码（仅本机日志可见），并在 UI 标记强制改密
        {
            echo "=== [$(date '+%F %T')] 检测到管理员密码为空（未初始化死锁），已自动生成一次性密码 ==="
            echo "    一次性密码: ${ONETIME_PWD}"
            echo "    请登录后立即在「设置」中修改密码。"
        } >>"${ETC}/helper_out.log" 2>&1
        echo "1" > "${ETC}/.force_change_pwd" 2>/dev/null || true
        chown ${DATA_OWNER} "${ETC}/.force_change_pwd" 2>/dev/null || true
    fi
fi

# v1.2.0：ensure_server 内部已改为「增量继承」——先用 config.json 重建受管控的指令
# （port/proto/server/push/…），再把磁盘上不受 config.json 管控的自定义行追加回去。
# 这样既保证改了 proto/port 能生效，又不会抹掉用户在 Web UI 里手写的 route 等配置。
if [ -f "${EASYRSA_PKI}/ca.crt" ]; then
    mark "ENSURE_SERVER"
    if [ "$IS_ROOT" = "1" ]; then
        HELPER_CMD=("${APP_BIN_DIR}/ovpn-helper.sh" ensure_server)
    elif sudo -n /usr/sbin/nft list tables >/dev/null 2>&1; then
        HELPER_CMD=(sudo -n "${APP_BIN_DIR}/ovpn-helper.sh" ensure_server)
    else
        # package 未授权：ensure_server 内的 ensure_nat 会失败并杀 web loop，
        # 降级为只生成配置（不碰内核特权），VPN 通道由 run_vpn 等待授权。
        HELPER_CMD=("${APP_BIN_DIR}/ovpn-helper.sh" init_config_only)
    fi
    if ! "${HELPER_CMD[@]}" >"${ETC}/helper_out.log" 2>&1; then
        mark "REASON_ENSURESERVER_FAIL"
        [ "$IS_ROOT" = "1" ] && { kill "${WEBLOOP}" 2>/dev/null; exit 1; }
        mark "PKG_DEGRADED_CONTINUE"
    fi
else
    mark "INIT_PKI"
    if [ "$IS_ROOT" = "1" ]; then
        HELPER_CMD=("${APP_BIN_DIR}/ovpn-helper.sh" init)
    elif sudo -n /usr/sbin/nft list tables >/dev/null 2>&1; then
        HELPER_CMD=(sudo -n "${APP_BIN_DIR}/ovpn-helper.sh" init)
    else
        HELPER_CMD=("${APP_BIN_DIR}/ovpn-helper.sh" init_no_nat)
    fi
    if ! "${HELPER_CMD[@]}" >"${ETC}/helper_out.log" 2>&1; then
        mark "REASON_INIT_FAIL"
        [ "$IS_ROOT" = "1" ] && { kill "${WEBLOOP}" 2>/dev/null; exit 1; }
        mark "PKG_DEGRADED_CONTINUE"
    fi
fi
# 兜底：init/ensure_server 由 root 执行，产物（pki/server.conf）归 root 700/644，
# web(nobody) 读证书统计/写 server.conf 会 denied。helper 内部已 chown，这里再兜底一次
# （覆盖升级/手动改数据等任何 root 写回的场景）。
chown -R ${DATA_OWNER} "${ETC}" 2>/dev/null || true
mark "SERVERCONF_DONE"

mark "BEFORE_RUNVPN"
run_vpn & VPNLOOP=$!
mark "AFTER_RUNVPN"

cleanup() {
    # 先停保活循环，再杀真正的业务进程（否则循环会立刻把它们拉起来）
    kill "${WEBLOOP}" "${VPNLOOP}" 2>/dev/null
    local wp vp
    wp=$(cat "${ETC}/web.pid" 2>/dev/null)
    vp=$(cat "${ETC}/vpn.pid" 2>/dev/null)
    [ -n "$wp" ] && kill "$wp" 2>/dev/null
    [ -n "$vp" ] && kill "$vp" 2>/dev/null
    sleep 2
    [ -n "$wp" ] && term_then_kill "$wp"
    [ -n "$vp" ] && term_then_kill "$vp"
    # 兜底：扫 /proc 清掉任何漏网的同名进程
    kill_stale
    # 端口模式下不建 socket；仅当 SOCKET_PATH 被显式设置时才清理
    [ -n "${SOCKET_PATH}" ] && rm -f "${SOCKET_PATH}" 2>/dev/null
    wait 2>/dev/null
    exit 0
}
trap cleanup TERM INT

# ===== 健康自愈：status 文件新鲜度检测 =====
# openvpn 正常时每 60s 写一次 openvpn-status.log。若进程还活着但 status 超过
# 120s 未更新，说明隧道/数据通道已失效（典型：TUN 被系统回收、进程卡死）——
# 此时保活循环不会重启它（进程没退出），必须强杀让循环重建。
# 用户反馈"间隔时间长就连不上、要手动重启服务"即此盲区，v1.0.44 修复。
heal_stale_vpn() {
    local vp st now diff pid cmd
    vp=$(cat "${ETC}/vpn.pid" 2>/dev/null)
    [ -z "$vp" ] && return 0
    kill -0 "$vp" 2>/dev/null || return 0
    st=$(stat -c %Y "${ETC}/openvpn-status.log" 2>/dev/null || echo 0)
    now=$(date +%s)
    diff=$(( now - st ))
    [ "$diff" -le 120 ] && return 0
    mark "HEAL_STALE_STATUS_${diff}s"
    term_then_kill "$vp"
    for p in /proc/[0-9]*; do
        pid="${p#/proc/}"
        cmd=$(tr '\0' ' ' < "$p/cmdline" 2>/dev/null) || continue
        case "$cmd" in
            */bin/openvpn\ --config*)
                [ "$pid" != "$vp" ] && { mark "HEAL_KILL_${pid}"; term_then_kill "$pid"; }
                ;;
        esac
    done
}

while kill -0 "${WEBLOOP}" 2>/dev/null && kill -0 "${VPNLOOP}" 2>/dev/null; do
    mark "MAINLOOP_ALIVE"
    heal_stale_vpn
    sleep 5
done
mark "MAINLOOP_FALLTHROUGH"
exit 1
