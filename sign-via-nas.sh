#!/bin/bash
# 熊猫OpenVPN 一键签名打包
# 本机 Windows fnpack 1.3.3 在压缩阶段报 sync Access is denied（环境问题），
# 改用 fnOS 测试机（Linux x86）上的 fnpack 1.3.3 签名打包。
# 用法：在项目根目录执行 bash sign-via-nas.sh
set -euo pipefail
# Git Bash 会把 heredoc 里的 /vol1 等 Linux 路径错误转换为 Windows 路径，必须禁用
export MSYS2_ARG_CONV_EXCL='*'

ROOT="$(cd "$(dirname "$0")" && pwd)"
# Python（Windows 版）不认 Git Bash 的 /d/... 路径，转成 D:\...
ROOT_WIN="$(echo "$ROOT" | sed 's|^/\([a-zA-Z]\)/|\1:/|')"
SIGN_DIR="${SIGN_DIR:-./signing}"
: "${NAS_HOST:?请设置 NAS_HOST 环境变量（测试机地址）}"
NAS="${NAS_HOST}"
: "${NAS_USER:?请设置 NAS_USER 环境变量（测试机 SSH 用户名）}"
NAS_USER="${NAS_USER}"
: "${NAS_PASS:?请设置 NAS_PASS 环境变量（测试机 SSH 密码）}"
REMOTE_ROOT="/vol1/1000/fnsign"
OUT="$ROOT/signed"
OUT_WIN="$(echo "$OUT" | sed 's|^/\([a-zA-Z]\)/|\1:/|')"

PACKS=(
  "openvpn_1.2.0_x86.fpk:openvpn_1.2.0_x86_signed.fpk"
  "openvpn_1.2.0_arm.fpk:openvpn_1.2.0_arm_signed.fpk"
  "openvpn-root_1.2.0_x86.fpk:openvpn-root_1.2.0_x86_signed.fpk"
  "openvpn-root_1.2.0_arm.fpk:openvpn-root_1.2.0_arm_signed.fpk"
)

mkdir -p "$OUT"

python - "$ROOT_WIN" "$SIGN_DIR" "$NAS" "$NAS_USER" "$REMOTE_ROOT" "$OUT_WIN" "${PACKS[@]}" <<'PYEOF'
import sys, os, paramiko, tarfile, shutil
root, sign_dir, nas, user, remote_root, out = sys.argv[1:7]
pairs = sys.argv[7:]
c = paramiko.SSHClient(); c.set_missing_host_key_policy(paramiko.AutoAddPolicy())
c.connect(nas, 22, user, os.environ['NAS_PASS'], timeout=15, allow_agent=False, look_for_keys=False)
sftp = c.open_sftp()
def run(cmd, timeout=300):
    _, so, se = c.exec_command(cmd, timeout=timeout)
    return so.read().decode(errors='replace').strip(), se.read().decode(errors='replace').strip()
def mkdir_p(p):
    # 用 shell mkdir -p（fnOS ACL 下比 SFTP mkdir 可靠）
    run('mkdir -p ' + p)
def upload(local, remote):
    mkdir_p(remote)
    for dp, _, fs in os.walk(local):
        rel=os.path.relpath(dp,local).replace('\\','/')
        rd=remote if rel=='.' else remote+'/'+rel
        mkdir_p(rd)
        for f in fs: sftp.put(os.path.join(dp,f), rd+'/'+f)

# 证书上传 + 时间校准（证书 notBefore 可能晚于 NAS 时间）
for f in ('developer.key','developer.crt'):
    sftp.put(os.path.join(sign_dir,f), '/tmp/'+f)
# 注意：证书需已过 notBefore；若 NAS 时间早于证书生效时间，先校准 NAS 时间再运行本脚本。
o,_=run('curl -fsSL --max-time 60 -o /tmp/fnpack https://static2.fnnas.com/fnpack/fnpack-1.3.3-linux-amd64 && chmod +x /tmp/fnpack && echo OK')
assert 'OK' in o, o
run('rm -rf '+remote_root+'/stages '+remote_root+'/tmp '+remote_root+'/home')
mkdir_p(remote_root+'/stages'); mkdir_p(remote_root+'/tmp'); mkdir_p(remote_root+'/home')
o,_=run('HOME='+remote_root+'/home /tmp/fnpack cert import -key /tmp/developer.key -crt /tmp/developer.crt 2>&1')
print('cert import:',o[:120])
for pair in pairs:
    src, dst = pair.split(':')
    local_root=os.path.join(out, src.replace('.fpk',''))
    if os.path.exists(local_root): shutil.rmtree(local_root)
    os.makedirs(local_root)
    with tarfile.open(os.path.join(root,src),'r:gz') as tf: tf.extractall(local_root)
    app=os.path.join(local_root,'app'); os.makedirs(app,exist_ok=True)
    with tarfile.open(os.path.join(local_root,'app.tgz'),'r:gz') as tf: tf.extractall(app)
    os.remove(os.path.join(local_root,'app.tgz'))
    rd=remote_root+'/stages/'+src.replace('.fpk','')
    upload(local_root, rd)
    o,_=run('cd '+rd+' && HOME='+remote_root+'/home TMPDIR='+remote_root+'/tmp /tmp/fnpack build 2>&1 | tail -3',timeout=600)
    print(src, o.strip()[:160])
    remote_fpk=rd+'/openvpn.fpk'
    sftp.get(remote_fpk, os.path.join(out,dst))
    print('  ->',dst, os.path.getsize(os.path.join(out,dst)))
sftp.close(); c.close()
PYEOF
