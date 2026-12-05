#!/bin/bash
# 熊猫OpenVPN 一键签名打包（本机 Windows fnpack 1.3.4+）
# fnpack 1.3.3 在 Windows 上因 trimpkg 只读句柄 Sync bug 打包失败；1.3.4 已修复。
# 用法：在项目根目录执行 bash sign-local.sh
set -euo pipefail
export MSYS2_ARG_CONV_EXCL='*'

ROOT="$(cd "$(dirname "$0")" && pwd)"
ROOT_WIN="$(echo "$ROOT" | sed 's|^/\([a-zA-Z]\)/|\1:/|')"
SIGN_DIR="${SIGN_DIR:-./signing}"
FNPACK="${FNPACK:-fnpack}"
WORK="${WORK:-./.sign-work}"
OUT="$ROOT/signed-local"
OUT_WIN="$(echo "$OUT" | sed 's|^/\([a-zA-Z]\)/|\1:/|')"

[ -x "$FNPACK" ] || { echo "找不到 fnpack: $FNPACK" >&2; exit 1; }
"$FNPACK" --help 2>&1 | grep -q 'Version 1.3.4' || echo "警告：建议使用 fnpack 1.3.4+（旧版 Windows 打包有 bug）"

mkdir -p "$WORK/tmp" "$WORK/appdata" "$OUT"
cp -f "$SIGN_DIR/developer.key" "$SIGN_DIR/developer.crt" "$WORK/appdata/"

PACKS=(
  "openvpn_1.2.0_x86.fpk:openvpn_1.2.0_x86_signed.fpk"
  "openvpn_1.2.0_arm.fpk:openvpn_1.2.0_arm_signed.fpk"
  "openvpn-root_1.2.0_x86.fpk:openvpn-root_1.2.0_x86_signed.fpk"
  "openvpn-root_1.2.0_arm.fpk:openvpn-root_1.2.0_arm_signed.fpk"
)

python - "$ROOT_WIN" "$OUT_WIN" "$WORK" "$FNPACK" "${PACKS[@]}" <<'PYEOF'
import sys, os, tarfile, shutil, subprocess
root, out, work, fnpack = sys.argv[1:5]
pairs = sys.argv[5:]
key = os.path.join(work, 'appdata', 'developer.key')
crt = os.path.join(work, 'appdata', 'developer.crt')
env = os.environ.copy()
env.update(TMP=os.path.join(work,'tmp'), TEMP=os.path.join(work,'tmp'), TMPDIR=os.path.join(work,'tmp'), APPDATA=os.path.join(work,'appdata'))

# 导入证书
r = subprocess.run([fnpack,'cert','import','-key',key,'-crt',crt], env=env, capture_output=True, text=True)
print('cert import:', (r.stdout or r.stderr).strip()[:160])

for pair in pairs:
    src, dst = pair.split(':')
    stage = os.path.join(work, 'stage_' + src.replace('.fpk',''))
    if os.path.exists(stage): shutil.rmtree(stage)
    os.makedirs(stage)
    with tarfile.open(os.path.join(root, src), 'r:gz') as tf: tf.extractall(stage)
    app = os.path.join(stage, 'app'); os.makedirs(app, exist_ok=True)
    with tarfile.open(os.path.join(stage, 'app.tgz'), 'r:gz') as tf: tf.extractall(app)
    os.remove(os.path.join(stage, 'app.tgz'))
    r = subprocess.run([fnpack,'build'], env=env, capture_output=True, text=True, cwd=stage)
    tail = (r.stdout or r.stderr).strip().split('\n')[-1] if (r.stdout or r.stderr) else ''
    print(src, '=>', tail[:120])
    if r.returncode != 0: print((r.stdout or r.stderr)[-500:]); continue
    # fnpack 输出取 manifest 的 appname
    import re
    mf = open(os.path.join(stage,'manifest'),encoding='utf-8').read()
    appname = re.search(r'(?m)^appname\s*=\s*(\S+)', mf).group(1)
    built = os.path.join(stage, appname + '.fpk')
    shutil.copy(built, os.path.join(out, dst))
    print('  ->', dst, os.path.getsize(os.path.join(out, dst)))
PYEOF
