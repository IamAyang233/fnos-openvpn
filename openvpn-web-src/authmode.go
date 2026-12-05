package main

import (
	"os"
	"path/filepath"
	"strconv"
	"strings"

	"github.com/spf13/viper"
)

// 认证状态统一读写。
//
// 历史遗留问题：认证开关曾有 config.json(system.base.auth_user_pass)、
// server.conf 的 auth-user-pass-verify 注释行、.auth_mode 三个真相源，
// 互相覆盖导致「重启 NAS 后客户端密码验证被重置」。
//
// 现在约定 .auth_mode 为唯一权威（true=要求账号密码，false=免密仅证书），
// config.json 仅作兼容镜像，server.conf 由其派生。
// 三条写路径全部收敛到 setAuthMode：
//   - 在线编辑 server.conf（updateConfig）：保存后从新内容解析并回写权威状态；
//   - 备份恢复：.auth_mode 纳入白名单，随备份一起恢复；
//   - 冷启动/巡检/helper：只读权威状态。

func authModePath() string {
	return filepath.Join(ovData, ".auth_mode")
}

// getAuthMode 读取认证权威状态。
// 1) .auth_mode 存在 → 以它为准；
// 2) 不存在 → 从 server.conf 的 auth-user-pass-verify 注释状态解析（尊重用户手改）；
// 3) 都没有 → 回退 config.json，默认 true。
// 解析结果会顺手写回 .auth_mode，完成迁移，避免后续冷启动再猜。
func getAuthMode() bool {
	if mode, err := os.ReadFile(authModePath()); err == nil {
		return strings.TrimSpace(string(mode)) == "true"
	}
	if auth, ok := authModeFromConf(); ok {
		setAuthMode(auth)
		return auth
	}
	auth := viper.GetBool("system.base.auth_user_pass")
	setAuthMode(auth)
	return auth
}

// setAuthMode 写入认证权威状态：.auth_mode + config.json 镜像保持一致。
func setAuthMode(auth bool) {
	val := strconv.FormatBool(auth)
	p := authModePath()
	_ = os.WriteFile(p, []byte(val), 0600)
	_ = os.Chmod(p, 0600)
	viper.Set("system.base.auth_user_pass", auth)
	_ = viper.WriteConfig()
}

// authModeFromConf 从 server.conf 当前内容解析认证状态。
// 用 parseAuthDirective 宽松匹配，兼容 `# auth-user-pass-verify`（# 后有空格）、
// `## auth...`、行首空白等用户在线编辑常见写法。
func authModeFromConf() (bool, bool) {
	raw, err := os.ReadFile(filepath.Join(ovData, "server.conf"))
	if err != nil {
		return false, false
	}
	for _, line := range strings.Split(string(raw), "\n") {
		if isAuth, enabled, _ := parseAuthDirective(line); isAuth {
			return enabled, true
		}
	}
	return false, false
}

// parseAuthDirective 宽松解析一行是否为 auth-user-pass-verify 指令。
// 返回 (是否认证行, 是否启用, 指令主体含脚本与参数)。
// 兼容：行首空白、#/; 注释符后跟任意空格、重复注释符、大小写差异。
// 例："# auth-user-pass-verify /x via-env" → (true, false, "/x via-env")
func parseAuthDirective(line string) (bool, bool, string) {
	t := strings.TrimSpace(line)
	// 去掉所有行首注释符（#/;）及其后空白——用户可能写 "# auth..." 或 "##auth..."
	commented := false
	for len(t) > 0 && (t[0] == '#' || t[0] == ';') {
		commented = true
		t = strings.TrimSpace(t[1:])
	}
	const key = "auth-user-pass-verify"
	if len(t) < len(key) || !strings.EqualFold(t[:len(key)], key) {
		return false, false, ""
	}
	rest := strings.TrimSpace(t[len(key):])
	// 确认关键字后是空白或行尾（避免误匹配 auth-user-pass-verify-foo）
	if len(rest) > 0 && t[len(key)] != ' ' && t[len(key)] != '\t' {
		return false, false, ""
	}
	return true, !commented, rest
}
