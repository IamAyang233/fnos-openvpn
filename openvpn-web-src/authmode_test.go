package main

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/spf13/viper"
)

// 用独立临时目录替换 ovData，返回清理函数。
func withTempOvData(t *testing.T) (string, func()) {
	t.Helper()
	old := ovData
	dir := t.TempDir()
	ovData = dir
	return dir, func() {
		ovData = old
		// setAuthMode 会通过 viper.WriteConfig 在此目录生成 config.json；
		// 测试结束前清掉，避免 t.TempDir 清理时因 Windows 文件句柄报错。
		os.Remove(filepath.Join(dir, "config.json"))
	}
}

// authModeFromConf 应正确解析注释/未注释/缺失三种情况。
func TestAuthModeFromConf(t *testing.T) {
	dir, restore := withTempOvData(t)
	defer restore()

	cases := []struct {
		name string
		conf string
		want bool
		ok   bool
	}{
		{"启用", "port 1194\nauth-user-pass-verify /bin/openvpn-auth via-env\n", true, true},
		{"免密", "port 1194\n#auth-user-pass-verify /bin/openvpn-auth via-env\n", false, true},
		{"无认证行", "port 1194\nproto udp\n", false, false},
	}
	for _, tc := range cases {
		t.Run(tc.name, func(t *testing.T) {
			if err := os.WriteFile(filepath.Join(dir, "server.conf"), []byte(tc.conf), 0600); err != nil {
				t.Fatal(err)
			}
			got, ok := authModeFromConf()
			if got != tc.want || ok != tc.ok {
				t.Fatalf("authModeFromConf=%v,%v want %v,%v", got, ok, tc.want, tc.ok)
			}
		})
	}
}

// getAuthMode 优先级：.auth_mode > server.conf > config.json。
func TestGetAuthModePriority(t *testing.T) {
	dir, restore := withTempOvData(t)
	defer restore()
	viper.Reset()
	defer viper.Reset()

	// 1) .auth_mode 存在时以它为准，即使 server.conf/config.json 不一致。
	os.WriteFile(filepath.Join(dir, ".auth_mode"), []byte("false"), 0600)
	os.WriteFile(filepath.Join(dir, "server.conf"), []byte("auth-user-pass-verify /bin/x via-env\n"), 0600)
	viper.Set("system.base.auth_user_pass", true)
	if getAuthMode() != false {
		t.Fatal(".auth_mode=false 应优先于 server.conf/config.json")
	}

	// 2) .auth_mode 缺失时从 server.conf 解析（尊重用户手改），并写回权威文件。
	os.Remove(filepath.Join(dir, ".auth_mode"))
	os.WriteFile(filepath.Join(dir, "server.conf"), []byte("#auth-user-pass-verify /bin/x via-env\n"), 0600)
	viper.Set("system.base.auth_user_pass", true) // config.json 是 true，但应以 server.conf 为准
	if getAuthMode() != false {
		t.Fatal(".auth_mode 缺失时应按 server.conf 注释状态解析为 false")
	}
	b, err := os.ReadFile(filepath.Join(dir, ".auth_mode"))
	if err != nil || string(b) != "false" {
		t.Fatalf("解析结果未写回 .auth_mode: %q err=%v", b, err)
	}

	// 3) 都没有时用 config.json 默认。
	os.Remove(filepath.Join(dir, ".auth_mode"))
	os.WriteFile(filepath.Join(dir, "server.conf"), []byte("port 1194\n"), 0600)
	viper.Set("system.base.auth_user_pass", true)
	if getAuthMode() != true {
		t.Fatal("无权威文件与认证行时应回退 config.json")
	}
}

// setAuthMode 应同时写 .auth_mode 和 config.json 镜像。
func TestSetAuthModeSyncsMirror(t *testing.T) {
	dir, restore := withTempOvData(t)
	defer restore()

	setAuthMode(false)
	b, _ := os.ReadFile(filepath.Join(dir, ".auth_mode"))
	if string(b) != "false" {
		t.Fatalf(".auth_mode=%q want false", b)
	}
	if viper.GetBool("system.base.auth_user_pass") != false {
		t.Fatal("config.json 镜像未同步为 false")
	}
}

// v1.2.0 真实根因：用户在线编辑习惯写 "# auth-user-pass-verify"（# 后有空格），
// 旧解析器只认 "#auth-user-pass-verify"（紧贴），导致手改被巡检改回默认。
func TestParseAuthDirectiveLoose(t *testing.T) {
	cases := []struct {
		line    string
		isAuth  bool
		enabled bool
		body    string
	}{
		{"auth-user-pass-verify /bin/x via-env", true, true, "/bin/x via-env"},
		{"#auth-user-pass-verify /bin/x via-env", true, false, "/bin/x via-env"},
		{"# auth-user-pass-verify /bin/x via-env", true, false, "/bin/x via-env"}, // 真实根因场景
		{"  #  auth-user-pass-verify /bin/x via-env", true, false, "/bin/x via-env"},
		{"## auth-user-pass-verify /bin/x via-env", true, false, "/bin/x via-env"},
		{"; auth-user-pass-verify /bin/x via-env", true, false, "/bin/x via-env"},
		{"AUTH-USER-PASS-VERIFY /bin/x via-env", true, true, "/bin/x via-env"},
		{"port 1194", false, false, ""},
		{"#auth-user-pass-verify-foo /bin/x", false, false, ""},
		{"# auth-user-pass", false, false, ""}, // 客户端指令，不是 verify
	}
	for _, tc := range cases {
		isAuth, enabled, body := parseAuthDirective(tc.line)
		if isAuth != tc.isAuth || enabled != tc.enabled || body != tc.body {
			t.Errorf("parseAuthDirective(%q) = (%v,%v,%q), want (%v,%v,%q)",
				tc.line, isAuth, enabled, body, tc.isAuth, tc.enabled, tc.body)
		}
	}
}

func TestAuthModeFromConfWithSpacedComment(t *testing.T) {
	dir, restore := withTempOvData(t)
	defer restore()
	// 用户手改：# 后带空格
	conf := "port 1194\n# auth-user-pass-verify /bin/openvpn-auth via-env\nverb 2\n"
	os.WriteFile(filepath.Join(dir, "server.conf"), []byte(conf), 0600)
	auth, ok := authModeFromConf()
	if !ok || auth != false {
		t.Fatalf("带空格注释应解析为 false,ok=true，得到 %v,%v", auth, ok)
	}
}
