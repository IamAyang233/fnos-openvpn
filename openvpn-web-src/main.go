package main

import (
	"bytes"
	"context"
	"crypto/rand"
	"crypto/subtle"
	"crypto/x509"
	"embed"
	"encoding/csv"
	"encoding/json"
	"encoding/pem"
	"fmt"
	"html/template"
	"io"
	"io/fs"
	"log"
	"net"
	"net/http"
	"os"
	"os/exec"
	"path/filepath"
	"regexp"
	"sort"
	"strconv"
	"strings"
	"time"

	"github.com/gavintan/gopkg/aes"
	"github.com/gavintan/gopkg/tools"
	"github.com/gin-contrib/sessions"
	gormsessions "github.com/gin-contrib/sessions/gorm"
	"github.com/gin-gonic/gin"
	"github.com/glebarez/sqlite"
	"github.com/patrickmn/go-cache"
	"github.com/robfig/cron/v3"
	"github.com/spf13/viper"
	"golang.org/x/crypto/bcrypt"
	"gorm.io/gorm"
	gLogger "gorm.io/gorm/logger"
)

type ClientData struct {
	ID             string  `json:"id"`
	Rip            string  `json:"rip"`
	Vip            string  `json:"vip"`
	Vip6           string  `json:"vip6"`
	RecvBytes      float64 `json:"recvBytes"`
	SendBytes      float64 `json:"sendBytes"`
	ConnDate       string  `json:"connDate"`
	OnlineTime     string  `json:"onlineTime"`
	Username       string  `json:"username"`
	CommonName     string  `json:"commonName"`
	IsNftBlacklist bool    `json:"isNftBlacklist"`
}

type ServerData struct {
	RunDate    string
	RunUnix    int64
	Status     string
	StatusDesc string
	Address    string
	Nclients   string
	BytesIn    string
	BytesOut   string
	Mode       string
	Version    string // OpenVPN 语义版本号（已裁掉编译平台/特性后缀）
	FpkVersion string // 本 FPK 自身版本
}

type ClientConfigData struct {
	Name      string  `json:"name"`
	FullName  string  `json:"fullName"`
	File      string  `json:"file"`
	Date      string  `json:"date"`
	Vip       string  `json:"vip"`
	Vip6      string  `json:"vip6"`
	RecvBytes float64 `json:"recvBytes"`
	SendBytes float64 `json:"sendBytes"`
	LastSeen  string  `json:"lastSeen"`
	Online    bool    `json:"online"`
}

type Params struct {
	Draw        int    `json:"draw" form:"draw"`
	Offset      int    `json:"offset" form:"offset"`
	Start       int    `json:"start" form:"start"`
	Limit       int    `json:"limit" form:"limit"`
	Length      int    `json:"length" form:"length"`
	OrderColumn string `json:"orderColumn" form:"orderColumn"`
	Order       string `json:"order" form:"order"`
	Search      string `json:"search" form:"search"`
	Qt          string `json:"qt" form:"qt"`
}

type CertData struct {
	Name      string `json:"name"`
	Type      string `json:"type"`
	Kind      string `json:"kind"` // 结构化类型：ca / server / client / crl（前端计数用，避免依赖中文 type）
	Revoked   bool   `json:"revoked"`
	Subject   string `json:"subject"`
	Issuer    string `json:"issuer"`
	NotBefore string `json:"notBefore"`
	NotAfter  string `json:"notAfter"`
	ExpiresIn string `json:"expiresIn"`
	Status    string `json:"status"`
	SerialNo  string `json:"serialNo"`
}

type ovpn struct {
	address string
}

var (
	// build.sh 用 -ldflags "-X main.version=<manifest version>" 注入；
	// 此处仅作兜底（漏注入时更新检测/反馈上报不至于报一个很旧的版本）。
	// 发版时请一并同步为 manifest 的版本号（v1.1.1）。
	version = "1.1.1"
	//go:embed templates
	FS embed.FS

	cc     = cache.New(5*time.Minute, 10*time.Minute)
	db     *gorm.DB
	logger = gLogger.New(
		log.New(os.Stdout, "[OPENVPN-WEB] "+time.Now().Format("2006-01-02 15:04:05.000")+" MAIN ", 0),
		gLogger.Config{
			SlowThreshold:             time.Second,
			LogLevel:                  gLogger.Error,
			IgnoreRecordNotFoundError: true,
			Colorful:                  true,
		},
	)
	ovData = os.Getenv("OVPN_DATA")
	conf   config

	// reInfoLine 预编译：sendCommand 读取循环内每次都要剥离 >INFO 心跳行，提到包级只编译一次
	reInfoLine = regexp.MustCompile(">INFO(.)*\r\n")
)

// protoLineRe / remotePortRe / remoteHostRe：下载客户端配置时动态修正协议、端口与主机地址。
// protoLineRe / remotePortRe 在 v1.0.58 引入（修正协议/端口）；remoteHostRe 在 v1.0.69 引入，
// 按 system.base.server_addr 重写 remote 主机，使“改服务器地址 → 重下载”自动生效。
var (
	protoLineRe  = regexp.MustCompile(`(?m)^proto .*$`)
	remotePortRe = regexp.MustCompile(`(?m)^remote (\S+) \d+$`)
	remoteHostRe = regexp.MustCompile(`(?m)^remote \S+ (\d+)$`)
)

// feedbackAPI 返回 PanDa 更新服务根地址（v1.0.68 起默认公网域名）。
// 应用是公开发布的，其他用户的 NAS 上没有本地 PanDa——必须走公网域名
// （www.aykeji.cn 反代到 PanDa，查询/反馈 API 均为公开白名单 + token 鉴权）。
// 可在设置页配置 system.base.feedback_api 覆盖（如内网部署可指 127.0.0.1:4700）。
// 子路径：更新查询 /api/app-update/<app>，Bug 反馈 /api/openvpn/feedback。
func feedbackAPI() string {
	if v := viper.GetString("system.base.feedback_api"); v != "" {
		return strings.TrimRight(v, "/")
	}
	return "https://www.aykeji.cn"
}

// feedbackToken 返回 Bug 反馈共享密钥（与 panda OPENVPN_FEEDBACK_TOKEN 对应，v1.0.63 起）。
func feedbackToken() string {
	if v := viper.GetString("system.base.feedback_token"); v != "" {
		return v
	}
	return "fnos-openvpn-feedback"
}

// collectAppLogs 收集应用诊断信息 + 日志（随 Bug 反馈提交，v1.0.63 起）。
// 日志策略（v1.0.66）：web_out.log 增长快（仪表盘轮询 ~140 行/分钟），固定尾部 N 行会被
// 正常访问日志冲掉——改为「最近错误上下文」：从尾部往前找最近的错误/失败标记，
// 从错误前 20 行截到末尾；找不到错误则取尾部 300 行；上限 1000 行。
func collectAppLogs() string {
	var sb strings.Builder
	fmt.Fprintf(&sb, "=== openvpn 应用诊断信息 ===\n")
	fmt.Fprintf(&sb, "版本: %s\n", version)
	fmt.Fprintf(&sb, "服务端: proto=%s port=%s\n", viper.GetString("openvpn.ovpn_proto"), viper.GetString("openvpn.ovpn_port"))
	fmt.Fprintf(&sb, "时间: %s\n\n", time.Now().Format("2006-01-02 15:04:05"))
	logErrRe := regexp.MustCompile(`(?i)error|denied|fail|panic|refused|timeout|异常|失败|超时`)
	tail := func(name string, maxLines, errCtx int) {
		p := filepath.Join(ovData, name)
		data, err := os.ReadFile(p)
		if err != nil {
			fmt.Fprintf(&sb, "--- %s: (无此日志) ---\n", name)
			return
		}
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		n := len(lines)
		start := 0
		// 从尾部往前（最多回溯 3000 行）找最近的错误标记
		for i := n - 1; i >= 0 && i >= n-3000; i-- {
			if logErrRe.MatchString(lines[i]) {
				start = i - errCtx
				if start < 0 {
					start = 0
				}
				break
			}
		}
		if start == 0 && n > maxLines {
			start = n - maxLines
		}
		if n-start > 1000 {
			start = n - 1000
		}
		seg := lines[start:]
		fmt.Fprintf(&sb, "--- %s (第 %d-%d 行，共 %d 行) ---\n%s\n", name, start+1, n, n, strings.Join(seg, "\n"))
	}
	tail("web_out.log", 300, 20)
	tail("helper_out.log", 100, 10)
	tail("vpn_out.log", 100, 30)
	// server.conf 仅含路径与端口（无密钥），附上便于定位配置类启动失败
	if data, err := os.ReadFile(filepath.Join(ovData, "server.conf")); err == nil {
		lines := strings.Split(strings.TrimRight(string(data), "\n"), "\n")
		if len(lines) > 60 {
			lines = lines[:60]
		}
		fmt.Fprintf(&sb, "--- server.conf (前 %d 行) ---\n%s\n", len(lines), strings.Join(lines, "\n"))
	} else {
		fmt.Fprintf(&sb, "--- server.conf: (无此文件) ---\n")
	}
	return sb.String()
}

// ovpnHelper 是证书/客户端生成辅助脚本（替代原 docker-entrypoint.sh 的调用，
// 适配纯 FPK 无 docker 环境）。可通过 OVPN_HELPER 环境变量覆盖路径。
// 兜底：用 TRIM_APPDEST 构造绝对路径——web 以 nobody 降权后经 sudo 执行，
// sudo 的 secure_path 不含 app/bin，相对路径会 "command not found / password required"
// （v1.0.56 添加客户端 500 的根因），必须用绝对路径匹配 sudoers 白名单。
var ovpnHelper = func() string {
	if v := os.Getenv("OVPN_HELPER"); v != "" {
		return v
	}
	if d := os.Getenv("TRIM_APPDEST"); d != "" {
		return d + "/bin/ovpn-helper.sh"
	}
	return "ovpn-helper.sh"
}()

// privCmd 返回可执行的命令与参数：Web 后端以 nobody 降权运行（上架合规），
// 但 helper（easyrsa 证书 / iptables NAT / nft）需要 root。
// 通过 service_postinst 配置的 sudoers 白名单（nobody → root NOPASSWD: ovpn-helper.sh + iptables*）执行。
// root 运行时（开发/兜底）不加前缀。用法：cmd, args := privCmd("ovpn-helper.sh", "ensure_nat");
// exec.Command(cmd, args...)。
func privCmd(cmd string, args ...string) (string, []string) {
	if os.Geteuid() != 0 {
		return "sudo", append([]string{"-n", cmd}, args...)
	}
	return cmd, args
}

// privExec 便捷封装：返回 *exec.Cmd（已带 sudo 前缀）。
func privExec(cmd string, args ...string) *exec.Cmd {
	c, a := privCmd(cmd, args...)
	return exec.Command(c, a...)
}

func (ov *ovpn) sendCommand(command string) (string, error) {
	var data string
	var sb strings.Builder

	conn, err := net.DialTimeout("tcp", ov.address, time.Second*3)
	if err != nil {
		logger.Error(context.Background(), err.Error())
		return data, err
	}

	defer conn.Close()

	conn.SetDeadline(time.Now().Add(time.Second * 3))
	conn.Write([]byte(fmt.Sprintf("%s\n", command)))

	for {
		buf := make([]byte, 1024)
		n, err := conn.Read(buf)

		if str := reInfoLine.ReplaceAllString(string(buf[:n]), ""); str != "" {
			sb.Write([]byte(str))
		}

		s := sb.String()
		// 响应完成判断：出现 SUCCESS/ERROR 标记，或读到 END 结束行，或连接断开。
		// 不能用 HasPrefix——TCP 分片时 >INFO 欢迎行可能被拆开，sb 前部会残留残片导致永远不匹配（曾造成 3s 死等超时）。
		if err != nil || strings.Contains(s, "SUCCESS:") || strings.Contains(s, "ERROR:") || strings.HasSuffix(s, "\r\nEND\r\n") {
			break
		}
	}

	data = strings.TrimPrefix(strings.TrimSuffix(strings.TrimSuffix(sb.String(), "\r\nEND\r\n"), "\r\n"), "SUCCESS: ")

	return data, nil
}

// reloadServices 收敛服务到当前磁盘配置：config.json → server.conf 同步、
// 重建 NAT/IP 转发（内存态）、通过管理口 SIGHUP 让 openvpn 重新加载。
// 「重启服务」按钮与「恢复备份」共用，保证恢复后自动生效。
func reloadServices(ov *ovpn) error {
	upadteOvpnConfig()
	if out, err := privExec(ovpnHelper, "ensure_nat").CombinedOutput(); err != nil {
		if len(out) == 0 {
			out = []byte(err.Error())
		}
		logger.Error(context.Background(), "ensure_nat: "+string(out))
	}
	_, err := ov.sendCommand("signal SIGHUP")
	return err
}

func (ov *ovpn) getClient() []ClientData {
	clients := make([]ClientData, 0)

	data, err := ov.sendCommand("status 3")
	if err != nil {
		return clients
	}

	for _, v := range strings.Split(data, "\r\n") {
		cdSlice := strings.Split(v, "\t")

		if cdSlice[0] == "CLIENT_LIST" {
			if len(cdSlice) < 11 {
				continue
			}
			recv, _ := strconv.ParseFloat(cdSlice[5], 64)
			send, _ := strconv.ParseFloat(cdSlice[6], 64)
			connDate, _ := time.ParseInLocation("2006-01-02 15:04:05", cdSlice[7], time.Local)

			rip := cdSlice[2]
			if strings.Count(cdSlice[2], ":") == 1 {
				rip = cdSlice[2][:strings.IndexByte(cdSlice[2], ':')]
			}

			cd := ClientData{
				Rip:            rip,
				Vip:            cdSlice[3],
				Vip6:           cdSlice[4],
				RecvBytes:      recv,
				SendBytes:      send,
				ConnDate:       cdSlice[7],
				Username:       cdSlice[9],
				CommonName:     cdSlice[1],
				ID:             cdSlice[10],
				OnlineTime:     (time.Duration(time.Now().Unix()-connDate.Unix()) * time.Second).String(),
				IsNftBlacklist: getNftTableSetElement("blacklist", cdSlice[3]) || getNftTableSetElement("blacklist", cdSlice[4]),
			}

			clients = append(clients, cd)
		}
	}

	return clients

}

// validClientName 校验客户端名称，仅允许字母/数字/下划线/连字符，长度 1-64。
// 防止路径遍历写（如 ../../etc/x）与 easyrsa 命令注入。
var clientNameRe = regexp.MustCompile(`^[a-zA-Z0-9_-]{1,64}$`)

func validClientName(name string) bool {
	return clientNameRe.MatchString(name)
}

// isCertNotFound 判断 easyrsa revoke 失败是否因证书本就不存在（空壳客户端 / 之前已吊销过）
func isCertNotFound(msg string) bool {
	lower := strings.ToLower(msg)
	return strings.Contains(lower, "not found") ||
		strings.Contains(lower, "no such") ||
		strings.Contains(lower, "no certificate") ||
		strings.Contains(lower, "has no cert") ||
		strings.Contains(lower, "unknown certificate") ||
		strings.Contains(lower, "nothing to revoke")
}

func (ov *ovpn) getServer() ServerData {
	var sd ServerData
	// FPK 版本是本地常量，不依赖管理接口——必须先赋值，避免任一管理命令失败时显示 "—"
	sd.FpkVersion = version

	data, err := ov.sendCommand("state")
	if err == nil {
		sateSlice := strings.Split(data, ",")
		if len(sateSlice) >= 3 {
			runDate, _ := strconv.ParseInt(sateSlice[0], 10, 64)
			sd.RunDate = time.Unix(runDate, 0).Format("2006-01-02 15:04:05")
			sd.RunUnix = runDate
			sd.Status = sateSlice[1]
			sd.StatusDesc = sateSlice[2]
			if len(sateSlice) >= 4 {
				sd.Address = sateSlice[3] // 对外地址取自管理接口，未配置时为空属正常
			}
		}
	}

	data, err = ov.sendCommand("load-stats")
	if err == nil {
		statsSlice := strings.Split(data, ",")
		for _, v := range statsSlice {
			statsKeySlice := strings.Split(v, "=")
			if len(statsKeySlice) < 2 {
				continue
			}
			switch statsKeySlice[0] {
			case "nclients":
				sd.Nclients = statsKeySlice[1]
			case "bytesin":
				in, _ := strconv.ParseFloat(statsKeySlice[1], 64)
				sd.BytesIn = tools.FormatBytes(in)
			case "bytesout":
				out, _ := strconv.ParseFloat(statsKeySlice[1], 64)
				sd.BytesOut = tools.FormatBytes(out)
			}
		}
	}

	data, err = ov.sendCommand("version")
	if err == nil {
		// 不同 OpenVPN 版本/权限环境下 management "version" 返回格式可能不同：
		// 优先按 "OpenVPN Version: " 前缀取，取不到则在整段返回里直接找 x.y.z。
		versionRe := regexp.MustCompile(`\d+\.\d+\.\d+`)
		for _, v := range strings.Split(data, "\n") {
			if strings.HasPrefix(v, "OpenVPN Version: ") {
				raw := strings.TrimPrefix(v, "OpenVPN Version: ")
				if m := versionRe.FindString(raw); m != "" {
					sd.Version = m
				} else {
					sd.Version = strings.TrimSpace(raw)
				}
				break
			}
		}
		if sd.Version == "" {
			sd.Version = versionRe.FindString(data)
		}
	}

	return sd
}

func (ov *ovpn) killClient(cid string) (bool, error) {
	// 兜底：cid 非数字（旧前端缓存或直连 API 传 common name）→ 从在线客户端查数字 Client ID
	if _, err := strconv.Atoi(cid); err != nil {
		for _, c := range ov.getClient() {
			if c.CommonName == cid {
				cid = c.ID
				break
			}
		}
	}
	data, err := ov.sendCommand(fmt.Sprintf("client-kill %s HALT", cid))
	if err != nil {
		return false, err
	}
	if strings.Contains(data, "SUCCESS") {
		return true, nil
	}
	if strings.Contains(data, "ERROR") {
		return false, fmt.Errorf("openvpn 拒绝断开: %s", strings.TrimSpace(strings.TrimPrefix(data, "ERROR: ")))
	}
	return false, fmt.Errorf("断开命令未确认（客户端可能已离线）")
}

// revokedSerials 解析 crl.pem，返回被吊销证书的序列号集合（十进制字符串，与 cert.SerialNumber.String() 对齐）。
// 无 CRL 文件或解析失败时返回空集合（不报错，仅意味“无吊销记录”）。
func revokedSerials(pkiDir string) map[string]bool {
	set := make(map[string]bool)
	crlPath := filepath.Join(pkiDir, "crl.pem")
	data, err := os.ReadFile(crlPath)
	if err != nil {
		return set
	}
	block, _ := pem.Decode(data)
	if block == nil {
		return set
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return set
	}
	for _, rc := range crl.RevokedCertificates {
		set[rc.SerialNumber.String()] = true
	}
	return set
}

func parseCrl(crlPath string) (*CertData, error) {
	crlData, err := os.ReadFile(crlPath)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(crlData)
	if block == nil {
		return nil, fmt.Errorf("无法解析证书文件")
	}

	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	expiresIn := crl.NextUpdate.Sub(now)

	var status string
	var expiresInStr string

	if now.After(crl.NextUpdate) {
		status = "已过期"
		expiresInStr = fmt.Sprintf("已过期 %d 天", int(now.Sub(crl.NextUpdate).Hours()/24))
	} else if expiresIn < 30*24*time.Hour {
		status = "即将过期"
		expiresInStr = fmt.Sprintf("%d 天后过期", int(expiresIn.Hours()/24))
	} else {
		status = "正常"
		expiresInStr = fmt.Sprintf("%d 天后过期", int(expiresIn.Hours()/24))
	}

	return &CertData{
		Name:      strings.TrimSuffix(filepath.Base(crlPath), filepath.Ext(crlPath)),
		Type:      "CRL证书",
		Kind:      "crl",
		Subject:   "",
		Issuer:    crl.Issuer.String(),
		NotBefore: crl.ThisUpdate.In(cst).Format("2006-01-02 15:04:05"),
		NotAfter:  crl.NextUpdate.In(cst).Format("2006-01-02 15:04:05"),
		ExpiresIn: expiresInStr,
		Status:    status,
		SerialNo:  "",
	}, nil
}

func parseCert(certPath string, revoked map[string]bool) (*CertData, error) {
	certData, err := os.ReadFile(certPath)
	if err != nil {
		return nil, err
	}

	block, _ := pem.Decode(certData)
	if block == nil {
		return nil, fmt.Errorf("无法解析证书文件")
	}

	cert, err := x509.ParseCertificate(block.Bytes)
	if err != nil {
		return nil, err
	}

	now := time.Now()
	expiresIn := cert.NotAfter.Sub(now)

	var status string
	var expiresInStr string

	if now.After(cert.NotAfter) {
		status = "已过期"
		expiresInStr = fmt.Sprintf("已过期 %d 天", int(now.Sub(cert.NotAfter).Hours()/24))
	} else if expiresIn < 30*24*time.Hour {
		status = "即将过期"
		expiresInStr = fmt.Sprintf("%d 天后过期", int(expiresIn.Hours()/24))
	} else {
		status = "正常"
		expiresInStr = fmt.Sprintf("%d 天后过期", int(expiresIn.Hours()/24))
	}

	certType := "客户端证书"
	certKind := "client"
	if cert.IsCA {
		certType = "CA证书"
		certKind = "ca"
	} else if strings.Contains(cert.Subject.CommonName, "server") {
		certType = "服务器证书"
		certKind = "server"
	}

	serial := cert.SerialNumber.String()
	isRevoked := revoked[serial]
	// 已吊销优先级最高：覆盖过期/正常等状态，让前端和列表一眼可见
	if isRevoked {
		status = "已吊销"
	}

	return &CertData{
		Name:      strings.TrimSuffix(filepath.Base(certPath), filepath.Ext(certPath)),
		Type:      certType,
		Kind:      certKind,
		Revoked:   isRevoked,
		Subject:   cert.Subject.String(),
		Issuer:    cert.Issuer.String(),
		NotBefore: cert.NotBefore.In(cst).Format("2006-01-02 15:04:05"),
		NotAfter:  cert.NotAfter.In(cst).Format("2006-01-02 15:04:05"),
		ExpiresIn: expiresInStr,
		Status:    status,
		SerialNo:  serial,
	}, nil
}

func getCerts(ovData string) []CertData {
	cers := make([]CertData, 0)
	pkiDir := filepath.Join(ovData, "pki")

	// 一次性构建吊销序列号集合，所有证书共用，避免重复解析 CRL
	revoked := revokedSerials(pkiDir)

	caPath := filepath.Join(pkiDir, "ca.crt")
	if cert, err := parseCert(caPath, revoked); err == nil {
		cers = append(cers, *cert)
	} else {
		logger.Error(context.Background(), err.Error())
	}

	crlPath := filepath.Join(pkiDir, "crl.pem")
	if cert, err := parseCrl(crlPath); err == nil {
		cers = append(cers, *cert)
	} else {
		logger.Error(context.Background(), err.Error())
	}

	issuedDir := filepath.Join(pkiDir, "issued")
	if files, err := os.ReadDir(issuedDir); err == nil {
		for _, file := range files {
			if strings.HasSuffix(file.Name(), ".crt") {
				certPath := filepath.Join(issuedDir, file.Name())
				if cert, err := parseCert(certPath, revoked); err == nil {
					cers = append(cers, *cert)
				} else {
					logger.Error(context.Background(), err.Error())
				}
			}
		}
	} else {
		logger.Error(context.Background(), err.Error())
	}

	return cers
}

// isValidPassword 密码策略（v1.0.40 按用户要求放宽）：管理员/用户密码统一至少 8 位即可。
func isValidPassword(pw string) bool {
	return len(pw) >= 8
}

// isValidServerAddr 校验“服务器地址”：允许 IPv4 / IPv6 / 合法域名(FQDN)。
// 此前用户把 nas.aykeji.cn 输成 nas.aykeji,cn（逗号），导致 DNS 解析失败、
// 客户端报“协议选择失败”。这里拒绝空格/逗号/中文标点等非法字符，避免手输错。
// IPv6 允许带或不带 []；host:port 形式（含冒号但非合法 IPv6）一律拒绝——端口是独立字段。
func isValidServerAddr(s string) bool {
	s = strings.TrimSpace(s)
	if s == "" {
		return false
	}
	// 拒绝任何空白字符
	if strings.ContainsAny(s, " \t\r\n") {
		return false
	}
	// IPv4
	if net.ParseIP(s) != nil && !strings.Contains(s, ":") {
		return true
	}
	// IPv6（允许带或不带 []）
	if strings.Contains(s, ":") {
		ip6 := s
		if strings.HasPrefix(s, "[") && strings.HasSuffix(s, "]") {
			ip6 = s[1 : len(s)-1]
		}
		return net.ParseIP(ip6) != nil
	}
	// 域名/FQDN：RFC 1123 标签（字母数字开头结尾，中间可含连字符）+ 点分隔。
	// 仅允许 [a-zA-Z0-9-.]，逗号 / 空格 / 中文等非法字符自然被拒。
	hostRe := regexp.MustCompile(`^[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)*$`)
	return hostRe.MatchString(s)
}

// isValidPort 校验 OpenVPN 监听端口：1–65535 的整数。
func isValidPort(s string) bool {
	n, err := strconv.Atoi(strings.TrimSpace(s))
	if err != nil || n < 1 || n > 65535 {
		return false
	}
	return true
}

func genRandomString(length int) string {
	const charset = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789"
	result := make([]byte, length)
	// 敏感密钥（secretKey / token / server_cn 等）均由此生成，必须用密码学安全 RNG
	if _, err := rand.Read(result); err != nil {
		// 极端降级：RNG 不可用时用首字符填充，保证不崩溃（安全性降级但避免 panic）
		for i := range result {
			result[i] = charset[0]
		}
		return string(result)
	}
	for i, b := range result {
		result[i] = charset[int(b)%len(charset)]
	}
	return string(result)
}

func IsLocalRequest(c *gin.Context) bool {
	ip, _, err := net.SplitHostPort(c.Request.RemoteAddr)
	if err != nil {
		return false
	}

	parsedIP := net.ParseIP(ip)
	if parsedIP == nil {
		return false
	}

	return parsedIP.IsLoopback()
}

func AuthMiddleWare() gin.HandlerFunc {
	return func(c *gin.Context) {
		session := sessions.Default(c)
		user := session.Get("user")

		// O-Token 特权通道：仅 openvpn 钩子（auth / connect 记录）使用，必须来自本机回环。
		// 安全加固（v1.0.98）：
		//   ① 此前用明文 `==` 比较，改用恒定时间比较（防时序侧信道）；
		//   ② token 为空时必须拒绝——否则攻击者不带 O-Token 头即可匹配空值直接通过；
		//   ③ 白名单收窄：/ovpn/firewall 被移出，钩子并不需要它，
		//      而它会经 privExec("nft",...) 增删 root 级防火墙规则，
		//      本机任意能读到 config.json 的进程即可操纵防火墙。
		if tok := viper.GetString("system.base.token"); tok != "" {
			if subtle.ConstantTimeCompare([]byte(c.GetHeader("O-Token")), []byte(tok)) == 1 {
				if c.Request.URL.Path == "/ovpn/login" || c.Request.URL.Path == "/ovpn/history" {
					if IsLocalRequest(c) {
						c.Next()
						return
					}
				}
			}
		}

		if user == nil {
			// 放行首页与登录页给未登录访问：fnOS 的“打开”检测会探测入口 URL（/），
			// 若返回 302 会被判定为未就绪（isOpen=false）。首页对未登录返回 200，
			// 由前端引导登录；其余受保护路由仍强制跳转 /login。
			if c.Request.URL.Path == "/" || c.Request.URL.Path == "/login" {
				c.Header("X-OVPN-Public", "1")
				c.Next()
				return
			}
			c.Redirect(302, "/login")
			c.Abort()
			return
		}

		if user, ok := user.(string); ok {
			if c.Request.URL.Path != "/" && !strings.HasPrefix(c.Request.URL.Path, "/client") && user != adminUsername {
				c.Redirect(302, "/")
				c.Abort()
				return
			}
		}

		c.Next()
	}
}

func init() {
	initConfig()
	loadConfig()
}

// gwResponseWriter 在 3xx 重定向响应中，把 Location 的 "/" 前缀重写为 GATEWAY_PREFIX，
// 使浏览器在 fnOS 统一网关 iframe 内正确跳转（HTTP 重定向场景；JSON 中的 redirect 字段由 redirPath 处理）。
type gwResponseWriter struct {
	http.ResponseWriter
	prefix string
}

func (w *gwResponseWriter) WriteHeader(code int) {
	if w.prefix != "" && code >= 300 && code < 400 {
		if loc := w.Header().Get("Location"); loc != "" && strings.HasPrefix(loc, "/") {
			w.Header().Set("Location", w.prefix+loc)
		}
	}
	w.ResponseWriter.WriteHeader(code)
}

func main() {
	ov := ovpn{
		address: ovManage,
	}

	// 统一网关支持：网关转发时【保留前缀】，后端需剥离前缀做路由，并对重定向 Location 加回前缀。
	// SOCKET_PATH 非空时额外监听 unix socket（由 fnOS 统一网关转发）。
	gwPrefix := os.Getenv("GATEWAY_PREFIX")
	// redirPath 为 JSON 响应中的 redirect 字段加回网关前缀（HTTP 重定向由 gwResponseWriter 处理）
	redirPath := func(p string) string {
		if gwPrefix != "" && strings.HasPrefix(p, "/") {
			return gwPrefix + p
		}
		return p
	}

	var err error
	db, err = gorm.Open(sqlite.Open(filepath.Join(ovData, "ovpn.db")+"?_pragma=foreign_keys(1)"), &gorm.Config{
		Logger: logger,
	})

	if err != nil {
		panic(err)
	}

	// v1.1.5：启动时按 config.json 修正一次 server.conf 的认证开关等受控项。
	// supervisor 的 ensure_server 可能用的是旧版 helper（无条件写 auth-user-pass-verify），
	// 这里以 config.json 为唯一真相源覆盖，保证重启后用户设置不丢失。
	upadteOvpnConfig()

	// v1.1.7：认证开关巡检——supervisor 的 ensure_server 可能在 web 修正之后再跑一次，
	// 覆盖 server.conf 的 auth 行。每 20s 以 .auth_mode 为权威校正一次并发 SIGHUP，
	// 保证 NAS 冷启动后无需人工干预也能保持用户的认证设置。
	go func() {
		ticker := time.NewTicker(20 * time.Second)
		defer ticker.Stop()
		for range ticker.C {
			wantAuth := getAuthMode()
			confPath := filepath.Join(ovData, "server.conf")
			raw, err := os.ReadFile(confPath)
			if err != nil {
				continue
			}
			body := ""
			authLine := ""
			for _, line := range strings.Split(string(raw), "\n") {
				if isAuth, _, b := parseAuthDirective(line); isAuth {
					body = b
					authLine = line
					break
				}
			}
			wantLine := "#auth-user-pass-verify " + body
			if wantAuth {
				wantLine = "auth-user-pass-verify " + body
			}
			// 语义一致即跳过（用解析出的启用状态比对，而非字符串——兼容 "# auth..." 带空格写法）
			if authLine == "" {
				continue
			}
			_, enabled, _ := parseAuthDirective(authLine)
			if enabled == wantAuth {
				continue
			}
			// 状态不一致：修正 + 通知 openvpn 重载
			var sb strings.Builder
			for _, line := range strings.Split(string(raw), "\n") {
				if isAuth, _, _ := parseAuthDirective(line); isAuth {
					sb.WriteString(wantLine)
				} else {
					sb.WriteString(line)
				}
				sb.WriteString("\n")
			}
			if err := os.WriteFile(confPath, []byte(sb.String()), 0600); err == nil {
				_, _ = ov.sendCommand("signal SIGHUP")
			}
		}
	}()

	c := cron.New()
	c.AddFunc("@daily", func() {
		err := History{}.Clear()
		if err != nil {
			logger.Error(context.Background(), err.Error())
		}
	})
	c.Start()

	store := gormsessions.NewStore(db, true, []byte(secretKey))

	db.AutoMigrate(&Group{})
	db.FirstOrCreate(&Group{Name: "Default", ParentID: nil})
	db.AutoMigrate(&User{}, &History{}, &Firewall{})

	// one-shot user fix: if ovData/.fixuser exists, enable (and optionally set the password of)
	// the listed users, then remove the flag. Format: one "username[:password]" per line.
	// The password written here uses the app's own AES(secretKey), identical to what
	// openvpn-auth decrypts on the client-auth path — so it round-trips correctly.
	if fb, ferr := os.ReadFile(filepath.Join(ovData, ".fixuser")); ferr == nil {
		for _, line := range strings.Split(strings.TrimSpace(string(fb)), "\n") {
			line = strings.TrimSpace(line)
			if line == "" {
				continue
			}
			parts := strings.SplitN(line, ":", 2)
			uname := strings.TrimSpace(parts[0])
			var fu User
			if derr := db.First(&fu, "username = ?", uname).Error; derr != nil {
				logger.Error(context.Background(), "fixuser: user not found: "+uname)
				continue
			}
			fu.IsEnable = true
			if len(parts) == 2 && strings.TrimSpace(parts[1]) != "" {
				fu.Password = strings.TrimSpace(parts[1]) // plain; BeforeSave encrypts with secretKey
			}
			if serr := db.Save(&fu).Error; serr != nil {
				logger.Error(context.Background(), "fixuser: save failed: "+serr.Error())
			} else {
				logger.Info(context.Background(), "fixuser: enabled user "+uname)
			}
		}
		os.Remove(filepath.Join(ovData, ".fixuser"))
	}

	r := gin.New()

	// 安全加固（v1.0.98）：gin 默认 trustedProxies 为 0.0.0.0/0 与 ::/0，
	// 即 ClientIP() 无条件采信 X-Forwarded-For —— 攻击者每请求换一个 XFF
	// 即可让登录失败计数与验证码阈值永远无法触发。这里只信任真实 RemoteAddr。
	// 注意：unix socket（统一网关）通道下 RemoteAddr 为空，此时 ClientIP() 返回 ""，
	// 限速改由 captcha.go 的 loginFailKey 按「anon + 用户名」兜底，不会退化成不计数。
	_ = r.SetTrustedProxies(nil)

	r.Use(gin.LoggerWithFormatter(func(param gin.LogFormatterParams) string {

		var statusColor, methodColor, resetColor string
		if param.IsOutputColor() {
			statusColor = param.StatusCodeColor()
			methodColor = param.MethodColor()
			resetColor = param.ResetColor()
		}

		if param.Latency > time.Minute {
			param.Latency = param.Latency.Truncate(time.Second)
		}
		return fmt.Sprintf("[OPENVPN-WEB] %v GIN |%s %3d %s| %13v | %15s |%s %-7s %s %#v\n%s",
			param.TimeStamp.Format("2006-01-02 15:04:05.000"),
			statusColor, param.StatusCode, resetColor,
			param.Latency,
			param.ClientIP,
			methodColor, param.Method, resetColor,
			param.Path,
			param.ErrorMessage,
		)
	}))

	r.Use(sessions.Sessions("user_session", store))

	r.Use(gin.Recovery())

	// 安全加固（v1.0.98）：补齐响应头（X-Frame-Options / CSP 等，此前 0 处）与 CSRF 校验。
	// CSRF 挂在 AuthMiddleWare 之前：未登录也要拦，避免登录接口被跨站提交。
	r.Use(SecurityHeaders())
	r.Use(CSRFMiddleWare())

	templ := template.Must(template.New("").ParseFS(FS, "templates/*.html"))
	r.SetHTMLTemplate(templ)
	f, _ := fs.Sub(FS, "templates/static")
	r.StaticFS("/static", http.FS(f))

	r.GET("/login", func(c *gin.Context) {
		c.HTML(http.StatusOK, "login.html", gin.H{})
	})

	r.POST("/login", func(c *gin.Context) {
		var err error

		cip := c.ClientIP()
		key := c.PostForm("c_key")
		dots := c.PostForm("c_dots")
		passcode := c.PostForm("passcode")
		// 先取用户名：限速键需要它做兜底（IP 在网关通道下恒为空）
		loginUser := strings.TrimSpace(c.PostForm("username"))

		// 安全加固（v1.0.98）：MFA 分支此前绕过人机验证（条件含 passcode == ""），
		// TOTP 空间仅 10^6，拿到密码后可无限撞库。现在两个分支一律纳入计数与验证码。
		n := getLoginFail(cip, loginUser)
		if n >= loginCaptchaThreshold {
			if key == "" && dots == "" {
				c.JSON(401, gin.H{"message": "需要进行人机验证", "needCaptcha": true})
				return
			}

			if !checkCaptcha(key, dots) {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "验证码错误"})
				return
			}
		}

		session := sessions.Default(c)
		remember7d := c.PostForm("remember7d")

		// 安全加固（v1.0.98）：显式设置 SameSite / Secure / Path。
		// 此前只设 HttpOnly 与 MaxAge → gorilla 不下发 SameSite 属性（依赖浏览器默认 Lax，
		// 旧浏览器与非浏览器 UA 不成立）、Secure 恒 false（HTTP 管理口明文传输）、
		// Path 为空回落 "/"（cookie 会随同域其它应用一起发送）。
		cookiePath := "/"
		if gwPrefix != "" {
			cookiePath = gwPrefix + "/"
		}
		if remember7d == "on" {
			session.Options(sessions.Options{
				HttpOnly: true,
				Secure:   isSecureRequest(c),
				SameSite: http.SameSiteStrictMode,
				Path:     cookiePath,
				MaxAge:   3600 * 24 * 7,
			})
		} else {
			session.Options(sessions.Options{
				HttpOnly: true,
				Secure:   isSecureRequest(c),
				SameSite: http.SameSiteStrictMode,
				Path:     cookiePath,
				MaxAge:   3600 * 1,
			})
		}

		var u User
		c.ShouldBind(&u)

		if u.Username == adminUsername {
			if dp, err := aes.AesDecrypt(adminPassword, secretKey); err == nil {
				if subtle.ConstantTimeCompare([]byte(dp), []byte(u.Password)) == 1 {
					passwd, _ := bcrypt.GenerateFromPassword([]byte("admin"), 12)
					viper.Set("system.base.admin_password", string(passwd))
					viper.WriteConfig()

					c.JSON(401, gin.H{"message": "检测到旧的密码加密格式已重置为默认密码，请使用默认密码admin登录后进行修改"})
					return
				}
			}

			if bcrypt.CompareHashAndPassword([]byte(adminPassword), []byte(u.Password)) == nil {
				session.Set("user", u.Username)
				session.Save()

				resetLoginFail(cip, loginUser)
				c.JSON(200, gin.H{"message": "登录成功", "redirect": redirPath("/admin")})
				return
			} else {
				err = fmt.Errorf("密码错误")
			}
		} else {
			if passcode != "" {
				// 安全加固（v1.0.98）：valid_user 此前是**全局单键**，
				// 并发登录时 A 的密码阶段结果会被 B 的 MFA 阶段消费（会话混淆）。
				// 改为按「用户名」分键，各自独立。
				if validUser, ok := cc.Get("valid_user:" + loginUser); ok {
					if u.Username == validUser.(string) {
						if ValidateMfa(passcode, u.Info().MfaSecret) {
							cc.Delete("valid_user:" + loginUser)
							session.Set("user", u.Username)
							session.Save()
							resetLoginFail(cip, loginUser)
							// 普通用户落地 /client：/ 会 302 回 /client，直接给终态避免多一跳
							c.JSON(200, gin.H{"message": "登录成功", "redirect": redirPath("/client")})
						} else {
							// MFA 失败同样计入失败次数（此前漏掉，撞 TOTP 无成本）
							setLoginFail(cip, loginUser)
							c.JSON(401, gin.H{"message": "MFA验证失败"})
						}

						return
					}
				}

				setLoginFail(cip, loginUser)
				c.JSON(401, gin.H{"message": "登录超时", "redirect": redirPath("/login")})
				return
			}

			if err = u.Login(false); err == nil {
				user := u.Info()
				if user.MfaSecret != "" {
					cc.Set("valid_user:"+loginUser, u.Username, 1*time.Minute)
					c.JSON(200, gin.H{"message": "需要MFA验证"})
					return
				}

				session.Set("user", u.Username)
				session.Save()

				resetLoginFail(cip, loginUser)

				c.JSON(200, gin.H{"message": "登录成功", "redirect": redirPath("/client"), "user": gin.H{"id": user.ID, "isFirstLogin": *user.IsFirstLogin}})
				return
			}
		}

		setLoginFail(cip, loginUser)

		c.JSON(401, gin.H{"message": err.Error()})
	})

	r.GET("/logout", func(c *gin.Context) {
		session := sessions.Default(c)
		session.Clear()
		session.Options(sessions.Options{MaxAge: -1})
		session.Save()
		c.Redirect(302, "/login")
	})

	r.GET("/captcha", func(c *gin.Context) {
		key, mBase64, tBase64, err := getCaptcha()
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			return
		}
		c.JSON(http.StatusOK, gin.H{"key": key, "master": mBase64, "thumb": tBase64})
	})

	r.Use(AuthMiddleWare())

	r.GET("/", func(c *gin.Context) {
		session := sessions.Default(c)
		if user, ok := session.Get("user").(string); ok {
			if user == adminUsername {
				c.Redirect(302, "/admin")
				return
			}

			// 已登录的普通用户直接去客户端状态页：/ 渲染的是管理界面（index.html），
			// 其仪表盘轮询 /api/bootstrap 会被 AuthMiddleWare 302 回 /，
			// 形成「/ → bootstrap 302 → /」的浏览器整页刷新循环（v1.0.98 后随 CSRF/302
			// opaqueredirect 处理表现为每秒刷新一次）。
			c.Redirect(302, "/client")
			return
		}

		// 未登录也返回新版管理界面（index.html），由前端 JS 检测 401 后引导登录；
		// 避免旧版 client.html 在登录前闪一下（老 Bootstrap UI 与新界面风格不一致）。
		c.HTML(http.StatusOK, "index.html", gin.H{
			"server":   ov.getServer(),
			"sysUser":  adminUsername,
			"ldapAuth": ldapAuth,
			"version":  "v" + version,
		})
	})

	// 客户端状态页（非管理员登录后的 / 原行为，保留兼容路径）
	r.GET("/client", func(c *gin.Context) {
		session := sessions.Default(c)
		if user, ok := session.Get("user").(string); ok {
			u := User{Username: user}.Info()
			if u.IsFirstLogin == nil || *u.IsFirstLogin {
				c.Redirect(302, "/login")
				return
			}
		}
		c.HTML(http.StatusOK, "client.html", conf.Client)
	})

	r.GET("/admin", func(c *gin.Context) {
		session := sessions.Default(c)
		if user, ok := session.Get("user").(string); ok {
			if user != adminUsername {
				c.Redirect(302, "/")
				return
			}
		}

		c.HTML(http.StatusOK, "index.html", gin.H{
			"server":   ov.getServer(),
			"sysUser":  adminUsername,
			"ldapAuth": ldapAuth,
			"version":  "v" + version,
		})
	})

	r.GET("/settings", func(c *gin.Context) {
		// 仅返回前端需要的非敏感字段，绝不下发密码/密钥/绑定口令
		c.JSON(http.StatusOK, gin.H{
			"system": gin.H{
				"base": gin.H{
					"server_addr":    viper.GetString("system.base.server_addr"),
					"web_port":       viper.GetString("system.base.web_port"),
					"admin_username": viper.GetString("system.base.admin_username"),
					"init_done":      viper.GetBool("system.base.init_done"),
				},
			},
			"openvpn": gin.H{
				"ovpn_port":        viper.GetInt("openvpn.ovpn_port"),
				"ovpn_proto":       viper.GetString("openvpn.ovpn_proto"),
				"ovpn_subnet":      viper.GetString("openvpn.ovpn_subnet"),
				"ovpn_max_clients": viper.GetInt("openvpn.ovpn_max_clients"),
				"ovpn_ipv6":        viper.GetBool("openvpn.ovpn_ipv6"),
				"ovpn_ipv6_listen": viper.GetBool("openvpn.ovpn_ipv6_listen"),
				"ovpn_subnet6":     viper.GetString("openvpn.ovpn_subnet6"),
				"ovpn_gateway":     viper.GetBool("openvpn.ovpn_gateway"),
				// v1.0.84：网关模式 DNS 必须返回给前端，否则保存后 loadSettings 拿不到真值、
				// 输入框回退默认值，表现为「点保存又变回去」
				"ovpn_push_dns1": viper.GetString("openvpn.ovpn_push_dns1"),
				"ovpn_push_dns2": viper.GetString("openvpn.ovpn_push_dns2"),
			},
		})
	})

	r.GET("/api/bootstrap", func(c *gin.Context) {
		// 兼容存量安装：init_done 历史上被 forbidden 挡住从未写入（恒 false），
		// 若 pki CA 已存在说明实际已完成初始化，视为已初始化，避免每次打开都自动弹向导。
		initDone := viper.GetBool("system.base.init_done")
		if !initDone {
			if st, err := os.Stat(filepath.Join(ovData, "pki", "ca.crt")); err == nil && !st.IsDir() {
				initDone = true
			}
		}
		c.JSON(http.StatusOK, gin.H{
			"init_done":        initDone,
			"server_addr":      viper.GetString("system.base.server_addr"),
			"admin_username":   viper.GetString("system.base.admin_username"),
			"ovpn_port":        viper.GetString("openvpn.ovpn_port"),
			"ovpn_proto":       viper.GetString("openvpn.ovpn_proto"),
			"ovpn_ipv6_listen": viper.GetBool("openvpn.ovpn_ipv6_listen"),
		})
	})

	r.POST("/settings", func(c *gin.Context) {
		c.Request.ParseForm()

		// 禁止通过 /settings 表单改写敏感/控制键，避免越权或系统失稳。
		// 注意：system.base.init_done 不能进 forbidden —— 初始化向导 finish() 依赖它，
		// 若被禁会导致 init_done 永远 false、每次打开都自动弹向导。
		forbidden := map[string]bool{
			"system.base.token":      true,
			"system.base.secret_key": true,
		}

		for k, vs := range c.Request.PostForm {
			if forbidden[k] {
				continue
			}
			val := vs[0]

			switch k {
			case "system.base.admin_password":
				if !isValidPassword(val) {
					c.JSON(http.StatusBadRequest, gin.H{"message": "管理员密码至少 8 位"})
					return
				}
				ep, _ := bcrypt.GenerateFromPassword([]byte(val), 12)
				val = string(ep)
			case "system.email.password":
				val, _ = aes.AesEncrypt(val, secretKey)
			case "system.base.max_duplicate_login":
				n, err := strconv.Atoi(val)
				if err != nil {
					n = 0
				}

				if n > 0 {
					cfg, err := initOvpnConfig()
					if err != nil {
						logger.Error(context.Background(), err.Error())
						return
					}

					statusLogPath := filepath.Join(ovData, "openvpn-status.log")
					if cfg.Get("status-version") != "3" || cfg.Get("status") != statusLogPath+" 1" {
						cfg.Set("status", statusLogPath+" 1")
						cfg.Set("status-version", "3")
						cfg.Save()

						ov.sendCommand("signal SIGHUP")
					}
				}
			case "openvpn.ovpn_subnet", "openvpn.ovpn_subnet6":
				ip, ipnet, err := net.ParseCIDR(val)
				if err != nil {
					c.JSON(http.StatusBadRequest, gin.H{"message": "子网格式不正确：" + val + "（应为 CIDR，如 10.8.0.0/24 或 fdaf:f178:e916:6dd0::/64）"})
					return
				}
				// v1.0.79：合法性校验——OpenVPN --server 只接受网段地址（主机位全 0）。
				// 填网关 IP（192.168.31.1/24）格式合法但 OpenVPN 启动即报
				// Options error: --server directive network/netmask combination is invalid → 启动失败。
				if !ip.Equal(ipnet.IP) {
					c.JSON(http.StatusBadRequest, gin.H{"message": "子网必须是网段地址（主机位全 0），如 192.168.31.0/24；不要填网关 IP（如 192.168.31.1/24）"})
					return
				}
			case "openvpn.ovpn_push_dns1", "openvpn.ovpn_push_dns2":
				if net.ParseIP(val) == nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "invalid IP address: " + val})
					return
				}
			case "system.base.server_addr":
				// v1.0.70：服务器地址合法性校验，拒绝逗号/空格/非法字符（如 nas.aykeji,cn 笔误）
				if !isValidServerAddr(val) {
					c.JSON(http.StatusBadRequest, gin.H{"message": "服务器地址格式不正确（仅支持 IPv4 / IPv6 / 域名，且不能含空格、逗号等非法字符）"})
					return
				}
			case "openvpn.ovpn_port":
				// v1.0.70：端口合法性校验，必须是 1–65535 的整数
				if !isValidPort(val) {
					c.JSON(http.StatusBadRequest, gin.H{"message": "端口必须是 1–65535 之间的整数"})
					return
				}
			case "openvpn.ovpn_proto":
				// v1.0.80：协议白名单校验——非法 proto 会写进 server.conf 导致 OpenVPN 启动失败
				if val != "udp" && val != "tcp" {
					c.JSON(http.StatusBadRequest, gin.H{"message": "协议仅支持 udp 或 tcp"})
					return
				}
			case "openvpn.ovpn_ipv6", "openvpn.ovpn_ipv6_listen", "openvpn.ovpn_gateway":
				// v1.0.80：布尔开关白名单校验，防止 API 直写非 true/false 值污染 config.json
				if val != "true" && val != "false" {
					c.JSON(http.StatusBadRequest, gin.H{"message": "开关仅支持 true/false"})
					return
				}
			}

			switch val {
			case "true":
				viper.Set(k, true)
			case "false":
				viper.Set(k, false)
			default:
				viper.Set(k, val)
			}
		}
		if err := viper.WriteConfig(); err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			return
		}

		c.JSON(http.StatusOK, gin.H{"message": "更新成功"})
	})

	r.POST("/email/send", func(c *gin.Context) {
		email := c.PostForm("email")
		subject := c.PostForm("subject")
		content := c.PostForm("content")

		err := sendEmail(email, subject, content)
		if err != nil {
			c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
		} else {
			c.JSON(http.StatusOK, gin.H{"message": "发送成功"})
		}
	})

	ovpn := r.Group("/ovpn")
	{
		ovpn.StaticFS("/download", http.Dir(filepath.Join(ovData, "clients")))

		// GET /ovpn/update —— 检测更新（转发 panda 主页 /api/app-update/openvpn，数据后台人工录入）
		ovpn.GET("/update", func(c *gin.Context) {
			api := strings.TrimRight(feedbackAPI(), "/")
			u := api + "/api/app-update/openvpn"
			resp, err := http.Get(u)
			if err != nil {
				c.JSON(http.StatusOK, gin.H{"ok": false, "error": "无法连接更新服务（" + api + "）: " + err.Error()})
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			var out map[string]interface{}
			if err := json.Unmarshal(body, &out); err != nil {
				c.JSON(http.StatusOK, gin.H{"ok": false, "error": "更新服务响应异常"})
				return
			}
			// current 覆盖为应用自身版本（panda 的 current 是最新发布版本）
			out["current"] = version
			c.JSON(http.StatusOK, out)
		})

		// GET /ovpn/sponsors —— 赞赏名单（同源代理 www.aykeji.cn/api/public/sponsors）。
		//  CSP 为 connect-src 'self'，前端不能直连外域；这里只挑 name/amount 两个
		//  字符串字段回传，杜绝把远端其它字段带进页面。
		ovpn.GET("/sponsors", func(c *gin.Context) {
			u := strings.TrimRight(feedbackAPI(), "/") + "/api/public/sponsors"
			client := &http.Client{Timeout: 8 * time.Second}
			resp, err := client.Get(u)
			if err != nil {
				c.JSON(http.StatusOK, gin.H{"ok": false, "sponsors": []interface{}{}})
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
			var raw struct {
				OK       bool `json:"ok"`
				Visible  bool `json:"visible"`
				Sponsors []struct {
					Name   string `json:"name"`
					Amount string `json:"amount"`
					Raw    string `json:"raw"`
				} `json:"sponsors"`
			}
			if json.Unmarshal(body, &raw) != nil || !raw.OK || raw.Sponsors == nil {
				c.JSON(http.StatusOK, gin.H{"ok": false, "sponsors": []interface{}{}})
				return
			}
			type sponsor struct {
				Name   string `json:"name"`
				Amount string `json:"amount"`
			}
			list := make([]sponsor, 0, len(raw.Sponsors))
			for _, s := range raw.Sponsors {
				name := strings.TrimSpace(s.Name)
				if name == "" {
					name = strings.TrimSpace(s.Raw)
				}
				if name == "" {
					name = "匿名支持者"
				}
				list = append(list, sponsor{Name: name, Amount: strings.TrimSpace(s.Amount)})
			}
			c.JSON(http.StatusOK, gin.H{"ok": true, "visible": raw.Visible, "sponsors": list})
		})

		// ---- 配置备份 / 一键恢复 ----
		// GET /ovpn/backup/info —— 备份概览（文件数/大小/临时快照状态），供 UI 展示
		ovpn.GET("/backup/info", func(c *gin.Context) {
			c.JSON(http.StatusOK, getBackupInfo())
		})

		// GET /ovpn/backup —— 实时流式生成 tar.gz 备份（不落盘，避免 clients/ StaticFS 暴露私钥）
		ovpn.GET("/backup", func(c *gin.Context) {
			name := fmt.Sprintf("openvpn-backup_%s_%s.tar.gz", version, time.Now().Format("20060102-1504"))
			c.Header("Content-Type", "application/gzip")
			c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", name))
			c.Header("Cache-Control", "no-cache")
			if err := writeBackup(ovData, version, c.Writer); err != nil {
				logger.Error(context.Background(), "backup: "+err.Error())
				// 响应头已发出，无法再改 JSON；记录日志并结束流。
				return
			}
		})

		// POST /ovpn/restore —— 上传备份包并一键恢复（校验 → 临时快照 → 覆盖 → 重载）
		ovpn.POST("/restore", func(c *gin.Context) {
			file, err := c.FormFile("file")
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"message": "请选择备份文件"})
				return
			}
			if file.Size <= 0 || file.Size > backupMaxTotal {
				c.JSON(http.StatusBadRequest, gin.H{"message": "备份文件大小异常"})
				return
			}
			src, err := file.Open()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "读取备份文件失败"})
				return
			}
			defer src.Close()

			tmp, err := os.MkdirTemp("", "ovpn-restore-*")
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "创建临时目录失败"})
				return
			}
			defer os.RemoveAll(tmp)

			entries, err := readAndValidateBackup(io.LimitReader(src, backupMaxTotal+1), tmp)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"message": "备份校验失败：" + err.Error()})
				return
			}

			// 恢复前留一份临时快照（单份），供出错时手工回滚
			if err := makePreRestoreSnapshot(version); err != nil {
				logger.Error(context.Background(), "pre-restore snapshot: "+err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": "创建恢复前快照失败，已中止恢复：" + err.Error()})
				return
			}
			if err := applyRestore(tmp, entries); err != nil {
				logger.Error(context.Background(), "restore: "+err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": "恢复失败：" + err.Error() + "（恢复前快照已保留为 .restore-undo.tar.gz）"})
				return
			}
			if err := reloadServices(&ov); err != nil {
				logger.Error(context.Background(), "restore reload: "+err.Error())
				c.JSON(http.StatusOK, gin.H{"message": "配置已恢复，但服务重载失败，请手动点击「重启服务」", "warning": err.Error()})
				return
			}
			// 恢复成功后必须重启 web 进程：session store（gormsessions）在启动时绑定了
			// 旧的 *gorm.DB 与旧 secretKey，而恢复替换了 ovpn.db 与 config.json，
			// 继续用旧 store 会导致登录写不进 session（Set-Cookie 缺失、永远登不上）。
			// supervisor 的 run_web 保活循环会自动把本进程拉起，届时 db/secretKey/store 全部重建。
			// 先发送响应，再异步退出，保证客户端能收到成功消息。
			go func() {
				time.Sleep(500 * time.Millisecond)
				os.Exit(0)
			}()
			c.JSON(http.StatusOK, gin.H{"message": "恢复成功，服务正在重新加载，请稍候用备份中的管理员密码重新登录。"})
		})

		// POST /ovpn/feedback —— Bug 反馈（收集日志 + 转发 panda 主页 /api/openvpn/feedback）
		ovpn.POST("/feedback", func(c *gin.Context) {
			title := c.PostForm("title")
			if strings.TrimSpace(title) == "" {
				c.JSON(http.StatusBadRequest, gin.H{"message": "请填写反馈标题"})
				return
			}
			logs := ""
			if c.PostForm("include_logs") == "true" {
				logs = collectAppLogs()
			}
			payload, _ := json.Marshal(map[string]string{
				"version":     version,
				"category":    c.PostForm("category"),
				"title":       title,
				"description": c.PostForm("description"),
				"contact":     c.PostForm("contact"),
				"logs":        logs,
			})
			req, err := http.NewRequest("POST", strings.TrimRight(feedbackAPI(), "/")+"/api/openvpn/feedback", bytes.NewReader(payload))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			req.Header.Set("Content-Type", "application/json")
			req.Header.Set("X-Feedback-Token", feedbackToken())
			resp, err := http.DefaultClient.Do(req)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "反馈服务不可达: " + err.Error()})
				return
			}
			defer resp.Body.Close()
			body, _ := io.ReadAll(resp.Body)
			var out map[string]interface{}
			if err := json.Unmarshal(body, &out); err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "反馈服务响应异常"})
				return
			}
			if ok, _ := out["ok"].(bool); !ok {
				c.JSON(http.StatusInternalServerError, gin.H{"message": fmt.Sprintf("反馈提交失败: %v", out["error"])})
				return
			}
			c.JSON(http.StatusOK, gin.H{"message": "反馈已提交，感谢！", "id": out["id"]})
		})

		ovpn.POST("/server", func(c *gin.Context) {
			a := c.PostForm("action")

			switch a {
			case "settings":
				k := c.PostForm("key")
				v := c.PostForm("value")

				if k == "auth-user" {
					msg := "停用"
					if v == "true" {
						msg = "启用"
					}
					// v1.1.8：统一走 setAuthMode（.auth_mode + config.json 镜像），收敛写入路径。
					want := v == "true"
					setAuthMode(want)

					confPath := filepath.Join(ovData, "server.conf")
					raw, rerr := os.ReadFile(confPath)
					if rerr != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"message": "读取 server.conf 失败: " + rerr.Error()})
						return
					}
					var sb strings.Builder
					for _, line := range strings.Split(string(raw), "\n") {
						if isAuth, _, body := parseAuthDirective(line); isAuth {
							if want {
								sb.WriteString("auth-user-pass-verify " + body)
							} else {
								sb.WriteString("#auth-user-pass-verify " + body)
							}
						} else {
							sb.WriteString(line)
						}
						sb.WriteString("\n")
					}
					if werr := os.WriteFile(confPath, []byte(sb.String()), 0600); werr != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"message": "写 server.conf 失败: " + werr.Error()})
						return
					}

					// 通知 openvpn 重载；失败不影响保存（下次重启会按 config.json 重建）
					_, _ = ov.sendCommand("signal SIGHUP")
					c.JSON(http.StatusOK, gin.H{"message": fmt.Sprintf("%s用户认证成功", msg)})
				}
			case "renewCert":
				day := c.PostForm("day")

				// v1.0.80：续期天数合法性校验（正整数 1–3650），防止非法值传给 helper 导致 openssl 失败
				nDay, err := strconv.Atoi(day)
				if err != nil || nDay < 1 || nDay > 3650 {
					c.JSON(http.StatusBadRequest, gin.H{"message": "续期天数必须是 1–3650 之间的整数"})
					return
				}

				cmd := privExec(ovpnHelper, "renewcert", day)
				if out, err := cmd.CombinedOutput(); err != nil {
					if len(out) == 0 {
						out = []byte(err.Error())
					}
					logger.Error(context.Background(), string(out))
					c.JSON(http.StatusInternalServerError, gin.H{"message": "更新证书失败"})
					return
				}

				ov.sendCommand("signal SIGHUP")
				c.JSON(http.StatusOK, gin.H{"message": "更新证书成功"})
			case "restartSrv":
				// 完整重启语义：① config.json → server.conf 增量同步（保留手动编辑行）；
				// ② ensure_nat 重建 NAT/IP 转发（内存态，重启即失）；③ SIGHUP 让 openvpn 加载新配置。
				if err := reloadServices(&ov); err != nil {
					logger.Error(context.Background(), err.Error())
					c.JSON(http.StatusInternalServerError, gin.H{"message": "重启服务失败"})
					return
				}
				c.JSON(http.StatusOK, gin.H{"message": "重启服务成功"})
			case "getConfig":
				data, err := os.ReadFile(filepath.Join(ovData, "server.conf"))
				if err != nil {
					logger.Error(context.Background(), err.Error())
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				c.JSON(http.StatusOK, gin.H{"content": string(data)})
			case "updateConfig":
				content := c.PostForm("content")

				// 现在做三层校验：危险指令拒绝、基础设施指令只能原样继承不可改写、
				// 常规指令需在白名单内。以磁盘上现有 server.conf 为继承基准，
				// 因此"打开配置不改直接保存"不会被拒（pinned 行值一致即放行）。
				confPath := filepath.Join(ovData, "server.conf")
				current, _ := os.ReadFile(confPath) // 读失败按空基准处理（首次写入）

				if badLine, reason := validateServerConf(content, string(current)); badLine > 0 {
					logger.Error(context.Background(), "server.conf 校验拒绝: "+reason)
					c.JSON(http.StatusBadRequest, gin.H{"message": "配置未保存：" + reason})
					return
				}

				file, err := os.OpenFile(confPath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0600)
				if err != nil {
					logger.Error(context.Background(), err.Error())
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}
				defer file.Close()

				_, err = file.WriteString(content)
				if err != nil {
					logger.Error(context.Background(), err.Error())
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}
				file.Close()

				// v1.1.8：在线编辑是用户关闭「客户端密码验证」的实际路径（本应用无独立开关 UI）。
				// 保存后从新 server.conf 解析认证行状态，反向同步到 .auth_mode + config.json，
				// 否则 20s 巡检会用旧权威值把用户手改的注释行改回去，表现为「重启后被重置」。
				if auth, ok := authModeFromConf(); ok {
					setAuthMode(auth)
				}
				// 让本次编辑的认证状态立即生效（含 SIGHUP），无需手动点重启服务。
				_, _ = ov.sendCommand("signal SIGHUP")

				c.JSON(http.StatusOK, gin.H{"message": "配置更新成功"})
			default:
				c.JSON(http.StatusUnprocessableEntity, gin.H{"message": "未知操作"})
			}

		})

		ovpn.POST("/kill", func(c *gin.Context) {
			cid := c.PostForm("cid")
			ok, err := ov.killClient(cid)
			if err != nil || !ok {
				msg := "断开失败"
				if err != nil {
					msg = err.Error()
				}
				c.JSON(http.StatusInternalServerError, gin.H{"message": msg})
				return
			}
			c.JSON(http.StatusOK, gin.H{"code": http.StatusOK})
		})

		// v1.2.0：特权状态接口。直接执行 helper 的 check-privilege（不加 sudo）——
		// 它按当前进程身份报告真实权限：root 版 web 虽降权 nobody，但 supervisor 已用 root
		// 准备好 TUN/nft，这里用 sudo -n 复核授权后的真实能力；package 版未授权时 sudo -n 失败，
		// 退回直接执行拿到 NOTREADY 原因。两种路径都返回稳定 JSON 供前端显示。
		ovpn.GET("/privilege", func(c *gin.Context) {
			runCheck := func() (string, error) {
				out, err := privExec(ovpnHelper, "check-privilege").CombinedOutput()
				return strings.TrimSpace(string(out)), err
			}
			out, err := runCheck()
			// sudo -n 失败（未授权）时，用非 sudo 再跑一次拿明细原因
			if err != nil && os.Geteuid() != 0 {
				out2, _ := exec.Command(ovpnHelper, "check-privilege").CombinedOutput()
				if strings.TrimSpace(string(out2)) != "" {
					out, err = strings.TrimSpace(string(out2)), nil
				}
			}
			ready := strings.HasPrefix(out, "READY")
			reason := ""
			if strings.HasPrefix(out, "NOTREADY:") {
				reason = strings.TrimPrefix(strings.Split(out, "\n")[0], "NOTREADY:")
			}
			mode := "package"
			if os.Geteuid() == 0 {
				mode = "root"
			} else if ready {
				mode = "authorized"
			}
			c.JSON(http.StatusOK, gin.H{"ready": ready, "mode": mode, "reason": reason, "raw": out})
		})

		ovpn.GET("/firewall", FirewallHandler)
		ovpn.POST("/firewall", FirewallHandler)
		ovpn.PATCH("/firewall", FirewallHandler)
		ovpn.DELETE("/firewall/:id", FirewallHandler)

		ovpn.POST("/login", func(c *gin.Context) {
			var u User
			c.ShouldBind(&u)
			u.OvpnConfig = c.PostForm("common_name")

			err := u.Login(true)
			if err != nil {
				c.JSON(http.StatusUnauthorized, gin.H{"message": err.Error()})
			} else {
				c.JSON(http.StatusOK, gin.H{"message": "登录成功"})
			}
		})

		ovpn.GET("/online-client", func(c *gin.Context) {
			// 已配置客户端总数：按 pki 中客户端证书数（Kind=client）统计，作为仪表盘「在线/总数」分母。
			// 勿用 clients/ 下载目录条目数——该目录可能混入杂项/调试残留文件，会污染计数。
			total := 0
			for _, cert := range getCerts(ovData) {
				if cert.Kind == "client" {
					total++
				}
			}
			c.JSON(http.StatusOK, gin.H{"server": ov.getServer(), "clients": ov.getClient(), "total": total, "today": History{}.TodayCount()})
		})

		ovpn.GET("/group", func(c *gin.Context) {
			var g Group
			c.JSON(http.StatusOK, g.All())
		})

		ovpn.GET("/group/:id", func(c *gin.Context) {
			var g Group
			c.JSON(http.StatusOK, g.Get(c.Param("id")))
		})

		ovpn.GET("/group/:id/users", func(c *gin.Context) {
			var auth bool
			var g Group

			gid := c.Param("id")

			// 与服务端统一读 .auth_mode 权威源（v1.1.8）：避免 config.json 镜像未同步时
			// 客户端配置与服务端实际认证行为不一致。
			auth = getAuthMode()

			users := g.GetUsers(gid)
			// 累计流量 = 历史会话汇总 + 当前在线会话实时值（下线后不归零）
			histUser := History{}.TrafficByUsername()
			for i := range users {
				if t, ok := histUser[users[i].Username]; ok {
					users[i].RecvBytes = t.Recv
					users[i].SendBytes = t.Sent
				}
			}

			// 关联在线流量：按用户名匹配当前连接的客户端，累计收发字节
			if online := ov.getClient(); len(online) > 0 {
				byUser := make(map[string]ClientData, len(online))
				for _, c := range online {
					if c.Username != "" {
						byUser[c.Username] = c
					}
				}
				for i := range users {
					if c, ok := byUser[users[i].Username]; ok {
						users[i].RecvBytes += c.RecvBytes
						users[i].SendBytes += c.SendBytes
						users[i].Online = true
					}
				}
			}
			c.JSON(http.StatusOK, gin.H{"users": users, "authUser": auth})
		})

		ovpn.POST("/group", func(c *gin.Context) {
			var g Group
			c.ShouldBind(&g)

			err := g.Create()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{"message": "添加成功"})
		})

		ovpn.PATCH("/group", func(c *gin.Context) {
			var g Group
			c.ShouldBind(&g)

			if config, ok := c.Request.PostForm["config"]; ok {
				if config[0] == "" {
					db.Model(&g).Update("config", nil)
				}
			}

			err := g.Update()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			// 分组配置（含「全局代理 redirect-gateway」等）变更后同步 NAT，
			// 使「全局网关关 + 分组全隧道」无需手动重启即可访问互联网（修复 v1.0.89）。
			if out, err := privExec(ovpnHelper, "ensure_nat").CombinedOutput(); err != nil {
				if len(out) == 0 {
					out = []byte(err.Error())
				}
				logger.Error(context.Background(), "group ensure_nat: "+string(out))
			}

			c.JSON(http.StatusOK, gin.H{"message": "更新成功"})
		})

		ovpn.DELETE("/group/:id", func(c *gin.Context) {
			var g Group
			c.ShouldBind(&g)

			err := g.Delete(c.Param("id"))
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{"message": "删除成功"})
		})

		ovpn.GET("/user", func(c *gin.Context) {
			var u User

			username := c.Query("username")
			if username != "" {
				u.Username = username
			}

			c.JSON(http.StatusOK, u.Info())
		})

		ovpn.GET("/user/:id", func(c *gin.Context) {
			var u User
			c.JSON(http.StatusOK, u.Get(c.Param("id")))
		})

		r.GET("/user/template", func(c *gin.Context) {
			c.Header("Content-Type", "text/csv")
			c.Header("Content-Disposition", "attachment; filename=user_template.csv")

			c.Writer.Write([]byte{0xEF, 0xBB, 0xBF})

			writer := csv.NewWriter(c.Writer)
			defer writer.Flush()

			writer.Write([]string{"username", "password", "name", "email", "is_enable", "expire_date", "ip_addr", "ovpn_config"})
			writer.Write([]string{"zhangsan", "123456", "张三", "zhangsan@example.com", "1", "2025-12-01/00:00:00", "10.8.0.222", "tt-gz.ovpn"})
			writer.Write([]string{"lisi", "123456", "李四", "lisi@example.com", "0", "", "", "tt-sh.ovpn"})
		})

		ovpn.GET("/user/export", func(c *gin.Context) {
			gid := c.Query("gid")

			fileName := fmt.Sprintf("user_%s.csv", time.Now().Format("20060102150405"))

			c.Header("Content-Type", "text/csv; charset=utf-8")
			c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", fileName))
			c.Header("Cache-Control", "no-cache")

			c.Writer.Write([]byte{0xEF, 0xBB, 0xBF})

			writer := csv.NewWriter(c.Writer)
			header := []string{"ID", "用户名", "密码", "姓名", "节点", "启用", "过期时间", "IP地址", "配置文件", "MFA", "创建时间"}
			if err := writer.Write(header); err != nil {
				logger.Error(context.Background(), err.Error())
				return
			}
			writer.Flush()

			gQuery := db.Model(&Group{}).
				Select("id").
				Where(`
				parent_id = ?
				OR EXISTS (
					SELECT 1 FROM `+"`group`"+`
					WHERE id = ? AND parent_id IS NULL
				)
				`, gid, gid)

			rows, err := db.Model(&User{}).Where("gid = ? OR gid IN (?)", gid, gQuery).Rows()
			if err != nil {
				return
			}
			defer rows.Close()

			for rows.Next() {
				var u User
				var g Group

				db.ScanRows(rows, &u)

				enable := "0"
				if u.IsEnable {
					enable = "1"
				}

				record := []string{
					strconv.Itoa(int(u.ID)),
					u.Username,
					"******", // 密码脱敏，不导出明文
					u.Name,
					g.Get(strconv.Itoa(int(u.Gid))).Name,
					enable,
					u.ExpireDate,
					u.IpAddr,
					u.OvpnConfig,
					"", // MFA 密钥不导出
					u.CreatedAt.Format("2006-01-02 15:04:05"),
				}

				if err := writer.Write(record); err != nil {
					logger.Error(context.Background(), err.Error())
					return
				}
			}
			writer.Flush()

			if err := writer.Error(); err != nil {
				logger.Error(context.Background(), err.Error())
			}
		})

		ovpn.POST("/user", func(c *gin.Context) {
			var u User
			c.ShouldBind(&u)

			file, err := c.FormFile("file")
			if err != nil {
				if strings.Contains(err.Error(), "no such file") {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "没有上传文件"})
					return
				}
			} else {
				gid := c.PostForm("gid")
				f, _ := file.Open()

				defer f.Close()

				reader := csv.NewReader(f)

				header, err := reader.Read()
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				if len(header) != 8 {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "导入文件格式错误"})
					return
				}

				for {
					record, err := reader.Read()
					if err == io.EOF {
						break
					}

					if err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
						return
					}

					enable := record[4] == "1"
					gid64, err := strconv.ParseUint(gid, 10, 64)
					u := User{
						Username:   record[0],
						Password:   record[1],
						Name:       record[2],
						Email:      record[3],
						IsEnable:   enable,
						ExpireDate: strings.Replace(record[5], "/", " ", 1),
						IpAddr:     record[6],
						OvpnConfig: record[7],
						Gid:        uint(gid64),
					}

					err = u.Create()
					if err != nil {
						c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
						return
					}
				}

				c.JSON(http.StatusOK, gin.H{"message": "导入用户成功"})
				return
			}

			if isFirstLogin, ok := c.Request.PostForm["isFirstLogin"]; ok {
				val := isFirstLogin[0] == "true"
				u.IsFirstLogin = &val
			}

			err = u.Create()
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			} else {
				sendNotifyEmail := c.PostForm("sendNotifyEmail")
				if sendNotifyEmail == "true" {
					go func() {
						var tpl *template.Template
						var buf bytes.Buffer

						tpl, err = template.ParseFS(FS, "templates/email.html")
						if err == nil {
							err = tpl.Execute(&buf, struct {
								Type     string
								Name     string
								Username string
								Password string
								SiteUrl  string
							}{
								Type:     "addUser",
								Name:     u.Name,
								Username: u.Username,
								Password: c.PostForm("password"),
								SiteUrl:  viper.GetString("system.base.site_url"),
							})
						}

						if err != nil {
							logger.Error(context.Background(), err.Error())
							return
						}

						sendEmail(u.Email, "用户开通通知", buf.String())
					}()
				}

				c.JSON(http.StatusOK, gin.H{"message": "添加用户成功"})
			}
		})

		ovpn.PATCH("/user", func(c *gin.Context) {
			// 手动解析请求体，兼容 axios 默认的 JSON 提交与表单提交两种方式。
			// 旧实现用 c.ShouldBind(&u) 在 PATCH+JSON 场景下绑定失败，导致 u.ID=0、
			// Update() 命中 0 行 —— 密码重置与启用/禁用全部静默失效。
			fields := map[string]string{}

			ct := c.ContentType()
			if strings.HasPrefix(ct, "application/json") {
				if b, _ := io.ReadAll(c.Request.Body); len(b) > 0 {
					var j map[string]interface{}
					if json.Unmarshal(b, &j) == nil {
						for k, v := range j {
							switch val := v.(type) {
							case string:
								fields[k] = val
							case bool:
								fields[k] = strconv.FormatBool(val)
							case float64:
								fields[k] = strconv.FormatFloat(val, 'f', -1, 64)
							default:
								fields[k] = fmt.Sprintf("%v", val)
							}
						}
					}
				}
			} else {
				c.Request.ParseForm()
				for k := range c.Request.PostForm {
					fields[k] = c.Request.PostFormValue(k)
				}
				if c.Request.MultipartForm != nil {
					for k, v := range c.Request.MultipartForm.Value {
						if len(v) > 0 {
							fields[k] = v[0]
						}
					}
				}
			}

			idStr, ok := fields["id"]
			if !ok || idStr == "" {
				c.JSON(http.StatusBadRequest, gin.H{"message": "缺少用户ID"})
				return
			}
			uid, err := strconv.ParseUint(idStr, 10, 64)
			if err != nil {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法用户ID"})
				return
			}

			var exist User
			if r := db.First(&exist, uid); r.Error != nil {
				c.JSON(http.StatusNotFound, gin.H{"message": "用户不存在"})
				return
			}

			updates := map[string]interface{}{}
			if v, ok := fields["password"]; ok && v != "" {
				ep, e := aes.AesEncrypt(v, secretKey)
				if e != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "密码加密失败"})
					return
				}
				updates["password"] = ep
			}
			if v, ok := fields["isEnable"]; ok && v != "" {
				updates["is_enable"] = (v == "true" || v == "1")
			}
			if v, ok := fields["expireDate"]; ok {
				if v == "" {
					updates["expire_date"] = nil
				} else {
					updates["expire_date"] = v
				}
			}
			if v, ok := fields["ipAddr"]; ok {
				if v == "" {
					updates["ip_addr"] = nil
				} else {
					updates["ip_addr"] = v
				}
			}
			if v, ok := fields["name"]; ok {
				updates["name"] = v
			}
			if v, ok := fields["email"]; ok {
				updates["email"] = v
			}
			if v, ok := fields["ovpnConfig"]; ok {
				updates["ovpn_config"] = v
			}
			if v, ok := fields["gid"]; ok && v != "" {
				if gid, e := strconv.ParseUint(v, 10, 64); e == nil {
					updates["gid"] = gid
				}
			}

			if len(updates) == 0 {
				c.JSON(http.StatusOK, gin.H{"message": "用户更新成功"})
				return
			}

			if err := db.Model(&User{}).Where("id = ?", uid).Updates(updates).Error; err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			// 仅当本次包含密码重置时才发送通知邮件
			if _, isReset := updates["password"]; isReset {
				if fields["sendNotifyEmail"] == "true" {
					go func() {
						var cu User
						db.First(&cu, uid)

						if cu.Email != "" {
							var tpl *template.Template
							var buf bytes.Buffer

							tpl, err = template.ParseFS(FS, "templates/email.html")
							if err == nil {
								err = tpl.Execute(&buf, struct {
									Type     string
									Name     string
									Username string
									Password string
									SiteUrl  string
								}{
									Type:     "resetPass",
									Name:     cu.Name,
									Username: cu.Username,
									Password: fields["password"],
									SiteUrl:  viper.GetString("system.base.site_url"),
								})
							}

							if err != nil {
								logger.Error(context.Background(), err.Error())
								return
							}

							sendEmail(cu.Email, "用户密码重置通知", buf.String())
						} else {
							logger.Error(context.Background(), "发送邮件通知失败，用户没有配置邮箱地址")
						}
					}()
				}
			}

			c.JSON(http.StatusOK, gin.H{"message": "用户更新成功"})
		})

		ovpn.DELETE("/user/:id", func(c *gin.Context) {
			var u User
			id := c.Param("id")

			err := u.Delete(id)
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			} else {
				c.JSON(http.StatusOK, gin.H{"message": "删除用户成功"})
			}
		})

		ovpn.GET("/client", func(c *gin.Context) {
			c.Header("Cache-Control", "no-store")
			clients := make([]ClientConfigData, 0)

			files, _ := os.ReadDir(filepath.Join(ovData, "clients"))
			for _, file := range files {
				// 只把 .ovpn 文件当作客户端配置；clients 目录里可能残留
				// server.conf 副本(.conf)、config.json 副本(.json)、日志(.log)等，
				// 这些不是客户端，误列会导致“删除后还在”的假象。
				if file.IsDir() || filepath.Ext(file.Name()) != ".ovpn" {
					continue
				}
				finfo, _ := file.Info()

				f := ClientConfigData{
					Name:     strings.TrimSuffix(file.Name(), filepath.Ext(file.Name())),
					FullName: file.Name(),
					File:     fmt.Sprintf("/ovpn/download/%s", file.Name()),
					Date:     finfo.ModTime().Local().Format("2006-01-02 15:04:05"),
				}
				clients = append(clients, f)
			}

			sort.Slice(clients, func(i, j int) bool {
				return clients[i].Date < clients[j].Date
			})

			// 累计流量 = 历史会话汇总(history 表) + 当前在线会话实时值。
			// 这样客户端下线后统计不会归零，仍展示历史累计。
			hist := History{}.TrafficByCommonName()
			for i := range clients {
				if t, ok := hist[clients[i].Name]; ok {
					clients[i].RecvBytes = t.Recv
					clients[i].SendBytes = t.Sent
					clients[i].Vip = t.Vip
					if t.LastSeen > 0 {
						clients[i].LastSeen = time.Unix(t.LastSeen, 0).Format("2006-01-02 15:04:05")
					}
				}
			}

			// 关联在线流量：客户端文件名(去扩展) == 证书 CN == getClient().CommonName
			if online := ov.getClient(); len(online) > 0 {
				byCN := make(map[string]ClientData, len(online))
				for _, c := range online {
					byCN[c.CommonName] = c
				}
				for i := range clients {
					if c, ok := byCN[clients[i].Name]; ok {
						clients[i].RecvBytes += c.RecvBytes
						clients[i].SendBytes += c.SendBytes
						clients[i].Vip = c.Vip
						clients[i].Vip6 = c.Vip6
						clients[i].LastSeen = c.ConnDate
						clients[i].Online = true
					}
				}
			}

			c.JSON(http.StatusOK, clients)

		})

		ovpn.GET("/client/:name/ccd", func(c *gin.Context) {
			name := c.Param("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}
			ccdDir := filepath.Join(ovData, "ccd")

			os.MkdirAll(ccdDir, 0755)

			ccdRoot, err := os.OpenRoot(ccdDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer ccdRoot.Close()

			data, err := ccdRoot.ReadFile(name)
			if err != nil {
				if os.IsNotExist(err) {
					c.JSON(http.StatusOK, gin.H{"content": ""})
				} else {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				}
				return
			}

			c.JSON(http.StatusOK, gin.H{"content": string(data)})
		})

		ovpn.GET("/client/:name/config", func(c *gin.Context) {
			name := c.Param("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}
			clientsDir := filepath.Join(ovData, "clients")

			clientsRoot, err := os.OpenRoot(clientsDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer clientsRoot.Close()

			data, err := clientsRoot.ReadFile(name + ".ovpn")
			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			// v1.0.58：磁盘 .ovpn 是添加客户端时的配置，改协议/端口后不会自动更新，
			// 旧配置（如 proto udp）与服务端（tcp）不匹配会导致客户端连不上。
			// 下载时按当前 config.json 动态修正 proto 与 remote 端口。
			// v1.0.69：额外按 system.base.server_addr 重写 remote 主机，使“改服务器地址 →
			// 重下载”自动生效，无需删除客户端重加（IPv6 地址自动加 []，与 genclient 一致）。
			content := string(data)
			// v1.0.93：下载客户端配置时，proto/port 以「实际运行的 server.conf」为准，而非 config.json。
			// 否则经 Web UI 直接改 server.conf（updateConfig 文本框）使 server.conf 的 proto/port 与
			// config.json 不一致时，下载的客户端仍按 config.json 生成，与服务端监听对不上 → 客户端连不上
			//（典型现象：服务端被改成 udp、config.json 仍是 tcp，客户端下到 tcp 配置 → TCP connect refused）。
			// server.conf 可能带 udp6/tcp6 双栈后缀，客户端统一用 udp/tcp（bindv6only=0 时 v4 同样可达）。
			srvProto := viper.GetString("openvpn.ovpn_proto")
			srvPort := viper.GetString("openvpn.ovpn_port")
			if scData, err := os.ReadFile(filepath.Join(ovData, "server.conf")); err == nil {
				for _, line := range strings.Split(string(scData), "\n") {
					line = strings.TrimSpace(line)
					switch {
					case strings.HasPrefix(line, "proto "):
						p := strings.TrimSpace(strings.TrimPrefix(line, "proto "))
						p = strings.TrimSuffix(p, "6")
						if p == "udp" || p == "tcp" {
							srvProto = p
						}
					case strings.HasPrefix(line, "port "):
						if p := strings.TrimSpace(strings.TrimPrefix(line, "port ")); p != "" {
							srvPort = p
						}
					}
				}
			}
			if srvProto != "" {
				content = protoLineRe.ReplaceAllString(content, "proto "+srvProto)
			}
			if srvPort != "" {
				content = remotePortRe.ReplaceAllString(content, "remote $1 "+srvPort)
			}
			if addr := strings.TrimSpace(viper.GetString("system.base.server_addr")); addr != "" {
				// IPv6 地址必须加 []（OpenVPN 客户端语法），IPv4 不受影响（与 ovpn-helper.sh genclient 一致）
				if strings.Contains(addr, ":") && !strings.HasPrefix(addr, "[") {
					addr = "[" + addr + "]"
				}
				// remoteHostRe 捕获端口（组1），仅替换主机，保留已修正的端口
				content = remoteHostRe.ReplaceAllString(content, "remote "+addr+" $1")
			}

			c.JSON(http.StatusOK, gin.H{"content": content})
		})

		ovpn.PUT("/client/:name/ccd", func(c *gin.Context) {
			name := c.Param("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}
			content := c.PostForm("content")
			msg := "客户端更新成功"
			ccdDir := filepath.Join(ovData, "ccd")

			os.MkdirAll(ccdDir, 0755)

			cfg, err := initOvpnConfig()
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			if cfg.Get("client-config-dir") == "" {
				cfg.Set("client-config-dir", ccdDir)
				cfg.Save()

				msg += "（未启用CCD需要重启服务生效）"
			}

			ccdRoot, err := os.OpenRoot(ccdDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer ccdRoot.Close()

			err = ccdRoot.WriteFile(name, []byte(content), 0644)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}

			c.JSON(http.StatusOK, gin.H{"message": msg})
		})

		ovpn.PUT("/client/:name/config", func(c *gin.Context) {
			name := c.Param("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}
			content := c.PostForm("content")
			clientsDir := filepath.Join(ovData, "clients")

			clientsRoot, err := os.OpenRoot(clientsDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer clientsRoot.Close()

			err = clientsRoot.WriteFile(name+".ovpn", []byte(content), 0644)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			} else {
				c.JSON(http.StatusOK, gin.H{"message": "客户端配置更新成功"})
			}
		})

		ovpn.POST("/client", func(c *gin.Context) {
			name := c.PostForm("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}
			serverAddr := c.PostForm("serverAddr")
			serverPort := c.PostForm("serverPort")
			config := c.PostForm("config")
			ccdConfig := c.PostForm("ccdConfig")
			mfa := c.PostForm("mfa")

			// 安全加固（v1.0.98）：自定义配置会被原样写进客户端 .ovpn
			// （ovpn-helper.sh genclient 的 $4），此前无任何校验，可注入
			// up / plugin / redirect-gateway 等指令劫持客户端流量或执行程序。
			// 客户端侧允许 hub 不常见指令，故只套危险指令黑名单。
			if cfgBad, cfgReason := validateConfigLines(config, false); cfgBad > 0 {
				c.JSON(http.StatusBadRequest, gin.H{"message": "自定义配置被拒绝：" + cfgReason})
				return
			}
			// ccd 是服务端 per-client 配置目录，同样以 root 被 openvpn 读取，一并校验
			if ccdBad, ccdReason := validateConfigLines(ccdConfig, false); ccdBad > 0 {
				c.JSON(http.StatusBadRequest, gin.H{"message": "客户端专属配置被拒绝：" + ccdReason})
				return
			}
			// 端口必须是 1-65535 的整数，避免往 helper 里塞入带空格/分号的串
			if serverPort != "" {
				if n, err := strconv.Atoi(serverPort); err != nil || n < 1 || n > 65535 {
					c.JSON(http.StatusBadRequest, gin.H{"message": "端口必须是 1–65535 之间的整数"})
					return
				}
			}
			// 服务器地址只允许主机名/IP（防 .ovpn 的 remote 行被注入额外参数）
			if serverAddr != "" && !validServerAddr(serverAddr) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "服务器地址格式非法（仅允许域名、IPv4 或 IPv6）"})
				return
			}

			clientsDir := filepath.Join(ovData, "clients")

			os.MkdirAll(clientsDir, 0755)

			clientsRoot, err := os.OpenRoot(clientsDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer clientsRoot.Close()

			_, err = clientsRoot.Stat(name + ".ovpn")
			if err != nil {
				if os.IsNotExist(err) {
					cmd := privExec(ovpnHelper, "genclient", name, serverAddr, serverPort, config, ccdConfig, mfa)
					if out, err := cmd.CombinedOutput(); err != nil {
						if len(out) == 0 {
							out = []byte(err.Error())
						}
						logger.Error(context.Background(), string(out))
						// v1.0.94: 带回 helper 输出尾部（easyrsa abort 原因等），不再只报笼统失败
						detail := string(out)
						if len(detail) > 300 {
							detail = detail[len(detail)-300:]
						}
						msg := "客户端添加失败"
						if detail != "" {
							msg += "：" + strings.TrimSpace(detail)
						}
						c.JSON(http.StatusInternalServerError, gin.H{"message": msg})
						return
					}

					c.JSON(http.StatusOK, gin.H{"message": "客户端添加成功"})
					return
				}

				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": "非法客户端名称"})
				return
			}

			c.JSON(http.StatusUnprocessableEntity, gin.H{"message": "客户端已存在"})
		})

		ovpn.DELETE("/client/:name", func(c *gin.Context) {
			name := c.Param("name")
			if !validClientName(name) {
				c.JSON(http.StatusBadRequest, gin.H{"message": "非法客户端名称"})
				return
			}

			// v1.0.69：吊销走 helper（sudoers 已授权 ovpn-helper.sh）。
			// 此前直接 sudo easyrsa revoke，easyrsa 不在 sudoers 白名单 → revoke 静默失败、
			// 证书残留导致客户端计数虚高（如 0/3 实际只有 1 个客户端）。
			// helper revoke 内部完成：easyrsa revoke + gen-crl + chown pki 归 nobody。
			cmd := privExec(ovpnHelper, "revoke", name)
			out, err := cmd.CombinedOutput()
			if err != nil {
				// 证书不存在/已吊销/空壳客户端等情况：忽略 revoke 错误，继续清理关联文件（不再返回 500）
				fmt.Printf("[DELETE-CLIENT] revoke %s 失败（已忽略，继续清理）: %s\n", name, string(out))
			}

			// 直接以绝对路径删除关联文件，检查 error 并明确返回，避免“已吊销但列表仍在”的假成功
			ovpnFile := filepath.Join(ovData, "clients", fmt.Sprintf("%s.ovpn", name))
			if err := os.Remove(ovpnFile); err != nil && !os.IsNotExist(err) {
				logger.Error(context.Background(), "删除客户端配置文件失败: "+err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": "删除客户端配置文件失败: " + err.Error()})
				return
			}
			ccdFile := filepath.Join(ovData, "ccd", name)
			if err := os.Remove(ccdFile); err != nil && !os.IsNotExist(err) {
				logger.Error(context.Background(), "删除客户端 CCD 配置失败: "+err.Error())
			}

			c.JSON(http.StatusOK, gin.H{"message": "删除客户端成功"})
		})

		ovpn.GET("/history", func(c *gin.Context) {
			var h History
			var p Params

			c.ShouldBindQuery(&p)

			c.JSON(http.StatusOK, h.Query(p))
		})

		ovpn.POST("/history", func(c *gin.Context) {
			var h History
			c.ShouldBind(&h)

			var err error
			if h.Action == "connect" {
				err = h.RecordConnect()
			} else {
				err = h.RecordDisconnect()
			}

			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			} else {
				c.JSON(http.StatusOK, gin.H{"message": "添加记录成功"})
			}
		})

		ovpn.GET("/history/export", func(c *gin.Context) {
			var p Params
			c.ShouldBindQuery(&p)

			fileName := fmt.Sprintf("history_%s.csv", time.Now().Format("20060102150405"))

			c.Header("Content-Type", "text/csv; charset=utf-8")
			c.Header("Content-Disposition", fmt.Sprintf("attachment; filename=%s", fileName))
			c.Header("Cache-Control", "no-cache")

			c.Writer.Write([]byte{0xEF, 0xBB, 0xBF})

			writer := csv.NewWriter(c.Writer)
			header := []string{"ID", "用户名", "客户端", "VPN IP", "用户 IP", "下载流量", "上传流量", "上线时间", "在线时长", "创建时间"}
			if err := writer.Write(header); err != nil {
				logger.Error(context.Background(), err.Error())
				return
			}
			writer.Flush()

			query := db.Model(&History{})
			if p.Qt != "" {
				qt := strings.Split(p.Qt, ",")
				if len(qt) == 2 {
					query = query.Where("time_unix BETWEEN ? AND ?", qt[0], qt[1])
				}
			}

			rows, err := query.Rows()
			if err != nil {
				return
			}
			defer rows.Close()

			for rows.Next() {
				var h History

				db.ScanRows(rows, &h)
				record := []string{
					strconv.Itoa(int(h.ID)),
					h.Username,
					h.CommonName,
					h.Vip,
					h.Rip,
					tools.FormatBytes(h.BytesReceived),
					tools.FormatBytes(h.BytesSent),
					time.Unix(h.TimeUnix, 0).In(cst).Format("2006-01-02 15:04:05"),
					(time.Duration(h.TimeDuration) * time.Second).String(),
					h.CreatedAt.In(cst).Format("2006-01-02 15:04:05"),
				}

				if err := writer.Write(record); err != nil {
					logger.Error(context.Background(), err.Error())
					return
				}
			}
			writer.Flush()

			if err := writer.Error(); err != nil {
				logger.Error(context.Background(), err.Error())
			}
		})

		ovpn.GET("/certs", func(c *gin.Context) {
			c.JSON(http.StatusOK, getCerts(ovData))
		})

		ovpn.GET("/ca", func(c *gin.Context) {
			caPath := filepath.Join(ovData, "pki", "ca.crt")
			if _, err := os.Stat(caPath); err != nil {
				c.JSON(http.StatusNotFound, gin.H{"message": "CA 证书不存在"})
				return
			}
			c.FileAttachment(caPath, "ca.crt")
		})
	}

	client := r.Group("/client")
	{
		client.GET("/userinfo", func(c *gin.Context) {
			var u User

			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				u.Username = user
			}

			if ldapAuth {
				l, err := InitLdap()
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				lu, err := l.Get(u.Username)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				c.JSON(http.StatusOK, lu)
				return
			}

			c.JSON(http.StatusOK, u.Info())
		})

		client.POST("/modifyPass", func(c *gin.Context) {
			var u User
			c.ShouldBind(&u)

			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				cu := User{Username: user}.Info()
				if u.ID != cu.ID {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "非法请求"})
					return
				}
			}

			if !isValidPassword(u.Password) {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "密码至少 8 位"})
				return
			}

			if currentPass, ok := c.Request.PostForm["currentPass"]; ok {
				if u.Info().Password != currentPass[0] {
					c.JSON(http.StatusUnauthorized, gin.H{"message": "当前密码错误"})
					return
				}
			}

			err := db.Transaction(func(tx *gorm.DB) error {
				data := User{
					Password: u.Password,
				}

				if isFirstLogin, ok := c.Request.PostForm["isFirstLogin"]; ok {
					val := isFirstLogin[0] == "true"
					data.IsFirstLogin = &val
				}

				if err := tx.Model(&u).Updates(data).Error; err != nil {
					return err
				}

				return nil
			})

			if err != nil {
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
			} else {
				c.JSON(http.StatusOK, gin.H{"message": "密码修改成功"})
			}
		})

		client.GET("/userConfig", func(c *gin.Context) {
			var u User
			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				u.Username = user
			}

			u = u.Info()
			configName := u.OvpnConfig

			if ldapAuth {
				l, err := InitLdap()
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				lu, err := l.Get(u.Username)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
					return
				}

				configName = lu.OvpnConfig
			}

			if configName == "" {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "该账号未指定配置文件，请联系管理员"})
				return
			}

			clientsDir := filepath.Join(ovData, "clients")

			clientsRoot, err := os.OpenRoot(clientsDir)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": err.Error()})
				return
			}
			defer clientsRoot.Close()

			data, err := clientsRoot.ReadFile(configName)
			if err != nil {
				logger.Error(context.Background(), err.Error())
				c.JSON(http.StatusInternalServerError, gin.H{"message": "读取配置文件失败"})
				return
			}

			challengeLine := `static-challenge "Enter MFA code" 1`
			content := string(data)

			if u.MfaSecret != "" {
				if !strings.Contains(content, challengeLine) {
					if !strings.HasSuffix(content, "\n") {
						content += "\n"
					}
					content += challengeLine + "\n"
				}
			} else {
				content = strings.ReplaceAll(content, challengeLine+"\n", "")
			}

			// v1.1.8：与服务端统一读 .auth_mode 权威源，避免 config.json 镜像未同步时
			// 客户端 .ovpn 的 auth-user-pass 注释状态与服务端实际认证行为不一致。
			if getAuthMode() {
				if strings.Contains(content, "#auth-user-pass") {
					content = strings.ReplaceAll(content, "#auth-user-pass", "auth-user-pass")
				}
			} else {
				if !strings.Contains(content, "#auth-user-pass") {
					content = strings.ReplaceAll(content, "auth-user-pass", "#auth-user-pass")
				}
			}

			c.JSON(http.StatusOK, gin.H{"filename": configName, "content": content})
		})

		client.GET("/mfa", func(c *gin.Context) {
			if ldapAuth {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "LDAP用户不支持设置MFA"})
				return
			}

			var u User

			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				u.Username = user
			}

			// 安全加固（v1.0.98）：MfaSecret 已加 json:"-" 不再随用户对象外泄，
			// 但本接口是"用户查看/绑定自己的 MFA"页面，必须显式下发密钥。
			// 仅返回本会话用户自己的密钥，不返回任何他人字段。
			if u.MfaSecret == "" {
				secret, err := GenMfa(u.Username)
				if err != nil {
					c.JSON(http.StatusInternalServerError, gin.H{"message": fmt.Errorf("MFA: %w", err).Error()})
					return
				}
				u.MfaSecret = secret
				c.JSON(http.StatusOK, gin.H{"mfaEnable": false, "mfaSecret": secret, "user": u})
			} else {
				c.JSON(http.StatusOK, gin.H{"mfaEnable": true, "mfaSecret": u.MfaSecret, "user": u})
			}
		})

		client.POST("/mfa", func(c *gin.Context) {
			var u User
			c.ShouldBind(&u)

			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				cu := User{Username: user}.Info()
				if u.ID != cu.ID {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "非法请求"})
					return
				}
			}

			passcode := c.PostForm("passcode")

			vaild := ValidateMfa(passcode, u.MfaSecret)
			if !vaild {
				c.JSON(http.StatusInternalServerError, gin.H{"message": "验证码错误"})
			} else {
				db.Model(&User{}).Where("id = ?", u.ID).Update("mfa_secret", u.MfaSecret)
				c.JSON(http.StatusOK, gin.H{"message": "MFA已启用"})
			}
		})

		client.DELETE("/mfa/:id", func(c *gin.Context) {
			var u User
			c.ShouldBindUri(&u)

			session := sessions.Default(c)
			if user, ok := session.Get("user").(string); ok {
				cu := User{Username: user}.Info()
				if !(u.ID == cu.ID || cu.Username == adminUsername) {
					c.JSON(http.StatusInternalServerError, gin.H{"message": "非法请求"})
					return
				}
			}

			db.Model(&User{}).Where("id = ?", u.ID).Update("mfa_secret", nil)

			c.JSON(http.StatusOK, gin.H{"message": "MFA已停用"})
		})
	}

	// ---------- 统一网关：双通道监听 ----------
	// TCP 监听（保留）：供本地 O-Token 钩子 / openvpn 回调使用（http://127.0.0.1:webPort）。
	// 网关监听：若 SOCKET_PATH 非空，额外监听该 unix socket，由 fnOS 统一网关转发。
	// 前置网关中间件：剥离 GATEWAY_PREFIX；响应 3xx 时把 Location 的 "/" 前缀重写为 GATEWAY_PREFIX。
	handler := http.HandlerFunc(func(w http.ResponseWriter, req *http.Request) {
		if gwPrefix != "" {
			if req.URL.Path == gwPrefix {
				// 规范化：补尾斜杠，保证相对静态资源路径在网关前缀下正确解析
				http.Redirect(w, req, gwPrefix+"/", 302)
				return
			}
			if strings.HasPrefix(req.URL.Path, gwPrefix) {
				req.URL.Path = strings.TrimPrefix(req.URL.Path, gwPrefix)
				if req.URL.Path == "" {
					req.URL.Path = "/"
				}
			}
		}
		rw := &gwResponseWriter{ResponseWriter: w, prefix: gwPrefix}
		r.ServeHTTP(rw, req)
	})

	// TCP 通道（仅回环）：供本地 O-Token 钩子 / openvpn 回调使用（http://127.0.0.1:webPort）。
	// 纯统一网关模式下 Web UI 只经 /app/openvpn 暴露，TCP 不再对外监听（防 LAN 直连 8833 绕过 NAS 登录态）。
	go func() {
		addr := fmt.Sprintf("127.0.0.1:%s", webPort)
		srv := &http.Server{Addr: addr, Handler: handler}
		if e := srv.ListenAndServe(); e != nil && e != http.ErrServerClosed {
			logger.Error(context.Background(), "TCP listen error: "+e.Error())
		}
	}()

	// 网关 unix socket 通道
	socketPath := os.Getenv("SOCKET_PATH")
	if socketPath != "" {
		// 清理上一轮残留的 socket 文件（重启/升级后）
		os.Remove(socketPath)
		if dir := filepath.Dir(socketPath); dir != "" {
			os.MkdirAll(dir, 0755)
		}
		ul, e := net.Listen("unix", socketPath)
		if e != nil {
			logger.Error(context.Background(), "Unix socket listen error: "+e.Error())
		} else {
			// 允许网关进程（可能非 root）连接
			_ = os.Chmod(socketPath, 0666)
			logger.Info(context.Background(), "Listening on unix socket "+socketPath)
			srv := &http.Server{Handler: handler}
			go func() {
				if se := srv.Serve(ul); se != nil && se != http.ErrServerClosed {
					logger.Error(context.Background(), "Unix socket serve error: "+se.Error())
				}
			}()
			defer os.Remove(socketPath)
		}
	}

	// 阻塞主 goroutine，保持进程存活
	select {}
}
