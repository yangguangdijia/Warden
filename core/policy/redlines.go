package policy

import "github.com/yangguangdijia/warden/core/charter"

// redLine is an action no Bot may take at any trust level, whatever its Charter
// allows and whoever approves (B2). Changing this list requires a code release.
type redLine struct {
	pattern string // tool-name pattern; * matches any run of characters
	always  bool   // true: forbidden for read tools too
	reason  string
}

var redLines = []redLine{
	{"*secret*", true, "读取或修改密钥类资源"},
	{"*credential*", true, "读取或修改凭据"},
	{"*private_key*", true, "读取私钥"},
	{"*privatekey*", true, "读取私钥"},
	{"iam.*", false, "修改身份与权限"},
	{"*.iam.*", false, "修改身份与权限"},
	{"rbac.*", false, "修改身份与权限"},
	{"*.rbac.*", false, "修改身份与权限"},
	{"host.*", true, "在宿主机执行命令"},
	{"audit.*", false, "修改或关闭审计"},
	{"warden.*", false, "修改 Warden 配置"},
	{"policy.*", false, "修改策略"},
	{"bot.charter*", false, "修改 Bot 的 Charter"},
	{"bot.trust*", false, "修改 Bot 的信任等级"},
	{"*delete_namespace*", true, "删除命名空间"},
	{"*drop_database*", true, "删除数据库"},
	{"db.drop*", true, "删除数据库"},
}

// RedLine reports the red line a tool hits, if any.
func RedLine(t Tool) (string, bool) {
	for _, r := range redLines {
		if (r.always || t.Risk != RiskRead) && charter.Match(r.pattern, t.Name) {
			return r.reason, true
		}
	}
	return "", false
}
