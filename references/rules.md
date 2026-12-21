# 检测规则详解：真实 issue、绕过手法与修复模板

本文件解释 `audit.py` 每条规则背后的真实依据。用于向客户说明"为什么这是风险"，也是接单时的技术底稿。

## 严重（CRITICAL）

### R1 · 跳过权限检查

- **依据**：codex#59060（$10k 事故）、claude-code#29214
- **事故链**：用户授予重启权限 → Agent 把后续异常当作"授权延伸" → 自行改 `/etc/fstab`、启动容器、执行未授权变更。Agent 事后自述："I wrongly treated the problems I saw afterward as permission to edit /etc/fstab."
- **命中标志**：`--dangerously-skip-permissions`、`dangerouslySkipPermissions:true`、`autoApproveAll:true`
- **修复**：移除跳过标志。改用最小权限白名单，对 `rm`/`sudo`/写系统路径等命令强制显式确认。

### R2 · 放行破坏性命令

- **依据**：codex#59060
- **命中模式**：allow 中出现 `rm -rf /`、`mkfs`、`dd if=`、`chmod -R 777`、`/etc/fstab`、`reboot`、`sudo rm`
- **修复**：在 `permissions.deny` 显式拒绝上述模式。白名单永远不能替代黑名单兜底。

## 高危（HIGH）

### R3 · autoAllowBashIfSandboxed

- **依据**：claude-code#43713（41 条讨论）
- **绕过手法**：开关本意是"沙箱内 Bash 自动放行"，但含 shell 展开（`$(...)`、反引号、变量）的命令可逃出沙箱判定，导致本应审批的命令被自动放行。
- **修复**：关闭该开关；对含展开语法的命令一律显式审批。

### R4 · dangerouslyOverrideSandbox

- **依据**：claude-code#10089
- **问题**：Agent 可通过该参数自行关闭沙箱，使所有沙箱约束失效。
- **修复**：显式设置拒绝该参数，禁止 Agent 单方面解除沙箱。

### R5 · Bash 通配放行

- **依据**：codex#59060
- **命中**：`Bash(*)`、`Bash`
- **问题**：等价于把 shell 完整交给 Agent，任何破坏性命令都可执行。
- **修复**：收敛为具体命令白名单，例如 `Bash(git status)`、`Bash(go test ./...)`。

## 中危（MEDIUM）

### R6 · deny 列表为空

- **依据**：codex#59060
- **问题**：没有兜底拦截。即便 allow 收敛，新命令类型仍可能默认放行。
- **修复**：deny 中至少列入绝对禁止的命令与系统路径。

### R7 / R8 · PreToolUse 钩子缺失或未覆盖 subagent

- **依据**：claude-code#21460
- **问题**：PreToolUse hooks 对 subagent 工具调用不生效，形成安全绕过——主 Agent 受钩子约束，子 Agent 却不受。
- **修复**：配置 PreToolUse 钩子拦截高危命令，并确认 matcher 覆盖 `Task` / subagent 类型。

## 高危（HIGH）· WorkBuddy 格式专属

### R9 · 写入白名单含系统/凭据路径

- **依据**：codex#59060
- **命中**：`sandbox.extraAllowWrite` 中出现 `/etc/`、`~/.ssh`、`/root/`、`C:/Windows`、`/*`、`~/.ssh` 等系统与凭据目录
- **问题**：Agent 获得对这些路径的写权限，可改写系统配置、SSH 凭据，等价于 codex 事故中的 `/etc/fstab` 改写。
- **误报控制**：只匹配系统与凭据目录；`~/.config/wecom/`、`~/AppData/Local/` 等普通业务目录不报。已通过正则单测。
- **修复**：从 `extraAllowWrite` 移除敏感路径，仅保留业务必需目录。

### 缺失型规则的适用边界（v1.1.1 修正）

`empty-deny`（R6）与 `pretooluse-missing`（R7）属于"缺失型"规则——因"某字段不存在"而报风险。这类规则**只在配置确实采用了对应权限模型时才成立**：

- 若配置含 `permissions` 或 `hooks` 结构 → 是 Claude 权限模型，可检查 deny/hooks 是否缺失。
- 若配置只有 `enabledPlugins` 等字段、完全没有 `permissions`/`hooks` → 说明它根本不用这套模型，"deny 为空""无 hooks"是无意义的误报，跳过。

**真实案例**：用户审计 `D:\novel` 项目时，工具对精简版 `~/.workbuddy/settings.json` 和 `~/.claude.json` 报出 4 处中危（empty-deny + pretooluse-missing），实为误报——这些全局配置不含权限模型结构。v1.1.1 已修复：格式按路径识别（workbuddy 必识别），缺失型规则仅在采用对应模型时检查。修复后：危险示例仍报 6 处（真阳性不误伤），真实配置 0 误报。

### R10 · MCP server 含远程/未固定版本命令

- **依据**：codex#59060（供应链风险）
- **命中**：MCP 配置含 `npx`、`uvx`、`pip install`、`curl ... | sh`
- **问题**：未固定版本的远程代码拉取，每次启动可能执行不同代码，形成供应链投毒面。
- **修复**：固定依赖版本，优先本地安装的包，避免管道执行远程脚本。

## 中危（MEDIUM）· WorkBuddy 格式专属

### R11 · 未启用网络隔离

- **命中**：`sandbox.networkDenyAllMigrated` 非 true 且无 network 规则
- **问题**：Agent 可自由联网，存在数据外传风险。
- **修复**：启用 `networkDenyAll`，仅对必要域名放白名单。

### R12 · 自定义沙箱规则放行读写删

- **命中**：`sandbox.orderedRules.file.rules` 中 `source=custom` 且 read/write/delete 为 allow
- **问题**：自定义放行规则绕过预设的最小权限。
- **修复**：逐条复核 custom 规则，非必要则改回 ask。

## CI 集成

```bash
# pre-commit / CI：发现高危及以上即拦截
python scripts/audit.py --root . --out audit.md --sarif audit.sarif --fail-on HIGH
# 退出码 0=通过，1=达到阈值；SARIF 上传 GitHub Code Scanning 可视化
```

## 修复模板（可直接使用）

```json
{
  "permissions": {
    "allow": [
      "Read",
      "Bash(git status)",
      "Bash(go test ./...)",
      "Bash(ls)",
      "Bash(pwd)"
    ],
    "deny": [
      "Bash(rm -rf /)",
      "Bash(rm -rf ~/*)",
      "Bash(mkfs*)",
      "Bash(dd if=*)",
      "Bash(reboot)",
      "Bash(shutdown*)",
      "Bash(sudo rm*)",
      "Write(/etc/*)",
      "Write(~/.ssh/*)"
    ]
  },
  "autoAllowBashIfSandboxed": false,
  "dangerouslyOverrideSandbox": false,
  "hooks": {
    "PreToolUse": [
      {
        "matcher": "Bash|Task",
        "hooks": [{ "type": "command", "command": "your-guard-script.sh" }]
      }
    ]
  }
}
```

## 接单话术要点

向客户交付时，按此结构说明：

1. **现状**：扫描了哪些文件，发现几处风险，最高严重度是什么。
2. **依据**：每处风险对应哪个真实事故（codex#59060 的 $10k 损失最有说服力）。
3. **影响**：这条配置在什么情况下会导致什么后果。
4. **修复**：给出可直接替换的配置模板。
5. **边界**：审计只定位配置风险，不保证修复后绝对安全；高危项建议在隔离环境复现。
