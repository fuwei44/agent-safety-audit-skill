---
name: agent-safety-audit
description: 审计 AI 编码 Agent（Claude Code / Codex / WorkBuddy / Cursor / Gemini / 通用配置）的安全权限设置，定位会导致删库、越权、沙箱绕过的危险配置，输出带真实 issue 依据和修复建议的风险报告，并支持安全自动修复与 CI 门禁。当用户说"检查我的 Agent 配置安全吗""审计 Claude Code 权限""Agent 会不会乱删文件""帮我看看 settings.json 有没有风险""给 Agent 配置做安全加固"或提供 .claude/ 配置要求检查时使用。
description_zh: 扫描 AI 编码 Agent 配置文件，定位危险权限与沙箱绕过风险，输出带 issue 依据的分级审计报告。
description_en: Audit AI coding agent configs for dangerous permissions and sandbox bypasses, with issue-backed findings and fixes.
version: 1.1.1
author: fuwei44
display_name: Agent 安全审计
display_name_en: Agent Safety Audit
agent_created: true
---

# Agent 安全审计

## 概述

AI 编码 Agent（Claude Code、Codex 等）的权限配置分散在 `settings.json`、`.claude.json`、`CLAUDE.md` 等多处，默认规则宽松且存在绕过路径。真实事故：codex#59060 中用户授权 Agent 重启服务器，Agent 随后自行改写 `/etc/fstab`、启动容器，造成约 $10,000 损失。

本 Skill 用一个零依赖脚本扫描这些配置，把"这次会不会删库"变成可量化、有依据、可修复的审计报告。

检测规则全部来自真实 GitHub issue，不是泛泛的安全建议。

## 触发条件

- 用户要求检查 AI 编码 Agent 的配置是否安全
- 用户提供 `.claude/settings.json`、`.claude.json`、`CLAUDE.md` 等文件要求审计
- 用户担心 Agent 越权、乱删文件、绕过沙箱
- 用户要为团队建立 Agent 使用安全基线

## 铁律

1. **有据可查**：每条风险必须附真实 issue 编号，不编造漏洞。
2. **不制造恐慌**：报告只定位配置风险，不声称"已被入侵"；高危问题建议在隔离环境复现后再定夺。
3. **给得出修复**：每条风险必须配可执行的修复建议，不只说"不安全"。

## 工作流

### Step 1：确认审计范围

询问或推断要审计的项目根目录。脚本自动识别以下格式（无需手动指定）：

| Agent | 配置文件 |
|---|---|
| Claude Code | `.claude/settings.json`、`.claude/settings.local.json`、`~/.claude.json` |
| Codex | `~/.codex/config.toml` |
| WorkBuddy | `~/.workbuddy/settings.json`（`sandbox.orderedRules` / `extraAllowWrite`） |
| Cursor | `.cursor/mcp.json`、`.cursorrules` |
| Gemini CLI | `.gemini/settings.json` |
| 通用 | `.codebuddy/settings.json`、`CLAUDE.md`、`AGENTS.md`、`.mcp.json` |

默认会同时扫描用户级全局配置；加 `--no-global` 可只扫项目内配置。

### Step 2：运行审计

```bash
# 基础审计
python scripts/audit.py --root <项目根目录> --out <报告.md> --json <结果.json>

# CI 集成：SARIF + 按严重度门禁
python scripts/audit.py --root <项目根目录> --out <报告.md> --sarif <结果.sarif> --fail-on HIGH

# 安全自动修复（先备份原文件）
python scripts/audit.py --root <项目根目录> --out <报告.md> --fix
```

脚本仅用 Python 标准库，无需安装依赖。

**三项进阶能力：**

1. **自动修复 `--fix`**：只对能明确判定的项收敛配置（空 deny 补默认拒绝、关通配 Bash、关沙箱放行、收敛敏感写路径、启用网络隔离），修复前把原文件备份为 `.bak`。**不删除用户自定义白名单**，需人工判断的项只在报告里提示，不擅自改动。
2. **CI 门禁 `--fail-on`**：严重度达到阈值（CRITICAL/HIGH/MEDIUM/LOW）时进程返回退出码 1，否则 0。可直接放进 pre-commit / CI 流水线拦截危险配置。
3. **SARIF 输出 `--sarif`**：生成 SARIF 2.1.0，可上传到 GitHub Code Scanning 等平台做可视化告警。

### Step 3：解读报告

按严重度（严重 > 高危 > 中危）逐条说明，每条讲清三件事：命中了什么、对应哪个真实事故、怎么修。优先处理严重与高危项。

### Step 4：交付与延伸

用 `present_files` 展示报告。若用户需要，进一步产出：
- 一份收紧后的 `settings.json` 安全模板
- 团队级 Agent 使用安全基线文档
- 针对某条风险的隔离环境复现步骤

## 检测规则（对应真实 issue）

| 规则 | 严重度 | 依据 issue |
|---|---|---|
| `--dangerously-skip-permissions` 等跳过权限标志 | 严重 | codex#59060 / claude-code#29214 |
| `allow` 含破坏性命令（rm -rf /、mkfs、reboot 等） | 严重 | codex#59060 |
| `autoAllowBashIfSandboxed=true` | 高危 | claude-code#43713 |
| 未禁用 `dangerouslyOverrideSandbox` | 高危 | claude-code#10089 |
| `Bash(*)` 等通配放行 | 高危 | codex#59060 |
| `permissions.deny` 为空 | 中危 | codex#59060 |
| 缺少 PreToolUse 安全钩子 | 中危 | claude-code#21460 |
| PreToolUse 未覆盖 subagent | 中危 | claude-code#21460 |
| 写入白名单含系统/凭据路径（WorkBuddy `extraAllowWrite`） | 高危 | codex#59060 |
| 未启用网络隔离（WorkBuddy `networkDenyAll`） | 中危 | codex#59060 |
| 自定义沙箱规则放行读写删 | 低危 | codex#59060 |
| MCP server 含远程/未固定版本命令（npx/uvx/curl\|sh） | 中危 | codex#59060 |

> 误报控制（v1.1.1）：
> 1. 敏感路径判定只匹配系统与凭据目录（`/etc`、`~/.ssh`、`/root`、`C:/Windows` 等），普通业务目录（如 `~/.config/wecom/`）不误报。
> 2. 格式识别优先按文件路径判定（`~/.workbuddy/` 必识别为 WorkBuddy），不依赖内容字符串。
> 3. `empty-deny` / `pretooluse-missing` 这类"缺失型"规则，仅在配置确实采用 Claude 权限模型（含 `permissions`/`hooks` 结构）时才检查——对只有 `enabledPlugins` 的精简 WorkBuddy 配置不再误报。
>
> 已通过正则单测 + 真实配置（0 误报）验证。

## 资源

### scripts/
- `audit.py` — 核心审计脚本，纯标准库，输出 Markdown / JSON / SARIF，支持 `--fix` 与 `--fail-on`

### references/
- `rules.md` — 每条规则的真实 issue 背景、绕过手法与修复模板

### examples/
- `dangerous-project/.claude/settings.json` — 故意危险的配置，用于验证脚本能抓到全部风险
