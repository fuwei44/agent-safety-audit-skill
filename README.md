# agent-safety-audit

AI Agent 安全配置审计 Skill —— 扫描 Claude Code / Codex / WorkBuddy / Cursor / Gemini 等编码 Agent 的权限配置，定位会导致删库、越权、沙箱绕过的危险设置，输出带真实 issue 依据的分级报告，并支持安全自动修复与 CI 门禁。

## 它解决什么

AI 编码 Agent 的权限配置分散且默认宽松。真实事故 codex#59060：用户授权重启服务器，Agent 随后自行改写 `/etc/fstab`、启动容器，造成约 $10,000 损失。本 Skill 把"这次会不会删库"变成可量化、有依据、可修复、可自动复检的审计结论。

## 特点

- **零数据门槛**：输入是项目里本来就有的配置文件，无需客户提供账单或敏感数据。
- **多格式支持**：自动识别 Claude Code / Codex / WorkBuddy / Cursor / Gemini / 通用配置。
- **真实依据**：每条风险附真实 GitHub issue 编号，不是泛泛的安全建议。
- **安全修复**：`--fix` 只收敛可明确判定的项，备份原文件，不擅自删除用户白名单。
- **CI 就绪**：`--fail-on` 严重度闸门 + `--sarif` 输出，可进流水线与代码扫描平台。
- **零依赖**：核心脚本只用 Python 标准库，拿到就能跑。

## 使用

```bash
# 基础审计
python scripts/audit.py --root <项目根目录> --out <报告.md> --json <结果.json>

# CI 门禁 + SARIF
python scripts/audit.py --root . --out audit.md --sarif audit.sarif --fail-on HIGH

# 安全自动修复（备份原文件）
python scripts/audit.py --root . --out report.md --fix
```

或在 WorkBuddy 中说：

> 检查这个项目里 Agent 的配置安全吗

## 支持的格式

| Agent | 配置文件 |
|---|---|
| Claude Code | `.claude/settings.json`、`.claude/settings.local.json`、`~/.claude.json` |
| Codex | `~/.codex/config.toml` |
| WorkBuddy | `~/.workbuddy/settings.json`（`sandbox.orderedRules` / `extraAllowWrite`） |
| Cursor | `.cursor/mcp.json`、`.cursorrules` |
| Gemini CLI | `.gemini/settings.json` |
| 通用 | `.codebuddy/settings.json`、`CLAUDE.md`、`AGENTS.md`、`.mcp.json` |

## 检测规则

| 严重度 | 规则 | 依据 |
|---|---|---|
| 严重 | 跳过权限检查 | codex#59060 / claude-code#29214 |
| 严重 | 放行破坏性命令（rm -rf /、mkfs、reboot） | codex#59060 |
| 高危 | autoAllowBashIfSandboxed 可被 shell 展开绕过 | claude-code#43713 |
| 高危 | 未禁用 dangerouslyOverrideSandbox | claude-code#10089 |
| 高危 | Bash(*) 通配放行 | codex#59060 |
| 高危 | 写入白名单含系统/凭据路径 | codex#59060 |
| 中危 | deny 列表为空 | codex#59060 |
| 中危 | PreToolUse 钩子缺失或未覆盖 subagent | claude-code#21460 |
| 中危 | 未启用网络隔离 / MCP 远程命令 | codex#59060 |
| 低危 | 自定义沙箱规则放行读写删 | codex#59060 |

## 目录结构

```
agent-safety-audit/
├── SKILL.md                      主流程与铁律
├── scripts/
│   └── audit.py                  核心审计脚本（纯标准库，MD/JSON/SARIF + 修复 + 门禁）
├── references/
│   └── rules.md                  规则依据、绕过手法、修复模板、接单话术
└── examples/
    └── dangerous-project/        故意危险的配置，用于验证
```

## 实测验证

2026-12-21：
- 对 `examples/dangerous-project` 审计，识别 6 处风险（严重 1 / 高危 3 / 中危 2），每条附 issue 依据。
- `--fix` 修复后复检降至 2 处（4 处自动修复，2 处需人工判断）。
- SARIF 2.1.0 输出有效；`--fail-on HIGH` 闸门退出码正确（=1）。
- 对真实 `~/.workbuddy/settings.json`（45KB、152 条规则）审计 0 误报，8 项正则单测通过。

## License

MIT
