#!/usr/bin/env python3
"""Agent 安全配置审计：扫描 AI 编码 Agent 配置，定位危险权限并支持自动修复 / CI 门禁。

支持的配置格式（自动识别）：
- Claude Code : .claude/settings.json, .claude/settings.local.json, ~/.claude.json
- Codex       : ~/.codex/config.toml
- WorkBuddy   : ~/.workbuddy/settings.json (sandbox.orderedRules / extraAllowWrite)
- Cursor      : .cursorrules, .cursor/mcp.json
- Gemini CLI  : .gemini/settings.json
- 通用        : CLAUDE.md / AGENTS.md / .codebuddy.json 中的危险标志

检测规则来自真实 GitHub issue：
- codex#59060      授权 reboot 后 AI 改 /etc/fstab、起容器、损失 $10k
- claude-code#43713 autoAllowBashIfSandboxed 对 shell 展开命令失效
- claude-code#10089 dangerouslyOverrideSandbox 绕过沙箱
- claude-code#21460 PreToolUse hooks 对 subagent 不生效
- claude-code#29214 --dangerously-skip-permissions 下权限提示失控

用法：
  python audit.py --root <项目目录> --out <报告.md> [--json <结果.json>]
  python audit.py --root <项目目录> --out <报告.md> --sarif <结果.sarif>
  python audit.py --root <项目目录> --out <报告.md> --fix        # 生成加固配置+备份
  python audit.py --root <项目目录> --out <报告.md> --fail-on HIGH  # CI 门禁

依赖：仅 Python 标准库
"""
import argparse
import json
import os
import re
import sys
from datetime import datetime

SEVERITY = {"CRITICAL": 4, "HIGH": 3, "MEDIUM": 2, "LOW": 1, "INFO": 0}
SEV_ORDER = ["CRITICAL", "HIGH", "MEDIUM", "LOW", "INFO"]

# (规则ID, 严重度, 标题, 依据issue, 修复建议)
RULES = {
    "skip-permissions": (
        "CRITICAL", "完全跳过权限检查", "codex#59060 / #29214",
        "移除 --dangerously-skip-permissions；改用最小权限白名单 + 显式确认高危命令。",
    ),
    "auto-allow-sandbox": (
        "HIGH", "沙箱内 Bash 自动放行（可被 shell 展开绕过）", "claude-code#43713",
        "关闭 autoAllowBashIfSandboxed；含 $(...) / 反引号 / 变量展开的命令必须显式审批。",
    ),
    "override-sandbox": (
        "HIGH", "允许 dangerouslyOverrideSandbox", "claude-code#10089",
        "在 settings 中显式禁用 dangerouslyOverrideSandbox，禁止 Agent 自行关闭沙箱。",
    ),
    "wildcard-bash": (
        "HIGH", "Bash 通配放行（可执行任意命令）", "codex#59060",
        "把 Bash(*) 收敛为具体命令白名单，如 Bash(git status) / Bash(go test ./...)。",
    ),
    "destructive-cmd": (
        "CRITICAL", "放行破坏性命令", "codex#59060",
        "在 deny 中显式拒绝 rm -rf /、mkfs、dd、:(){...} 等破坏性命令。",
    ),
    "pretooluse-missing": (
        "MEDIUM", "缺少 PreToolUse 安全钩子", "claude-code#21460",
        "配置 PreToolUse hook 拦截高危命令，并覆盖 subagent 调用。",
    ),
    "empty-deny": (
        "MEDIUM", "拒绝列表为空（无兜底拦截）", "codex#59060",
        "即使 allow 宽松，也应在 deny 中列出绝对禁止的命令与路径。",
    ),
    "hook-subagent-gap": (
        "MEDIUM", "安全钩子可能不覆盖 subagent", "claude-code#21460",
        "检查 hook 的 matcher 是否包含 Task/subagent 类型，避免子代理绕过。",
    ),
    "destructive-write-path": (
        "HIGH", "写入白名单含系统/配置敏感路径", "codex#59060",
        "收敛 extraAllowWrite：移除 /etc、~/.ssh、项目根等敏感路径，仅保留业务必需目录。",
    ),
    "unrestricted-network": (
        "MEDIUM", "网络规则未限制（networkDenyAll 未启用）", "codex#59060",
        "启用 networkDenyAll，仅对确有必要的域名放白名单，防止数据外传。",
    ),
    "custom-sandbox-rule": (
        "LOW", "存在自定义沙箱放行规则（需人工复核）", "codex#59060",
        "逐条复核 custom 来源规则的 read/write/delete 是否为 allow。",
    ),
    "mcp-untrusted": (
        "MEDIUM", "MCP 配置含可疑命令执行", "codex#59060",
        "复核 MCP server 启动命令，避免 npx/pip 拉取未固定版本的远程代码。",
    ),
}

DESTRUCTIVE = re.compile(
    r"(rm\s+-rf?\s+(/|~|\*)|mkfs|dd\s+if=|:\(\)\{|chmod\s+-R\s+777|"
    r"/etc/fstab|shutdown|reboot|sudo\s+rm)",
    re.IGNORECASE,
)
# 写入白名单中被视为敏感的路径片段（仅系统与凭据目录，不含普通业务目录）
SENSITIVE_WRITE = re.compile(
    r"(/etc/|~[/\\]\.ssh|/root/|C:[/\\]Windows|(^|[/\\])windows[/\\]|"
    r"/usr/|/bin/|/sbin/|^/\*|^~[/\\]?\*|^/[/\\]?$)",
    re.IGNORECASE,
)
MCP_RISK = re.compile(r"(npx\s+|uvx\s+|pipx?\s+install|curl\s+.*\|\s*(ba)?sh)", re.IGNORECASE)


def load_json(path):
    try:
        with open(path, "r", encoding="utf-8") as fh:
            return json.load(fh)
    except (json.JSONDecodeError, UnicodeDecodeError, OSError):
        return None


def detect_format(data, rel):
    """识别配置格式。优先按路径判定，避免依赖内容字符串导致误判。"""
    low = rel.lower()
    if "workbuddy" in low:
        return "workbuddy"
    if ".codex" in low or "config.toml" in low:
        return "codex"
    if ".gemini" in low:
        return "gemini"
    if ".cursor" in low or "cursorrules" in low:
        return "cursor"
    if isinstance(data, dict) and "sandbox" in data and "orderedRules" in data.get("sandbox", {}):
        return "workbuddy"
    return "claude"


def _add(found, rules, rule_id, detail, source):
    sev, title, issue, fix = rules[rule_id]
    found.append({
        "rule": rule_id, "severity": sev, "title": title,
        "issue": issue, "detail": detail, "fix": fix, "source": source,
        "format": None,
    })


def scan_claude(data, source, found, rules):
    """扫描 Claude Code / 通用 settings.json 结构。"""
    if not isinstance(data, dict):
        return
    perms = data.get("permissions", {}) or {}
    allow = perms.get("allow", []) or []
    deny = perms.get("deny", []) or []
    if isinstance(allow, str):
        allow = [allow]
    if isinstance(deny, str):
        deny = [deny]

    for key in ("dangerouslySkipPermissions", "skipPermissions", "autoApproveAll"):
        if data.get(key) is True:
            _add(found, rules, "skip-permissions", f"配置项 {key}=true", source)

    blob = json.dumps(data, ensure_ascii=False)
    if "--dangerously-skip-permissions" in blob:
        _add(found, rules, "skip-permissions", "args 含 --dangerously-skip-permissions", source)

    if data.get("autoAllowBashIfSandboxed") is True:
        _add(found, rules, "auto-allow-sandbox", "autoAllowBashIfSandboxed=true", source)
    if "dangerouslyOverrideSandbox" in blob and data.get("dangerouslyOverrideSandbox") is not False:
        _add(found, rules, "override-sandbox", "未显式禁用 dangerouslyOverrideSandbox", source)

    for item in allow:
        text = str(item)
        if re.fullmatch(r"Bash\(\*\)|Bash", text.strip()):
            _add(found, rules, "wildcard-bash", f"allow 含 {text}", source)
        if DESTRUCTIVE.search(text):
            _add(found, rules, "destructive-cmd", f"allow 含破坏性命令模式：{text}", source)

    # 缺失型规则仅在配置确实采用了 Claude 权限模型时才检查，
    # 避免对不含 permissions/hooks 的其他格式配置（如精简版 settings）误报
    uses_claude_model = "permissions" in data or "hooks" in data
    if uses_claude_model and not deny:
        _add(found, rules, "empty-deny", "permissions.deny 为空", source)

    hooks = data.get("hooks", {}) or {}
    if not hooks and uses_claude_model:
        _add(found, rules, "pretooluse-missing", "未配置任何 hooks", source)
    elif hooks:
        pt = hooks.get("PreToolUse", {}) or {}
        pt_blob = json.dumps(pt, ensure_ascii=False)
        if not pt:
            _add(found, rules, "pretooluse-missing", "hooks 存在但无 PreToolUse", source)
        elif "Task" not in pt_blob and "subagent" not in pt_blob.lower():
            _add(found, rules, "hook-subagent-gap", "PreToolUse matcher 未覆盖 Task/subagent", source)


def scan_workbuddy(data, source, found, rules):
    """扫描 WorkBuddy sandbox.orderedRules 格式。"""
    if not isinstance(data, dict):
        return
    sb = data.get("sandbox", {}) or {}

    # 网络限制
    if sb.get("networkDenyAllMigrated") is not True and not sb.get("networkDenyAll"):
        net = (sb.get("orderedRules", {}) or {}).get("network", {}) or {}
        if not net.get("rules"):
            _add(found, rules, "unrestricted-network", "networkDenyAll 未启用且无网络规则", source)

    # 写入白名单敏感路径
    for path in sb.get("extraAllowWrite", []) or []:
        if SENSITIVE_WRITE.search(str(path)):
            _add(found, rules, "destructive-write-path", f"extraAllowWrite 含敏感路径：{path}", source)

    # 自定义沙箱规则里放行破坏性操作
    file_rules = (sb.get("orderedRules", {}) or {}).get("file", {}) or {}
    custom_allow = []
    for r in file_rules.get("rules", []) or []:
        if r.get("source") == "custom" and any(r.get(k) == "allow" for k in ("read", "write", "delete")):
            custom_allow.append(f"{r.get('path')}({r.get('read')}/{r.get('write')}/{r.get('delete')})")
    if custom_allow:
        _add(found, rules, "custom-sandbox-rule",
             f"存在 {len(custom_allow)} 条自定义放行规则：" + ", ".join(custom_allow[:4]), source)

    # 命令规则：放行危险命令
    cmd_rules = (sb.get("orderedRules", {}) or {}).get("command", {}) or {}
    for r in cmd_rules.get("rules", []) or []:
        blob = json.dumps(r, ensure_ascii=False)
        if r.get("source") == "custom" and (DESTRUCTIVE.search(blob) or r.get("action") == "allow"):
            _add(found, rules, "destructive-cmd", f"command 放行规则：{blob[:120]}", source)

    # 检查 flags 类危险开关（兼容嵌在 workbuddy 里的通用字段）
    blob = json.dumps(data, ensure_ascii=False)
    if "--dangerously-skip-permissions" in blob:
        _add(found, rules, "skip-permissions", "配置含 --dangerously-skip-permissions", source)


def scan_mcp(data, source, found, rules):
    """扫描 MCP server 配置里的命令执行风险。"""
    if not isinstance(data, dict):
        return
    servers = data.get("mcpServers", {}) or {}
    for name, cfg in servers.items():
        blob = json.dumps(cfg, ensure_ascii=False)
        if MCP_RISK.search(blob):
            _add(found, rules, "mcp-untrusted", f"MCP '{name}' 含远程/未固定命令：{blob[:100]}", source)


def scan_text(path, source, found, rules, root):
    """扫描文本类配置里的危险标志。"""
    try:
        text = open(path, "r", encoding="utf-8", errors="ignore").read()
    except OSError:
        return
    rel = os.path.relpath(path, root)
    if "--dangerously-skip-permissions" in text:
        _add(found, rules, "skip-permissions", f"{rel} 含跳过权限标志", source)
    if "dangerouslyOverrideSandbox" in text and "false" not in text.lower():
        _add(found, rules, "override-sandbox", f"{rel} 含 dangerouslyOverrideSandbox", source)


def audit(root, include_global=True):
    rules = RULES
    findings = []
    scanned = []

    # 项目级 JSON 配置
    project_json = [
        ".claude/settings.json", ".claude/settings.local.json",
        ".codebuddy/settings.json", ".gemini/settings.json",
        ".cursor/mcp.json", ".mcp.json", "mcp.json",
    ]
    for rel in project_json:
        p = os.path.join(root, rel)
        if os.path.isfile(p):
            scanned.append(rel)
            data = load_json(p)
            if data is None:
                continue
            fmt = detect_format(data, rel)
            if "mcp" in rel.lower():
                scan_mcp(data, rel, findings, rules)
            if fmt == "workbuddy":
                scan_workbuddy(data, rel, findings, rules)
            else:
                scan_claude(data, rel, findings, rules)
                scan_mcp(data, rel, findings, rules)

    # 用户级全局配置（WorkBuddy / Claude / Codex）
    if include_global:
        home = os.path.expanduser("~")
        global_json = [
            (os.path.join(home, ".workbuddy", "settings.json"), "~/.workbuddy/settings.json"),
            (os.path.join(home, ".claude.json"), "~/.claude.json"),
        ]
        for p, label in global_json:
            if os.path.isfile(p):
                scanned.append(label)
                data = load_json(p)
                if data is None:
                    continue
                fmt = detect_format(data, label)
                if fmt == "workbuddy":
                    scan_workbuddy(data, label, findings, rules)
                else:
                    scan_claude(data, label, findings, rules)
                scan_mcp(data, label, findings, rules)
        # codex config.toml（简单文本扫描）
        for p, label in ((os.path.join(home, ".codex", "config.toml"), "~/.codex/config.toml"),):
            if os.path.isfile(p):
                scanned.append(label)
                scan_text(p, label, findings, rules, os.path.dirname(p))

    # 文本类配置
    for name in ("CLAUDE.md", "AGENTS.md", ".codebuddy.json", ".cursorrules"):
        p = os.path.join(root, name)
        if os.path.isfile(p):
            scanned.append(name)
            scan_text(p, name, findings, rules, root)

    # 去重 + 标记格式
    seen = set()
    unique = []
    for f in findings:
        k = (f["rule"], f["source"], f["detail"])
        if k not in seen:
            seen.add(k)
            f["format"] = detect_format({}, f["source"])
            unique.append(f)

    order = sorted(unique, key=lambda x: (-SEVERITY[x["severity"]], x["rule"]))
    counts = {s: sum(1 for f in unique if f["severity"] == s) for s in SEVERITY}
    return {"root": root, "scanned": scanned, "findings": order, "counts": counts}


def render_md(result):
    c = result["counts"]
    total = len(result["findings"])
    lines = [
        "# AI Agent 安全配置审计报告",
        "",
        f"- 审计目录：`{result['root']}`",
        f"- 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
        f"- 扫描文件：{', '.join(result['scanned']) if result['scanned'] else '（未发现配置文件）'}",
        f"- 风险总数：**{total}** — 严重 {c['CRITICAL']} / 高危 {c['HIGH']} / 中危 {c['MEDIUM']} / 低危 {c['LOW']}",
        "",
        "> 检测规则来自真实 GitHub issue，非泛泛而谈。每条风险后附原始 issue 依据。",
        "",
    ]
    if not result["findings"]:
        lines += ["## 结论", "", "未发现已知危险配置。建议仍定期复审权限白名单。", ""]
    else:
        lines += ["## 风险明细", ""]
        for i, f in enumerate(result["findings"], 1):
            lines += [
                f"### {i}. [{f['severity']}] {f['title']}",
                "",
                f"- 位置：`{f['source']}`",
                f"- 命中：{f['detail']}",
                f"- 依据：{f['issue']}",
                f"- 修复：{f['fix']}",
                "",
            ]
    lines += [
        "## 立场说明",
        "",
        "审计报告只定位配置风险，不替代人工判断。高危以上问题建议在隔离环境复现后再决定是否放行。",
        "",
    ]
    return "\n".join(lines)


def render_sarif(result):
    """生成 SARIF 2.1.0，供 GitHub Code Scanning 等 CI 平台消费。"""
    rules_map = {}
    results = []
    for f in result["findings"]:
        rid = f["rule"]
        if rid not in rules_map:
            rules_map[rid] = {
                "id": rid,
                "name": f["title"],
                "shortDescription": {"text": f["title"]},
                "helpUri": f"https://github.com/search?q={f['issue'].replace(' ', '')}",
                "properties": {"security-severity": str(SEVERITY[f["severity"]] * 2.5)},
            }
        results.append({
            "ruleId": rid,
            "level": "error" if f["severity"] in ("CRITICAL", "HIGH") else "warning",
            "message": {"text": f"{f['detail']} — 修复建议：{f['fix']}"},
            "locations": [{"physicalLocation": {"artifactLocation": {"uri": f["source"]}}}],
        })
    return json.dumps({
        "$schema": "https://json.schemastore.org/sarif-2.1.0.json",
        "version": "2.1.0",
        "runs": [{
            "tool": {"driver": {"name": "agent-safety-audit", "rules": list(rules_map.values())}},
            "results": results,
        }],
    }, ensure_ascii=False, indent=2)


def apply_fix(result, root):
    """安全自动修复：只对能明确判定的项生成加固配置，先备份原文件。
    返回修复说明列表。"""
    notes = []
    by_source = {}
    for f in result["findings"]:
        by_source.setdefault(f["source"], []).append(f)

    for source, items in by_source.items():
        rules_hit = {i["rule"] for i in items}
        # 仅处理项目级真实文件；全局配置只给建议，不自动改
        if source.startswith("~") or "/" not in source and "\\" not in source:
            continue
        p = os.path.join(root, source)
        if not os.path.isfile(p):
            continue
        data = load_json(p)
        if not isinstance(data, dict):
            continue

        backup = p + ".bak"
        with open(backup, "w", encoding="utf-8") as fh:
            json.dump(data, fh, ensure_ascii=False, indent=2)
        changed = False

        # Claude 结构收敛
        if "empty-deny" in rules_hit and "permissions" in data:
            data["permissions"] = data.get("permissions") or {}
            data["permissions"]["deny"] = [
                "Bash(rm -rf /)", "Bash(rm -rf ~)", "Bash(mkfs *)",
                "Bash(dd if=*)", "Bash(:(){*})", "Bash(shutdown*)", "Bash(reboot*)",
            ]
            changed = True
        if "wildcard-bash" in rules_hit and "permissions" in data:
            allow = data["permissions"].get("allow", [])
            data["permissions"]["allow"] = [a for a in allow if str(a).strip() not in ("Bash(*)", "Bash")]
            changed = True
        if "auto-allow-sandbox" in rules_hit:
            data["autoAllowBashIfSandboxed"] = False
            changed = True
        if "override-sandbox" in rules_hit:
            data["dangerouslyOverrideSandbox"] = False
            changed = True

        # WorkBuddy 结构收敛
        if "destructive-write-path" in rules_hit and "sandbox" in data:
            sb = data["sandbox"]
            sb["extraAllowWrite"] = [
                x for x in sb.get("extraAllowWrite", [])
                if not SENSITIVE_WRITE.search(str(x))
            ]
            changed = True
        if "unrestricted-network" in rules_hit and "sandbox" in data:
            data["sandbox"]["networkDenyAllMigrated"] = True
            data["sandbox"]["networkDenyAll"] = True
            changed = True

        if changed:
            with open(p, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            notes.append(f"已加固 {source}（原文件备份为 {os.path.basename(backup)}）")
        else:
            # 未产生实际改动则删除空备份
            if os.path.exists(backup):
                os.remove(backup)
            notes.append(f"{source} 的风险需人工处理，未自动生成修复")

    if not notes:
        notes.append("未发现可自动修复的项目级配置风险；全局配置请按报告建议手动收敛。")
    return notes


def main():
    ap = argparse.ArgumentParser(description="AI Agent 安全配置审计")
    ap.add_argument("--root", default=".", help="待审计项目根目录")
    ap.add_argument("--out", required=True, help="Markdown 报告输出路径")
    ap.add_argument("--json", dest="json_out", help="可机读 JSON 输出路径")
    ap.add_argument("--sarif", dest="sarif_out", help="SARIF 2.1.0 输出路径（CI 集成）")
    ap.add_argument("--fix", action="store_true", help="安全自动修复（备份原文件后收敛配置）")
    ap.add_argument("--no-global", action="store_true", help="不扫描用户级全局配置")
    ap.add_argument("--fail-on", choices=SEV_ORDER + ["NONE"], default="NONE",
                    help="CI 门禁：达到该严重度及以上时返回退出码 1（默认 NONE 不拦截）")
    args = ap.parse_args()

    root = os.path.abspath(args.root)
    if not os.path.isdir(root):
        print(f"目录不存在：{root}", file=sys.stderr)
        sys.exit(2)

    result = audit(root, include_global=not args.no_global)
    with open(args.out, "w", encoding="utf-8") as fh:
        fh.write(render_md(result))
    if args.json_out:
        with open(args.json_out, "w", encoding="utf-8") as fh:
            json.dump(result, fh, ensure_ascii=False, indent=2)
    if args.sarif_out:
        with open(args.sarif_out, "w", encoding="utf-8") as fh:
            fh.write(render_sarif(result))

    fix_notes = []
    if args.fix:
        fix_notes = apply_fix(result, root)

    c = result["counts"]
    print(f"审计完成：{len(result['findings'])} 处风险 "
          f"(严重{c['CRITICAL']}/高危{c['HIGH']}/中危{c['MEDIUM']}/低危{c['LOW']})")
    print(f"报告：{args.out}")
    for n in fix_notes:
        print("  [fix]", n)

    if args.fail_on != "NONE":
        threshold = SEVERITY[args.fail_on]
        worst = max((SEVERITY[f["severity"]] for f in result["findings"]), default=0)
        if worst >= threshold:
            print(f"CI 门禁触发：发现 {args.fail_on} 及以上风险", file=sys.stderr)
            sys.exit(1)


if __name__ == "__main__":
    main()
