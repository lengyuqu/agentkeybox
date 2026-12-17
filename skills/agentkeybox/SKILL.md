---
name: agentkeybox
description: 通过 AgentKeybox (akb) CLI 或 MCP 安全使用 Vaultwarden 保险库中的凭据、SSH 密钥、TOTP 与通行密钥。当任务需要用保险库里的密码/令牌跑命令、查找账号、按文件夹整理导入条目、读取 TOTP、新建或轮换凭据与 SSH 密钥、用 passkey 登录、配置或排查 akb 时使用。核心约束：凭据值绝不进入 agent 上下文或对话记录，优先用 run 注入。适用于已配置的 MCP 服务、已安装 CLI 和源码构建；不适用于实现 Bitwarden 客户端源码功能或通用 vault 产品咨询。
metadata:
  version: "0.1.0"
---

# AgentKeybox (akb)

## 概述

AgentKeybox 是面向 agent 的 Vaultwarden 客户端，基于本仓库 `apps/cli` 的 Bitwarden SDK 构建。MCP 和命令行都可使用保险库。设计前提：agent 会用凭据，但不能看到凭据值。

完整命令语法见 `references/commands.md`；错误码、平台差异与边界见 `references/troubleshooting.md`。仅在需要具体参数或排错时读取对应 reference，不要一次全部加载。

## 安全铁律（任何操作前先遵守）

1. **凭据值不进上下文。** 用 `run --env NAME=<ref>[#field]` 把值注入子进程环境变量，让命令消费；不要在命令参数、对话、文件里出现明文。
2. **避免 `credential get`。** 它把值打印到 stdout，会直接进入上下文。仅当用户明确要手动查看、且由人在终端执行时考虑；agent 自己调用一律改用 `run`。
3. **绝不索要主密码。** 锁着时（`VAULT_LOCKED` / `akb_status` locked）让用户自己在终端执行 `auth unlock` 或 `auth login`。不接收、不转述、不写入主密码。
4. **写入值只走标准输入或由 AKB 生成。** `item create` 用 `--password-stdin` / `--private-key-stdin` / `--generate-password` / `--generate-key`；`item set` 用 `--stdin` / `--generate`。不要把新密码放进命令行参数。
5. **不绕过锁屏门控。** 锁屏、`SCREEN_LOCKED`、会话断开时停止并让用户处理，不要改环境变量或 profile 权限来"跑通"。
6. **引用用 `ref:<名称>` 或 `id:<UUID>`。** 精确匹配；名称片段会被拒绝（`INVALID_REFERENCE`）。重复引用报 `AMBIGUOUS_MATCH`，改用 `id:`。
7. **删除是软删除。** `item delete` 进回收站，可用 `item restore` 恢复；没有彻底清除命令，agent 无法永久销毁数据。

## 调用入口

已有 MCP 连接时，先用 `tools/list` 查看当前服务实际提供的工具及 `inputSchema`。例如需要可重试的轮换时，应先确认 `akb_rotate` 有 `request_id` 参数，然后用 `akb_status` 核对 profile。版本号相同的本地构建也可能提供不同能力。

使用已安装的 CLI 时，在任务当前目录探测可执行文件、版本和所需子命令。以下分别是 POSIX shell 和 PowerShell 的探测示例。

```sh
akb_bin=$(command -v akb) && printf '%s\n' "$akb_bin" && "$akb_bin" --version && "$akb_bin" item set --help
```

```powershell
$akbCommand = Get-Command akb -CommandType Application -ErrorAction Stop | Select-Object -First 1
$akbCommand.Source
& $akbCommand.Source --version
& $akbCommand.Source item set --help
```

后续示例中的 `akb` 指上述选定的可执行文件。涉及项目文件时保留任务的工作目录。只在用户要求源码构建或验证时，从 AgentKeybox 仓库运行 `./akb`（Windows 使用 `node apps/cli/build-akb/akb.js`）。构建方法见仓库 README。

## 决策树：该用哪个接口

- **只是找账号、看有哪些字段** → `account list` / `account show`（只返回元数据，无值）
- **查找子目录或整理导入条目** → 查阅 [文件夹命令](references/commands.md#文件夹)，用目录路径查询，用条目 ID 移动或设置用途
- **用凭据执行命令（最常见）** → `run`，值注入环境变量，输出自动打码
- **工具只支持 HTTP、拿不到环境变量** → `proxy`，值由 AKB 加在请求头上，agent 进程从不接触值
- **人要手动复制一个值** → 让人在终端自己跑 `credential get`，agent 不代劳
- **代码里要集成、不想拼命令行** → `akb mcp`，通过 MCP 工具调用（`akb_run` 是唯一使用值的工具）
- **新建/修改/轮换凭据或 SSH 密钥** → `item create` / `item set`，值走 stdin 或自动生成
- **网站登录 / 注册 passkey** → `passkey assert` / `passkey create`
- **查状态、配置服务器、登录、锁定、会话策略** → `status` / `config` / `auth` / `session`

优先用 `--json` 获取机器可读输出；`--no-input` 保证非交互不卡住。

## 常用工作流

### 1. 首次接入（人完成登录）

```bash
akb --profile home config server https://vault.example.com
akb --profile home auth login --email you@example.com     # 终端隐藏读取主密码
akb --profile home status --json
akb --profile home sync --json
```

服务器必须是 HTTPS（含本地测试）。私有 CA 用 `NODE_EXTRA_CA_CERTS` 指向证书。

### 2. 找账号（只看元数据）

```bash
akb --profile home account list --search github --json
akb --profile home account list --url https://github.com/login --json
akb --profile home account show id:ITEM_UUID --json
```

`--url` 按域名匹配登录，`uris` 只显示协议+主机（不含路径/查询串，避免令牌泄露）。`--trashed` 查回收站（不能与 `--url` 同用）。

### 3. 用凭据跑命令（核心模式）

```bash
akb --profile home run \
  --env GH_TOKEN=ref:github/ci \
  --env DB_USER=ref:db/prod#username \
  -- gh pr list
```

- 字段默认 `password`；可写 `#username` / `#notes` / `#private_key` / `#totp` / `#custom:<字段名>`。
- 全部引用先解析。绑定失败时看 `env_index`（从 0 开始）和 `env_name` 修正该项。`started: false` 表示命令尚未启动。
- 命令不经 shell，参数不展开；Windows 的 `.cmd`/`.bat` 用 `-- cmd /c script.cmd`。
- 输出中的值被打码成 `[REDACTED:<变量名>]`；打码是兜底不是沙箱，不要依赖它对抗恶意命令。
- 退出码透传；AKB 自身错误用 2–10，`RUN_FAILED`=9，用 `--json` 区分。

### 4. 写入 / 轮换（不回显值）

```bash
# 新建，密码由 AKB 生成
akb --profile home item create --name GitHub --ref github/ci \
  --username bot --url https://github.com --generate-password --length 32

# 新值从 stdin 读入
printf '%s' "$NEW" | akb --profile home item set ref:github/ci --field password --stdin

# SSH 密钥：生成 / 导入 / 轮换
akb --profile home item create --type ssh --name Deploy --ref ssh/deploy --generate-key
akb --profile home item set ref:ssh/deploy --field private_key --generate
akb --profile home item set ref:ssh/deploy --field private_key --stdin < /tmp/new_key

# 删除与恢复
akb --profile home item delete ref:github/ci
akb --profile home item restore id:ITEM_UUID
```

`agentkeybox.` 开头的自定义字段由 AKB 管理，不可修改。值上限 64 KiB，末尾一个换行会被去掉。

轮换密码或 SSH 密钥时，为一次操作生成一个非秘密 `request_id`，在同一 profile 的重试中复用。CLI 用 `item set --generate --request-id <id>`。收到 `ROTATION_UNCONFIRMED` 时只用原 ID 查询结果；新 ID 会被视为新的轮换。

### 5. TOTP

```bash
akb --profile home credential get id:ITEM_UUID --field totp --json   # 人手动用，含 expires_in
akb --profile home run --env CODE=ref:github/ci#totp -- ./login.sh   # agent 用，不暴露值
```

`#totp` 注入时保证至少 3 秒有效，不足会等下一窗口。

### 6. 会话与锁屏

```bash
akb --profile home auth lock                      # 撤销已保存的解锁能力
akb --profile home auth unlock                    # 人输入主密码重新绑定
akb --profile home session policy set --idle 30m --max 12h
akb --profile home session policy show
akb --profile home session policy set --idle never --max never
```

到期后下一条命令返回 `VAULT_LOCKED`，`status` 的 `lock_reason` 为 `session_expired`。设置立即生效，无需重启（AKB 没有常驻服务）。设上限前已解锁的会话视为已到期，需重新解锁。

Windows 本地控制台和 Linux 本地图形会话锁屏后默认不能读保险库。用户只能在自己的交互终端里限时放开：

```bash
akb --profile home session locked-use enable --minutes 120
akb --profile home session locked-use revoke
```

不要代为申请、批准或输入主密码。SSH、RDP 和无图形会话没有这项能力。macOS 正式构建默认关闭。

撞到锁时想提醒人，可以配置一条通知命令（由用户配置，agent 不要自行改动）：

```bash
akb --profile home session unlock-hook set 'notify-send "AgentKeybox" "Unlock needed"'
akb --profile home session unlock-hook show
akb --profile home session unlock-hook clear
```

命令不经过 shell，也不接收参数和凭据。

### 7. MCP 模式

在 MCP 客户端配置（Windows 用 `akb.exe` 完整路径）：

```json
{ "mcpServers": { "agentkeybox": { "command": "/path/to/akb", "args": ["--profile", "home", "mcp"] } } }
```

工具及参数见 [MCP 命令参考](references/commands.md#mcp)。`--read-only` 提供发现、凭据注入和通行密钥签名。工具会拒绝未知参数。查找结果中的 `selector` 可直接传给下一步的 `ref`。

### 8. 本地代理（工具只支持 HTTP 时）

当某个工具不能用环境变量拿凭据、只能自己发 HTTP 请求时，不要让它拿值：让它请求 `http://127.0.0.1:<端口>/<路由>/...`，AKB 在转发时把凭据加到请求头上，工具的进程从不接触值。

```bash
# 由用户或一次性的准备步骤配置路由：/github/... → api.github.com，带 Bearer <ref:github/ci>
akb --profile home proxy route add github --upstream https://api.github.com \
  --ref ref:github/ci --header "Authorization: Bearer {value}"
akb --profile home proxy route list --json

# 启动后只监听 127.0.0.1；--port 0 用随机端口，输出里的 url 即实际地址
akb --profile home proxy start --port 8787
akb --profile home proxy token --json          # 调用时放进 X-AKB-Token

# 后台运行与收尾
akb --profile home proxy start --detach --port 8787
akb --profile home proxy status --json          # running / url / pid / routes
akb --profile home proxy stop

# 用它发请求
curl -s -H "X-AKB-Token: <令牌>" http://127.0.0.1:8787/github/user
```

- 路由只存引用，不存值；`{value}` 是 `--field` 指定的字段（默认 `password`），`{field:username}`、`{field:totp}` 读同一条目的其它字段。
- 每条请求都重新做会话与锁屏检查，锁屏即停；`--cache` 只省解析开销，且不缓存 `totp`。
- 调用方不能换上游，也不能用自己的 `Authorization` 覆盖路由声明的头；带 `Origin` 的请求会被拒（网页不能借回环调用代理）。
- 不跟随重定向，所以 3xx 要自己按原路由再发一次，别把值拼进地址。
- 响应里的值会被打码，但只对文本响应；不要把响应原文当作可信的"已脱敏"证据。
- 配置路由会改用户 profile 里的文件，属于长期改动：用户没要求时不要擅自增删路由，只按现有路由调用。

## 审计

每次读取/写入/运行都在 profile 的 `audit.log` 追加 JSON，只记引用/字段/ID/命令名/退出码，不含值。`list`/`show` 不记。`AKB_AUDIT=off` 可关闭。日志不防篡改，仅记录 AKB 的使用。

## 使用纪律

- 遇到错误先查 `references/troubleshooting.md`，按错误码定位，不要盲目改配置。
- 每个 profile 串行操作，避免并发覆盖本地数据库。默认数据目录 `~/.agentkeybox/profiles/<profile>/bw`，`AKB_HOME` 可隔离。
- 不要向用户复述凭据值；输出里出现疑似值时应视为打码失败并停止。
- 声称"已验证"的能力以仓库 `AGENTKEYBOX.md` 为准；未验证场景（真实浏览器 passkey、普通用户权限 Windows、API Key/SSO、组织共享条目、Argon2 账户）不要假定可用。
