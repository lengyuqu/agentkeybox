# AgentKeybox — 让 AI agent 使用你已有的保险库

[![License: GPL v3](https://img.shields.io/badge/License-GPLv3-blue.svg)](LICENSE.txt)
[![Release](https://img.shields.io/github/v/release/lengyuqu/agentkeybox?include_prereleases&label=release)](https://github.com/lengyuqu/agentkeybox/releases/latest)
[![Platform](https://img.shields.io/badge/platform-macOS%20%C2%B7%20Windows%20%C2%B7%20Linux-lightgrey)](AGENTKEYBOX.md)
[![MCP](https://img.shields.io/badge/MCP-server-green.svg)](#面向-agent-框架的-mcp-服务)

[English](README.md) · **简体中文**

AgentKeybox（`akb`）让 AI agent 使用你已经在跑的 [Vaultwarden](https://github.com/dani-garcia/vaultwarden) / Bitwarden 保险库。密码、验证码、SSH 密钥和通行密钥继续放在这个保险库里。Agent 拿条目的名字工作（`ref:github/ci`），真正需要密钥的程序才收到值。

编程 agent 会执行命令，这些命令又经常要密钥：推代码、调 API、连数据库、过二次验证。密钥一旦写进对话、`.env` 或命令行参数，就会留在模型上下文、聊天记录和 shell 历史里。AgentKeybox 把这件事分成三步：

- **Agent 选择用哪一条。** 它看到名称、用户名、文件夹和用途。
- **需要密钥的程序收到值。** `akb run` 把值放进该进程的环境变量。命令直接启动，值留在对话外面。
- **解锁由人完成。** 主密码在你自己的终端里输入。桌面锁屏时，默认暂停保险库访问。解锁桌面后，有效会话可继续使用。空闲或总时长超限后，需要重新解锁保险库。

保险库仍在你的服务器上。这台机器只保留加密缓存，会话密钥放在操作系统的凭据存储里。内置的 [MCP](#面向-agent-框架的-mcp-服务) 服务让 Cursor、Claude Code 等客户端走同一条边界：可以查找、注入、签署通行密钥，秘密字段留在本机进程里。

> **状态：实验性开发版。** 已用真实 Vaultwarden 做过端到端验证，但它不是安全保证，也不是可用于生产的发布版。参见[安全模型与限制](#安全模型与限制)和完整[验证记录](AGENTKEYBOX.md)。

## 目录

- [功能特性](#功能特性)
- [快速开始](#快速开始)
- [用 `akb run` 注入凭据](#用-akb-run-注入凭据)
- [给 HTTP 客户端的本地凭据代理](#给-http-客户端的本地凭据代理)
- [面向 agent 框架的 MCP 服务](#面向-agent-框架的-mcp-服务)
- [安全模型与限制](#安全模型与限制)
- [对比](#对比)
- [常见问题](#常见问题)
- [从源码构建](#从源码构建)
- [文档](#文档)
- [源码与许可证](#源码与许可证)
- [安全报告](#安全报告)

## 功能特性

| 方面                           | 内容                                                                                                                                                                                                                             |
| ------------------------------ | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| **对 agent 安全的凭据**        | `akb run` 把值注入子进程环境变量并对其输出打码；值不进入 agent 的上下文、对话和日志                                                                                                                                              |
| **本地凭据代理**               | `akb proxy` 在本机回环上开路由，把凭据加到出站 HTTP 请求头里；调用方进程从不接触值，适合只会发 HTTP 请求的工具                                                                                                                  |
| **MCP 服务**                   | `akb mcp` 适配 Claude Code、Cursor 等 MCP 客户端——查找、新建、轮换和*使用*凭据，但没有任何工具返回凭据值                                                                                                                         |
| **密码管理核心**               | 按文字或网址查找登录、读取元数据、生成/轮换密码、软删除并可恢复——全部基于你自己的 Vaultwarden 服务端                                                                                                                             |
| **TOTP / 二次验证**            | 从保险库的 TOTP 种子生成一次性验证码；`#totp` 注入时自动等待有效窗口                                                                                                                                                             |
| **SSH 密钥**                   | 生成 Ed25519 密钥对或导入已有私钥；轮换密钥；多行私钥整体注入环境变量                                                                                                                                                            |
| **通行密钥（FIDO2/WebAuthn）** | `passkey assert` 登录、`passkey create` 注册——私钥始终留在保险库里                                                                                                                                                               |
| **会话与锁屏门控**             | 会话恢复密钥存入 macOS Keychain、Windows 凭据管理器或 Linux Secret Service（无图形界面的 Linux 退化为私有 0600 文件，`status` 会如实报告）。macOS、Windows 和 Linux 本地图形会话在锁屏时默认拒绝读取。SSH、TTY 和无图形界面的 Linux 没有锁屏，只受空闲和总时长限制 |
| **可配置解锁提示**             | `session unlock-hook` 在命令发现保险库锁着时执行你指定的命令（桌面通知、终端），不经过 shell，也拿不到凭据                                                                                                                       |
| **API Key 登录**               | `auth login --apikey` 用于无人值守主机；client_secret 只从标准输入读                                                                                                                                                             |
| **审计日志**                   | JSON 行格式的 `audit.log` 记录哪个引用在何时被哪条命令使用——不含任何值                                                                                                                                                           |
| **运行时零依赖**               | 预编译二进制运行时不需要 Node.js、npm 或 `bw`                                                                                                                                                                                    |
| **附带 agent 技能**            | 现成的 [agent skill](skills/agentkeybox/SKILL.md)，教会 agent "永不接触值"的规则                                                                                                                                                 |

## 快速开始

### 安装（预编译二进制）

**macOS Apple Silicon（arm64），通过 Homebrew：**

```sh
brew install lengyuqu/agentkeybox/agentkeybox
```

**Windows x64，通过 Scoop：**

```powershell
scoop bucket add agentkeybox https://github.com/lengyuqu/scoop-agentkeybox
scoop install agentkeybox
```

两者都会把 `akb` 命令和对应平台的助手装到同一目录，运行时不需要 Node.js、npm 或 `bw`。校验和见[发行说明](https://github.com/lengyuqu/agentkeybox/releases/latest)。

### 第一批命令

```bash
akb --profile home config server https://vault.example.com
akb --profile home auth login --email you@example.com   # 主密码在终端隐藏读取
akb --profile home sync
akb --profile home account list --search github --json   # 只有元数据，永远没有值
```

然后让 agent **在不接触明文的情况下**使用凭据：

```bash
akb --profile home run --env GH_TOKEN=ref:github/ci -- gh pr list
```

`GH_TOKEN` 的值只存在于子进程的环境里：`gh` 拿到了它，agent 的上下文和对话记录里没有它。

## 用 `akb run` 注入凭据

`run` 是 agent 消费凭据的首选方式：

```bash
akb --profile home run \
  --env GH_TOKEN=ref:github/ci \
  --env DB_USER=ref:db/prod#username \
  -- gh pr list
```

- `--env NAME=<引用>[#字段]`——引用为 `ref:<精确名称>` 或 `id:<uuid>`；字段包括 `password`、`username`、`notes`、`private_key`、`totp`、`custom:<字段名>`。
- 全部引用先一次性解析；任何一个失败，命令都不会启动。
- 命令直接启动，**不经过 shell**——参数不会被解释或展开。
- 子进程输出里的注入值会被打码为 `[REDACTED:<变量名>]`，覆盖原文、JSON 转义、URL 编码、base64、base64url 和十六进制等形式。这是兜底的防泄露手段，不是沙箱。
- 不写 `.env` 之类的文件；命令行里只出现引用，不出现值。
- 退出码原样透传；用 `--json` 可区分 AKB 自身错误与子命令退出码。

## 给 HTTP 客户端的本地凭据代理

有些工具拿不到环境变量，只会自己发 HTTP 请求，而驱动它的又必须是 agent。`akb proxy` 把值从 agent 的进程挪到 AKB 自己的进程里：

```bash
akb --profile home proxy route add github \
  --upstream https://api.github.com \
  --ref ref:github/ci \
  --header "Authorization: Bearer {value}"

akb --profile home proxy start --port 8787         # 只监听 127.0.0.1
curl -s -H "X-AKB-Token: $(akb --profile home proxy token --json | jq -r .data.token)" \
  http://127.0.0.1:8787/github/user
```

- `proxy start --detach` 让它在后台运行；`proxy status` 和 `proxy stop` 通过 profile 里的小状态文件（只有端口、PID、路由名）找到它。
- 路由把 `/<名称>/<路径>` 映射到一个上游 origin，路径原样转发，查询串保留。
- `{value}` 是该路由 `--field` 指定字段（默认 `password`）；`{field:<名称>}` 读同一条目的其它字段，所以一条路由可以同时带授权头和用户名字头。
- 路由声明的请求头会覆盖调用方传的同名头，agent 无法换成自己的凭据；绝对形式请求行（`GET http://别处/…`）直接拒绝——它不是开放代理。
- 每个请求都要带本地 `X-AKB-Token`，带 `Origin` 头的请求一律拒绝，网页因此不能借用户回环调用代理。
- 不跟随重定向。文本响应里回显的值会被打码；二进制和压缩响应不扫描、原样透传。
- 每条请求都会重新解析凭据，所以锁屏和会话门控立即生效。`--cache` 只省查找开销，且命中前仍会再查一次锁屏；`totp` 永不缓存。
- 审计日志记录 `op: "proxy"`、路由、方法、路径（不含查询串）和上游 origin，从不记录值。

路由按 profile 存在 `proxy-routes.json` 里（只有引用，没有值）。代理自己终结到上游的 TLS，所以做证书 pinning 的客户端不在范围内，且只能访问配置了路由的上游。

## 面向 agent 框架的 MCP 服务

注册一个 MCP 服务，所有 agent 框架都能用你的保险库——同时对"能看到什么"有硬性限制：

```json
{ "mcpServers": { "agentkeybox": { "command": "/path/to/akb", "args": ["--profile", "home", "mcp"] } } }
```

| 工具                                                                | 作用                                                                |
| ------------------------------------------------------------------- | ------------------------------------------------------------------- |
| `akb_status`                                                        | 保险库是否已解锁（绝不向模型索要主密码）                            |
| `akb_find` / `akb_show`                                             | 查找和描述登录条目——**只有元数据**                                  |
| `akb_run`                                                           | *使用*凭据的唯一途径：注入环境变量并运行命令，输出打码              |
| `akb_passkey_assert` / `akb_passkey_create` / `akb_passkey_discard` | 对挑战签名、注册通行密钥、撤销网站拒绝的注册；私钥不出保险库        |
| `akb_create` / `akb_rotate` / `akb_delete` / `akb_restore`          | 管理条目——新值只能由 AKB 生成或经标准输入传入，绝不作为工具参数出现 |

设计上**没有任何工具返回密码、TOTP 验证码、私钥或其他秘密字段值**；元数据里唯一暴露的字段是登录的 `username`。需要验证码？用 `akb_run` 的 `field: "totp"` 注入。`--read-only` 只提供发现类工具、`akb_run` 和通行密钥签名。

用 `akb_folders` 列出文件夹，给 `akb_find` 传入 `folder: null` 查找未分配文件夹的导入条目，再用 `akb_move` 按条目 ID 归类。CLI 对应 `folder list`、`account list --unfiled` 和 `item move`。

`akb_find` 可用 `recursive: true` 查询子目录。用 `akb_set_purpose` 给已有条目标记用途后，再用 `purpose: "api-token"` 等条件筛选。

把结果中的 `selector` 直接传给下一步的 `ref`。用 `injectable_fields` 选择可注入字段，用 `operations` 确认能否签署 passkey 挑战。`akb_find` 默认每页 50 条，最多 100 条。用相同筛选条件将 `next_cursor` 作为 `cursor` 继续查询。运行仓库命令可指定绝对路径 `cwd`。重试有副作用的命令前，先检查 `started`、`timed_out` 和 `child_exit_code`。网站拒绝 passkey 注册时，把创建结果中的 `registration_id` 传给 `akb_passkey_discard`。

需要可重试的轮换时，给 `akb_rotate` 传一个新的非秘密 `request_id`。CLI 对应 `akb item set <ref> --field password --generate --request-id <id>`。重试时沿用同一 profile、ID 和参数。`replayed: true` 表示已确认原写入。`ROTATION_UNCONFIRMED` 表示结果待核实，用原 ID 重试只会检查确认记录。请保留 profile 中的 `rotation-requests` 目录以识别历史请求。

## 安全模型与限制

AgentKeybox 的设计目标：

- 让凭据值不进入 agent 的上下文、对话记录和日志。agent 只引用 `ref:github/ci`，值只在子进程里存在。
- 会话恢复密钥存入 macOS Keychain、Windows 凭据管理器或 Linux Secret Service；macOS、Windows 和 Linux 本地图形会话默认在锁屏或会话断开时拒绝读取。在支持的 Windows 和 Linux 本地桌面上，你可以[手动授权锁屏期间使用](AGENTKEYBOX.md#手动授权锁屏期间使用)，授权仍受会话时限约束。macOS 正式构建关闭了这项功能。SSH、TTY 和无图形界面的 Linux 没有锁屏，只受会话时长限制。headless Linux 没有 Secret Service 时，会话密钥退化为 profile 目录下的私有 `0600` 文件——这是明确的降级，`status` 会以 `session_store: file` 报告。
- 可选地，在命令发现保险库锁着时执行你配置的 `session unlock-hook`，提醒人来解锁——hook 不经过 shell，也拿不到凭据。
- 记录不含值的审计日志（POSIX 下 0600）：谁在什么时候用了哪个引用。
- 只做软删除：agent 可以把条目移进回收站，但永远无法永久销毁数据。

它**不是**什么：

- `run` 的打码是兜底手段，**不是针对不可信 agent 的沙箱**——agent 故意变换后再打印值，打码识别不了。
- 代理只是提高门槛，并没有堵死：能访问某条路由的 agent，可以让那个上游做这条凭据允许的任何事；而且只有文本响应会被扫描。
- 尚未对真实浏览器、真实 MCP 客户端、二次验证/SSO 账户和组织共享条目做过验证；通行密钥创建是先存后注册，不是原子的。
- 尚无发布级代码签名/公证。这是**实验性开发版**。

完整的安全边界、各平台（macOS/Windows/Linux）说明和验证矩阵见 [AGENTKEYBOX.md](AGENTKEYBOX.md)。

## 对比

|                            | AgentKeybox                 | `bw` CLI + shell 脚本         | `.env` 文件 / 命令行参数 | 云密钥管理（Vault、KMS） |
| -------------------------- | --------------------------- | ----------------------------- | ------------------------ | ------------------------ |
| 为 AI agent 设计           | ✅ 引用、MCP、打码          | ❌ 值直接打印到 stdout        | ❌ 值到处可见            | ⚠️ 需要 agent 侧自己接   |
| 值不进入 agent 上下文      | ✅ 环境注入 + 无值 MCP 工具 | ❌                            | ❌                       | ⚠️ 取决于客户端          |
| 自托管 / 开源              | ✅ Vaultwarden，GPL-3.0     | ✅                            | 不适用                   | ⚠️ 视产品而定            |
| TOTP + SSH 密钥 + 通行密钥 | ✅                          | ⚠️ 仅 TOTP（无 SSH 密钥条目） | ❌                       | ❌                       |
| 不含值的审计日志           | ✅                          | ❌                            | ❌                       | ⚠️ 视产品而定            |
| 需要额外跑服务             | ❌ 不需要                   | ❌ 不需要                     | ❌ 不需要                | ✅ 需要                  |

## 常见问题

**怎么让 AI coding agent 用一个密码，又不把它放进提示词？**
把密码存进 Vaultwarden 保险库，给 agent 引用（`ref:github/ci`），让它跑 `akb run --env NAME=ref:github/ci -- <命令>`。值注入到子进程环境里，从不打印。

**支持 Vaultwarden / 自托管 Bitwarden 吗？**
支持——它就是为自托管 Vaultwarden（要求 HTTPS）构建的，通过官方 GPL 客户端栈读写 Bitwarden 保险库格式。

**能不用主密码登录吗（无人值守 / CI）？**
可以，用 Bitwarden 个人 API Key：`akb auth login --apikey --client-id user.xxx --client-secret-stdin`，secret 只从标准输入读。注意它只完成**认证**，不会解密用户密钥，保险库仍停在 `locked`，读条目还需要主密码 `auth unlock`（上游只对 Key Connector 账户自动解锁）。组织 API Key 和 SSO（需要本地浏览器）不支持。

**和官方 Bitwarden CLI（`bw`）有什么区别？**
`bw` 是解密后把值打印给终端前的人。AgentKeybox 面向 agent 场景：默认只返回元数据，值只通过环境变量注入暴露，内置无法返回凭据值的 MCP 服务，并增加了锁屏门控和不含值的审计日志。

**MCP 服务会把密码泄露给模型吗？**
设计上没有任何工具返回字段值。凭据只能通过 `akb_run` 使用：传给子进程，并对其输出打码（打码是兜底手段，见上文限制）。

**数据存在哪里？**
保险库数据在你的 Vaultwarden 服务端；本地 AKB 在 `~/.agentkeybox/profiles/` 下保存加密的保险库缓存，会话密钥在系统钥匙串里（headless Linux 没有 Secret Service 时则是该目录下私有的 `0600` 文件），旁边是审计日志。详见 [AGENTKEYBOX.md](AGENTKEYBOX.md)。

**可以用于生产了吗？**
还不行——它是实验性开发版，测试记录完备但确有缺口（见[安全模型与限制](#安全模型与限制)）。

## 从源码构建

需要 Node.js 24.17 或更高版本、npm 11。在仓库根目录运行：

```sh
npm ci --ignore-scripts --no-audit --no-fund
npm run build:akb --workspace @bitwarden/cli
node apps/cli/build-akb/akb.js --help
```

仓库根目录的 `./akb` 启动器可直接代替 `akb` 使用。在 Windows 上，构建要在 Visual Studio x64 开发者终端里运行，以便找到 `cl.exe`。Windows 和 macOS 的打包、测试、安全边界与已知限制见 [AGENTKEYBOX.md](AGENTKEYBOX.md)。

## 文档

- [AGENTKEYBOX.md](AGENTKEYBOX.md) —— 完整用法、验收标准、验证矩阵、安全边界
- [Agent skill](skills/agentkeybox/SKILL.md) —— 教会 Claude Code / 兼容 agent 安全使用规则
- [docs/cipher-types.md](docs/cipher-types.md) —— 保险库条目类型说明
- [README.bitwarden.md](README.bitwarden.md) —— 上游 Bitwarden README
- [SECURITY.md](SECURITY.md) —— 安全问题报告

## 源码与许可证

本项目基于 [Bitwarden clients](https://github.com/bitwarden/clients) 的 CLI 标签 `cli-v2026.11.0`、commit `28b247ac34877882aaef4faea082a9f3bb201114`。GPL 构建与改动按 [GPL-3.0](LICENSE.txt) 提供；须保留上游版权与许可证声明。其他第三方组件可能有各自的许可证，完整归因见 [NOTICE](NOTICE)。

本仓库只包含 GPL-3.0 代码。Bitwarden 另有单独许可的商业模块（"Bitwarden License v1.0"，上游放在 `bitwarden_license/` 目录），本仓库的任何提交都不包含这些代码；依赖这些模块的命令不在本次分发范围内。

Bitwarden 的名称与标识归其所有者；本项目不是 Bitwarden 官方产品。

## 安全报告

AgentKeybox 自身的安全问题请使用 GitHub 的私有漏洞报告功能。请勿在公开 issue 中包含密码、令牌或保险库数据。未修改的上游 Bitwarden 组件问题请参阅上游项目的安全策略。
