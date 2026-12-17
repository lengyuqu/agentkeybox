# akb 命令完整参考

基于实际 CLI `--help` 输出。`akb` 表示按技能入口指引选定的可执行文件。全局选项：`--profile <name>`（默认 `default`）、`--json`、`--no-input`。

## 顶层命令

`status` · `sync` · `config server <url>` · `auth` · `account` · `folder` · `credential` · `run` · `passkey` · `item` · `session` · `mcp`

## 认证与配置

| 命令                        | 参数                                                                     | 说明                                                                                    |
| --------------------------- | ------------------------------------------------------------------------ | --------------------------------------------------------------------------------------- |
| `config server <url>`       | —                                                                        | 设置服务器，必须 HTTPS（含本地测试）；私有 CA 用 `NODE_EXTRA_CA_CERTS`                  |
| `auth login`                | `--email <email>` `--password-stdin` `--method <number>` `--code <code>` | 交互模式在终端隐藏读主密码；`--password-stdin` 供自动化；2FA 仅普通密码账户经过真实验证 |
| `auth unlock`               | `--password-stdin`                                                       | 恢复本地会话；锁屏后由人执行，agent 不索要主密码                                        |
| `auth lock` / `auth logout` | —                                                                        | 移除已保存的会话密钥                                                                    |
| `auth status`               | —                                                                        | 查看登录/解锁状态                                                                       |
| `status`                    | —                                                                        | 完整状态，含 `lock_reason`、`screen_state`                                              |
| `sync`                      | —                                                                        | 在线同步；读取操作自动同步，同步失败不返回缓存凭据                                      |

## 发现（不返回字段值）

| 命令                 | 参数                                                                                                          | 说明                                                          |
| -------------------- | ------------------------------------------------------------------------------------------------------------- | ------------------------------------------------------------- |
| `account list`       | `--search <text>` `--url <url>` `--trashed` `--folder <folder>` `--recursive` `--unfiled` `--purpose <label>` | 返回名称、引用、用途、用户名、地址和文件夹元数据              |
| `account show <ref>` | —                                                                                                             | 查看文件夹、用途、域名、通行密钥 RP ID 和 `credential_fields` |

引用格式：`id:<UUID>` 或 `ref:<精确名称>`。`ref` 对应 `agentkeybox.ref` 自定义字段；重复引用报 `AMBIGUOUS_MATCH`，用 `id:` 消歧。名称片段/裸词报 `INVALID_REFERENCE`。

`--search` 匹配名称、引用或用户名，`--url` 使用保险库域名规则。`--trashed` 列回收站，与 `--url` 互斥。

## 文件夹

| 命令                                    | 用途                     |
| --------------------------------------- | ------------------------ |
| `folder list`                           | 查看个人文件夹名称和 ID  |
| `folder create <name>`                  | 创建个人文件夹           |
| `account list --folder <folder>`        | 按文件夹筛选             |
| `account list --unfiled`                | 找到尚未分配文件夹的条目 |
| `item create --folder <folder> …`       | 将新条目保存至已有文件夹 |
| `item move <refs...> --folder <folder>` | 将所选条目归入同一文件夹 |
| `item move <refs...> --unfiled`         | 解除所选条目的目录归属   |

文件夹可用精确名称或 `id:<文件夹UUID>`，同名时用 ID。浏览器导入和手动创建的条目可以通过 `account list` 返回的原生 ID 移动。分类时根据文件夹、名称、地址和可用字段判断用途。

`account list --folder <folder> --recursive` 查询一个路径及其子目录，可结合 `--purpose api-token` 筛选。给已有条目标记用途可执行 `printf '%s' api-token | akb item set "id:<条目ID>" --field purpose --stdin`，空输入可清除标签。创建时用 `item create --purpose <label>`。

## 凭据

### `credential get <ref>` — 仅人手动使用

`--field <name>`（password / username / notes / private_key / public_key / totp / custom:<name>）、`--raw`（无末尾换行）。

**agent 不要调用**：值打印到 stdout 会进入上下文。用 `run` 代替。`totp` 字段的 JSON 输出含 `expires_in`。

### `run --env NAME=<ref>[#field] ... -- <command> [args...]`

- `--env` 可重复；`NAME` 不区分大小写地不得重复。
- `#field` 默认 `password`；支持 `username` / `notes` / `private_key` / `totp` / `custom:<name>`。`#` 后不是合法字段名时属于引用本身。
- 所有引用先解析，任一失败命令不启动。
- 命令不经 shell，参数不展开。Windows `.cmd`/`.bat` → `-- cmd /c script.cmd`。
- stdout/stderr 过滤注入值 → `[REDACTED:<NAME>]`；覆盖原文/JSON/URL/base64/base64url/hex，跨块处理。短于 4 字符不过滤。打码是兜底，不是沙箱。
- stdin 保持连接；stdout/stderr 是管道，无颜色/交互。
- 退出码透传；信号终止为 `128+信号号`；AKB 自身错误 2–10；`RUN_FAILED`=9。区分用 `--json`。
- 不写 `.env` 文件，命令行只有引用。

### `proxy` — 工具只支持 HTTP 时

```bash
akb proxy route add <name> --upstream <https 地址> --ref <引用> \
  [--field password] --header "Name: 含 {value} 或 {field:<字段>} 的模板" [--header ...] \
  [--method GET] [--allow-http]
akb proxy route list | akb proxy route remove <name>
akb proxy token [--rotate]
akb proxy start [--port 8787] [--cache 0] [--timeout 60] [--no-redact] [--detach]
akb proxy status | akb proxy stop
```

- 路由把 `/<name>/<path>` 转发到 `--upstream`，路径原样拼接、查询串保留、`%2F` 不重新编码；上游可带基路径。
- `{value}` 读 `--field`（默认 `password`）；`{field:username}`、`{field:totp}` 读同一条目的其它字段。至少一个头要带占位符。
- 调用方必须带 `X-AKB-Token`；带 `Origin` 的请求被拒；绝对形式请求行被拒；路由声明的头覆盖调用方同名头。
- 不跟随重定向。文本响应里的值被打码；二进制和压缩响应不扫描（stderr 会提示）。
- 每条请求重新解析并检查会话/锁屏；`--cache` 的秒数只省解析开销，`totp` 永不缓存。缓存期内值留在代理进程内存中，空闲上限到期也不会清掉，默认 0 最稳。
- `--port 0` 用随机端口，输出里的 `url` 是实际地址；端口占用时自动顺延。`proxy token` 的令牌只授权代理，不授权保险库。
- `--detach` 后台运行；`status`/`stop` 通过 profile 目录的 `proxy-state.json`（端口、PID、路由名，不含值）找到它。同一 profile 只允许一个代理，已在运行时 `start` 返回 `ALREADY_RUNNING`。

## 写入（不回显值）

### `item create`

| 参数                    | 说明                                                               |
| ----------------------- | ------------------------------------------------------------------ |
| `--name <name>`         | 条目名称                                                           |
| `--ref <name>`          | 引用名，可带/不带 `ref:` 前缀；重复报 `REF_EXISTS`                 |
| `--type <login\|ssh>`   | 默认 `login`                                                       |
| `--username <username>` | 用户名                                                             |
| `--url <url>`           | 可重复；裸域名按 `https://` 处理                                   |
| `--password-stdin`      | 从 stdin 读密码                                                    |
| `--generate-password`   | 生成并保存，不显示                                                 |
| `--length <number>`     | 生成密码长度 8–128，默认 24                                        |
| `--private-key-stdin`   | ssh 类型：从 stdin 读未加密 OpenSSH / PKCS8 私钥（ed25519 或 RSA） |
| `--generate-key`        | ssh 类型：生成 Ed25519 密钥对并保存，不显示                        |

### `item set <ref>`

`--field <name>`（password / username / notes / totp / private_key / custom:<name>）、`--stdin`、`--generate`（仅 password / private_key）、`--length <number>`。一次一个字段，agentkeybox. 前缀的自定义字段不可改。

- `private_key` 仅 ssh 条目，替换整个密钥对，公钥与指纹随之更新。
- TOTP 种子接受 base32 / `otpauth://totp/` / `steam://`，否则 `INVALID_TOTP`。格式正确仍可能错，需用人在终端 `credential get --field totp` 对照。
- 值上限 64 KiB，去掉末尾一个换行。写入前在线同步；冲突在最新数据上重试一次，仍失败 `WRITE_CONFLICT`。

### `item delete <ref>` / `item restore <ref>`

软删除进回收站，可恢复。都需精确 `ref:` / `id:`。恢复前检查引用是否被占用（占用报 `REF_EXISTS`）。无彻底清除命令。

## 通行密钥

| 命令                   | 参数                                                                                                                             |
| ---------------------- | -------------------------------------------------------------------------------------------------------------------------------- |
| `passkey assert <ref>` | `--origin <url>` `--challenge <base64url>`                                                                                       |
| `passkey create <ref>` | `--origin` `--challenge` `--user-id <base64url>` `--user-name <name>`，可选 `--display-name` `--rp-id <host>` `--rp-name <name>` |
| `passkey discard <registration_id>`      | —（注册失败后撤销刚创建的那一个 passkey）                                                                                        |

- `--origin` 必须 https（本地开发允许 `http://localhost`），丢弃路径与参数。
- `assert` 输出 `credential_id` / `client_data_json` / `authenticator_data` / `signature` / `user_handle`（base64url）、`rp_id`。只用第一个 passkey。
- `create` 在**已有登录**里创建，不覆盖（已有报 `PASSKEY_EXISTS`）；输出 `attestation_object` / `public_key`（SPKI）等公开内容。先存后注册，非原子。
- 两者都不声称用户验证（UV 标志关闭），要求 UV 的网站会拒绝；需重新输入主密码的条目报 `PERMISSION_DENIED`。

## 会话策略

| 命令                                | 参数                                                                           |
| ----------------------------------- | ------------------------------------------------------------------------------ |
| `session policy show`               | —                                                                              |
| `session policy set`                | `--idle <duration>` `--max <duration>`，值如 `30m`、`12h` 或 `never`           |
| `session unlock-hook show`          | —                                                                              |
| `session unlock-hook set <command>` | `--min-interval <duration>` `--disabled`（撞锁时执行的通知命令，不经过 shell） |
| `session unlock-hook clear`         | —                                                                              |

`--idle` 最后使用后空闲时间，`--max` 解锁总时长，先到者为准。立即对之后每条命令生效。到期后下一条命令 `VAULT_LOCKED`，`status.lock_reason = session_expired`。设上限前已解锁的会话视为过期，需重新解锁。策略存 `session-policy.json`，时间戳存 `session-state.json`，均不含密钥。

## 锁屏授权

| 命令                          | 参数                                                         |
| ----------------------------- | ------------------------------------------------------------ |
| `session locked-use enable`   | `--minutes <1-1440>`，必须在本人的交互终端里输入主密码       |
| `session locked-use revoke`   | 只取消锁屏授权，不锁定普通会话                               |

Windows 本地控制台和 Linux 本地图形会话（logind 的 `x11`/`wayland`）可用。macOS 需要带预览宏编译的钥匙串助手。SSH、RDP 和远程图形会话不能授予或使用。授权到期不会延长，并且仍受 `session policy` 限制。

## MCP

`akb mcp [--read-only]` — stdio 服务。工具包括 `akb_status`、`akb_find`、`akb_show`、`akb_folders`、`akb_run`、`akb_passkey_assert`、`akb_passkey_create`、`akb_passkey_discard`、`akb_create`、`akb_folder_create`、`akb_move`、`akb_set_purpose`、`akb_rotate`、`akb_restore` 和 `akb_delete`。

- 工具遇到未知参数会在执行前返回 `INVALID_ARGUMENT`。
- `akb_run` 是非 shell、无 stdin、`command` 与参数分开给；默认 120s 超时，最长 600s，超时退出码 124；每路输出最多保留 64 KiB。截断时保留首尾并报告 `stdout_dropped_bytes`、`stderr_dropped_bytes`。可传绝对路径 `cwd`。重试前检查 `started`、`timed_out` 和 `child_exit_code`。参数或凭据解析被拒绝、进程无法启动时，工具错误会返回 `started: false`；缺少该字段不能视为未启动。
- `akb_find` 和 `akb_create` 可传 `folder`。在 `akb_find` 中，`folder: null` 只查找未分配文件夹的条目。`akb_folder_create` 接收 `name`，`akb_move` 接收 `refs` 数组及 `folder`。移动时用 `folder: null` 解除归属。
- `akb_find` 可组合文件夹名、`recursive: true` 和 `purpose`。`akb_set_purpose` 接收条目 `ref` 和 `purpose`，用 `purpose: null` 清除用途标签。

- `akb_find` 默认返回 50 条，可传 `limit`（1–100）。`structuredContent` 包含 `items` 和 `next_cursor`。文本客户端可从首段读取条目数组，有下一页时第二段提供游标。保持筛选条件并将游标作为 `cursor` 继续查询，`next_cursor: null` 表示结束。将条目的 `selector` 原样传给 `ref`，用 `injectable_fields` 选取注入字段，用 `operations` 确认签名能力。
- `--read-only` 只提供 `akb_status` / `akb_find` / `akb_show` / `akb_folders` / `akb_run` / `akb_passkey_assert`。
- 协议手写实现 `initialize` / `ping` / `tools/list` / `tools/call`，未引入 MCP SDK。前台模式会话密钥暂存进程环境，并发会互相取走 —— 逐个调用。

MCP 客户端配置：

```json
{ "mcpServers": { "agentkeybox": { "command": "/path/to/akb", "args": ["--profile", "home", "mcp"] } } }
```
