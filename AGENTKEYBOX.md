# AgentKeybox 源码定制 MVP

面向 agent 的 Vaultwarden 客户端。直接复用 Bitwarden TypeScript/SDK 服务，不启动或解析 `bw` 子进程。保留官方目录结构和 README，定制代码位于 `apps/cli/src/agentkeybox/`。

## 当前状态

**Windows 开发版的功能范围已经做完，并用真实 Vaultwarden 做过端到端验证；它仍是开发版，不是已发布、已全面验证的产品。** 下面如实列出做了什么、验证了什么、没验证什么。

### 已实现

| 方面       | 内容                                                                                                           |
| ---------- | -------------------------------------------------------------------------------------------------------------- |
| 发现       | `account list`（`--search`、`--url`、`--trashed`）、`account show`，只返回元数据                               |
| 使用凭据   | `run` 把值注入命令环境并打码；`proxy` 由 AKB 把值加到发往已配置上游的请求头里，调用方进程不接触值；`credential get`（给人手动用）；TOTP 验证码 |
| 修改       | `item create`、`item set`、`item delete`（进回收站）、`item restore`；值只走标准输入或由 AKB 生成              |
| SSH 密钥   | `item create --type ssh`（生成 Ed25519 或导入私钥）、`item set --field private_key`（轮换）；读取与 `run` 注入 |
| 通行密钥   | `passkey assert`（登录）、`passkey create`（为网站新建），私钥不离开保险库                                     |
| agent 接入 | `akb mcp`：没有任何工具返回凭据的值                                                                            |
| 会话       | 锁屏门控、`session policy` 的空闲和总时长上限、系统凭据存储                                                    |
| 审计       | `audit.log` 记录谁用了哪个引用，不含值                                                                         |

### 验证情况

| 平台和环节                                             | 状态                                                                                                                                          |
| ------------------------------------------------------ | --------------------------------------------------------------------------------------------------------------------------------------------- |
| Windows，真实 Vaultwarden 端到端（30 项）              | 通过。移除商业模块并修复代理打包缺陷后于 2026-11-23 重跑，用 `node apps/cli/build-akb/akb.js` 运行，退出码 0，见“验证”                        |
| Linux，真实 Vaultwarden 端到端（31 项，历史记录）      | 通过。当时用的是后台服务模式；该模式已在 2026-11-26 移除，见“验证”                                                                            |
| Linux，AKB 单元测试（167 项）                          | 全部通过，包括 `policy.spec`                                                                                                                  |
| Linux，CNB 流水线（类型检查、AKB 单元测试、独立构建）  | 核实时（共 20 次运行）全部成功，包括每一次合并到 `main`                                                                                       |
| Windows，AKB 单元测试（167 项）                        | 全部通过。`policy.spec` 的 POSIX 权限位断言改为仅在 POSIX 平台执行（Windows 报告 0666，私有访问由 profile 目录的 DACL 保证）                  |
| macOS，真实 Vaultwarden 端到端（30 项）                | 通过。移除商业模块后重跑，退出码 0，含 Keychain 助手、锁屏门控、空闲与总时长上限；运行期间锁屏会让检查停在 `SCREEN_LOCKED`，解锁后全绿        |
| macOS 独立可执行文件（`dist:akb:mac-arm64`）           | 早前验证过；移除商业模块这一轮没有重跑                                                                                                        |
| 真实 Linux 机器、桌面环境                              | **没有验证。** Linux 的端到端是在容器里以 root 运行的，不是在装有桌面的 Linux 主机上，也没有用普通用户跑                                      |
| Windows 锁屏门控的端到端步骤（`AKB_TEST_SCREEN_LOCK`） | 2026-11-22 实测通过：真实锁屏时拒绝读取，解锁后无需重新输入主密码即可同步和读取。2026-11-23 在 RDP 会话中重试未成功（见“验证”），沿用前次记录 |
| 打包出的 `akb.exe`（`dist:akb:win-x64`）               | 通过：2026-11-23 用修复后的构建重跑 30 项端到端检查，退出码 0（带空格路径、PATH 排除 Node/npm/bw）；锁屏步骤见上一行                          |
| Windows，普通权限环境（UAC 开启、未提升）端到端        | 通过。2026-12-01 在 Medium 完整性、`EnableLUA=1` 的会话里跑：源码构建与打包 `akb.exe` 各 39 项、退出码 0，见“验证” |
| Windows，普通权限环境的 AKB 单元测试（278 项）         | 273 通过、5 跳过（仅 POSIX）。同时修复 `one-shot-session.spec` 在 Windows 源码目录下调用不到原生助手的 4 项失败，见“验证” |
| Windows，普通权限下的目录检查                          | 默认 `~/.agentkeybox` 通过；共享 TEMP 因被其它工具加了组的 ACE 而按设计返回 `UNSAFE_DIRECTORY`（退出码 7），见“验证” |
| Windows，代理路径（`http_proxy`/`https_proxy`）        | 通过。2026-11-24 用独立进程的记录代理实测 4 轮登录（源码构建与打包 exe），流量全部经代理隧道，未绕过，见“验证”                                |
| Windows，SSH 密钥写入（生成、导入、轮换、注入）        | 通过。2026-11-24 源码构建与打包 exe 各 33 项端到端检查全过，退出码 0，见“验证”。Linux 与 macOS 的记录早于 SSH 检查，未含这 3 项               |
| Windows，`akb proxy` 端到端（真实 Vaultwarden）        | 通过。2026-12-18 跑 51 项端到端检查（含无令牌 401、注入与打码、`proxy stop` 清理状态文件、审计不含值），退出码 0；同时 395 项单元测试通过，见“验证” |

### 没有验证过的

- **没有对真实网站、真实浏览器或真实 MCP 客户端试过。** 通行密钥的签名只用测试里的独立验签核对过，MCP 只用手写的 JSON-RPC 客户端核对过。
- 要求用户验证的网站：AKB 不声称做过用户验证，这类网站会拒绝。
- 二次验证账户、组织共享条目、只读集合、Argon2 账户：没有联调。
- 通行密钥的创建仍是先存后注册，不是原子的；但 AKB 现在记录刚创建的凭据，注册失败后可以用 `passkey discard`（或 MCP 的 `akb_passkey_discard`）精确撤销它（见“通行密钥”）。
- `run` 的打码是兜底，不是沙箱（见“用 `run` 注入凭据”）。
- **代理只对回环 echo 服务器验证过**，没有对真实的第三方 API、需要客户端证书的服务或做 TLS pinning 的客户端试过；响应打码也只覆盖文本响应。
- 签名和公证：Windows 和 macOS 的可执行文件都没有做发布级签名。

### 不属于这个项目的

运行环境本身的安全（本机是否可信、同一系统用户是否会改文件）不由 AKB 负责；AKB 只负责不让凭据从 agent 这一侧泄露，也就是不进入它的上下文、对话记录和日志。

## 上游基线

- 仓库：<https://github.com/bitwarden/clients>
- CLI 标签：`cli-v2026.11.0`
- Commit：`28b247ac34877882aaef4faea082a9f3bb201114`
- 采用 GPL 构建入口。上游 `bitwarden_license` 商业模块（Bitwarden License v1.0，仅限内部开发测试、禁止分发和生产使用）已从本仓库移除，AKB 对它的依赖闭包为空；两个仓库现在都只含 GPL-3.0 代码。保留上游许可证和版权声明。
- 商业模块源码不在本仓库的任何历史提交里。它只存在于 CNB 私有仓库移除前的历史中，公开仓库没有那段历史；需要时只能回到上游 `bitwarden/clients` 获取。

## 构建与使用

在仓库根目录运行（Node/npm 版本遵循根 `package.json`）。macOS 上 Keychain 助手需要 macOS 12 或更高版本，源码构建需要 Xcode 或命令行开发工具；Windows 上的构建要求见“Windows x64 开发版”，构建要用 `build:akb:win-x64`，它会同时编译 Windows 助手：

```bash
npm ci --ignore-scripts --no-audit --no-fund
npm run build:akb --workspace @bitwarden/cli
node apps/cli/build-akb/akb.js --help
```

仓库根目录已有 `./akb` 启动器：

```bash
./akb --profile home config server https://vault.example.com
./akb --profile home auth login --email you@example.com
./akb --profile home auth status --json
./akb --profile home sync --json
./akb --profile home account list --search github --json
./akb --profile home account list --url https://github.com/login --json
./akb --profile home account show id:ITEM_UUID --json
./akb --profile home credential get id:ITEM_UUID --field password --raw
./akb --profile home auth lock
./akb --profile home auth unlock
```

交互登录与解锁在终端隐藏读取主密码，不要把主密码写进 agent 对话或命令参数。自动化可使用 `--password-stdin`；`--json`、`--no-input` 或非 TTY 不会提示输入。二次验证可传 `--method` 和 `--code`，但目前仅普通密码账户经过真实容器验证。

引用支持 `id:<条目 UUID>` 和 `ref:<精确名称>`。后者对应条目的 `agentkeybox.ref` 自定义字段。重复引用报错。凭据字段支持 `password`、`username`、`notes`、`private_key`、`public_key`、`totp` 和 `custom:<字段名>`；只在明确读取时输出值。`--raw` 不添加换行。

启用了主密码二次确认的条目可通过元数据查找。`credential get`、CLI `run` 和 MCP `akb_run` 读取这些条目的凭据时返回 `PERMISSION_DENIED`。请在官方客户端完成二次确认。

`account list --url <地址或域名>` 只列出匹配该地址的登录，复用上游的域名和 URI 匹配规则（含等价域名），可与 `--search` 同时使用。裸域名会按 `https://` 处理。结果里的 `uris` 只显示协议加主机，不含路径和查询串，因为地址里可能带令牌。

`totp` 字段由上游 SDK 生成一次性验证码。`credential get --field totp --json` 同时返回 `expires_in`（剩余有效秒数）。AKB 面向 Vaultwarden，不复制上游命令行对 TOTP 的会员检查。

## 用 `run` 注入凭据

给 agent 用凭据时优先用 `run`，而不是 `credential get`：值只注入子进程的环境变量，AKB 自己不打印，调用方（包括 agent 的上下文和对话记录）看不到明文。

```bash
./akb --profile home run \
  --env GH_TOKEN=ref:github/ci \
  --env DB_USER=ref:db/prod#username \
  -- gh pr list
```

- `--env NAME=<引用>[#字段]` 的字段默认是 `password`，也可使用 `#username`、`#notes`、`#private_key`、`#totp` 或 `#custom:<字段名>`。`#custom:` 后的字段名可以含 `#`。引用名称本身含 `#custom:` 时，请用条目 ID。`#totp` 会等待至少还有 3 秒有效期的验证码。同一个环境变量名只能绑定一次，名称按不区分大小写比较。
- 全部引用先一次性解析：任何一个失败，命令都不会启动。
- 命令直接启动，不经过 shell，参数不会被解释或展开。Windows 上 `.cmd`、`.bat` 需要通过解释器运行，例如 `-- cmd /c script.cmd`。
- 子进程的标准输出和标准错误经过滤，注入的值会被替换为 `[REDACTED:<变量名>]`。同时覆盖原文、JSON 转义、URL 编码、base64、base64url 和十六进制，并处理跨数据块的情况。长度不足 4 个字符的值不过滤。过滤是兜底，不是保证：被命令以其他方式变换过的值无法识别。真正的保证是值不进入调用方的上下文，除非命令自己把它打印出来。
- CLI 保持标准输入连接，及时转发管道中已完成脱敏检查的输出。需要终端设备的程序应使用它们支持的管道模式。MCP 关闭子进程标准输入，在命令结束后返回输出。
- 退出码原样透传，被信号终止时为 `128+信号号`。AKB 自身错误（启动前）使用 2–10；`RUN_FAILED` 为 9。因此子命令自己的退出码可能与之重合，需要区分时用 `--json`，AKB 的失败会以 JSON 输出。
- 命令行里只出现引用，不出现值；也不会写 `.env` 之类的文件。

`credential get` 仍保留给人在终端里手动使用。需要禁止 agent 直接调用它时，可在 harness 的权限规则中拒绝 `akb credential get`。

## 用本地代理注入凭据

`run` 把值交给子进程；代理模式连子进程都不交。agent 只往 `http://127.0.0.1:<端口>/<路由>/...` 发 HTTP 请求，AKB 在自己的进程里解析凭据、把路由声明的请求头加上，再转发给上游。值只存在于 AKB 进程和那一次出站请求里：不进 agent 的环境变量，不进它的上下文，也不进日志。

```bash
# 一条路由：/github/... 转发到 api.github.com，并带上 Bearer <ref:github/ci 的 password>
./akb --profile home proxy route add github \
  --upstream https://api.github.com \
  --ref ref:github/ci \
  --header "Authorization: Bearer {value}" \
  --header "Accept: application/vnd.github+json"

./akb --profile home proxy start --port 8787   # 只监听 127.0.0.1
./akb --profile home proxy token               # 本地令牌，调用时必须带在 X-AKB-Token 里

curl -s -H "X-AKB-Token: <令牌>" http://127.0.0.1:8787/github/user

# 想让它留在后台：--detach 打印地址后立即返回
./akb --profile home proxy start --detach --port 8787
./akb --profile home proxy status --json       # running、地址、PID、路由
./akb --profile home proxy stop
```

- `--ref` 是要使用的凭据，`--field` 指定 `{value}` 读哪个字段（默认 `password`）。`--header` 可重复，模板里除了 `{value}` 还可以写 `{field:<字段名>}`，从同一条目读其它字段，例如 `{field:username}`、`{field:totp}`。至少要有一个头带占位符，否则这条路由不携带凭据；其余头可以是不含占位符的静态值。
- `--upstream` 必须是 https，且不带查询串、片段或账号密码；本地测试用的 http 服务需要显式 `--allow-http`。上游可以带基路径，例如 `https://host/api`。
- 路由只保存引用，不保存值：`~/.agentkeybox/profiles/<profile>/proxy-routes.json`（POSIX 上 0600）。`proxy route list` 只回显引用和头名。
- `/<路由名>` 之后的部分原样拼到上游基地址后：查询串保留，路径不重新编码（`%2F` 不会被改写）。`proxy start --port 0` 用随机端口，启动时输出的 `url` 就是实际地址；端口被占用时自动尝试下一个。
- `proxy token` 输出的令牌只授权本机代理，不授权保险库，可以给 agent 看；它挡的是本机其它进程和浏览器页面猜端口。`--rotate` 换新令牌，已在运行中的代理仍用旧令牌直到重启。
- 前台启动会一直占着那个终端；`--detach` 启动子进程后立即返回。两种情况都会在 profile 目录写 `proxy-state.json`（只有端口、PID、路由名和时间，不含值），`proxy status` 和 `proxy stop` 靠它找到进程。进程被强杀后状态文件可能残留，但 `status` 会探测实际端口并报告 `running: false`，下次 `start` 也会覆盖它。
- 同一 profile 同时只跑一个代理：已在运行时 `start` 返回 `ALREADY_RUNNING`。
- `proxy route add` 不读保险库，所以不校验引用是否存在（配置时保险库可能正锁着）。写错引用会在第一次请求时以 `NOT_FOUND`（HTTP 404）暴露，`proxy route list` 只能看到存进去的引用。

### 代理的边界

- 调用者不能换上游：绝对形式请求行（`GET http://其它主机/... HTTP/1.1`）直接拒绝，`Host` 由 AKB 设置。路由声明的头覆盖调用者传的同名头，所以调用者自带的 `Authorization` 会被替换，而不是叠加。
- 带 `Origin` 头的请求一律拒绝：网页即使能访问 `127.0.0.1`，也不能借用户的保险库发请求。没有 `X-AKB-Token` 的请求返回 401。
- 不跟随重定向，`3xx` 和 `Location` 原样返回；客户端再请求时仍要经过代理和它的路由，不会把凭据带到别的主机。
- 响应里出现被注入的值会被打码（文本响应；`octet-stream`、图片、压缩响应不扫描，避免破坏二进制，代理会在标准错误上说明）。打码是兜底，不是沙箱。
- 每条请求都重新走一次会话、锁屏和策略检查，所以锁屏期间代理立即停止供值。`--cache <秒>` 只是省掉重复解析的开销，命中缓存前仍会再查一次锁屏状态；`totp` 字段永不缓存。注意缓存期内值留在进程内存里，即使会话因空闲上限到期也仍可能被复用，所以除非延迟真的碍事，否则保持默认的 0。
- 代理自己终结到上游的 TLS，因此不能替代做 TLS pinning 的客户端；需要客户端证书的服务暂不支持。它也不是通用正向代理：只能访问已配置路由的上游。
- 审计记录 `op: "proxy"`、路由名、方法、路径（不含查询串）、上游 origin 和耗时，不含值。

## 新增和修改条目

写入处理登录条目和 SSH 密钥条目，且 AKB 不回显任何写入的值：生成的密码或私钥只存入保险库，之后用 `run` 注入或显式 `credential get` 读取。

```bash
# 新增：密码由 AKB 生成并保存，不显示
./akb --profile home item create --name GitHub --ref github/ci \
  --username bot --url https://github.com --generate-password --length 32

# 新增：密码从标准输入读取
printf '%s' "$PASSWORD" | ./akb --profile home item create --name Svc --ref svc/api --password-stdin

# 轮换：生成新密码，或从标准输入读取新值
./akb --profile home item set ref:github/ci --field password --generate
printf '%s' "$NEW_TOKEN" | ./akb --profile home item set ref:github/ci --field password --stdin

# 设置 TOTP 种子、备注、自定义字段（新建的自定义字段为隐藏类型）
printf '%s' "$SEED" | ./akb --profile home item set ref:github/ci --field totp --stdin

# SSH 密钥：生成 Ed25519 密钥对，或从标准输入导入私钥
./akb --profile home item create --type ssh --name Deploy --ref ssh/deploy --generate-key
ssh-keygen -t ed25519 -N "" -f /tmp/k -q && ./akb --profile home item create --type ssh \
  --name Deploy --ref ssh/deploy2 --private-key-stdin < /tmp/k

# SSH 轮换：生成新密钥对，或导入新私钥（公钥和指纹随之更新）
./akb --profile home item set ref:ssh/deploy --field private_key --generate
./akb --profile home item set ref:ssh/deploy --field private_key --stdin < /tmp/new_key

# 删除：移到保险库的回收站，不是彻底销毁
./akb --profile home item delete ref:github/ci

# 看回收站里有什么，再恢复其中一个
./akb --profile home account list --trashed --search github
./akb --profile home item restore id:<uuid>
```

- `delete` 只做软删除：条目进入回收站，服务端仍然保存，所有者可以在官方客户端里恢复，AKB 也可以用 `item restore` 恢复。AKB 没有彻底清除命令，所以 agent 无法永久销毁数据。删除后该引用立即可以重新使用。
- `account list --trashed` 列出回收站里的登录（只含元数据，多一个 `deleted_at`），可以配合 `--search`，不能和 `--url` 一起用。`item restore` 同样要精确的 `ref:<名称>` 或 `id:<uuid>`，只在回收站里找。如果回收站里有多个同名引用，用 `id:`。
- 恢复前会检查引用：删除之后这个引用若被别的登录用了，恢复返回 `REF_EXISTS`，不会让两个登录共用一个引用。只读条目返回 `PERMISSION_DENIED`。MCP 里对应 `akb_find` 的 `trashed` 参数和 `akb_restore`。
- 必须给出精确的 `ref:<名称>` 或 `id:<uuid>`，名称片段、搜索词或不带前缀的文字都会被拒绝（`INVALID_REFERENCE`）。找不到返回 `NOT_FOUND`，引用不唯一返回 `AMBIGUOUS_MATCH`，只读条目返回 `PERMISSION_DENIED`。
- 命令不要求二次确认，因为 agent 可以自行加确认参数，那只是摆设。可恢复性才是这里的保护。

- `--ref` 可带或不带 `ref:` 前缀，不得与现有条目重复，否则返回 `REF_EXISTS`。`--url` 可重复，裸域名按 `https://` 处理。
- `set` 可修改 `password`、`username`、`notes`、`totp`、`private_key` 和 `custom:<字段名>`，一次一个字段，其他部分保持原样。`agentkeybox.` 开头的自定义字段由 AKB 管理，不能修改。`--generate` 用于密码（长度 8 到 128，默认 24）或 `private_key`（生成 Ed25519 密钥对）。
- SSH 密钥条目：导入接受未加密的 OpenSSH 或 PKCS8 私钥（ed25519 或 RSA），由上游 SDK 解析并派生公钥和 SHA256 指纹；加密私钥、无法解析或不支持的类型返回 `INVALID_SSH_KEY`，错误不回显输入。`private_key` 只能设在 SSH 密钥条目上（其他类型返回 `UNSUPPORTED_FIELD`），一次替换整个密钥对。`public_key` 和指纹不可单独修改。MCP 的 `akb_create`（`type: ssh`）和 `akb_rotate`（`field: private_key`）只支持生成，不支持导入——导入的值会经过 agent 的上下文，违反 AKB 的原则。
- 值只通过标准输入传入，不接受命令行参数，因此不会出现在命令历史或 agent 的对话记录里。单个值上限 64 KiB，末尾一个换行会被去掉。
- TOTP 种子保存前先检查格式：base32 密钥、`otpauth://totp/` 地址或 `steam://` 密钥，其他文本返回 `INVALID_TOTP`。上游 SDK 对几乎任何文本都能“生成”验证码，所以不能靠试生成来判断种子是否有效；格式正确的种子仍可能是错的，需要用 `credential get --field totp` 对照确认。
- 写入前先在线同步，通过上游 SDK 保存。服务端报告条目已被他处修改时，AKB 会再次同步，按原条目 ID 取回最新版本并重试一次。条目已删除或原引用已变更时停止重试。再次遇到版本冲突时返回 `WRITE_CONFLICT`，其他写入拒绝返回 `WRITE_FAILED`。错误不透传服务端内容。
- 只读条目（例如组织共享的只读集合）返回 `PERMISSION_DENIED`。上游命令行里的组织数据所有权和受限条目类型策略检查没有复制，由服务端决定是否接受。
- 冲突是根据上游抛出的错误判断的：错误里的文本含 `out of date` 或 `conflict`，或状态码为 409。上游 API 客户端抛的是 `ErrorResponse`，它不是 `Error`，只有 `message` 和状态码；早先的写法只认 `Error`，会把真实的冲突当成普通失败而不重试，现已修正并有单元测试。服务端对基于旧副本的写入会拒绝，文本符合上述规则，已用真实 Vaultwarden 核对。
- 端到端测试会在 AKB 同步之后、第一次提交之前，用另一客户端更新同一个条目。真实 Vaultwarden 拒绝旧版本的写入，随后 AKB 使用最新版本重试，并保留另一客户端的修改。
- 收藏、附件和组织归属超出当前命令范围。

## 用文件夹整理条目

```bash
./akb --profile home folder list --json
./akb --profile home folder create "基础设施/SSH"
./akb --profile home account list --unfiled --json
./akb --profile home item move "id:<条目ID>" --folder "基础设施/SSH"
./akb --profile home account list --folder "基础设施/SSH" --json
./akb --profile home account list --folder "基础设施" --recursive --json
./akb --profile home item move "id:<条目ID>" --unfiled
```

- `account list` 和 `account show` 返回 `folder_id` 和 `folder_name`。未分配文件夹的条目返回 `null`。列表可以把目录筛选与 `--search` 或 `--url` 合用。
- `--folder` 接受精确名称或 `id:<文件夹UUID>`。嵌套名称用完整路径。同名文件夹可用 ID 消歧。`item create --folder` 可把登录或 SSH 密钥直接存入已有文件夹。
- 加上 `--recursive` 可查询指定文件夹及其子目录，并在解密条目前筛选文件夹 ID。MCP 对应 `akb_find` 的 `recursive: true`。递归查询使用唯一的文件夹路径。
- 浏览器导入或手动创建的条目可以用 `account list --unfiled` 找到。Agent 可根据名称、地址和字段名选择目录，再用原生条目 ID 移动。一次可提交多个条目 ID 并归入同一目录。`--unfiled` 会解除已有目录归属。
- MCP 通过 `akb_folders` 列目录，使用 `akb_find` 和 `akb_create` 的 `folder` 参数筛选或指定目录。`akb_folder_create` 创建文件夹，`akb_move` 接收 `refs` 数组和 `folder`。筛选或移动时，`folder: null` 表示不分配文件夹。

## 标记凭据用途

`purpose` 是可在发现结果中查看的用途标签。例如 API Token 可标为 `api-token`，Agent 用 `purpose` 选条目，再根据 `credential_fields` 选择要使用的字段。

```bash
printf '%s' api-token | ./akb --profile home item set "id:<条目ID>" --field purpose --stdin
./akb --profile home account list --folder "基础设施" --recursive --purpose api-token --json
```

- 创建时用 `item create --purpose`。已有条目可按原生 ID 设置，向 `item set --field purpose --stdin` 提供空输入可清除标签。
- MCP 的 `akb_create` 可填写 `purpose`，`akb_set_purpose` 给现有条目标记或用 `null` 清除。`akb_find` 支持按 `purpose` 筛选。
- 用途可选 `web-login`、`ssh-login`、`ssh-key`、`api-token`、`oauth`、`cloud-credentials`、`database-dsn`、`service-account`、`webhook-signing`、`browser-session`、`recovery-codes`、`mtls` 和 `other`。

## 审计日志

每次取出或修改凭据都会在 profile 目录的 `audit.log` 追加一行 JSON，用来事后查“哪个引用在什么时候被谁的命令用过”。

创建文件夹和移动条目会记录目标文件夹 ID。

```json
{"ts":"2026-11-21T10:00:00.000Z","op":"resolve","outcome":"ok","targets":[{"env":"GH_TOKEN","ref":"ref:github/ci","id":"…","field":"password"}]}
{"ts":"…","op":"run","outcome":"ok","command":"gh","targets":[…],"exit_code":0}
```

- 记录 `get`、`resolve`、`create`、`set`、`delete` 和 `run`，成功和失败都记（失败带 `code`）。`list`、`show` 只是发现，不记。
- 只写时间、操作、引用、条目 ID、字段名、环境变量名、程序文件名和退出码。**不写任何值**，也不写命令参数（参数里可能带密钥）。引用和字段名只有符合格式才记录，否则留空。
- 读取类操作如果记录写不进去，凭据不会返回（`AUDIT_FAILED`）。写入类操作已经完成，照常返回，但回复里带 `audit_failed: true`。`run` 在命令结束后才记录，写入失败只在 AKB 自己的标准错误输出里提示。
- 文件超过 5 MiB 时改名为 `audit.log.1`，只保留一份旧文件。检查大小、轮转和追加由独立的跨进程锁保护，避免并发 `run` 覆盖刚轮转的历史；争用时有界等待，无法取得锁按写审计失败处理。POSIX 下权限为 0600；Windows 沿用 profile 目录的权限。
- 设置环境变量 `AKB_AUDIT=off` 可关闭。日志不防篡改：同一操作系统用户能改写它，它记录的是 AKB 的使用，不是对抗本机攻击者的证据。

## 通行密钥

保险库里已有的通行密钥可以用来登录网站，私钥始终留在保险库里：AKB 让上游的 FIDO2 认证器对网站给的挑战签名，只有签好的响应离开进程，这和浏览器发给网站的内容相同，都是公开信息。

```bash
./akb --profile home passkey assert ref:site/login   --origin https://example.com --challenge "$CHALLENGE_B64URL"
```

- 输出 `credential_id`、`client_data_json`、`authenticator_data`、`signature` 和 `user_handle`（均为 base64url），`rp_id` 是这个通行密钥所属的网站。把它们交给网站的服务端验证即可。
- `--origin` 必须是 https 地址（本地开发允许 `http://localhost`），只保留协议、主机和端口，路径和参数会被丢弃。它必须是这个通行密钥所属网站的合法来源，否则返回 `INVALID_ORIGIN`。`--challenge` 是网站发来的挑战，base64url 文本。
- 签名、认证器数据和计数器都由上游代码生成，AKB 只负责拼出浏览器会拼的客户端数据并取它的哈希，不新增加密逻辑。计数器大于 0 的通行密钥，每次使用后会把递增的计数器保存回服务端。
- 只用第一个通行密钥；一个条目有多个时，上游也只用第一个。
- **不声称做过用户验证。** AKB 没有人可以验证，所以响应里的用户验证标志是关闭的。要求用户验证的网站会拒绝这个响应。
- 设置了“每次使用都要重新输入主密码”的条目返回 `PERMISSION_DENIED`，这一步只有人能完成。
- `account show` 和 `account list` 的结果里有 `passkey_rp_ids`，`credential_fields` 里有 `passkey`，agent 据此知道哪些登录有通行密钥。
- MCP 里对应 `akb_passkey_assert`，只读模式下也提供。审计日志记录引用、条目 ID 和来源。
- 浏览器里的实际登录还需要调用方把响应交给页面，AKB 不负责页面交互。

### 为网站新建通行密钥

```bash
./akb --profile home item create --name Example --ref site/login --url https://example.com --generate-password
./akb --profile home passkey create ref:site/login \
  --origin https://example.com --challenge "$CHALLENGE_B64URL" \
  --user-id "$USER_ID_B64URL" --user-name alice@example.com --rp-name Example
```

- 网站发来的创建参数里，`--challenge` 和 `--user-id`（`user.id`）按网站给的 base64url 原样传入，`--user-name` 是网站为这个账号显示的名字；可选 `--display-name`、`--rp-id`（默认取来源的主机名）和 `--rp-name`。
- 通行密钥保存在**已有的登录**里，所以先用 `item create` 建一个。上游的认证器生成 P-256 密钥并随登录一起保存到服务端，AKB 只返回公开的内容：`credential_id`、`client_data_json`、`attestation_object`、`authenticator_data`、`public_key`（SPKI，base64url）、`public_key_algorithm`（-7）。证明格式是 `none`。
- **不会覆盖已有的通行密钥。** 登录已经有通行密钥时返回 `PASSKEY_EXISTS`：覆盖会让它的主人在网站那边没完成注册时被锁在外面。只读条目、要求重新输入主密码的条目返回 `PERMISSION_DENIED`，不是登录类型的条目返回 `UNSUPPORTED_FIELD`。站点 id 与来源不匹配返回 `INVALID_ORIGIN`。
- 同样不声称做过用户验证，并总是创建可发现的（驻留）通行密钥。
- AKB 在网站确认前保存通行密钥。网站拒绝注册时，运行 `akb --profile home passkey discard <registration_id>`，或把创建响应中的 `registration_id` 传给 `akb_passkey_discard`。旧版本返回的公开 `credential_id` 也可作为该次注册的 ID。命令行可用 `passkey discard -- <credential_id>` 传入以连字符开头的旧 ID。
- 同一 profile 可以同时保留多个条目的注册记录。`pending-passkey.json` 只包含条目 ID、凭据 ID 和时间。撤销按注册 ID 匹配，再核对保险库中的凭据。凭据已被替换时返回 `PASSKEY_CHANGED`，没有对应记录时返回 `NO_PENDING_PASSKEY`。
- MCP 里对应 `akb_passkey_create`，属于写入类工具，只读模式下不提供。审计日志记录为 `register`。

## MCP 服务

`akb mcp` 通过标准输入输出提供 MCP 服务，让 agent 框架不用拼命令行就能使用保险库。设计原则只有一条：**没有任何工具返回凭据的值**，因为工具结果会直接进入模型的上下文。

在 MCP 客户端里这样配置（Windows 用 `akb.exe` 的完整路径；`--profile` 可选）：

```json
{ "mcpServers": { "agentkeybox": { "command": "/path/to/akb", "args": ["--profile", "home", "mcp"] } } }
```

| 工具                  | 作用                                                                           |
| --------------------- | ------------------------------------------------------------------------------ |
| `akb_status`          | 保险库是否已解锁。锁着时让用户自己在终端里执行 `akb --profile <profile> auth unlock`，绝不索要主密码   |
| `akb_find`            | 按网址、文字、文件夹或用途找条目，支持递归目录查询                             |
| `akb_show`            | 查看条目的文件夹、用途、字段和域名                                             |
| `akb_folders`         | 列出个人文件夹的名称和 ID                                                      |
| `akb_run`             | 用指定登录的值设置环境变量并运行命令，输出里的值被打码。这是使用凭据的唯一途径 |
| `akb_passkey_assert`  | 用登录里的通行密钥对网站的挑战签名，返回签好的响应，私钥不出保险库             |
| `akb_passkey_create`  | 为网站在已有登录里新建通行密钥，只返回公开内容；已有通行密钥时不覆盖           |
| `akb_create`          | 新建登录（密码只能由 AKB 生成）或 SSH 密钥条目（`type: ssh`，生成 Ed25519）    |
| `akb_folder_create`   | 新建个人文件夹                                                                 |
| `akb_move`            | 批量移动现有条目，可用原生 ID 整理导入条目                                     |
| `akb_set_purpose`     | 设置或清除一个条目的用途标签                                                   |
| `akb_rotate`          | 把密码或 SSH 密钥对（`field: private_key`）换成新生成的                        |
| `akb_passkey_discard` | 撤销注册失败留下的通行密钥，只删刚创建的那一个                                 |
| `akb_restore`         | 把回收站里的登录恢复回来                                                       |
| `akb_delete`          | 移到回收站                                                                     |

- 不提供读取密码、TOTP 或任何字段值的工具。需要验证码时，用 `akb_run` 的 `field: "totp"` 把它注入命令。
- 写入工具不接受值：调用参数本身就在对话里，把密码放进去等于泄露。工具遇到未知参数会在执行前返回 `INVALID_ARGUMENT`。需要写入指定值时，用命令行的标准输入方式。
- 每次计划轮换时生成新的非秘密 `request_id`（例如 UUID），传给 `akb_rotate`，或在 CLI 使用 `item set <ref> --field password --generate --request-id <id>`。SSH 密钥用 `--field private_key`。重试时沿用同一 profile、请求 ID 和参数。请求 ID 绑定服务器、账号、条目 ID、字段和生成长度。成功重试返回 `replayed: true`，确认该请求已提交；条目之后仍可发生新的轮换。
- AKB 在 profile 的 `rotation-requests` 目录持久保存请求摘要和状态，并在同一次保险库更新中写入保留字段 `agentkeybox.rotation`。请保留这些本地记录以识别历史请求。`ROTATION_UNCONFIRMED` 表示结果待核实，用原 ID 重试会先同步并检查凭据条目上的标记。缺少确认依据时不会再次提交。请求 ID 可选，省略时每次调用都是独立的轮换。
- macOS 与临时 Vaultwarden 的故障注入覆盖密码和 SSH 密钥。测试代理收到真实服务器的成功响应后，主动关闭到 AKB 的连接。每种凭据都经过新 MCP 进程及 CLI 各一次重试，代理各只观察到一次条目 `PUT`。重试前后，服务端对应字段的密文相同；密码值或 SSH 公钥也相同。见[端到端测试](apps/cli/scripts/agentkeybox-e2e.mjs)。
- `akb_run` 的 `command` 分别传入程序和参数，以无标准输入的方式直接执行程序。可用绝对路径 `cwd` 选择工作目录。`started` 表示子进程是否启动，`child_exit_code` 是子进程实际返回的数值，无退出码时为 `null`。子进程自行退出 124 时 `timed_out` 为 `false`。`timeout_seconds` 覆盖排队、获取 profile 锁、在线同步、凭据解析和命令执行。默认 120 秒，最长 600 秒，超时返回 `timed_out: true` 和 `exit_code: 124`。对于已启动的命令，POSIX 会先向进程组发送 TERM，宽限 2 秒后发送 KILL，Windows 使用系统 `taskkill /T /F` 终止进程树。终止后最多再等待 2 秒排空输出。主动脱离进程组的后代不在 POSIX 终止保证内。每路脱敏后的输出最多保留 64 KiB。超出预算时保留开头和末尾（约 16 KiB 和 48 KiB），在缺口处插入省略标记，用 `stdout_dropped_bytes` 和 `stderr_dropped_bytes` 分别报告省略的原始字节数。某个凭据绑定失败时，`env_index` 从 0 开始，`env_name` 指明有效的变量名，`started: false` 表示子进程尚未启动。
- `--read-only` 只提供 `akb_status`、`akb_find`、`akb_show`、`akb_folders`、`akb_run`、`akb_passkey_assert`。
- 保险库操作在 MCP 进程内串行，避免并发修改进程环境中的会话密钥。凭据解析结束后，子命令可并行执行。

- `akb_find` 默认返回 50 条，可传 `limit`（1–100）。`structuredContent` 包含 `items` 和 `next_cursor`。文本客户端可从首段读取条目数组，有下一页时第二段提供游标。保持筛选条件并将游标作为 `cursor` 继续查询，`next_cursor: null` 表示结束。将条目的 `selector` 原样传给 `ref`，用 `injectable_fields` 选取注入字段，用 `operations` 确认签名能力。
- 审计日志照常记录，`akb_run` 与命令行 `run` 的记录相同。
- 协议部分直接实现了 `initialize`、`ping`、`tools/list`、`tools/call`，没有引入 MCP SDK，避免给保管密钥的工具带入一整套依赖。只用手写的 JSON-RPC 客户端验证过，还没有用真实的 MCP 客户端试过。
- `run` 的打码只能挡住原样、JSON、URL、base64、hex 等常见形式。agent 能自己写命令，若故意把值倒序、拆开或加密后输出，打码识别不了。这是“防止意外泄露”，不是对抗恶意 agent 的沙箱。

## 会话与数据边界

- **所有平台都走前台单发：没有常驻后台服务，也没有本地套接字。** 每次调用都在当前进程里直接装配 Bitwarden 的 `ServiceContainer`，同步和读取结束后退出。会话恢复密钥交给系统凭据存储：macOS 是 Keychain，Windows 是凭据管理器，Linux 是 Secret Service（gnome-keyring、KWallet 等）。
- 服务器必须使用 HTTPS，包括本地测试。私有 CA 可通过 Node 的 `NODE_EXTRA_CA_CERTS` 指向受信任证书。
- 默认数据目录为 `~/.agentkeybox/profiles/<profile>/bw`，可用 `AKB_HOME` 隔离。每个 profile 的操作串行，避免并发进程覆盖同一个本地数据库。
- 首次登录或执行 `auth unlock` 后，macOS 把 Bitwarden 会话恢复密钥交给 Keychain，Windows 交给当前用户的 Credential Manager。后续命令可恢复会话。主密码和会话恢复密钥不写入 profile。上游仍维护登录令牌和加密保险库。
- macOS 更新时配套安装 `akb` 和 `akb-keychain`。如果 Keychain 仍将会话访问权限绑定到旧助手，运行一次 `akb auth unlock` 把新会话绑定到当前助手。
- 默认锁屏时拒绝访问保险库；只有明确授权的当前桌面锁屏会话例外（见下）。切换用户、断开会话、没有交互桌面或无法确认状态时，锁屏授权不会放行。返回凭据前会再次检查。手动 `auth lock` 或 `auth logout` 先持久化撤销状态，再移除已保存的密钥；删除失败会报错，不会默默宣称成功，旧会话也不会被后续命令恢复。系统凭据存储不可访问时，分别返回 `KEYCHAIN_UNAVAILABLE` 或 `CREDENTIAL_STORE_UNAVAILABLE`。操作系统用户仍是信任边界。
- Windows、macOS，以及 Linux 的本地图形会话，默认不设普通会话超时；桌面锁屏期间即使恢复密钥仍在，默认也不能使用。没有图形会话的 Linux 不设锁屏门控。想让普通会话更早结束，可以设置上限：

  ```bash
  ./akb --profile home session policy set --idle 30m --max 12h
  ./akb --profile home session policy show
  ./akb --profile home session policy set --idle never --max never   # 取消
  ```

  `--idle` 是最后一次使用后的空闲时间，`--max` 是自解锁起的总时长，以先到者为准；用得再频繁，到了 `--max` 也会结束。到期后下一条命令返回 `VAULT_LOCKED`，`status` 的 `lock_reason` 为 `session_expired`，需要在自己的终端里 `auth unlock`。设置立即对之后的每条命令生效，不需要重启任何进程。

- 上述计时放在 profile 目录的 `session-state.json`（只有两个时间戳，没有密钥），上限放在 `session-policy.json`。设上限之前就已解锁的会话没有起始时间，会被当作已到期，需要再解锁一次；这样比猜一个起始时间安全。同一系统用户能改写这两个文件，所以它是节制 agent 使用的时间窗，不是对抗本机攻击者的措施。
- 每次保险库读取都先在线同步；同步失败时不返回缓存凭据。状态查询不强制同步。

### 手动授权锁屏期间使用

在 **Windows 本地交互桌面**或 **Linux 本地图形会话**已解锁时，用自己的终端执行（Windows 的 RDP、Linux 的 SSH 和远程图形会话不支持授予或使用锁屏权限）：

```bash
akb --profile home session locked-use enable --minutes 120
akb --profile home status
akb --profile home session locked-use revoke
```

- `enable` 会在终端中显示 profile 和时长，然后要求重新输入保险库主密码，即使保险库已解锁。不弹窗、不触发 UAC，不接受密码参数、环境变量、管道输入或 `--no-input`。MCP/Agent 没有申请或批准该授权的工具，现有 `unlock-hook` 也不参与。
- 期限为 1–1440 分钟，不会随使用延长。权限只适用于这次解锁、这个 profile 和当前操作系统登录会话，仍受普通会话的 `--idle` / `--max` 限制，以先到者为准。锁屏期间照常执行该 profile 原本允许的保险库操作（含 MCP）；`status` 仍会报告 `screen_state: "locked"`。到期后如果普通会话还有效，可以回到已解锁桌面继续用。
- `revoke` 只撤销锁屏权限，不锁定普通会话。解锁桌面后执行 `auth lock`、`auth logout` 或再次 `auth unlock` 也会清除它。退出操作系统登录会话后，原授权不能恢复。
- macOS 正式构建默认关闭；预览助手需用 `-D AKB_ENABLE_LOCKED_USE_PREVIEW` 构建，待真机确认锁屏识别和 Keychain 行为后再启用。无法确认会话状态、或 Keychain 不可访问时，不放行。
- Linux 用调用进程自己的 logind 会话。只有类型为 `x11` 或 `wayland`、`Class=user`、非远程、并且正处于前台的会话才会给出明确的锁屏结果，信号是桌面写入的 `LockedHint`（GNOME、KDE 会写）。租约放在 Secret Service 的 `dev.agentkeybox.locked-use.v1`，里面绑定本次启动的 boot id、logind 会话 ID，以及该会话的 `TimestampMonotonic`；过期用 `/proc/uptime`（包含睡眠时间），不跟墙钟走。SSH、TTY、容器、没有 logind，或查询失败时，`screen_state` 仍是 `not_applicable`，不能授予。切走前台、远程图形会话锁屏、属性读不到，或钥匙环锁住时，不放行。桌面不更新 `LockedHint` 时，按未锁屏处理。
- 这是对 AKB 正常接口的授权控制，**不是同一操作系统账号内的安全隔离**。不要把桌面账号的任意程序执行权限交给不信任的 Agent，并依赖这项功能阻止它访问保险库。撤销或到期会阻止后续访问，不会收回已经交给子进程的凭据，也不会终止已启动的命令。

**真机验收**：用临时保险库和独立 profile。从本地桌面启动一个延时的 `status` / `item find` 调用，在执行前手动锁屏；先验证未授权时拒绝，再授予 1 分钟，验证锁屏期间可用、`screen_state` 仍为 `locked`、到期后拒绝。重新授权后分别验证：`revoke` 或退出登录后不能再用原授权；切走时原会话不能访问；Windows 的 RDP 会话和 Linux 的 SSH 不能使用本地锁屏授权。macOS 还需确认正常读写 Keychain 不弹认证对话框，且 Keychain 锁定时拒绝访问。Linux 还需确认 GNOME 或 KDE 锁屏后 `LockedHint` 为 true、钥匙环未锁时租约可读，钥匙环锁住时拒绝。

### Linux 会话存储

macOS 用 Keychain，Windows 用凭据管理器，Linux 用 Secret Service。AKB 通过 `secret-tool`（libsecret 的命令行工具）访问它，因此 Linux 上需要：

- 一个正在运行的 D-Bus 会话（`DBUS_SESSION_BUS_ADDRESS` 已设置，桌面会话通常自动满足）；
- `secret-tool` 在 `PATH` 里（Debian/Ubuntu 装 `libsecret-tools`，Fedora 装 `libsecret`）；
- 一个已解锁的钥匙环（gnome-keyring、KWallet、KeePassXC 等都提供 Secret Service）。

三者都满足时，会话恢复密钥存在钥匙环里，和 macOS/Windows 行为一致。

**缺任意一个（典型是服务器、容器、SSH 无桌面会话）时，AKB 退回到把会话密钥写进 profile 目录的 `session-key` 文件（0600）。** 这是明确的功能优先取舍：没有常驻服务就没有内存可以暂存，不落盘就只能每条命令重新解锁。要清楚它的安全含义——

- 会话密钥能解开本地保险库缓存。同一操作系统用户（以及能离线读取磁盘的人）拿到这个文件就拿到了已解锁的保险库。macOS Keychain、Windows 凭据管理器和 Secret Service 都提供了更多保护（访问控制、与登录会话绑定、锁屏门控）。
- 因此 `status` 会如实报告当前用的是哪种存储：`session_store` 为 `keychain`、`credential_manager`、`secret_service` 或 `file`，同时 `session_store_weak` 在文件兜底时为 `true`。脚本可以据此判断自己跑在哪种环境里。
- 文件被截断或改写时按"没有会话"处理，不会当成可用的密钥。`session-store.json` 仅记录存储类型和撤销状态，不含密钥；恢复会话使用已记录的存储，不会因 D-Bus 环境变化而重新选中旧钥匙环会话。`lock`、`logout` 和会话到期先持久化撤销状态，再删除文件和可访问的系统存储密钥；无法确认系统存储删除成功时明确报错，但旧会话仍被本地撤销状态阻止恢复。新的成功解锁才会重新启用会话。文件兜底且没有使用过钥匙环的 headless 环境仍可正常锁定。
- 没有本地图形 logind 会话时（服务器、容器、SSH、纯文件兜底），`screen_state` 仍为 `not_applicable`，唯一的自动时间限制来自 `session policy`。建议这类主机显式设置 `--idle` 和 `--max`。本地图形会话会在锁屏时拒绝访问，除非这个会话里还有未过期的锁屏授权；文件兜底存不住这份授权。

### 解锁提示

agent 撞到 `VAULT_LOCKED` 时，它自己没法解锁：主密码只有人知道。想让桌面响一声、弹个通知或打开终端，配置一条命令即可，AKB 会在**命令发现保险库锁着**时执行它。命令由 profile 的所有者配置，agent 改不了，也不接收任何参数和凭据。

```bash
# 例如：桌面通知（Linux）
./akb --profile home session unlock-hook set 'notify-send -u critical "AgentKeybox" "Unlock needed"'
# macOS
./akb --profile home session unlock-hook set 'osascript -e \'display notification "Unlock needed" with title "AgentKeybox"\''

./akb --profile home session unlock-hook show
./akb --profile home session unlock-hook set '...' --min-interval 5m   # 两次执行的最小间隔，默认 60s
./akb --profile home session unlock-hook set '...' --disabled          # 保留命令但先停用
./akb --profile home session unlock-hook clear
```

- 命令**不经过 shell**：命令行按引号规则拆成参数后直接执行，`&&`、`|`、`$VAR` 都不生效。需要 shell 时自己写 `sh -c '...'`。
- 执行是尽力而为：失败、超时（10 秒）都不影响原始错误，也不把输出放进 agent 的上下文。子进程环境为空，拿不到 `BW_SESSION` 之类的东西。
- `--min-interval` 节流，避免轮询的 agent 反复弹窗；时间戳存在 profile 目录的 `.unlock-hook-last-run`。
- 配置存在 profile 目录的 `unlock-hook.json`，权限 0600。它记录的是"要不要提醒人"，不含凭据。

### API Key 登录

自托管 Vaultwarden 和 Bitwarden 都支持用个人 API Key 登录（`client_id` + `client_secret`），适合无人值守或不想在自动化里用主密码的场景。AKB 复用上游的 API Key 登录策略：

```bash
# client_secret 只从标准输入读，不经过命令行参数
printf '%s' "$CLIENT_SECRET" | ./akb --profile home auth login \
  --apikey --client-id user.xxxxxxxx-xxxx-xxxx-xxxx-xxxxxxxxxxxx --client-secret-stdin
```

- `client_id` 不是秘密（官方 CLI 也允许放在命令行），`client_secret` 和主密码一样只走标准输入。
- API Key 登录不接受二次验证码；账户要求 2FA 时需要在服务端或官方客户端处理。
- 上游只支持**个人** API Key（`client_id` 以 `user.` 开头）；组织 API Key 会返回 `LOGIN_FAILED`。
- SSO 登录没有接入：它依赖本地浏览器打开授权页、并在 `localhost:8065-8070` 上等回调，agent 场景用不了，需要人交互。上游代码在 GPL 部分，理论上可以接，但不在这次范围内。
- **登录成功后还需要 `auth unlock`。** 个人 API Key 完成的是**认证**（account 已登录、能同步），但不会解密用户密钥，所以保险库停在 `locked`。这是上游行为：只有 Key Connector 账户会在登录时顺带解锁。之后仍需用主密码 `auth unlock` 才能读取条目。
- **验证状态：** 2026-11-27 用真实 Vaultwarden 的 `/api/accounts/api-key` 端点跑通：该端点要求请求体带 `masterPasswordHash`（上游 `SecretVerificationRequest`），且只返回 `{apiKey}`，`client_id` 要按 `user.<userId>` 自己拼——端到端脚本原先这两处都不对，已修正。确认登录后状态为 `locked` 而非 `unlocked`，与上面的说明一致。
- 读取错误不透传上游 payload；`audit.log` 只记录引用，不含凭据（见“审计日志”）；SSO、生物识别、用通行密钥登录保险库本身、彻底清除条目和完整 profile 管理尚未实现（API Key 登录已实现，见上）。

## 验证

```bash
npm test --workspace @bitwarden/cli -- --runInBand src/agentkeybox
npx tsc --noEmit -p apps/cli/tsconfig.json
node apps/cli/scripts/agentkeybox-e2e.mjs
```

CNB 流水线（`.cnb.yml`）在每次推送和合并请求时运行单元测试、类型检查和 `build:akb`。GitHub Actions 的 AgentKeybox CI 还会在无桌面会话的 Ubuntu runner 上对临时 Vaultwarden 运行端到端脚本。macOS 和 Windows 可以在交互桌面中手动运行同一脚本。

`policy.spec` 的 POSIX 文件权限位断言（期望 0600）只在 POSIX 平台执行：Windows 报告 0666，私有访问由 profile 目录的 DACL 检查保证，该断言在 Windows 上跳过。2026-11-23 在 Windows 上 167 项单元测试全部通过，类型检查无错误；2026-12-01 在普通权限环境下为 278 项（273 通过、5 项 POSIX 专用跳过），见下。

集成脚本使用固定镜像 digest 启动临时 Vaultwarden 容器，默认绑定回环地址。它随机生成测试账户和凭据，并在结束后清理测试目录与容器。默认 41 项检查，涵盖登录和会话、精确读取、等价域名、凭据注入、命令超时、写入冲突重试、导入条目的文件夹分类、递归查询、用途标记、通行密钥创建和撤销、审计日志，以及断网时拒绝读取。Windows 实际锁屏是额外的可选检查。

在 Windows 上运行端到端的前提，都是实际踩过的：

- **用普通权限的终端运行，不要用管理员终端。** 管理员终端建出的临时目录属于 Administrators 组，AKB 的 profile 目录检查要求目录归当前用户所有、权限私有，会返回 `UNSAFE_DIRECTORY`。这是产品检查在起作用，不要为了跑通测试而放宽它。可以把 `TEMP` 指向一个当前用户私有的目录。
- **先构建，并且构建要带 Windows 助手：** `npm run build:akb:win-x64 --workspace @bitwarden/cli`。它先跑 webpack 再编译 `akb-credentials.exe`；webpack 每次都会清掉输出目录里的助手，所以只重跑 webpack 之后必须再编译一次助手，否则读取会失败。助手用 Visual Studio 生成工具（`vcvars64.bat` 后的 `cl.exe`）编译通过；在验证用的机器上，用 mingw 头文件编译会因为缺少 `WTSINFOEX` 定义而失败。
- 脚本要用 `openssl req` 生成测试证书。如果本机的 OpenSSL 配置让它报错（例如某些发行版配置里的 `keyid:nonss`），把 `OPENSSL_CONF` 指向一个最小的配置文件即可，这只影响测试夹具。
- 整个脚本要几分钟：会话时长限制那一步为了留出命令本身的几秒耗时，设了 10 秒和 12 秒的上限并等待它们到期。
- 默认不跑锁屏那一步，要跑需要 `AKB_TEST_SCREEN_LOCK=1`（见“Windows x64 开发版”）。

2026-11-22 Windows x64 独立版验收：重新执行 `dist:akb:win-x64`，测试将 `akb.exe` 和助手复制到带空格的路径，产品进程的 PATH 排除 Node、npm 和 bw，并连接临时真实 Vaultwarden。第一轮实际锁屏时验证了拒绝读取、解锁后恢复同步与读取；这轮共通过 30 项，但最后登出后的状态检查返回 `locked`，预期为 `unauthenticated`，所以整轮没有通过。该次未记录状态查询时的桌面状态，原因未确定。

随后在桌面解锁状态下完整重跑（锁屏步骤关闭，因为已在第一轮实测），30 项通过、退出码 0。断网读取返回 `SYNC_FAILED`，登出响应及紧随其后的状态查询均为 `unauthenticated`、`screen_state: unlocked`，重复登出通过。另一次聚焦断网、登出和重复登出的测试也得到相同结果；第一次异常未复现，不能断言其原因。本次环境为提升权限的管理员会话，测试使用限制访问的临时目录，并将测试进程的默认文件所有者设为当前用户，以满足目录检查；它不代替普通权限用户环境的验收。

2026-11-23 Windows 重跑（移除商业模块后）：源码构建与独立版各 30 项通过、退出码 0，单元测试 167 项全部通过，类型检查无错误。过程中发现并修复一个独立版专属缺陷：配置 `http_proxy`/`https_proxy` 时登录崩溃（`ReferenceError: Cannot access 'HttpsProxyAgent' before initialization`）。原因是 `https-proxy-agent` 9.1.0 的新依赖 `proxy-agent-negotiate` 为纯 ESM（只有 `exports`、没有 `main`），不在 webpack 的打包 allowlist 里，pkg 无法把它纳入快照；源码构建在运行时从 `node_modules` 解析，所以不受影响。已将它加入 `apps/cli/webpack.base.js` 的 allowlist，并在带代理变量的环境下用临时真实 Vaultwarden 复现、验证修复。2026-11-22 的验收终端没有代理变量，因此当时没有暴露这条路径。

2026-11-24 代理路径复核（两仓库历史同源后）：用独立进程里记录 CONNECT 的代理加临时真实 Vaultwarden，跑了 4 轮登录——源码构建（node26，`NODE_USE_ENV_PROXY` 关/开各一轮）、打包 exe（node22）、exe 加 `NO_PROXY=127.0.0.1,localhost`——全部成功，代理共记录 24 个 CONNECT，目标全部是 vault 地址，确认流量没有绕过代理。机制上，`node-api.service.ts` 把全局 fetch 替换为 node-fetch 2.7.0，它会读取 `request.agent` 上的 `HttpsProxyAgent`，因此“原生 fetch 忽略 agent、代理被绕过”的怀疑不成立。一个已知限制：这条 agent 路径不读 `NO_PROXY`，回环地址也会走代理（与上游行为一致，代理能正确隧道回环流量，不影响功能）。测试方法上有一个实际踩过的坑：记录代理必须跑在独立进程里，否则编排脚本的 spawnSync 会阻塞它的事件循环，CONNECT 无人应答，所有轮次都会假性挂起。

2026-11-24 SSH 密钥写入支持：`item create --type ssh` 与 `item set --field private_key` 新增 SSH 密钥条目（上游 `CipherType.SshKey`）的写入。生成用上游 SDK 的 `generate_ssh_key`（Ed25519），导入用 `import_ssh_key`（未加密的 OpenSSH 或 PKCS8 私钥，ed25519 或 RSA），公钥和 SHA256 指纹由 SDK 派生。私钥与密码同规则：只走标准输入或由 AKB 生成，不回显；MCP 的 `akb_create`（`type: ssh`）和 `akb_rotate`（`field: private_key`）只支持生成，导入不开放给 MCP，因为那会让值经过 agent 的上下文。单元测试由 167 项增至 176 项全部通过，类型检查无错误；源码构建与独立版各 33 项端到端检查通过、退出码 0，新增的 3 项覆盖生成与导入不打印私钥、轮换与类型拒绝、`run` 注入多行私钥并整体打码，审计日志的“不含值”检查也加入了私钥。SDK 的 wasm SSH API 在 pkg 独立版里可用，无需打包改动。Linux 与 macOS 的端到端记录早于这 3 项检查，未重跑。

本轮环境说明：验证机是内置 Administrator 账户且 UAC 关闭（`EnableLUA=0`），不存在当前用户的普通权限令牌，普通权限环境的验收在这一轮没有做（2026-12-01 已在开启 UAC、非提升的会话里补做，见下）。系统 `Temp` 的 ACL 被其他沙箱工具加入了额外的组（Modify 权限），AKB 的 `UNSAFE_DIRECTORY` 检查正确地拒绝了它；测试改用当前用户所有、DACL 干净的私有目录作为 `TEMP`。OpenSSL 用最小配置文件绕开本机配置里的 `keyid:nonss` 笔误。这两项都只影响测试环境，不改变产品检查。锁屏步骤本轮重试失败：验证机通过 RDP 接入，Win+L 锁定的是本地客户端而不是远程会话，脚本在 180 秒内没有观察到锁屏状态；这是测试环境限制，不是产品缺陷，锁屏门控沿用 2026-11-22 的实测记录。在 RDP 中重跑需要用 Ctrl+Alt+End → 锁定，或 `tsdiscon` 断开后重连。

2026-11-30 安全与可靠性修复：会话撤销状态先持久化，系统存储删除失败不再被忽略，且不会恢复残留旧会话；固定会话存储来源并保留 headless 文件兜底的正常锁定和重复锁定；恢复原有会话时间以准确报告 `expires_at`；审计轮转和追加加跨进程锁；标准输入统一按完整 UTF-8 字节解码；`otpauth` 内的种子也做 base32 格式校验；MCP 输出改用固定容量缓冲区，超时升级终止进程树；发布流程从目标标签解析一次提交，再让所有构建检出同一提交。macOS 本地验证：25 个测试套件、252 项测试全部通过（`--detectOpenHandles` 无残留句柄报告），CLI 类型检查、AKB ESLint、TypeScript 格式检查与源码构建通过，`--version` / `--help` 冒烟通过。回归包含真实模拟子进程的超时清理和独立进程审计轮转；Windows 进程树终止及 Linux 系统存储故障路径为模拟测试，未重跑真实保险库、跨平台端到端或实际发布。构建仍有可选 Kerberos 依赖和 Keychain 旧 API 弃用警告，未作为本轮八项修复的一部分处理。

2026-11-27 文档全量校对（三个并行审计）同时发现两个代码缺陷，均已修复：① `status.session_policy` 永远报 `{idle_ms:null,max_ms:null}`——`Backend` 用 `null,null` 构造且 `setPolicy()` 全仓无调用方，与 `session policy show` 自相矛盾；现在前台命令在派发前用 `loadPolicy()` 设置真实策略。② 未登录账户的 `status` 会报 `lock_reason: "session_expired"`——`sessionExpired()` 在无会话状态文件时返回 true，但从未登录过并没有会话可过期；现在只在状态不是 `unauthenticated` 时才附加该原因。

2026-11-26 Linux 会话存储改为两级：有 Secret Service 时用钥匙环，没有时退回到 profile 目录的 `session-key` 文件（0600），并在 `status` 里用 `session_store` / `session_store_weak` 如实报告。理由是没有常驻服务后，headless 主机不落盘就只能每条命令重新解锁，功能无法与 macOS/Windows 对齐。文件被截断或改写按"无会话"处理；`lock`、`logout`、会话到期会同时清掉钥匙环和文件。验证：headless（无 D-Bus、无钥匙环）端到端 34 项通过，`status` 报 `session_store: file`、`session_store_weak: true`，且断言该文件权限为 0600；有 Secret Service 时另跑一轮确认走钥匙环且不产生该文件。macOS 上 `status` 报 `session_store: keychain`。

2026-11-26 Linux Secret Service 支持：Linux 在检测到 Secret Service（`secret-tool` 可用且有 D-Bus 会话）时改为前台单发，会话恢复密钥交给 Secret Service。**随后移除了常驻后台服务：全平台统一前台单发，不再有 `service` 命令。headless Linux 没有 Secret Service 时把会话密钥退回到 profile 目录的 `session-key` 文件（0600），由 `status` 的 `session_store` 字段如实报告（见“Linux 会话存储”）。**同时修复一个 Linux 暴露出来的缺陷：`status` 的前台早退分支把 `not_applicable`（Linux 无桌面锁屏概念）当成锁屏，导致登录失败后状态错误地报 `locked` 而不是 `unauthenticated`；现在只有 `locked` 和 `unavailable` 会阻断。验证方式：Docker 里的 `node:24` + `dbus-launch` + `gnome-keyring-daemon` + `libsecret-tools`，跑真实 Vaultwarden 端到端。Linux 前台模式端到端：34 项全部通过，退出码 0（2026-11-26，Docker `node:24` + `dbus-launch` + `gnome-keyring-daemon` + `libsecret-tools`，真实 Vaultwarden）。这一轮同时修了三处只在 Linux 前台模式下才暴露的问题：`secret-tool` 没有 `--version`（用它探测会把前台误判成 headless）、TOTP 断言只看调用前后的秒数、跨 30 秒窗口时会误报（改成容忍窗口翻转），、e2e 里 `screen_state` 期望值写死为 `unlocked`（Linux 无桌面锁屏概念，应为 `not_applicable`），以及 `service stop` 的错误容忍仍写死 `darwin`——Linux 前台模式下本来就没有服务可停，却会把 `SERVICE_STOPPED` 当失败抛给调用方。

在 Linux 上运行端到端时，如果脚本本身在容器里（没有现成的 Linux 主机时，这是在 Windows 上借 Docker Desktop 的办法），有两处和直接运行不同，都是实际踩过的：

- **脚本要从宿主的 Docker 守护进程启动 Vaultwarden，并把存放证书的目录挂给它。** 这个目录必须在宿主和容器里是同一个路径：把宿主的一个目录挂到容器里同样的路径，并让 `TMPDIR` 指向它。否则 Vaultwarden 看到的是一个空目录，起不来。
- **容器里连不上发布到宿主回环地址的端口**，用 `--network host` 也不行。改成设置 `AKB_TEST_DOCKER_NETWORK` 和 `AKB_TEST_VAULT_IP`（必须同时设置）：先建一个 Docker 网络，让运行脚本的容器加入它，脚本就会让 Vaultwarden 以这个固定地址加入同一网络，并把该地址写进测试证书。固定地址不要用网络里第一个空闲地址，那是运行脚本的容器自己会拿到的。

例如（`/host/tmp` 是宿主上的一个目录）：

```bash
docker network create --subnet 172.29.0.0/24 akb-e2e-net
docker run --rm --network akb-e2e-net \
  -e AKB_TEST_VAULT_IP=172.29.0.50 -e AKB_TEST_DOCKER_NETWORK=akb-e2e-net \
  -v "$PWD":/work -w /work \
  -v /host/tmp:/host/tmp -e TMPDIR=/host/tmp \
  -v /var/run/docker.sock:/var/run/docker.sock \
  -v "$(readlink -f "$(command -v docker)")":/usr/local/bin/docker:ro \
  node:24 bash -c 'npm ci --ignore-scripts && npm run build:akb --workspace @bitwarden/cli && node apps/cli/scripts/agentkeybox-e2e.mjs'
docker network rm akb-e2e-net
```

2026-12-01 Windows 普通权限（UAC 开启、未提升）验收：Windows 11 build 26300，`EnableLUA=1`、`ConsentPromptBehaviorAdmin=0`，所有命令都在 Medium 完整性的会话里执行（`whoami /groups` 无 High/System 标签、`net session` 被拒绝），构建、打包、单元测试和端到端全程没有请求提升。此前所有 Windows 记录都来自关闭 UAC 的内置 Administrator 会话。

- 构建与打包：`build:akb:win-x64`（webpack + `cl.exe` 编译 Windows 助手）和 `package:akb:win-x64`（pkg）都在普通权限下完成，`akb.exe --version` 输出 `0.3.0 (Bitwarden cli-v2026.11.0)`。
- 单元测试：278 项，273 通过、5 项 POSIX 专用跳过，类型检查无错误。过程中发现并修复一个与权限无关的 Windows 专属缺陷：`one-shot-session.spec` 会让 `runForegroundCommand` 走 Windows 分支调用原生助手，而助手的路径按 `__dirname` 解析，源码目录下没有 `akb-credentials.exe`，4 项因此报 `UNSAFE_DIRECTORY`（管理员会话下同样会失败）。现在该 spec 与其他模块一致地 mock 了 `native-helper`。
- 端到端：源码构建与打包 `akb.exe` 各 39 项全部通过、退出码 0，检查内容与管理员会话那份脚本相同，只是可选的锁屏步骤按默认跳过。v0.3.0 的 GitHub 发布包（`akb-windows-x64.zip`）与本地打包结果逐字节相同（`akb.exe` SHA-256 `3223871601…`），本轮验到的就是发布出去的那个二进制。
- 目录检查：默认 `~/.agentkeybox` 通过（owner 是当前用户，ACE 只有当前用户、SYSTEM、Administrators）；把 `AKB_HOME` 指到本机 `%TEMP%` 时按设计返回 `UNSAFE_DIRECTORY`、退出码 7，因为该目录的 ACL 被其它沙箱工具加了额外的组。这也是端到端必须把 `TEMP` 指到当前用户私有目录的原因。
- 环境差异（只影响测试夹具，不改变产品检查）：这台机器没有 Docker。端到端用的 Vaultwarden 直接取自脚本钉住的镜像 digest（`sha256:4fe17f41…`，Vaultwarden 1.37.5），解出镜像文件系统后在 WSL2 里 chroot 运行，借 mirrored networking 以 `127.0.0.1:<port>` 暴露给 Windows；启动和停止是本地脚本，临时用环境变量替换掉 `docker run` 那一段，39 项检查本身没有删改，验证后脚本已还原。
- 本轮没有重跑：锁屏门控（要真的 Win+L，会锁住当前桌面）沿用 2026-11-22 的实测记录；代理路径、真实网站/浏览器/MCP 客户端同前。

2026-12-18 代理模式（`akb proxy`）：新增本地凭据代理，agent 用 HTTP 调用本机路由，值由 AKB 加在出站请求头上。单元测试 395 项通过、8 项仅 POSIX 跳过（新增 `proxy-config.spec`、`proxy.spec`、`proxy-daemon.spec` 共 31 项），类型检查无错误，真实 Vaultwarden 端到端 51 项全部通过、退出码 0。三条新增端到端检查覆盖：无令牌请求 401、上游收到的确实是 `Bearer <ref:test/account>` 且回显被替换为 `[REDACTED:fixture]`、`proxy stop` 结束进程并清掉状态文件，外加审计日志含 `op: "proxy"`、路径不含查询串、整份审计不含值。

- 环境：Windows，内置 Administrator 账户；源码构建（`node apps/cli/build-akb/akb.js`）+ 临时 Vaultwarden 容器；`TEMP` 指向用户私有目录，`OPENSSL_CONF` 绕开本机 OpenSSL 配置（见上）。
- **本轮这个终端没有 MSVC**，`build-agentkeybox-native.mjs` 无法运行，所以 `build-akb` 里的原生助手沿用了已安装的 0.4.3 `akb-credentials.exe`。本轮没有改动助手代码（`windows-credentials.c`、`akb-native.ts` 未变），但严格的源码一致性需要在装了 Visual Studio 生成工具的终端里重新构建助手后重跑一次。
- 代理走完整的一次性命令路径：每条请求都重新做会话、锁屏和策略检查，所以每条请求约 0.9 秒（含一次在线同步与解密）。`--cache` 能省掉这部分开销，代价是值在缓存期内留在进程内存里。

具体复用模块与下一步见 [模块梳理](docs/agentkeybox/source-map.md)。

## macOS 独立可执行文件

当前提供 Apple Silicon（arm64）开发构建，运行时不需要另外安装 Node.js：

```bash
npm run dist:akb:mac-arm64 --workspace @bitwarden/cli
apps/cli/dist/agentkeybox/macos-arm64/akb --version
```

输出目录包含 `akb`、`akb-keychain`、校验和、使用说明和上游许可证。移动或安装时将两个可执行文件放在同一目录。

嵌入运行时为打包工具支持的 Node 22。二进制使用本地 ad-hoc 签名，尚未做 Apple Developer ID 签名或公证；Intel 版本未构建验证。本地构建更换 `akb-keychain` 后，Keychain 可能要求重新绑定。

独立文件集成验证（Docker、Node 和 OpenSSL 仅用于测试夹具，不是产品运行依赖）：

```bash
AKB_TEST_BINARY=apps/cli/dist/agentkeybox/macos-arm64/akb node apps/cli/scripts/agentkeybox-e2e.mjs
```

脚本将两个文件复制到含空格的临时目录，在产品 PATH 中排除 Node/npm/bw，验证 HTTPS Vaultwarden 登录、Keychain 恢复和读取流程。

## Windows x64 开发版

在 Windows 10/11 的 x64 Visual Studio 开发者终端运行（已验证）。也可以在装有 `x86_64-w64-mingw32-gcc` 的交叉编译环境运行，但这条路没有验证通过：在验证用的机器上它因缺少 `WTSINFOEX` 定义而编译失败。

```powershell
npm run dist:akb:win-x64 --workspace @bitwarden/cli
```

将 `apps/cli/dist/agentkeybox/windows-x64` 中的 `akb.exe` 与 `akb-credentials.exe` 放在同一目录，然后以登录桌面的 Windows 用户运行：

```powershell
.\akb.exe --profile home config server https://vault.example.com
.\akb.exe --profile home auth login --email you@example.com
.\akb.exe --profile home --json --no-input account list
```

首次登录成功后，会话恢复密钥保存在当前用户、本机的 Windows Credential Manager。后续命令可在同一用户解锁的交互桌面中恢复会话。自定义 `AKB_HOME` 时使用当前用户所有、具有私有 Windows ACL 的目录。

**在管理员（提升权限）的终端里运行会报 `UNSAFE_DIRECTORY`。** 管理员终端里新建的目录默认归 Administrators 组所有，而 AKB 要求 profile 目录归当前用户所有、权限私有。请用普通权限的终端运行 AKB，或把 `AKB_HOME` 指到当前用户私有的目录。这是有意的检查，不是故障。

Windows 上的会话默认不设时间上限，只受锁屏和手动锁定控制；需要时用 `session policy set --idle 30m --max 12h` 设置（见“会话与数据边界”）。

本节的构建和运行方式已用打包出的独立 `akb.exe` 做端到端验证，结果和首次登出状态异常的限制见“验证”。`akb.exe` 尚未做代码签名。

在 Windows 交互桌面中，可用 Node.js、OpenSSL 和 Docker 运行完整验收。脚本会提示按 Win+L 锁屏，等待约十秒后解锁，并自动核对锁屏拒绝、重新同步及读取成功：

```powershell
$env:AKB_TEST_BINARY = "apps/cli/dist/agentkeybox/windows-x64/akb.exe"
$env:AKB_TEST_SCREEN_LOCK = "1"
node apps/cli/scripts/agentkeybox-e2e.mjs
```

## 发版后同步安装源

每次 GitHub 正式版发布后，同步更新 Homebrew tap 和 Scoop bucket。将两个安装源同步到该版本并核对后，再报告发版完成。

1. 从该版本的 GitHub Release 下载 `akb-macos-arm64.tar.gz` 和 `akb-windows-x64.zip`，核对 SHA-256。
2. 更新 Homebrew 的 `version`、`url` 和 `sha256`。 [安装公式](https://github.com/lengyuqu/homebrew-agentkeybox/blob/HEAD/Formula/agentkeybox.rb)
3. 更新 Scoop 的 `version`、`architecture.64bit.url` 和 `architecture.64bit.hash`。 [安装清单](https://github.com/lengyuqu/scoop-agentkeybox/blob/HEAD/bucket/agentkeybox.json)
4. 从两个仓库的默认分支重新读取文件，确认下载地址、版本和校验和均对应本次发行包。

## 从 macOS 后台版迁移

已有 profile 可保留服务器、登录状态和加密数据。先退出该 profile 的旧服务，再在已解锁的 Mac 上输入一次主密码完成绑定：

```bash

./akb --profile phynews auth unlock
./akb --profile phynews status --json
```

此后的凭据请求只需正常解锁 Mac。若系统刚锁屏，等待用户解锁后重试。主动执行 `auth lock` 会撤销已保存的解锁能力，可用 `auth unlock` 重新绑定。macOS 默认由锁屏策略控制，不设超时；如需超时，用 `session policy set`。Linux 通过 `session policy` 配置超时（没有锁屏门控，时间限制是唯一的自动到期手段）。
