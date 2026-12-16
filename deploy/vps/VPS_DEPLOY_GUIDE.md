# 洛杉矶低配 VPS 无 Docker 部署与 OpenAI 防风控运维指南

本文档针对当前洛杉矶 VPS 环境（Ubuntu 24.04 `x86_64`，2 vCPU，1 GiB RAM，`:443` 已被 `sui` 占用，已运行 `cloudflared`）设计，全程**不使用 Docker**、**不修改任何既有服务**。

---

## 一、资源与端口隔离策略

| 组件 | 监听地址 | 内存控制 | 说明 |
|---|---|---|---|
| PostgreSQL 16 | `127.0.0.1:5432` | `shared_buffers=32MB`, `max_connections=30` | 仅本机监听 |
| Redis 7 | `127.0.0.1:6379` | `maxmemory 48mb` (`allkeys-lru`) | 仅本机监听 |
| Sub2API 二开版 | `127.0.0.1:18080` | `GOMEMLIMIT=220MiB`, systemd `MemoryMax=340M` | 内嵌前端单二进制 |
| Cloudflare Tunnel | 复用已有 `cloudflared` | 无额外端口占用 | **不抢占 443 端口**，原生 HTTPS |

> **可选建议**：当前 VPS 仅有 544 MiB Swap，如后续发现并发高峰期内存偏紧，可在 16 GiB 空余磁盘上补一个 1 GiB Swap 文件，进一步提升稳定性。

---

## 二、GitHub Actions 自动构建 → VPS 拉取流程

1. 每次将代码推送到 `feat/openai-vps-dist` 分支（或打 `vps-v*` 标签 / 在 GitHub Actions 页面手动点 **Run workflow**）：
   - 工作流 `.github/workflows/vps-release.yml` 自动编译前端并打包 `linux/amd64` 静态单二进制 `sub2api_linux_amd64.tar.gz` + `checksums.txt`；
   - 自动发布到 `RanX12/sub2api` 的 GitHub Release（默认滚动更新 `vps-latest`）。
2. 在 VPS 上拉取最新构建（支持 SHA256 校验、健康检查与失败自动回滚）：
   ```bash
   sudo /opt/sub2api/vps-update.sh
   ```
   如需拉取指定版本标签：
   ```bash
   sudo /opt/sub2api/vps-update.sh vps-v0.2.29-1
   ```
   > 如果你的 GitHub 仓库设为 **Private（私有）**，只需创建一个带 `Contents: Read-only` 权限的 Fine-grained PAT，写入 `/etc/sub2api/deploy.env`：
   > ```bash
   > echo 'GITHUB_TOKEN="github_pat_xxx"' | sudo tee /etc/sub2api/deploy.env
   > sudo chmod 600 /etc/sub2api/deploy.env
   > ```

---

## 三、首次初始化 VPS（只需执行一次）

将本仓库 `deploy/vps/` 目录下的 4 个文件传到 VPS 的 `/tmp/sub2api-vps/`（或直接下载），然后执行：

```bash
cd /tmp/sub2api-vps
sudo FRONTEND_URL="https://你的域名" bash vps-init.sh
# 若仓库为私有，加上 GITHUB_TOKEN="github_pat_xxx"
```

初始化脚本会自动完成：
1. 安装并低内存调优本机 PostgreSQL & Redis；
2. 生成随机数据库密码、JWT 密钥、TOTP 密钥并写入 `/etc/sub2api/config.yaml`；
3. 安装 `sub2api.service`（仅绑定 `127.0.0.1:18080`）；
4. 从 GitHub Release 拉取二进制并启动。

验证本机健康状态并查看首次启动自动生成的管理员账号密码：
```bash
curl -s http://127.0.0.1:18080/health
sudo systemctl status sub2api
sudo journalctl -u sub2api -n 80 --no-pager | grep -iE "admin|password|email"
```

---

## 四、Cloudflare 域名配置（无需动 443 端口）

由于 VPS 的 `443` 端口已被 `sui` 占用，且机器上已运行 `cloudflared`，**最稳妥的方式是通过 Cloudflare Zero Trust Tunnel 绑定域名**：

1. 登录 **Cloudflare Zero Trust 控制台** → **Networks → Tunnels** → 点击这台 VPS 对应的 Tunnel → **Configure → Public Hostname**。
2. 点击 **Add a public hostname**：
   - **Subdomain / Domain**：填你的子域名（例如 `api.yourdomain.com`）
   - **Service Type**：`HTTP`
   - **URL**：`127.0.0.1:18080`
3. 保存后，Cloudflare 会自动在你的域名 DNS 中创建 CNAME 记录并签发 HTTPS 证书。
4. 重要检查项（Cloudflare 控制台）：
   - **Network → WebSockets**：确保开启（OpenAI Responses WS v2 需要）。
   - **Speed / Rules**：不要对 `/v1/` 或 `/openai/` 启用缓冲或缓存规则。
   - **长流式保活**：`config.openai-vps.yaml` 已设置 `stream_keepalive_interval: 10`（每 10 秒发送 SSE 心跳，避免触发 Cloudflare 100 秒无数据超时）。

---

## 五、首次进入后台必做清单（小团队 + OpenAI 防降智配置）

1. **关闭公开注册**：
   - 登录管理后台 → **系统设置 → 注册设置** → 关闭「允许用户注册」，由管理员手工创建团队成员账号或直接下发 API Key。
2. **录入你的静态住宅代理（5~6 条）**：
   - 进入 **代理管理** → 逐条添加购买好的静态独享住宅/双 ISP 代理（建议优先美西节点，与洛杉矶 VPS 延迟最低）；
   - **过期回退策略**选择「无（暂停调度）」或「切换备用住宅代理」（二开版已从代码层禁止 OpenAI OAuth 回退直连 VPS 机房 IP）；
   - 点击 **质量检测**，确认每条代理评级为 `A/B` 且未命中 Cloudflare Challenge。
3. **添加 OpenAI OAuth 订阅账号（严格一号一 IP）**：
   - 进入 **账号管理 → 添加 OpenAI OAuth 账号**；
   - **必须先选好对应的专属静态住宅代理**再生成 OAuth 授权链接（二开版已开启 `openai_oauth_strict_proxy: true` 与 `max_openai_oauth_accounts_per_proxy: 1`，自动防呆拦截无代理或重复绑同一 IP）；
   - 账号创建后自动获得：
     - `codex_fingerprint_mode = "session"`（单设备 + 单会话 + 多线程指纹收敛）
     - 默认保守并发 `2`（建议单号保持 `2~3`，避免打爆触发限速）
     - uTLS 指纹伪装默认开启
     - 被动降智/过载自动冷冻保护（60m → 12h → 48h 阶梯冷却）
4. **创建 OpenAI 分组并下发团队 Key**：
   - 创建分组（例如 `openai-team`），把 5~6 个 OpenAI 账号全部加入该分组；
   - 为每位团队成员生成专属 API Key 并绑定到该分组，可按需设置单人并发上限和 5h/7d 额度上限。

---

## 六、Claude OAuth 防封号配置与安全登录指南（二开加强版）

相比 OpenAI，Anthropic 对订阅 OAuth 账号的风控更严格。本二开版已在代码层与 `config.openai-vps.yaml` 中默认开启整套 Claude 防封护栏：
- **Token 刷新安全隔离**：`anthropic_refresh_before_expiry_hours: 1.0` + `min_refresh_interval_minutes: 30` + 代码层硬封顶，彻底避免与 OpenAI 的 `24h` 窗口冲突导致 Claude 8 小时令牌每 5 分钟循环刷新；
- **严格一号一静态住宅 IP**：`claude_oauth_strict_proxy: true`、`max_claude_oauth_accounts_per_proxy: 1`；强制校验代理协议必须为 `http://` 或 `socks5://` / `socks5h://`（自动拦截会静默丢失 uTLS 的 `https://` 代理），且在创建/修改/OAuth 授权/刷新 Token/调度/转发/测活/查用量/代理到期全链路禁止回退 VPS 机房 IP；
- **强制仅放行官方 Claude Code（CLI / VSCode / JetBrains）**：`claude_oauth_strict_official_client: true`，任何第三方客户端（Cursor/OpenCode/普通聊天）或 OpenAI 协议桥接请求在触碰 Claude OAuth 账号前即被拒绝；
- **OAuth 换取/刷新链路与业务链路同栈 uTLS**：刷新 Token 与 `/v1/messages` 统一使用 Node.js 24.x uTLS，彻底移除 `ImpersonateChrome` 与 `axios` UA 冲突；
- **持久化异构设备画像（落 PostgreSQL）**：每个账号拥有独立且永久固化的 `device_id` + `OS/Arch/Runtime`，Redis 重启/48MB 淘汰不丢指纹，且锁死 OS/Arch 防止团队多人跨平台请求导致漂移；
- **旁路清洗与 403/风险阶梯熔断**：默认禁用高危 `CookieAuth` 与管理端旁路（`claude_oauth_disable_side_channel_probes: true`，且即使开启也强制走严格代理 + uTLS）、禁止 `custom_base_url`、取消 Claude 403 同号重试 5 次、默认纯被动采样用量、`/v1/messages/count_tokens` 走本地估算、测试连接复用持久化设备画像与真实计费归因块且绝不提前解冻风险冷却、进程内快速阻断 + 重启保留冷却阶梯（`2h → 12h → 48h`）；
- **跨账号历史拦截与本地缓存卫士**：`claude_oauth_block_cross_account_history: true` + `claude_oauth_strict_local_cache_guard: true`，全程追踪 `session_id` / `thinking.signature` / `redacted_thinking` / `tool_use.id` / `container.id` / 对话首轮锚点归属（内存 + Redis 7 天持久化），检测到其他账户历史或本地未清理缓存（`~/.claude.json` 异源 `account_uuid`、`~/.claude/projects` 旧对话 `--resume`、header/body 会话不一致、外部 `file_id`）**直接拒绝通行且禁止跨号 failover**；
- **拟人化真实用户模拟**：`claude_oauth_human_pacing`（真实用户消息最小间隔 + 三角分布非均匀抖动 + 工具回合轻抖动 + 单号每小时新会话上限）、全账号锁定 Node.js 24.x uTLS 同栈设备画像 + `x-app` + `UA 后缀` + `cc_entrypoint` + `X-Claude-Code-Session-Id` 一致性，且对存量账号强制应用运行期并发/会话/RPM 上限（`claude_oauth_enforce_runtime_limits: true`）。

### 两种推荐登录方式（严禁使用 CookieAuth）

1. **方式 A（最推荐）：干净住宅环境原生 CLI 登录 → 一键导入凭证与设备画像**
   - 在挂有**该账号专属静态住宅代理**的机器/容器/虚拟机上，使用官方原版 Claude Code 执行 `claude /login` 完成登录；
   - 登录后官方 CLI 会在本地生成 `~/.claude/.credentials.json`（含 `accessToken`/`refreshToken`/`expiresAt`）与 `~/.claude.json`（含原生 `userID` 设备 ID 与 `oauthAccount`）；
   - 调用二开新增的管理端导入接口 `POST /api/v1/admin/accounts/import-claude-credentials`（需先在后台录好对应的 `proxy_id`）：
     ```json
     {
       "name": "claude-max-01",
       "proxy_id": 12,
       "group_ids": [2],
       "credentials_json": "<粘贴 ~/.claude/.credentials.json 原文>",
       "claude_json": "<粘贴 ~/.claude.json 原文>",
       "device_os": "MacOS",
       "device_arch": "arm64"
     }
     ```
   - 导入后，Sub2API 将直接继承该次官方登录的同一个 `device_id`、`account_uuid`、`OS/Arch` 与同一条静态住宅 IP，实现**登录态与运行态 100% 同源**。
2. **方式 B（标准网页授权）：严格同 IP 代理的 PKCE OAuth**
   - 在 Sub2API 后台先选好该账号专属的静态住宅代理 → 点「生成授权链接」；
   - **必须在挂着同一条静态住宅代理的指纹浏览器/独立浏览器 Profile 中**打开链接完成登录与授权；
   - 复制回调的 `code#state` 回填给 Sub2API（Sub2API 通过同一条住宅代理完成 Token 换取）。

### 后台分组与额度刹车建议

- 创建专属 Claude 分组（如 `claude-cc-team`），开启 **「仅限 Claude Code」**（与全局 `claude_oauth_strict_official_client: true` 双重保险）；
- 在后台 **系统设置 → 账号调度阈值** 中，为 Anthropic 配置软刹车：**5h 窗口 80%~85%、7d 窗口 85%~90%** 提前暂停调度，避免次次打满 100% 撞 429；
- 新号前 3~7 天保持默认保守并发 `1`、低频正常开发使用，再按需微调。

---

## 七、团队成员本地 Claude Code（CLI / VSCode / JetBrains）标准配置

所有团队成员本地都**只配置 Sub2API 的中转地址与团队 API Key**，不要在个人电脑上直接登录共享的 Claude 订阅账号，并按以下要求配置客户端：

1. **配置 `~/.claude/settings.json`**（指向 Sub2API + 关闭遥测与静默自动更新）：
   ```json
   {
     "env": {
       "ANTHROPIC_BASE_URL": "https://你的域名",
       "ANTHROPIC_AUTH_TOKEN": "sk-你的Sub2API团队Key",
       "CLAUDE_CODE_DISABLE_NONESSENTIAL_TRAFFIC": "1",
       "DISABLE_TELEMETRY": "1",
       "DISABLE_ERROR_REPORTING": "1",
       "DISABLE_AUTOUPDATER": "1",
       "CLAUDE_CODE_DISABLE_FEEDBACK_SURVEY": "1"
     }
   }
   ```
   - **关闭遥测/错误上报/非必要流量**：防止本地 Claude Code 绕过 `ANTHROPIC_BASE_URL` 直接从成员本地/国内 IP 向 Anthropic / Statsig / Sentry 上报遥测；
   - **关闭静默自动更新（`DISABLE_AUTOUPDATER=1`）**：防止直连官方更新源或个别成员突然升到不兼容版本；**注意不要永久不升级**，建议管理员每 **1~2 周统一测试并通知全员手动升级一次**，与 Sub2API 自动同步的 CLI 版本基线保持接近；
   - **重要红线**：**切勿**设置 `CLAUDE_CODE_ATTRIBUTION_HEADER=0`！官方 `x-anthropic-billing-header` 归因头是 Anthropic 识别正版 Claude Code 一方流量的核心信号，禁用会导致被网关或上游判为第三方客户端。
2. **配置 `~/.claude.json` 跳过首次登录引导**：
   ```json
   {
     "hasCompletedOnboarding": true
   }
   ```
   - 避免成员首次启动 CLI 或 VSCode / JetBrains 插件时弹出官方浏览器 OAuth 登录向导。
3. **VSCode / JetBrains 官方 Claude Code 插件**：
   - 插件会直接复用 `~/.claude/settings.json` 与 `~/.claude.json` 中的环境变量和引导状态，配置完成后重启 IDE 即可生效。
4. **切入 Sub2API 前必做的本地缓存清理清单（防旧账号残留触发关联封号）**：
   - **删除原机 OAuth 凭证**：`rm -f ~/.claude/.credentials.json`（及 macOS Keychain 中的 `Claude Code-credentials`），避免原机 CLI 与 Sub2API 同时刷新单次 `refresh_token` 触发双 IP 冲突；
   - **清理 `~/.claude.json` 中的 `oauthAccount` 字段**：仅保留 `{"hasCompletedOnboarding": true}`，避免旧个人账号的 `accountUuid` 随 `metadata.user_id` 泄漏；
   - **不要 `--resume` / `--continue` 切换前的旧会话**：旧 `~/.claude/projects/**/*.jsonl` 里的 `thinking.signature` / `redacted_thinking` / `tool_use.id` 归属于原账号，切到 Sub2API 后请直接执行 `/clear` 开启全新会话（服务端也会自动拦截误发的跨账号历史）。

---

## 八、内容合规风控配置（防涉黄 + 涉政轻量方案，适配 1 GiB VPS）

针对 1 GiB RAM VPS 无法本机运行本地审核模型的特点，推荐采用 **OpenAI Moderation（免费查涉黄/暴力/图文）+ 内置 Aho-Corasick 关键词库（查涉政/硬词）+ 哈希预检 + 自动封号** 组合，全程零额外部署、几乎零额外内存占用：

1. **开启风控总开关**：
   - 进入管理后台 → **系统设置 → 风控中心** → 开启 **启用风控中心**（`risk_control_enabled`）。
2. **配置内容审计（风控中心 → 内容审计）**：
   - **启用内容审计**：开启
   - **审计模式**：`前置阻断（pre_block）`（违规请求直接返回 403，不转发上游、不扣费）
   - **审计引擎**：`OpenAI`（Base URL：`https://api.openai.com`，Model：`omni-moderation-latest`，OpenAI 官方 `/v1/moderations` 接口免费；如 VPS IP 需走代理访问 OpenAI，可指定一条独立代理）
   - **API Key**：填入 1 个或多个 OpenAI API Key，点击测试确认连通
   - **关键词策略**：选择 **关键词 + API 联合拦截（`keyword_and_api`）**
     - 本地先做微秒级关键词匹配（二开版已加固：**自动忽略零宽/不可见字符与全角字母变形绕过**，并在用户回合同时扫描 `system` / `developer` / `instructions` / `systemInstruction` 防止通过系统提示词绕过）
     - 未命中硬词再走 OpenAI Moderation 做语义与图片涉黄审查
   - **关键词词库建议**：每行一个词，按涉政敏感词 + 涉黄硬词维护；**避免加入过短的通用英文子串**（例如 `sex` 会误伤代码里的 `parseXML`、`Essex` 等，英文建议用更明确的词如 `pornography`、`hentai`、`nsfw`、`onlyfans`）
   - **分类阈值调优（涉黄从严）**：
     - `sexual`：`0.45` ~ `0.55`（默认 `0.65`）
     - `sexual/minors`：`0.30` ~ `0.50`（默认 `0.65`）
     - 其余分类可保持默认，减少代码/安全讨论误报
   - **1 GiB VPS 低内存与防滥用推荐参数**：
     - 采样率：`100%`
     - 记录未命中日志（`record_non_hits`）：**关闭**（避免写爆 PostgreSQL 与 1G 内存）
     - 哈希预检（`pre_hash_check_enabled`）：**开启**（已命中违规内容二次发送直接本地秒拒）
     - 自动封号（`auto_ban_enabled`）：**开启**，建议违规阈值 `3` ~ `5` 次、统计窗口 `720` 小时（30 天）；如需邮件提醒可开启 `email_on_hit`
     - Worker 数量：`2`、队列容量：`1024`（足够小团队使用且低内存）
