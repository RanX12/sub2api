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
