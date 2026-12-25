# Keyport

单文件离线非对称加密工具。一份 `index.html` 即可完成：生成密钥对、用对方公钥加密文本/文件/图片、用自己私钥解密。

- 跨平台：Windows、macOS、Linux 双击本地打开；iOS / Android 通过 HTTPS 静态页面打开
- 零依赖：只用浏览器自带 WebCrypto，无 CDN、无 WASM、无外链
- 不联网：CSP `default-src 'none'`，页面不发起任何网络请求
- 可经任意通讯工具传递：文本密文是一段 `KEYPORT-TEXT-v1:...` 字符串；文件密文是 `原名.kp`

## 给朋友（加密方）

1. 用浏览器打开 `index.html`（本地文件，或你收到的在线镜像链接；微信/QQ 内打开会看到提示条，请用系统浏览器）
2. 切到「加密」，载入或粘贴对方发来的 `keyport-public-XXXX-XXXX.txt`，确认页面显示的指纹与对方口头告知的一致
3. 短文本：输入 → 「加密文本」→ 「复制密文」→ 发回 `KEYPORT-TEXT-v1:...`
4. 文件 / 图片：选择文件 → 「加密文件」→ 得到 `原名.kp` → 发回

## 给自己（解密方）

1. 「生成密钥」：设置私钥口令（≥8 位）→ 生成后自动下载 `keyport-public-*.txt` 与 `keyport-secret-*.txt`
   - 公钥发给朋友；私钥文件和口令分开保存
2. 「解密」：载入私钥文件 + 输入口令 + 载入 `.kp` 文件或粘贴文本密文 → 解密 → 保存明文

## 密码学设计

| 项 | 取值 |
|---|---|
| 密钥协商 | X25519；浏览器不支持时自动回退 P-256 ECDH |
| 文件密钥 | 每文件随机临时密钥对 + HKDF-SHA256（salt 16B，info 绑定双方公钥）→ AES-256-GCM 密钥 |
| 文件加密 | 1 MiB 分块，nonce = 4B 随机前缀 ‖ 4B 块号；AAD 绑定头部 + 块号 + 末块标志；末块标志 + 元数据块数防截断 |
| 元数据 | 文件名、类型、大小、块数加密保存（JSON，AES-GCM） |
| 私钥文件 | JSON（私钥 JWK + 公钥）经 PBKDF2-SHA256 600,000 轮 + AES-256-GCM 加密，AAD 绑定 alg/fp/iter |
| 公钥指纹 | SHA-256(公钥原始字节) 前 4 字节，显示为 `XXXX-XXXX` |

**密文容器格式 v1**（大端）：

```
"KEYPORT1"(8) | ver(1)=1 | alg(1) | noncePrefix(4) | ephLen(1) | ephPub(ephLen) | salt(16) | metaLen(4) | encMeta | [u32 ctLen | ct]*
```

## 安全边界

- 能防：传输途中被截获（无公钥/私钥不可解）、密文被篡改/截断/重排、公钥文件被改（指纹不符会拒用）、私钥文件被改（AAD 校验）、换错私钥
- 不防：设备被控、口令被键盘记录、流量分析（密文长度可见）、公钥分发环节被中间人替换（需线下核对指纹）
- **非后量子**：未使用 ML-KEM 混合（Firefox/Safari 尚未暴露该 API）。需要长期保密的材料请考虑 age v1.4+ 等默认混合 PQ 的工具
- 内存处理：加解密整段读入内存；桌面建议 ≤500 MB，移动端建议 ≤100 MB

## 部署到 Cloudflare（Workers 静态资源）

仓库已含 `wrangler.jsonc`：`assets.directory` 指向仓库根，仅以静态资源方式发布，不运行任何 Worker 代码。`.assetsignore` 采用白名单写法（`*` + `!index.html`），**只有 `index.html` 会被上传**，`tests/`、`probe/`、`README`、`node_modules/`、`.workbuddy/` 等一律不进入线上站点（已用 `wrangler dev` 实测：上述路径均 404，`/` 返回的正是本地 `index.html`）。

Cloudflare Dashboard → Workers & Pages → Create → Connect to Git，选本仓库：

| 字段 | 填写 |
|---|---|
| 项目 / Worker 名 | `keyport`（与 `wrangler.jsonc` 的 `name` 保持一致） |
| 构建命令 | 留空 |
| 部署命令 | `npx wrangler deploy` |
| 预览命令 | `npx wrangler preview`（默认；单分支仓库用不到） |
| 路径 | `/` |
| 启用预览构建 | 可关闭（只有 `main` 一个分支） |
| 使用 Cloudflare Access 保护 | **关闭**（朋友需要直接打开） |

部署后访问 `https://keyport.<你的子域>.workers.dev/`。可把 `index.html` 的 SHA-256 一并公布供朋友比对。

> 本地文件是权威副本；在线镜像只当「获取工具的入口」。若镜像被篡改，朋友应改用你发出的本地文件。

## 本地测试

```bash
npm install
PLAYWRIGHT_BROWSERS_PATH=0 npx playwright install chromium firefox webkit
PLAYWRIGHT_BROWSERS_PATH=0 npm test
```

当前用例 95 项全通过：Chromium / Firefox / WebKit 三引擎 × `file://` 与 `http://localhost` × 桌面与 iPhone/Pixel 模拟；含文本/文件/空文件往返、错误口令、篡改、截断、换私钥、公钥指纹校验、P-256 强制回退、跨引擎互通、零外部请求检查。

`probe/` 下是选型阶段的 WebCrypto 能力探针（三引擎能力矩阵见 `probe/run-probe.mjs` 输出）。

## 目录结构

```
index.html             ← 交付物，单文件工具
wrangler.jsonc         ← Cloudflare Workers 静态资源配置
.assetsignore          ← 白名单：只上传 index.html
tests/run-tests.mjs    ← Playwright 端到端验收
probe/                 ← 形态调研探针
package.json           ← 仅测试期依赖（playwright）
```
