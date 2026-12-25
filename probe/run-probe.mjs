// keyport 可行性探针：三引擎实测 WebCrypto 能力边界
// 运行：PLAYWRIGHT_BROWSERS_PATH=0 node probe/run-probe.mjs
import { chromium, firefox, webkit, devices } from 'playwright';
import http from 'node:http';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath, pathToFileURL } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const OUT_FILE = path.join(__dirname, 'result.json');
const html = fs.readFileSync(path.join(__dirname, 'probe.html'));

// 本地静态服务：localhost 视为 secure context，避免 file:// 差异干扰
const server = http.createServer((req, res) => {
  res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
  res.end(html);
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const port = server.address().port;
const httpUrl = `http://127.0.0.1:${port}/probe.html`;
const fileUrl = pathToFileURL(path.join(__dirname, 'probe.html')).href;

const engines = [
  { name: 'chromium', type: chromium, device: devices['Pixel 7'] },
  { name: 'firefox', type: firefox, device: null },
  { name: 'webkit', type: webkit, device: devices['iPhone 15'] },
];

const report = { fileUrl, httpUrl, engines: {}, cross: {} };

async function capsAt(page, url) {
  await page.goto(url);
  return page.evaluate(() => window.KP.caps());
}

for (const eng of engines) {
  const out = { desktop: {}, device: null, http: {}, roundTrip: {}, notes: [] };
  report.engines[eng.name] = out;

  // 桌面 + 移动模拟（移动用 http 源，等价于 HTTPS 静态托管）
  if (eng.device) {
    const b = await eng.type.launch();
    const dctx = await b.newContext({ ...eng.device });
    const dpage = await dctx.newPage();
    out.device = { label: eng.device.userAgent.includes('iPhone') ? 'iPhone 15 (iOS Safari)' : 'Pixel 7 (Android Chrome)', caps: await capsAt(dpage, httpUrl) };
    await dctx.close();
    await b.close();
  }

  // 桌面上下文：先 file:// 后 http://
  const browser = await eng.type.launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  try {
    out.desktop = await capsAt(page, fileUrl);
  } catch (e) {
    out.notes.push('file:// 导航失败: ' + e.message);
    out.desktop = { error: String(e.message) };
  }
  try {
    out.http = await capsAt(page, httpUrl);
  } catch (e) {
    out.notes.push('http:// 导航失败: ' + e.message);
  }

  // 仅在 crypto.subtle 可用的源做往返 + 篡改检测
  for (const [label, base] of [['file', out.desktop], ['http', out.http]]) {
    const canSubtle = base && base.subtle;
    if (!canSubtle) { out.roundTrip[label] = 'skipped: no subtle'; continue; }
    const algs = [];
    if (base.x25519 === true) algs.push('X25519');
    if (base.p256 === true) algs.push('P-256');
    out.roundTrip[label] = {};
    for (const alg of algs) {
      const url = label === 'file' ? fileUrl : httpUrl;
      await page.goto(url);
      out.roundTrip[label][alg] = await page.evaluate((a) => window.KP.roundTrip(a), alg);
    }
  }
  await browser.close();
}

// 跨引擎互通（http 源）：A 生成密钥，B 加密，A 解密
const order = ['chromium', 'firefox', 'webkit'];
const ctxs = {};
for (const name of order) {
  const type = engines.find((e) => e.name === name).type;
  const browser = await type.launch();
  const ctx = await browser.newContext();
  const page = await ctx.newPage();
  await page.goto(httpUrl);
  ctxs[name] = { browser, page };
}

for (const a of order) {
  for (const b of order) {
    if (a === b) continue;
    const key = `${a}->${b}`; // a 生成密钥，b 加密，a 解密
    const capA = await ctxs[a].page.evaluate(() => window.KP.caps());
    const alg = capA.x25519 === true ? 'X25519' : 'P-256';
    const kp = await ctxs[a].page.evaluate((al) => window.KP.gen(al), alg);
    const msg = `cross ${a}->${b}`;
    const packed = await ctxs[b].page.evaluate(([al, pub, m]) => window.KP.encrypt(al, pub, m), [alg, kp.pub, msg]);
    const got = await ctxs[a].page.evaluate(([priv, p]) => window.KP.decrypt(priv, p), [kp.priv, packed]);
    report.cross[key] = { alg, ok: got === msg };
  }
}

for (const name of order) await ctxs[name].browser.close();
server.close();

fs.writeFileSync(OUT_FILE, JSON.stringify(report, null, 2));

// ---- 控制台摘要 ----
const fmt = (v) => v === true ? 'YES' : v === false ? 'no' : String(v).replace(/^no:/, 'NO(') + (String(v).startsWith('no:') ? ')' : '');
console.log('\n=== 桌面 file:// 源 ===');
for (const [n, e] of Object.entries(report.engines)) {
  const d = e.desktop || {};
  console.log(n.padEnd(9), 'secure=' + fmt(d.secureContext), 'subtle=' + fmt(d.subtle));
}
console.log('\n=== 能力（http 源 / 桌面）===');
for (const [n, e] of Object.entries(report.engines)) {
  const c = e.http || {};
  console.log(n.padEnd(9), ['x25519', 'p256', 'mlkem768x25519', 'aesgcm', 'chacha', 'pbkdf2', 'hkdf'].map((k) => `${k}=${fmt(c[k])}`).join(' '));
}
console.log('\n=== 移动模拟（http 源）===');
for (const [n, e] of Object.entries(report.engines)) {
  if (!e.device) { console.log(n.padEnd(9), '（无移动描述符）'); continue; }
  const c = e.device.caps || {};
  console.log(n.padEnd(9), e.device.label, 'secure=' + fmt(c.secureContext), 'subtle=' + fmt(c.subtle), ['x25519', 'p256', 'aesgcm', 'pbkdf2'].map((k) => `${k}=${fmt(c[k])}`).join(' '));
}
console.log('\n=== 往返 + 篡改检测 ===');
for (const [n, e] of Object.entries(report.engines)) {
  console.log(n.padEnd(9), JSON.stringify(e.roundTrip));
}
console.log('\n=== 跨引擎互通 ===');
for (const [k, v] of Object.entries(report.cross)) console.log(k.padEnd(20), v.alg, v.ok ? 'OK' : 'FAIL');
console.log('\n结果已写入', OUT_FILE);
