// keyport 端到端验收：三引擎 × file:// / http / 移动模拟
// 运行：PLAYWRIGHT_BROWSERS_PATH=0 node tests/run-tests.mjs
import { chromium, firefox, webkit, devices } from 'playwright';
import http from 'node:http';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { webcrypto, randomBytes } from 'node:crypto';
import { fileURLToPath, pathToFileURL } from 'node:url';

const ROOT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), '..');
const PAGE = path.join(ROOT, 'index.html');
const TMP = fs.mkdtempSync(path.join(os.tmpdir(), 'keyport-test-'));
const html = fs.readFileSync(PAGE);

const server = http.createServer((req, res) => {
  if (req.url === '/' || req.url.startsWith('/index.html')) {
    res.writeHead(200, { 'content-type': 'text/html; charset=utf-8' });
    res.end(html);
  } else { res.writeHead(404); res.end(); }
});
await new Promise((r) => server.listen(0, '127.0.0.1', r));
const PORT = server.address().port;
const HTTP_URL = `http://127.0.0.1:${PORT}/`;
const FILE_URL = pathToFileURL(PAGE).href;

const sleep = (ms) => new Promise((r) => setTimeout(r, ms));
async function waitFor(fn, ms = 15000, label = 'condition') {
  const t0 = Date.now();
  while (Date.now() - t0 < ms) {
    const v = await fn();
    if (v) return v;
    await sleep(40);
  }
  throw new Error('timeout waiting for ' + label);
}

const results = [];
function rec(group, name, ok, detail = '') {
  results.push({ group, name, ok, detail });
  console.log(`${ok ? 'PASS' : 'FAIL'}  [${group}] ${name}${detail ? ' — ' + detail : ''}`);
}
async function step(group, name, fn) {
  try {
    const detail = await fn();
    rec(group, name, true, detail || '');
  } catch (e) {
    rec(group, name, false, (e && e.message ? e.message : String(e)).split('\n')[0]);
  }
}

// ---------- 页面操作助手（全部走真实 UI） ----------
function attachCollectors(page) {
  const downloads = [], errors = [], requests = [];
  page.on('download', (d) => downloads.push(d));
  page.on('pageerror', (e) => errors.push(String(e)));
  page.on('request', (r) => requests.push(r.url()));
  return { downloads, errors, requests };
}
async function takeDownload(c, n, label) {
  await waitFor(() => c.downloads.length >= n, 20000, label || 'download');
  const d = c.downloads[n - 1];
  const failure = await d.failure();
  if (failure) throw new Error('下载失败: ' + failure);
  const p = await d.path();
  let buf = Buffer.alloc(0);
  for (let i = 0; i < 40; i++) {
    buf = fs.readFileSync(p);
    if (buf.length > 0) break;
    await sleep(50);
  }
  return { path: p, name: d.suggestedFilename(), buf };
}
async function clearStatus(page, id) {
  await page.evaluate((i) => { const el = document.getElementById(i); el.className = 'status muted'; el.textContent = ''; }, id);
}
async function openPage(browser, opts = {}) {
  const ctx = await browser.newContext({ acceptDownloads: true, ...(opts.device || {}) });
  if (opts.initScript) await ctx.addInitScript(opts.initScript);
  const page = await ctx.newPage();
  const c = attachCollectors(page);
  await page.goto(opts.url || HTTP_URL);
  return { ctx, page, c };
}
// 强制关掉 X25519，逼出 P-256 回退分支
const DISABLE_X25519 = () => {
  const orig = SubtleCrypto.prototype.generateKey;
  SubtleCrypto.prototype.generateKey = function (alg, ...rest) {
    const name = typeof alg === 'string' ? alg : (alg && alg.name);
    if (name === 'X25519') return Promise.reject(new DOMException('disabled for test', 'NotSupportedError'));
    return orig.call(this, alg, ...rest);
  };
};
async function uiGenerate(page, c, pass, expectDownloadsFrom = 0) {
  await page.click('#t-gen');
  await page.fill('#pass1', pass);
  await page.fill('#pass2', pass);
  await page.click('#btn-gen');
  await page.waitForSelector('#gen-result.show', { timeout: 30000 });
  const pubDl = await takeDownload(c, expectDownloadsFrom + 1, 'pub download');
  const secDl = await takeDownload(c, expectDownloadsFrom + 2, 'sec download');
  return { pub: pubDl, sec: secDl, fp: (await page.textContent('#gen-fp')).trim() };
}
async function uiEncryptText(page, pubText, text) {
  await page.click('#t-enc');
  await page.fill('#pub-text', pubText);
  await page.waitForFunction(() => document.getElementById('pub-status').className.includes('ok'), null, { timeout: 5000 });
  await page.fill('#enc-text', text);
  await clearStatus(page, 'enc-text-status');
  await page.click('#btn-enc-text');
  await page.waitForFunction(() => {
    const s = document.getElementById('enc-text-status');
    return s.className.includes('ok') || s.className.includes('bad');
  }, null, { timeout: 15000 });
  const cls = await page.getAttribute('#enc-text-status', 'class');
  if (!cls.includes('ok')) throw new Error((await page.textContent('#enc-text-status')).trim());
  return (await page.textContent('#enc-text-out')).trim();
}
async function uiDecryptText(page, secText, pass, armor) {
  await page.click('#t-dec');
  await page.fill('#sec-text', secText);
  await page.fill('#dec-pass', pass);
  await page.fill('#dec-text', armor);
  await clearStatus(page, 'dec-status');
  await page.click('#btn-dec');
  await page.waitForFunction(() => {
    const s = document.getElementById('dec-status');
    return s.className.includes('ok') || s.className.includes('bad');
  }, null, { timeout: 20000 });
  const cls = await page.getAttribute('#dec-status', 'class');
  if (!cls.includes('ok')) return { ok: false, msg: await page.textContent('#dec-status') };
  const val = await page.inputValue('#dec-result-body textarea');
  return { ok: true, text: val };
}
async function uiEncryptFile(page, pubPath, filePath, c, expectBefore) {
  await page.click('#t-enc');
  await page.setInputFiles('#pub-file', pubPath);
  await page.waitForFunction(() => document.getElementById('pub-status').className.includes('ok'), null, { timeout: 5000 });
  await page.setInputFiles('#enc-file', filePath);
  await page.waitForFunction(() => !document.getElementById('btn-enc-file').disabled, null, { timeout: 5000 });
  await clearStatus(page, 'enc-file-status');
  await page.click('#btn-enc-file');
  return takeDownload(c, expectBefore + 1, 'enc file download');
}
async function uiDecryptFile(page, secPath, pass, kpPath, c, expectDlBefore) {
  await page.click('#t-dec');
  await page.setInputFiles('#sec-file', secPath);
  await page.fill('#sec-text', fs.readFileSync(secPath, 'utf8'));
  await page.fill('#dec-pass', pass);
  await page.setInputFiles('#dec-file', kpPath);
  await clearStatus(page, 'dec-status');
  await page.click('#btn-dec');
  await page.waitForFunction(() => {
    const s = document.getElementById('dec-status');
    return s.className.includes('ok') || s.className.includes('bad');
  }, null, { timeout: 25000 });
  const cls = await page.getAttribute('#dec-status', 'class');
  if (!cls.includes('ok')) return { ok: false, msg: await page.textContent('#dec-status') };
  await page.click('#dec-result-body button:has-text("保存解密文件")');
  const dl = await takeDownload(c, expectDlBefore + 1, 'dec file download');
  return { ok: true, buf: dl.buf, name: dl.name };
}

// ---------- 测试素材 ----------
const bigFile = path.join(TMP, 'big-2.5MiB.bin');
fs.writeFileSync(bigFile, randomBytes(2.5 * 1024 * 1024 + 123));
const tinyFile = path.join(TMP, 'tiny.bin');
fs.writeFileSync(tinyFile, Buffer.from([0, 1, 2, 250, 251, 252, 10, 13]));
const EMPTY = path.join(TMP, 'empty.bin');
fs.writeFileSync(EMPTY, Buffer.alloc(0));
const PASS = 'correct-horse-battery-9';

// ---------- 单引擎全流程 ----------
async function engineScenario(name, type, label, url, device, opts = {}) {
  const browser = await type.launch();
  try {
    const { ctx, page, c } = await openPage(browser, { device, url });
    const G = `${label}`;

    let pubPath = '', secPath = '', fp0 = '';
    await step(G, '生成密钥并下载两个文件', async () => {
      const g = await uiGenerate(page, c, PASS);
      if (!g.pub.name.endsWith('.txt') || !g.sec.name.endsWith('.txt')) throw new Error('文件名异常: ' + g.pub.name + ' / ' + g.sec.name);
      if (!g.pub.buf.toString('utf8').includes('KEYPORT-PUBLIC-v1')) throw new Error('公钥内容缺标识');
      if (!g.pub.buf.toString('utf8').includes('alg=X25519')) throw new Error('该引擎应默认 X25519，实际: ' + g.pub.buf.toString('utf8').split('\n')[1]);
      if (!g.sec.buf.toString('utf8').includes('KEYPORT-SECRET-v1')) throw new Error('私钥内容缺标识');
      if (g.sec.buf.toString('utf8').includes('privJwk')) throw new Error('私钥明文泄漏');
      pubPath = g.pub.path; secPath = g.sec.path; fp0 = g.fp;
      return `${g.fp} / ${g.pub.name} / ${g.sec.name}`;
    });
    const pubText = pubPath ? fs.readFileSync(pubPath, 'utf8') : '';
    if (!pubPath || !secPath) { rec(G, '后续用例', false, '密钥未生成，跳过'); await ctx.close(); return; }

    // 文本往返：公钥用粘贴，私钥用粘贴
    const MSG = '你好，Keyport！🔐 line2\n跨行文本 0123456789';
    let armor = '';
    await step(G, '文本加密输出 KEYPORT-TEXT-v1', async () => {
      armor = await uiEncryptText(page, pubText, MSG);
      if (!armor.startsWith('KEYPORT-TEXT-v1:')) throw new Error('前缀不对');
      return armor.length + ' chars';
    });
    await step(G, '文本解密还原', async () => {
      const r = await uiDecryptText(page, fs.readFileSync(secPath, 'utf8'), PASS, armor);
      if (!r.ok) throw new Error(r.msg);
      if (r.text !== MSG) throw new Error('明文不一致');
    });

    // 文件往返（大文件，多块）
    const dl0 = c.downloads.length;
    let kpPath = '';
    await step(G, '文件加密（2.5MiB 多块）并下载', async () => {
      const dl = await uiEncryptFile(page, pubPath, bigFile, c, dl0);
      kpPath = dl.path;
      if (!dl.name.endsWith('.kp')) throw new Error('输出扩展名异常: ' + dl.name);
      const kp = dl.buf;
      if (kp.readUint32BE === undefined) {}
      if (kp.includes(Buffer.from('big-2.5MiB.bin'))) throw new Error('原始文件名出现在密文中（元数据未加密）');
      if (kp.length <= 2.5 * 1024 * 1024) throw new Error('密文长度异常');
      return `${dl.name} ${kp.length}B`;
    });
    await step(G, '文件解密并还原字节', async () => {
      const before = c.downloads.length;
      const r = await uiDecryptFile(page, secPath, PASS, kpPath, c, before);
      if (!r.ok) throw new Error(r.msg);
      const orig = fs.readFileSync(bigFile);
      if (!r.buf.equals(orig)) throw new Error(`字节不一致 ${r.buf.length} vs ${orig.length}`);
      if (r.name !== 'big-2.5MiB.bin') throw new Error('还原文件名不对: ' + r.name);
      return r.name + ' ' + r.buf.length + 'B';
    });
    await step(G, '空文件往返', async () => {
      const before = c.downloads.length;
      const dl = await uiEncryptFile(page, pubPath, EMPTY, c, before);
      const before2 = c.downloads.length;
      const r = await uiDecryptFile(page, secPath, PASS, dl.path, c, before2);
      if (!r.ok) throw new Error(r.msg);
      if (r.buf.length !== 0) throw new Error('空文件解密非空');
    });
    await step(G, '小文件往返', async () => {
      const before = c.downloads.length;
      const dl = await uiEncryptFile(page, pubPath, tinyFile, c, before);
      const before2 = c.downloads.length;
      const r = await uiDecryptFile(page, secPath, PASS, dl.path, c, before2);
      if (!r.ok) throw new Error(r.msg);
      if (!r.buf.equals(fs.readFileSync(tinyFile))) throw new Error('字节不一致');
    });

    // 负面用例
    await step(G, '错误口令被拒绝', async () => {
      const r = await uiDecryptText(page, fs.readFileSync(secPath, 'utf8'), 'wrong-password-000', armor);
      if (r.ok) throw new Error('错误口令竟然成功');
      if (!/口令错误|篡改|不匹配/.test(r.msg)) throw new Error('错误信息不明确: ' + r.msg);
      return r.msg;
    });
    await step(G, '篡改密文被拒绝', async () => {
      const kp = fs.readFileSync(kpPath);
      const bad = Buffer.from(kp);
      const pos = Math.floor(bad.length / 2);
      bad[pos] ^= 0x01;
      const badPath = path.join(TMP, 'tampered-' + name + '.kp');
      fs.writeFileSync(badPath, bad);
      const r = await uiDecryptFile(page, secPath, PASS, badPath, c, c.downloads.length);
      if (r.ok) throw new Error('篡改后仍解密成功');
      return r.msg;
    });
    await step(G, '截断密文被拒绝', async () => {
      const kp = fs.readFileSync(kpPath);
      const truncPath = path.join(TMP, 'trunc-' + name + '.kp');
      fs.writeFileSync(truncPath, kp.subarray(0, Math.floor(kp.length * 0.6)));
      const r = await uiDecryptFile(page, secPath, PASS, truncPath, c, c.downloads.length);
      if (r.ok) throw new Error('截断后仍解密成功');
      return r.msg;
    });
    await step(G, '用另一把私钥无法解密', async () => {
      const before = c.downloads.length;
      const g2 = await uiGenerate(page, c, 'another-passphrase-77', before);
      const r = await uiDecryptText(page, g2.sec.buf.toString('utf8'), 'another-passphrase-77', armor);
      if (r.ok) throw new Error('换私钥仍解密成功');
      return r.msg;
    });
    await step(G, '公钥被替换（指纹不符）时拒绝加密', async () => {
      const tampered = pubText.replace(/fp=[0-9A-F-]{9}/, 'fp=0000-0000');
      await page.click('#t-enc');
      await page.fill('#pub-text', tampered);
      await sleep(120);
      const cls = await page.getAttribute('#pub-status', 'class');
      if (cls.includes('ok')) throw new Error('被篡改的公钥被接受');
      return (await page.textContent('#pub-status')).trim();
    });
    await step(G, '无外部网络请求、无脚本报错', async () => {
      const external = c.requests.filter((u) => !u.startsWith(HTTP_URL) && !u.startsWith('file:') && !u.startsWith('blob:') && !u.startsWith('data:'));
      if (external.length) throw new Error('出现外部请求: ' + external.join(', '));
      if (c.errors.length) throw new Error('页面报错: ' + c.errors.join(' | '));
      return c.requests.length + ' 个请求全部本地';
    });

    await ctx.close();
  } finally { await browser.close(); }
}

// ---------- 跨引擎互通（通过 http 源交换文件与文本） ----------
async function crossScenario() {
  const names = [['chromium', chromium], ['firefox', firefox], ['webkit', webkit]];
  const live = {};
  for (const [n, t] of names) {
    const b = await t.launch();
    const { ctx, page, c } = await openPage(b, { url: HTTP_URL });
    live[n] = { b, ctx, page, c };
  }
  const generated = {};
  for (const n of Object.keys(live)) {
    const { page, c } = live[n];
    const before = c.downloads.length;
    const g = await uiGenerate(page, c, PASS, before);
    generated[n] = { pubPath: g.pub.path, secPath: g.sec.path, pubText: fs.readFileSync(g.pub.path, 'utf8') };
  }
  for (const A of Object.keys(live)) {
    for (const B of Object.keys(live)) {
      if (A === B) continue;
      await step(`cross ${A}→${B}`, '文本：A 公钥、B 加密、A 解密', async () => {
        const armor = await uiEncryptText(live[B].page, generated[A].pubText, `from ${B} to ${A} 中文`);
        const r = await uiDecryptText(live[A].page, fs.readFileSync(generated[A].secPath, 'utf8'), PASS, armor);
        if (!r.ok) throw new Error(r.msg);
        if (r.text !== `from ${B} to ${A} 中文`) throw new Error('明文不一致');
      });
      await step(`cross ${A}→${B}`, '文件：A 公钥、B 加密、A 解密', async () => {
        const cB = live[B].c, cA = live[A].c;
        const dl = await uiEncryptFile(live[B].page, generated[A].pubPath, bigFile, cB, cB.downloads.length);
        const r = await uiDecryptFile(live[A].page, generated[A].secPath, PASS, dl.path, cA, cA.downloads.length);
        if (!r.ok) throw new Error(r.msg);
        if (!r.buf.equals(fs.readFileSync(bigFile))) throw new Error('字节不一致');
      });
    }
  }
  for (const n of Object.keys(live)) await live[n].b.close();
}

// ---------- P-256 回退分支（强制禁用 X25519） ----------
async function p256Scenario() {
  const wb = await webkit.launch();
  const cb = await chromium.launch();
  try {
    const A = await openPage(wb, { url: HTTP_URL, initScript: DISABLE_X25519 });
    const B = await openPage(cb, { url: HTTP_URL });
    const pub = await uiGenerate(A.page, A.c, PASS);
    const pubText = pub.pub.buf.toString('utf8');
    const secText = pub.sec.buf.toString('utf8');

    await step('p256 回退', '禁用 X25519 后自动改用 P-256', async () => {
      if (!pubText.includes('alg=P-256')) throw new Error('未回退到 P-256: ' + pubText.split('\n')[1]);
      const badge = await A.page.textContent('#cap');
      if (!/X25519 ✗/.test(badge) || !/P-256 ✓/.test(badge)) throw new Error('能力徽标异常: ' + badge);
      return badge;
    });
    await step('p256 回退', 'P-256 文本往返', async () => {
      const armor = await uiEncryptText(A.page, pubText, 'p256 文本');
      const r = await uiDecryptText(A.page, secText, PASS, armor);
      if (!r.ok) throw new Error(r.msg);
      if (r.text !== 'p256 文本') throw new Error('明文不一致');
    });
    await step('p256 回退', 'P-256 文件往返（2.5MiB）', async () => {
      const dl = await uiEncryptFile(A.page, pub.pub.path, bigFile, A.c, A.c.downloads.length);
      const r = await uiDecryptFile(A.page, pub.sec.path, PASS, dl.path, A.c, A.c.downloads.length);
      if (!r.ok) throw new Error(r.msg);
      if (!r.buf.equals(fs.readFileSync(bigFile))) throw new Error('字节不一致');
    });
    await step('p256 回退', 'X25519 浏览器加密给 P-256 公钥，P-256 端解密（跨算法互通）', async () => {
      const armor = await uiEncryptText(B.page, pubText, 'from x25519 encryptor');
      const r = await uiDecryptText(A.page, secText, PASS, armor);
      if (!r.ok) throw new Error(r.msg);
      if (r.text !== 'from x25519 encryptor') throw new Error('明文不一致');
    });
    await step('p256 回退', '用 P-256 私钥解 X25519 密文被拒绝（算法不匹配）', async () => {
      const X = await uiGenerate(B.page, B.c, PASS, B.c.downloads.length);
      const xSecText = X.sec.buf.toString('utf8');
      const armor = await uiEncryptText(B.page, pubText, 'to p256');
      const wrong = await uiDecryptText(A.page, xSecText, PASS, armor);
      if (wrong.ok) throw new Error('P-256 私钥竟然解开了 X25519 密文');
      return wrong.msg;
    });
    await A.ctx.close(); await B.ctx.close();
  } finally { await wb.close(); await cb.close(); }
}

// ---------- 执行 ----------
console.log('== 桌面 file:// ==');
await engineScenario('chromium', chromium, 'file:// chromium', FILE_URL, null);
await engineScenario('firefox', firefox, 'file:// firefox', FILE_URL, null);
await engineScenario('webkit', webkit, 'file:// webkit', FILE_URL, null);
console.log('\n== 桌面 http://localhost ==');
await engineScenario('chromium', chromium, 'http chromium', HTTP_URL, null);
console.log('\n== 移动模拟 (http) ==');
await engineScenario('pixel', chromium, 'mobile Pixel7', HTTP_URL, devices['Pixel 7']);
await engineScenario('iphone', webkit, 'mobile iPhone15', HTTP_URL, devices['iPhone 15']);
console.log('\n== P-256 回退 ==');
await p256Scenario();
console.log('\n== 跨引擎互通 ==');
await crossScenario();

server.close();
fs.rmSync(TMP, { recursive: true, force: true });

const failed = results.filter((r) => !r.ok);
const groups = [...new Set(results.map((r) => r.group))];
console.log('\n===== 汇总 =====');
for (const g of groups) {
  const rs = results.filter((r) => r.group === g);
  console.log(`${rs.every((r) => r.ok) ? 'OK  ' : 'FAIL'}  ${g}: ${rs.filter((r) => r.ok).length}/${rs.length}`);
}
console.log(`\n总计 ${results.length}，通过 ${results.length - failed.length}，失败 ${failed.length}`);
if (failed.length) { console.log('失败项：'); for (const f of failed) console.log(' -', f.group, '/', f.name, ':', f.detail); process.exitCode = 1; }
