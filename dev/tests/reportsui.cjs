// Optional browser test: TC_PLAYWRIGHT points to the installed Playwright package.
// Uses the real native-host bridge in a temporary synthetic data folder; no provider queries.
const fs = require('fs'), path = require('path'), os = require('os'), assert = require('assert');
const { spawn } = require('child_process'), readline = require('readline');
const { chromium } = require(process.env.TC_PLAYWRIGHT || 'playwright');
const root = path.resolve(process.argv[2] || path.join(__dirname, '../..'));
const data = fs.mkdtempSync(path.join(os.tmpdir(), 'tc-report-browser-'));
const appDir = path.join(data, 'app');
fs.cpSync(path.join(root, 'app'), appDir, { recursive: true });
const dataDir = path.join(data, 'data'); fs.mkdirSync(dataDir);
const copyDir = path.join(data, 'copies'); fs.mkdirSync(copyDir);
const output = path.resolve(process.env.TC_SCREENSHOTS || path.join(data, 'screenshots'));
fs.mkdirSync(output, { recursive: true });
const engine = spawn('pwsh', ['-NoProfile', '-File', path.join(appDir, 'Host-Loop.ps1'), '-AppDir', appDir], { env: { ...process.env, RAR_DATA: dataDir, RAR_ROOT: appDir, TC_PYTHON: process.env.TC_PYTHON || '/usr/bin/python3' } });
let seq = 0; const pending = new Map(), calls = [];
engine.stderr.on('data', b => process.stderr.write(b));
readline.createInterface({ input: engine.stdout }).on('line', line => { try { const r = JSON.parse(line), p = pending.get(r.id); if (p) { pending.delete(r.id); r.ok ? p.resolve(r.value) : p.reject(Error(r.error)); } } catch {} });
engine.on('exit', code => { for (const p of pending.values()) p.reject(Error('engine exited ' + code)); pending.clear(); });
function call(cmd, args = {}) { calls.push(cmd); return new Promise((resolve, reject) => { const id = ++seq; const timer = setTimeout(() => { pending.delete(id); reject(Error('Timed out: ' + cmd)); }, 30000); pending.set(id, { resolve: v => { clearTimeout(timer); resolve(v); }, reject: e => { clearTimeout(timer); reject(e); } }); engine.stdin.write(JSON.stringify({ id, cmd, args: JSON.stringify(args) }) + '\n'); }); }
(async () => {
 let browser, page;
 try {
  await call('caseNewClient', { Name: 'Northwind Shelters' });
  await call('caseNewMatter', { ClientId: 'Northwind-Shelters', Name: 'Wire fraud', TimeZone: 'Eastern Standard Time', AuthBy: 'Sam Example', AuthHow: 'Signed engagement letter', Scope: 'Synthetic report UI test' });
  const tree = JSON.parse((await call('casesTree')).Json), m = tree.Matters[0].Slug;
  await call('caseNewCase', { Matter: m, Name: 'Northwind Shelters - Microsoft 365', Kind: 'M365', Custodian: 'Sam Example', Owner: 'Northwind Shelters', ConsentBasis: 'Custodian consented in writing' });
  browser = await chromium.launch({ headless: true, executablePath: process.env.TC_CHROMIUM || undefined });
  page = await browser.newPage({ viewport: { width: 1440, height: 900 } });
  const errors = []; page.on('pageerror', e => errors.push(e.message));
  await page.exposeFunction('realEngine', (cmd, args) => cmd === 'netCheck' ? { Online: false } : cmd === 'pickFolder' ? copyDir : call(cmd, args));
  await page.addInitScript(() => { window.tcMock = (cmd, args) => window.realEngine(cmd, args); });
  await page.goto('file://' + path.join(appDir, 'ui/index.html'));
  await page.waitForFunction(() => window.__tcApp && window.__tcApp.state.appCases);
  try { await page.getByRole('button', { name: 'Skip for now', exact: true }).waitFor({ timeout: 5000 }); await page.getByRole('button', { name: 'Skip for now', exact: true }).click(); } catch {}
  await page.evaluate(() => window.__tcApp.go('cases'));
  await page.getByText('No reports yet. Make one for the person who needs it.', { exact: true }).waitFor();
  await page.getByRole('button', { name: 'Make a report…', exact: true }).click();
  await page.getByRole('button', { name: 'Make report v1', exact: true }).waitFor();
  assert.equal(await page.getByRole('radio').count(), 5);
  await page.getByRole('radio', { name: /Examiner \(full\)/ }).click();
  await page.waitForFunction(() => !window.__tcApp.state.rpBusy && window.__tcApp.state.rpPlan.Type === 'examiner');
  assert.equal(await page.locator('input[type=checkbox]:checked').count(), 10);
  await page.getByRole('radio', { name: /Insurance claim/ }).click();
  await page.waitForFunction(() => !window.__tcApp.state.rpBusy && window.__tcApp.state.rpPlan.Type === 'insurance');
  assert.equal(await page.locator('input[type=checkbox]:checked').count(), 11);
  for (const [name, type, count] of [['Criminal referral','criminal',7], ['Civil / attorney','civil',8], ['Client summary','client',7]]) {
    await page.getByRole('radio', { name: new RegExp(name.replace('/', '\\/')) }).click();
    await page.waitForFunction(t => !window.__tcApp.state.rpBusy && window.__tcApp.state.rpPlan.Type === t, type);
    assert.equal(await page.locator('input[type=checkbox]:checked').count(), count);
  }
  await page.getByRole('radio', { name: /Insurance claim/ }).click();
  await page.waitForFunction(() => !window.__tcApp.state.rpBusy && window.__tcApp.state.rpPlan.Type === 'insurance');
  assert.equal(await page.getByRole('textbox', { name: 'Summary in your own words', exact: true }).count(), 0);
  const sectionBox = page.locator('section').filter({ has: page.getByRole('heading', { name: 'WHAT GOES IN · INSURANCE CLAIM', exact: true }) }).last();
  for (const checkbox of await sectionBox.locator('input[type=checkbox]').all()) { if (await checkbox.isChecked()) await checkbox.uncheck(); }
  await page.waitForFunction(() => window.__tcApp.state.rpSections.length === 0 && [...document.querySelectorAll('button')].some(b => b.textContent === 'Make report v1' && b.disabled));
  await page.getByRole('radio', { name: /Insurance claim/ }).click();
  await page.waitForFunction(() => !window.__tcApp.state.rpBusy && window.__tcApp.state.rpSections.length === 7);
  const before = calls.filter(c => c === 'reportMake').length;
  await page.getByRole('button', { name: 'Preview', exact: true }).click();
  await page.getByText('PREVIEW · NO FILES MADE', { exact: true }).waitFor();
  assert.equal(calls.filter(c => c === 'reportMake').length, before);
  await page.getByRole('button', { name: 'Preview', exact: true }).click();
  await page.evaluate(() => document.querySelectorAll('*').forEach(e => { if (e.scrollTop) e.scrollTop = 0; }));
  await page.screenshot({ path: path.join(output, 'h4b-make.png') });
  await page.getByRole('button', { name: 'Make report v1', exact: true }).scrollIntoViewIfNeeded();
  await page.screenshot({ path: path.join(output, 'h4b-make-options.png') });
  await page.getByRole('button', { name: 'Make report v1', exact: true }).click();
  await page.getByText(/Verified · \d+\/\d+ files/).waitFor();
  assert.equal(await page.getByRole('heading', { name: 'Make a report', exact: true }).count(), 0);
  await page.evaluate(() => window.__tcApp.setState({ toast: '' }));
  await page.screenshot({ path: path.join(output, 'h4b-case-reports.png') });
  await page.getByRole('button', { name: 'Open', exact: true }).click();
  await page.getByText('Verified.', { exact: true }).waitFor();
  assert(await page.getByText(/matches the custody entry/).count());
  await page.screenshot({ path: path.join(output, 'h4b-verify.png') });
  await page.getByRole('button', { name: 'Save a copy…', exact: true }).click();
  await page.waitForFunction(() => !window.__tcApp.state.rpCopyBusy && window.__tcApp.state.toast.startsWith('Saved folder:'));
  assert.equal(fs.readdirSync(copyDir).length, 2);
  const x = await page.evaluate(() => window.__tcApp.state.exRes);
  await page.evaluate(p => window.__tcApp.exRun(p), x.Path);
  await page.getByText('Verified.', { exact: true }).waitFor();
  await call('caseClose');
  await page.evaluate(p => window.__tcApp.exRun(p), x.Path);
  await page.getByText('Files verified, not anchored', { exact: true }).waitFor();
  await page.getByText('Open the case it came from to check the custody anchor.', { exact: true }).waitFor();
  assert.deepEqual(errors, []);
  fs.writeFileSync(path.join(output, 'browser-results.json'), JSON.stringify({ outcome: 'passed', viewport: '1440x900', pageErrors: errors, commands: calls.filter(c => /report|Reports|exVerify/.test(c)) }, null, 2));
  console.log('H4b browser verification passed: audience defaults, preview without writes, make, panel, verify and external source-case checks.');
 } catch (e) { if (page) { fs.writeFileSync(path.join(output, 'failure-state.json'), JSON.stringify(await page.evaluate(() => ({ state: window.__tcApp && window.__tcApp.state, text: document.body.innerText })), null, 2)); await page.screenshot({path: path.join(output, 'failure.png')}); } throw e; } finally { if (browser) await browser.close(); engine.kill(); fs.rmSync(data, { recursive: true, force: true }); }
})().catch(e => { console.error(e); process.exitCode = 1; });
