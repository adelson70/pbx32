// Deixa o painel aberto num Chrome real por N segundos, trocando de tela, e anota quedas e erros.
// PBX_PASS=... node tools/panel_open.js URL SEGUNDOS
const { spawn } = require('child_process'), fs = require('fs'), os = require('os'), path = require('path');
const [url, secs] = process.argv.slice(2), pass = process.env.PBX_PASS;
const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'pbxchrome-'));
const chrome = spawn('google-chrome', ['--headless=new', '--remote-debugging-port=9334', '--user-data-dir=' + dir, 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
const start = Date.now(), log = t => console.log(((Date.now() - start) / 1000).toFixed(1) + 's ' + t);
(async () => {
  let page;
  for (let i = 0; i < 50 && !page; i++) {
    await sleep(200);
    try { page = (await (await fetch('http://127.0.0.1:9334/json')).json()).find(t => t.type === 'page'); } catch {}
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  let id = 0, errors = 0; const wait = {};
  ws.onmessage = e => { const m = JSON.parse(e.data); if (wait[m.id]) wait[m.id](m.result);
    if (m.method === 'Runtime.exceptionThrown') { errors++; log('ERRO JS: ' + m.params.exceptionDetails.exception?.description?.split('\n')[0]); } };
  const cmd = (method, params) => new Promise(r => { wait[++id] = r; ws.send(JSON.stringify({ id, method, params })); });
  const js = async expression => (await cmd('Runtime.evaluate', { expression, returnByValue: true }))?.result?.value;
  await cmd('Runtime.enable'); await cmd('Network.enable');
  await cmd('Network.setExtraHTTPHeaders', { headers: { Authorization: 'Basic ' + Buffer.from('admin:' + pass).toString('base64') } });
  await cmd('Page.navigate', { url });
  const tabs = ['Painel', 'Ramais', 'Painel', 'Histórico', 'Painel', 'Filas', 'Painel', 'Recados', 'Painel'];
  let state = '', down = 0, checks = 0, i = 0;
  await sleep(3000);
  while (Date.now() - start < secs * 1000) {
    const now = await js("document.getElementById('live')?.className || 'sem página'");
    checks++; if (now !== 'ok') down++;
    if (now !== state) { state = now; log('estado do painel: ' + now); }
    if (checks % 20 === 0) await js(`[...document.querySelectorAll('aside button')].find(b=>b.textContent=='${tabs[i++ % tabs.length]}')?.click()`);
    await sleep(500);
  }
  log(`RESUMO verificações=${checks} fora do ar=${down} erros JS=${errors} título=${await js('document.title')}`);
  ws.close(); chrome.kill();
})();
