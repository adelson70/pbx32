// Captura telas do painel (build de PC, senha de teste): node tools/shot.js URL SENHA PASTA
const { spawn } = require('child_process'), fs = require('fs');
const [url, pass, out] = process.argv.slice(2);
const chrome = spawn('google-chrome', ['--headless=new', '--remote-debugging-port=9333', '--user-data-dir=' + out + '/profile',
  '--window-size=1200,820', 'about:blank'], { stdio: 'ignore' });
const sleep = ms => new Promise(r => setTimeout(r, ms));
(async () => {
  let page;
  for (let i = 0; i < 50 && !page; i++) {
    await sleep(200);
    try { page = (await (await fetch('http://127.0.0.1:9333/json')).json()).find(t => t.type === 'page'); } catch {}
  }
  const ws = new WebSocket(page.webSocketDebuggerUrl);
  await new Promise(r => ws.onopen = r);
  let id = 0; const wait = {};
  ws.onmessage = e => { const m = JSON.parse(e.data); if (wait[m.id]) wait[m.id](m.result);
    if (m.method === 'Runtime.exceptionThrown') console.log('ERRO JS:', m.params.exceptionDetails.exception?.description); };
  const cmd = (method, params) => new Promise(r => { wait[++id] = r; ws.send(JSON.stringify({ id, method, params })); });
  await cmd('Runtime.enable'); await cmd('Network.enable');
  await cmd('Network.setExtraHTTPHeaders', { headers: { Authorization: 'Basic ' + Buffer.from('admin:' + pass).toString('base64') } });
  await cmd('Page.navigate', { url });
  await sleep(1500);
  for (const tab of (process.env.TABS || 'Painel,Ramais,Filas,URA').split(',')) {
    await cmd('Runtime.evaluate', { expression: `[...document.querySelectorAll('aside button')].find(b=>b.textContent=='${tab}').click()` });
    await sleep(900);
    const { data } = await cmd('Page.captureScreenshot', {});
    fs.writeFileSync(`${out}/${tab}.png`, Buffer.from(data, 'base64'));
  }
  ws.close(); chrome.kill();
})();
