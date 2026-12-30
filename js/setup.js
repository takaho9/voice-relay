import { deriveSession, generateSecret } from './crypto.js';
import { $, copyText, ensureTopLevel, setStatus } from './page.js';
import { DEFAULT_SERVER, buildPageUrl, formatPairing, normalizeServer, pairCode } from './pairing.js';
import { qrMatrix } from './qr.js';

const SVG_NS = 'http://www.w3.org/2000/svg';
const SESSION_KEY = 'voice-relay:pairing';
// 中継サーバーの URL は秘密ではないので、次にペアを作るときのために覚えておく
const SERVER_KEY = 'voice-relay:server';

ensureTopLevel();

const serverEl = /** @type {HTMLInputElement} */ ($('server'));

/** 中継サーバーが決まるまで server は既定（ntfy.sh）のままで、QR コードは出さない
 * @type {import('./pairing.js').Pairing} */
let pairing = { secret: generateSecret(), server: DEFAULT_SERVER };

/** @param {string} input */
function parseServer(input) {
  const server = normalizeServer(input);
  if (server === DEFAULT_SERVER) throw new Error('ntfy.sh は Web ページからの送信を受け付けないため、使えません');
  return server;
}

try {
  const saved = localStorage.getItem(SERVER_KEY);
  if (saved) pairing.server = parseServer(saved);
} catch {
  // 保存できない環境や、壊れた値のときは入力してもらう
}

/** @param {string} text */
function renderQr(text) {
  const { size, isDark } = qrMatrix(text);
  const quiet = 4;
  const total = size + quiet * 2;
  let d = '';
  for (let r = 0; r < size; r++) {
    for (let c = 0; c < size; c++) {
      if (isDark(r, c)) d += `M${c + quiet} ${r + quiet}h1v1h-1z`;
    }
  }
  const svg = document.createElementNS(SVG_NS, 'svg');
  svg.setAttribute('viewBox', `0 0 ${total} ${total}`);
  svg.setAttribute('class', 'qr');
  svg.setAttribute('shape-rendering', 'crispEdges');
  svg.setAttribute('role', 'img');
  const bg = document.createElementNS(SVG_NS, 'rect');
  bg.setAttribute('width', String(total));
  bg.setAttribute('height', String(total));
  bg.setAttribute('fill', '#ffffff');
  const path = document.createElementNS(SVG_NS, 'path');
  path.setAttribute('d', d);
  path.setAttribute('fill', '#000000');
  svg.append(bg, path);
  $('qr').replaceChildren(svg);
}

async function render() {
  const ready = pairing.server !== DEFAULT_SERVER;
  $('pairing').hidden = !ready;
  if (!ready) return;
  const sendUrl = buildPageUrl(new URL('send.html', location.href).href, pairing);
  const receiveUrl = buildPageUrl(new URL('receive.html', location.href).href, pairing);
  renderQr(sendUrl);
  $('send-url').textContent = sendUrl;
  $('receive-url').textContent = receiveUrl;
  serverEl.value = pairing.server;
  const { topic } = await deriveSession(pairing.secret);
  $('pair-code').textContent = pairCode(topic);
}

/** @param {string} id @param {() => string} get */
function bindCopy(id, get) {
  const btn = /** @type {HTMLButtonElement} */ ($(id));
  const label = btn.textContent;
  btn.addEventListener('click', async () => {
    btn.textContent = (await copyText(get())) ? 'コピーしました ✓' : 'コピーできませんでした';
    setTimeout(() => { btn.textContent = label; }, 2000);
  });
}

bindCopy('copy-send', () => $('send-url').textContent ?? '');
bindCopy('copy-receive', () => $('receive-url').textContent ?? '');
bindCopy('copy-cmd', () => $('cmd-a').textContent ?? '');

$('start-receive').addEventListener('click', () => {
  try {
    sessionStorage.setItem(SESSION_KEY, formatPairing(pairing));
  } catch {
    // sessionStorage が使えない環境では、受信ページで受信用 URL を貼り付けてもらう
  }
  // 履歴を置き換えて、「戻る」でこのページ（秘密を表示している）に戻れないようにする
  location.replace('receive.html');
});

// 別のページに移るときは、秘密を含む表示を消しておく（戻る/進むのキャッシュから復元されないように）
addEventListener('pagehide', () => {
  for (const id of ['qr', 'send-url', 'receive-url']) $(id).replaceChildren();
});
addEventListener('pageshow', (e) => {
  if (e.persisted) location.reload();
});

$('apply-server').addEventListener('click', async () => {
  const status = $('server-status');
  try {
    pairing = { ...pairing, server: parseServer(serverEl.value) };
    await render();
    try {
      localStorage.setItem(SERVER_KEY, pairing.server);
    } catch {
      // 保存できなくても動作はする
    }
    setStatus(status, '設定しました。次の手順に進んでください。', 'ok');
  } catch (e) {
    setStatus(status, e instanceof Error ? e.message : String(e), 'error');
  }
});

$('regenerate').addEventListener('click', async () => {
  pairing = { ...pairing, secret: generateSecret() };
  await render();
  setStatus($('regenerate-status'), '新しい秘密を作りました。', 'ok');
});

render().catch((e) => {
  document.querySelector('main')?.prepend(Object.assign(document.createElement('p'), {
    className: 'warn',
    textContent: `初期化に失敗しました: ${e instanceof Error ? e.message : e}`,
  }));
});
