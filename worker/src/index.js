// voice-relay の中継（Cloudflare Workers）。ntfy の API のうち、このツールが使う 2 つだけを同じ形で提供する:
//   POST /<topic>                … 暗号文を 1 通送る
//   GET  /<topic>/json?since=…   … JSON ストリームで購読する
// 中継するのは暗号文だけで、復号用の秘密は受け取らない。本文・トピック名はログに出さない。
//
// PC との長い接続は Worker が持ち、Durable Object とは休眠できる WebSocket でつなぐ。
// Durable Object が直接ストリームを返すと、つないでいる間ずっと無料枠の稼働時間を使ってしまうため。

const MAX_BODY_BYTES = 4000; // js/crypto.js の MAX_BODY_BYTES と同じ
const RETENTION_MS = 10 * 60 * 1000; // 受信側も 10 分より古いものは捨てる
const MAX_STORED = 200;
const MAX_SUBSCRIBERS = 10;
const KEEPALIVE_MS = 45_000; // 受信側は 90 秒途絶えると切断とみなす

const TOPIC_PATH = /^\/([A-Za-z0-9_-]{32})(\/json)?$/;
const BODY_RE = /^[A-Za-z0-9_-]+$/; // base64url

/** @param {number} status @param {string} error @param {Record<string, string>} [headers] */
function fail(status, error, headers = {}) {
  return Response.json({ http: status, error }, { status, headers });
}

/**
 * 上限を超えた時点で読むのをやめる（Content-Length は無いことも偽ることもできる）。
 * @param {Request} req
 * @returns {Promise<string | null>} 大きすぎれば null
 */
async function readBody(req) {
  if (Number(req.headers.get('Content-Length')) > MAX_BODY_BYTES) return null;
  if (!req.body) return '';
  const reader = req.body.getReader();
  const decoder = new TextDecoder();
  let size = 0;
  let text = '';
  for (;;) {
    const { value, done } = await reader.read();
    if (done) return text + decoder.decode();
    size += value.byteLength;
    if (size > MAX_BODY_BYTES) {
      await reader.cancel();
      return null;
    }
    text += decoder.decode(value, { stream: true });
  }
}

/** Durable Object からの WebSocket を、PC・ブラウザへの JSON ストリームに変換する */
async function subscribe(stub, since, headers) {
  const res = await stub.fetch(`https://topic/?since=${encodeURIComponent(since)}`, {
    headers: { Upgrade: 'websocket' },
  });
  const ws = res.webSocket;
  if (!ws) return fail(res.status === 429 ? 429 : 502, 'cannot subscribe', headers);
  const encoder = new TextEncoder();
  const keepalive = encoder.encode('{"event":"keepalive"}\n');
  /** @type {ReturnType<typeof setInterval>} */
  let timer;
  const body = new ReadableStream({
    start(ctrl) {
      const stop = () => {
        clearInterval(timer);
        try {
          ctrl.close();
        } catch {
          // 既に閉じている
        }
      };
      ctrl.enqueue(encoder.encode('{"event":"open"}\n'));
      ws.addEventListener('message', (e) => ctrl.enqueue(encoder.encode(e.data + '\n')));
      ws.addEventListener('close', stop);
      ws.addEventListener('error', stop);
      ws.accept();
      timer = setInterval(() => ctrl.enqueue(keepalive), KEEPALIVE_MS);
    },
    cancel() {
      clearInterval(timer);
      ws.close(1000);
    },
  });
  return new Response(body, {
    headers: { ...headers, 'Content-Type': 'application/x-ndjson; charset=utf-8', 'Cache-Control': 'no-store' },
  });
}

export default {
  /** @param {Request} req */
  async fetch(req, env) {
    // Origin はブラウザ以外なら偽装できるので、これは他のサイトからの利用を断るだけのもの。
    // CLI は Origin を付けない。乱用はトピックの形式・サイズ・回数でも抑える
    const origin = req.headers.get('Origin');
    /** @type {Record<string, string>} */
    const cors = { Vary: 'Origin' };
    if (origin !== null) {
      if (!String(env.ALLOWED_ORIGINS ?? '').split(/\s+/).includes(origin)) return fail(403, 'origin not allowed', cors);
      cors['Access-Control-Allow-Origin'] = origin;
    }

    const url = new URL(req.url);
    const m = TOPIC_PATH.exec(url.pathname);
    if (!m) return fail(404, 'not found', cors);
    const isJson = m[2] !== undefined;
    const allowed = isJson ? 'GET' : 'POST';

    if (req.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          ...cors,
          'Access-Control-Allow-Methods': allowed,
          'Access-Control-Allow-Headers': 'Content-Type, Firebase',
          'Access-Control-Max-Age': '86400',
        },
      });
    }
    if (req.method !== allowed) return fail(405, 'method not allowed', { ...cors, Allow: `${allowed}, OPTIONS` });

    // トピック名を変えながら送られても効くよう、中継全体で数える
    if (!(await env.LIMITER.limit({ key: allowed })).success) {
      return fail(429, 'too many requests', { ...cors, 'Retry-After': '60' });
    }

    if (isJson) {
      return subscribe(env.TOPICS.get(env.TOPICS.idFromName(m[1])), url.searchParams.get('since') ?? '10m', cors);
    }
    const body = await readBody(req);
    if (body === null) return fail(413, 'message too large', cors);
    if (!BODY_RE.test(body)) return fail(400, 'invalid message', cors);
    const res = await env.TOPICS.get(env.TOPICS.idFromName(m[1])).fetch('https://topic/', { method: 'POST', body });
    return res.ok ? Response.json({ event: 'message' }, { headers: cors }) : fail(502, 'cannot store message', cors);
  },
};

/** 1 トピック分の一時保管と配信。保管するのは直近 10 分の暗号文だけ */
export class Topic {
  /** @param {any} ctx */
  constructor(ctx) {
    this.ctx = ctx;
    this.createTable();
  }

  createTable() {
    this.ctx.storage.sql.exec(
      'CREATE TABLE IF NOT EXISTS messages (seq INTEGER PRIMARY KEY, id TEXT NOT NULL, time INTEGER NOT NULL, body TEXT NOT NULL)',
    );
  }

  /** @param {Request} req */
  async fetch(req) {
    return req.method === 'POST' ? this.publish(await req.text()) : this.subscribe(new URL(req.url).searchParams.get('since'));
  }

  /** @param {string} body */
  async publish(body) {
    const { sql } = this.ctx.storage;
    const now = Date.now();
    const id = crypto.randomUUID().replaceAll('-', '');
    sql.exec('DELETE FROM messages WHERE time <= ?', now - RETENTION_MS);
    sql.exec('INSERT INTO messages (id, time, body) VALUES (?, ?, ?)', id, now, body);
    sql.exec('DELETE FROM messages WHERE seq <= (SELECT MAX(seq) FROM messages) - ?', MAX_STORED);
    const line = toLine({ id, time: now, body });
    for (const ws of this.ctx.getWebSockets()) {
      try {
        ws.send(line);
      } catch {
        // 切れかけの接続。再接続したときに保管分から届く
      }
    }
    if ((await this.ctx.storage.getAlarm()) === null) await this.ctx.storage.setAlarm(now + RETENTION_MS);
    return new Response(null, { status: 204 });
  }

  /** @param {string | null} since 最後に受け取った ID。それ以外（10m など）や、もう無い ID なら保管分をすべて返す */
  subscribe(since) {
    if (this.ctx.getWebSockets().length >= MAX_SUBSCRIBERS) return new Response(null, { status: 429 });
    const { 0: client, 1: server } = new WebSocketPair();
    this.ctx.acceptWebSocket(server);
    const rows = this.ctx.storage.sql.exec(
      'SELECT id, time, body FROM messages WHERE time > ? AND seq > COALESCE((SELECT seq FROM messages WHERE id = ?), 0) ORDER BY seq',
      Date.now() - RETENTION_MS, since ?? '',
    );
    for (const row of rows) server.send(toLine(row));
    return new Response(null, { status: 101, webSocket: client });
  }

  /** 期限切れの暗号文を消す */
  async alarm() {
    const { sql } = this.ctx.storage;
    sql.exec('DELETE FROM messages WHERE time <= ?', Date.now() - RETENTION_MS);
    const { oldest } = sql.exec('SELECT MIN(time) AS oldest FROM messages').one();
    if (oldest !== null) await this.ctx.storage.setAlarm(oldest + RETENTION_MS);
  }

  webSocketMessage() {} // 購読側からは何も受け取らない

  /** @param {WebSocket} ws */
  webSocketClose(ws) {
    try {
      ws.close();
    } catch {
      // 既に閉じている
    }
  }
}

/** ntfy と同じ形の 1 行 */
function toLine({ id, time, body }) {
  return JSON.stringify({ id, time: Math.floor(time / 1000), event: 'message', message: body });
}
