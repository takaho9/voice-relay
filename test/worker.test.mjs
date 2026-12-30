import { test } from 'node:test';
import assert from 'node:assert/strict';

import { MAX_BODY_BYTES, deriveSession, generateSecret, sealText } from '../js/crypto.js';
import worker from '../worker/src/index.js';

const ORIGIN = 'https://pages.example';
const TOPIC = 'A'.repeat(32);

/** Durable Object の代わりに、届いた本文を記録する */
function makeEnv({ limited = false } = {}) {
  const stored = [];
  return {
    stored,
    ALLOWED_ORIGINS: `${ORIGIN} https://other.example`,
    LIMITER: { limit: async () => ({ success: !limited }) },
    TOPICS: {
      idFromName: (name) => name,
      get: (topic) => ({
        async fetch(_url, init) {
          stored.push({ topic, body: init.body });
          return new Response(null, { status: 204 });
        },
      }),
    },
  };
}

const call = (env, path, init = {}) => worker.fetch(new Request(`https://relay.example${path}`, init), env);

test('送信ページが作る暗号文を、そのまま受け付ける', async () => {
  const env = makeEnv();
  const session = await deriveSession(generateSecret());
  const bodies = await sealText(session, 'あ'.repeat(2000));
  assert.ok(bodies.length > 1);
  for (const body of bodies) {
    const res = await call(env, `/${session.topic}`, { method: 'POST', body, headers: { Origin: ORIGIN } });
    assert.equal(res.status, 200);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  }
  assert.deepEqual(env.stored, bodies.map((body) => ({ topic: session.topic, body })));
});

test('Origin のない CLI は許可し、知らない Origin は断る', async () => {
  const env = makeEnv();
  assert.equal((await call(env, `/${TOPIC}`, { method: 'POST', body: 'AAAA' })).status, 200);
  for (const origin of ['https://evil.example', 'null', '', `${ORIGIN}.evil.example`]) {
    const res = await call(env, `/${TOPIC}`, { method: 'POST', body: 'AAAA', headers: { Origin: origin } });
    assert.equal(res.status, 403, origin);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), null);
  }
  assert.equal(env.stored.length, 1);
});

test('CORS の事前確認に応答する', async () => {
  const res = await call(makeEnv(), `/${TOPIC}`, { method: 'OPTIONS', headers: { Origin: ORIGIN } });
  assert.equal(res.status, 204);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.equal(res.headers.get('Access-Control-Allow-Methods'), 'POST');
  assert.match(res.headers.get('Access-Control-Allow-Headers') ?? '', /Firebase/);
});

test('トピックの形式・メソッド・本文・回数を制限し、理由が送信ページに伝わるよう CORS を付ける', async () => {
  const cases = [
    [404, '/', { method: 'POST', body: 'AAAA' }],
    [404, '/short', { method: 'POST', body: 'AAAA' }],
    [404, `/${TOPIC}/publish`, { method: 'POST', body: 'AAAA' }],
    [405, `/${TOPIC}`, { method: 'GET' }],
    [405, `/${TOPIC}/json`, { method: 'POST', body: 'AAAA' }],
    [400, `/${TOPIC}`, { method: 'POST', body: 'plain text' }],
    [400, `/${TOPIC}`, { method: 'POST' }],
    [413, `/${TOPIC}`, { method: 'POST', body: 'A'.repeat(MAX_BODY_BYTES + 1) }],
  ];
  const env = makeEnv();
  for (const [status, path, init] of cases) {
    const res = await call(env, path, { ...init, headers: { Origin: ORIGIN } });
    assert.equal(res.status, status, `${init.method} ${path}`);
    assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  }
  assert.equal(env.stored.length, 0);

  const limited = makeEnv({ limited: true });
  const res = await call(limited, `/${TOPIC}`, { method: 'POST', body: 'AAAA', headers: { Origin: ORIGIN } });
  assert.equal(res.status, 429);
  assert.equal(res.headers.get('Access-Control-Allow-Origin'), ORIGIN);
  assert.equal(limited.stored.length, 0);
});
