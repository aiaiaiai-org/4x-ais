// © 2026 aiaiaiai · aiaiaiai.org
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const { readFileSync } = require('node:fs');
const { join } = require('node:path');
const { test } = require('node:test');
const vm = require('node:vm');

const source = readFileSync(join(__dirname, '../src/telegram_result/page.js'), 'utf8');

// A page with manual time: `advance(ms)` runs every timer and resolved fetch due by then.
function page({ hash = '#state=' + 's'.repeat(32), answers = [], reduced = false, chatBot = '', closes = false } = {}) {
  let now = 0;
  let timers = [];
  let timerId = 0;
  const events = [];
  const microtasks = [];
  const element = () => {
    const classes = new Set();
    const listeners = new Map();
    const properties = new Map();
    return {
      properties,
      hidden: false,
      textContent: '',
      children: [],
      classList: { add: (...names) => names.forEach((n) => classes.add(n)), remove: (n) => classes.delete(n) },
      style: { setProperty: (name, value) => properties.set(name, value) },
      addEventListener(name, handler) { listeners.set(name, handler); },
      click() { if (!this.hidden) listeners.get('click')?.(); },
    };
  };
  const list = (n) => Object.assign(element(), { children: Array.from({ length: n }, element) });
  const nodes = { stages: list(4), approval: Object.assign(list(4), { hidden: true }), note: element(), back: element() };
  const body = { dataset: { progressOrigin: 'https://nilx.one', chatBot, avaiaMood: 'neutral' } };
  const doc = { visibilityState: 'visible' };
  const log = [];
  const record = () => log.push({ at: now, at_: body.dataset.avaiaAt, mood: body.dataset.avaiaMood });
  const window = {
    location: { hash, pathname: '/0x1/telegram/result', search: '?client_id=0x1' },
    history: { state: null, replaceState() {} },
    matchMedia: () => ({ matches: reduced }),
    TelegramWebviewProxy: { postEvent: (type, data) => {
      events.push({ type, data: JSON.parse(data), at: now });
      if (type === 'web_app_close' && closes) doc.visibilityState = 'hidden';
      record();
    } },
    fetch: () => {
      const answer = answers.shift() || { stage: 'waiting' };
      return Promise.resolve({ ok: true, json: () => Promise.resolve(answer) });
    },
  };
  const context = {
    window,
    document: Object.assign(doc, { body, documentElement: element(), getElementById: (id) => nodes[id] || null }),
    URLSearchParams,
    JSON,
    Date: { now: () => now },
    setTimeout: (fn, ms) => { const id = ++timerId; timers.push({ id, due: now + (ms || 0), fn }); return id; },
    clearTimeout: (id) => { timers = timers.filter((t) => t.id !== id); },
  };
  context.window.setTimeout = context.setTimeout;
  vm.runInNewContext(source, context);
  return {
    body,
    nodes,
    events,
    clickBack() { nodes.back.click(); },
    async advance(ms) {
      const end = now + ms;
      for (;;) {
        await new Promise((r) => setImmediate(r));
        timers.sort((a, b) => a.due - b.due);
        const next = timers[0];
        if (!next || next.due > end) break;
        timers.shift();
        now = next.due;
        next.fn();
        record();
      }
      now = end;
    },
    closedAt() { const e = events.find((e) => e.type === 'web_app_close'); return e && e.at; },
  };
}

test('Avaia flies to the right corner once the page has been drawn', async () => {
  const p = page();
  await p.advance(10);
  assert.equal(p.body.dataset.avaiaAt, undefined, 'she lifts off only after the first paint');
  await p.advance(300);
  assert.equal(p.body.dataset.avaiaAt, 'right');
  assert.equal(p.body.dataset.avaiaFlight, 'out');
  await p.advance(1300);
  assert.equal(p.body.dataset.avaiaFlight, undefined);
  assert.equal(p.body.dataset.avaiaMood, 'neutral');
});

test('a quick success waits for her to land, flies home, then smiles and closes', async () => {
  const p = page({ answers: [{ stage: 'signed_in' }] });
  await p.advance(600);
  // The answer came while she was still flying out: no smile, no return yet.
  assert.equal(p.body.dataset.avaiaAt, 'right');
  assert.equal(p.body.dataset.avaiaMood, 'neutral');
  await p.advance(1000); // outbound landed at 1500, the flight home started
  assert.equal(p.body.dataset.avaiaAt, 'home');
  assert.equal(p.body.dataset.avaiaMood, 'neutral');
  await p.advance(1200); // home at 2700
  assert.equal(p.body.dataset.avaiaMood, 'happy');
  assert.equal(p.closedAt(), undefined, 'the smile is seen before the Mini App closes');
  await p.advance(2000);
  assert.ok(p.closedAt() >= 2700 + 1400, String(p.closedAt()));
});

test('a refusal leaves her in the corner and saddens her only after she lands', async () => {
  const p = page({ answers: [{ stage: 'declined' }] });
  await p.advance(900);
  assert.equal(p.body.dataset.avaiaMood, 'neutral');
  await p.advance(700);
  assert.equal(p.body.dataset.avaiaAt, 'right');
  assert.equal(p.body.dataset.avaiaMood, 'sad');
});

test('waiting turns impatient after five seconds, in the corner', async () => {
  const p = page();
  await p.advance(4900);
  assert.equal(p.body.dataset.avaiaMood, 'neutral');
  await p.advance(200);
  assert.equal(p.body.dataset.avaiaMood, 'impatient');
  assert.equal(p.body.dataset.avaiaAt, 'right');
});

test('without a recorded state she never flies and is sad at once', async () => {
  const p = page({ hash: '' });
  await p.advance(10);
  assert.equal(p.body.dataset.avaiaAt, undefined);
  assert.equal(p.body.dataset.avaiaMood, 'sad');
});

test('with reduced motion the finished list stands in its final place', async () => {
  const p = page({ reduced: true, answers: [{ stage: 'waiting' }, { stage: 'signed_in' }] });
  await p.advance(100);
  assert.equal(p.nodes.stages.properties.get('--shown'), '1');
  await p.advance(1500);
  assert.equal(p.nodes.stages.properties.get('--shown'), '4');
});

test('with reduced motion she does not fly and her face changes at once', async () => {
  const p = page({ reduced: true, answers: [{ stage: 'signed_in' }] });
  await p.advance(10);
  assert.equal(p.body.dataset.avaiaFlight, undefined);
  assert.equal(p.body.dataset.avaiaMood, 'happy');
});

test('the page tells Telegram it is ready before it asks for anything', () => {
  const p = page();
  assert.equal(p.events[0].type, 'web_app_ready');
});

test('a close Telegram ignores falls back to opening the chat', async () => {
  const p = page({ answers: [{ stage: 'signed_in' }], chatBot: 'nilxone_bot' });
  await p.advance(6000);
  const closed = p.closedAt();
  assert.ok(closed);
  await p.advance(2500);
  const open = p.events.find((e) => e.type === 'web_app_open_tg_link');
  assert.ok(open && open.at >= closed + 2000, JSON.stringify(open));
  assert.deepEqual(open.data, { path_full: '/nilxone_bot' });
});

test('a close that worked, or no known chat, opens nothing', async () => {
  for (const options of [{ chatBot: 'nilxone_bot', closes: true }, { chatBot: '' }]) {
    const p = page({ answers: [{ stage: 'signed_in' }], ...options });
    await p.advance(9000);
    assert.ok(p.closedAt());
    assert.equal(p.events.find((e) => e.type === 'web_app_open_tg_link'), undefined);
  }
});

test('the return button opens the configured chat immediately and only once', async () => {
  const p = page({ answers: [{ stage: 'signed_in' }], chatBot: 'nilxone_bot' });
  await p.advance(100);
  p.clickBack();
  p.clickBack();
  const links = () => p.events.filter((e) => e.type === 'web_app_open_tg_link');
  assert.deepEqual(links().map(({ at, data }) => [at, data]), [[100, { path_full: '/nilxone_bot' }]]);
  await p.advance(9000);
  assert.equal(links().length, 1);
  assert.equal(p.closedAt(), undefined);
});

test('the return button takes over from a pending automatic fallback', async () => {
  const p = page({ answers: [{ stage: 'signed_in' }], chatBot: 'nilxone_bot' });
  await p.advance(4500);
  assert.ok(p.closedAt() > 0);
  const opens = () => p.events.filter((e) => e.type === 'web_app_open_tg_link');
  assert.equal(opens().length, 0);
  p.clickBack();
  assert.equal(opens()[0].at, 4500);
  await p.advance(3000);
  assert.equal(opens().length, 1);
  assert.equal(p.events.filter((e) => e.type === 'web_app_close').length, 1);
});

test('the return button without a configured bot only requests close once', async () => {
  const p = page({ answers: [{ stage: 'signed_in' }] });
  p.clickBack();
  p.clickBack();
  await p.advance(9000);
  assert.equal(p.events.filter((e) => e.type === 'web_app_close').length, 1);
  assert.equal(p.events.some((e) => e.type === 'web_app_open_tg_link'), false);
});
