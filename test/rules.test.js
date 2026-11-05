import assert from 'node:assert/strict';
import { readFileSync } from 'node:fs';
import { test } from 'node:test';
import { Sentinel, scan } from '../src/engine.js';
import { parseLine } from '../src/parse.js';

// Builds a security event like the ones QuizArena writes.
const T0 = Date.parse('2026-11-05T12:00:00Z');
function event(type, { ip = '10.0.0.1', minutes = 0, ...rest } = {}) {
  const line = JSON.stringify({ log: 'security', time: new Date(T0 + minutes * 60000).toISOString(), type, serverId: 's1', ip, ...rest });
  return parseLine(`server1-1  | ${line}`);
}
const rulesOf = (alerts) => alerts.map((alert) => `${alert.rule}:${alert.severity}`);

test('lines from Docker and plain output are both read, and other lines are ignored', () => {
  assert.equal(parseLine('QuizArena is running at http://localhost:3000'), null);
  assert.equal(parseLine('{"log":"security","type":"made_up","time":"2026-11-05T12:00:00Z"}'), null);
  assert.equal(parseLine('{not json'), null);
  const parsed = parseLine('balancer-1  | {"log":"security","time":"2026-11-05T12:00:00Z","type":"code_guessing","ip":"::ffff:10.0.0.9"}');
  assert.equal(parsed.ip, '10.0.0.9');
  assert.equal(parsed.at, T0);
});

test('one round of code guessing is medium, and coming back for more is high', () => {
  const alerts = scan([event('code_guessing'), event('code_guessing', { minutes: 1 }), event('code_guessing', { minutes: 2 })]);
  assert.deepEqual(rulesOf(alerts), ['code-guessing:medium', 'code-guessing:high']);
  assert.equal(alerts[1].escalated, true);
  assert.equal(alerts[1].id, alerts[0].id);
  assert.match(alerts[1].summary, /reconnected each time/);
});

test('guessing that stops for longer than the window starts a new alert', () => {
  const alerts = scan([event('code_guessing'), event('code_guessing', { minutes: 30 })]);
  assert.deepEqual(rulesOf(alerts), ['code-guessing:medium', 'code-guessing:medium']);
  assert.notEqual(alerts[0].id, alerts[1].id);
});

test('guessing spread over three addresses is caught even if each address only tries once', () => {
  const alerts = scan(['10.0.0.1', '10.0.0.2', '10.0.0.3'].map((ip, i) => event('code_guessing', { ip, minutes: i })));
  assert.ok(rulesOf(alerts).includes('distributed-guessing:high'));
});

test('a single rate-limited request is ignored, but a sustained flood is not', () => {
  assert.deepEqual(scan([event('rate_limited', { event: 'player:join' })]), []);
  const flood = Array.from({ length: 10 }, (_, i) => event('rate_limited', { event: 'player:answer', minutes: i * 0.2 }));
  assert.deepEqual(rulesOf(scan(flood)), ['request-flood:medium', 'request-flood:high']);
});

test('connection floods are grouped by address', () => {
  const alerts = scan([
    event('too_many_connections', { ip: '10.0.0.5' }),
    event('connecting_too_fast', { ip: '10.0.0.6' }),
  ]);
  assert.deepEqual(alerts.map((alert) => alert.key), ['10.0.0.5', '10.0.0.6']);
});

test('pages on other websites are grouped by their origin', () => {
  const alerts = scan([
    event('origin_blocked', { origin: 'https://evil.example', ip: '10.0.0.1' }),
    event('origin_blocked', { origin: 'https://evil.example', ip: '10.0.0.2', minutes: 1 }),
  ]);
  assert.equal(alerts.length, 1);
  assert.equal(alerts[0].key, 'https://evil.example');
});

test('one address setting off three different rules is critical', () => {
  const sentinel = new Sentinel();
  const raised = [
    event('code_guessing'),
    event('too_many_connections', { minutes: 1 }),
    ...Array.from({ length: 3 }, (_, i) => event('rate_limited', { event: 'player:join', minutes: 2 + i * 0.1 })),
  ].flatMap((e) => sentinel.process(e));
  const multi = raised.find((alert) => alert.rule === 'multi-vector');
  assert.equal(multi.severity, 'critical');
  assert.match(multi.summary, /3 different rules/);
});

// The samples are real QuizArena logs captured from the Docker setup with tools/simulate.js.
function scanFile(name) {
  const lines = readFileSync(new URL(`../samples/${name}`, import.meta.url), 'utf8').split(/\r?\n/);
  const sentinel = new Sentinel();
  lines.map(parseLine).filter(Boolean).sort((a, b) => a.at - b.at).forEach((e) => sentinel.process(e));
  return sentinel.alerts();
}

test('three real games with typos, a taken name, double-clicks and a refresh raise nothing', () => {
  assert.deepEqual(scanFile('normal-play.log'), []);
});

test('the real attack run sets off every rule it should, with the right counts', () => {
  const alerts = scanFile('attack-run.log');
  assert.deepEqual(alerts.map((a) => `${a.rule}:${a.severity}`).sort(), [
    'code-guessing:high',
    'connection-flood:medium',
    'cross-site:medium',
    'multi-vector:critical',
    'request-flood:medium',
  ]);
  assert.match(alerts.find((a) => a.rule === 'connection-flood').summary, /31 connections refused/);
  assert.match(alerts.find((a) => a.rule === 'multi-vector').summary, /4 different rules/);
  // Servers that reported later events are included, not just the first one.
  assert.deepEqual(alerts.find((a) => a.rule === 'request-flood').servers, ['server1', 'server2', 'server3']);
  assert.deepEqual(alerts.find((a) => a.rule === 'multi-vector').servers, ['balancer', 'server1', 'server2', 'server3']);
});
