#!/usr/bin/env node
// Reads QuizArena output and prints an alert whenever a rule matches.
//
//   node src/cli.js samples/attack-run.log          scan a saved log
//   docker compose logs -f | node src/cli.js        watch a running QuizArena live
//   node src/cli.js --json samples/attack-run.log   one JSON alert per line
//   node src/cli.js --out alerts.jsonl ...          also save alerts to a file
import { appendFileSync, createReadStream } from 'node:fs';
import readline from 'node:readline';
import { Sentinel } from './engine.js';
import { parseLine } from './parse.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const outIndex = args.indexOf('--out');
const outFile = outIndex === -1 ? null : args[outIndex + 1];
const files = args.filter((arg, i) => !arg.startsWith('--') && (outIndex === -1 || i !== outIndex + 1));

const COLORS = { low: 36, medium: 33, high: 31, critical: 35 };
const useColor = process.stdout.isTTY && !json;
const paint = (severity, text) => (useColor ? `\x1b[${COLORS[severity]}m${text}\x1b[0m` : text);

const sentinel = new Sentinel();
const totals = { lines: 0, events: 0, alerts: 0, bySeverity: {} };

function report(alert) {
  totals.alerts += 1;
  totals.bySeverity[alert.severity] = (totals.bySeverity[alert.severity] ?? 0) + 1;
  if (outFile) appendFileSync(outFile, `${JSON.stringify(alert)}\n`);
  if (json) {
    console.log(JSON.stringify(alert));
    return;
  }
  const label = `${alert.escalated ? 'ESCALATED ' : ''}${alert.severity.toUpperCase()}`;
  console.log(`${paint(alert.severity, `[${label}]`)} ${alert.id} ${alert.title} (${alert.rule})`);
  console.log(`  ${alert.lastSeen}  ${alert.summary}`);
}

// Live input is processed line by line as it arrives. Saved files are sorted by
// time first, because Docker writes each container's lines separately.
async function read(stream, onEvent) {
  const lines = readline.createInterface({ input: stream, crlfDelay: Infinity });
  for await (const line of lines) {
    totals.lines += 1;
    const event = parseLine(line);
    if (!event) continue;
    totals.events += 1;
    onEvent(event);
  }
}

if (files.length === 0) {
  await read(process.stdin, (event) => sentinel.process(event).forEach(report));
} else {
  const events = [];
  for (const file of files) await read(createReadStream(file), (event) => events.push(event));
  events.sort((a, b) => a.at - b.at).forEach((event) => sentinel.process(event).forEach(report));
}

if (!json && files.length > 0 && totals.alerts > 0) {
  console.log('\nWhere each alert ended up:');
  for (const alert of sentinel.alerts()) {
    console.log(`  ${paint(alert.severity, alert.severity.toUpperCase().padEnd(8))} ${alert.id}  ${alert.summary}`);
  }
}

if (!json) {
  const severities = Object.entries(totals.bySeverity).map(([s, n]) => `${n} ${s}`).join(', ') || 'none';
  console.log(`\nRead ${totals.lines} lines, ${totals.events} security events. Alerts: ${totals.alerts} (${severities}).`);
}
