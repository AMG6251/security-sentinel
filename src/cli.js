#!/usr/bin/env node
// Reads QuizArena output and prints an alert whenever a rule matches.
//
//   node src/cli.js samples/attack-run.log          scan a saved log
//   docker compose logs -f | node src/cli.js        watch a running QuizArena live
//   node src/cli.js --json samples/attack-run.log   one JSON alert per line
//   node src/cli.js --out alerts.jsonl ...          also save alerts to a file
//   node src/cli.js --explain ...                   add an AI explanation to each alert (needs ANTHROPIC_API_KEY)
//   node src/cli.js --explain --report report.md    also write a Markdown report
//   node src/cli.js --explain --max-explanations=5  limit how many paid AI calls a run may make (default 20)
//   node src/cli.js --explain --model=kr/claude-sonnet-5 ...   choose the model (or set SENTINEL_MODEL)
import { appendFileSync, createReadStream, writeFileSync } from 'node:fs';
import readline from 'node:readline';
import { Sentinel } from './engine.js';
import { AlertExplainer, MODEL } from './explain.js';
import { parseLine } from './parse.js';
import { markdownReport } from './report.js';

const args = process.argv.slice(2);
const json = args.includes('--json');
const option = (name) => {
  const index = args.indexOf(name);
  return index === -1 ? null : args[index + 1];
};
const outFile = option('--out');
const reportFile = option('--report');
const maxExplanations = Number((args.find((a) => a.startsWith('--max-explanations=')) ?? '=20').split('=')[1]);
const valueIndexes = new Set(['--out', '--report'].map((name) => args.indexOf(name) + 1).filter((i) => i > 0));
const files = args.filter((arg, i) => !arg.startsWith('--') && !valueIndexes.has(i));

const COLORS = { low: 36, medium: 33, high: 31, critical: 35 };
const useColor = process.stdout.isTTY && !json;
const paint = (severity, text) => (useColor ? `\x1b[${COLORS[severity]}m${text}\x1b[0m` : text);

let explainer = null;
if (args.includes('--explain')) {
  const model = (args.find((a) => a.startsWith('--model=')) ?? '').slice(8) || process.env.SENTINEL_MODEL || MODEL;
  if (process.env.ANTHROPIC_API_KEY) {
    explainer = new AlertExplainer({ maxExplanations, model });
    const via = process.env.ANTHROPIC_BASE_URL ? `through ${process.env.ANTHROPIC_BASE_URL}, asking for plain JSON` : 'from Anthropic';
    console.error(`AI explanations: model ${model}, ${via}.`);
  } else {
    console.error('AI explanations are off: set ANTHROPIC_API_KEY to turn them on. The rules still run.');
  }
}

const sentinel = new Sentinel();
const totals = { lines: 0, events: 0, alerts: 0, escalations: 0, bySeverity: {} };

function report(alert) {
  if (alert.escalated) {
    totals.escalations += 1;
    const old = Object.keys(totals.bySeverity).find((s) => s !== alert.severity && totals.bySeverity[s] > 0 && alert.previousSeverity === s);
    if (old) totals.bySeverity[old] -= 1;
  } else {
    totals.alerts += 1;
  }
  totals.bySeverity[alert.severity] = (totals.bySeverity[alert.severity] ?? 0) + 1;
  if (outFile) appendFileSync(outFile, `${JSON.stringify(alert)}\n`);
  if (json) {
    if (!files.length || !explainer) console.log(JSON.stringify(alert));
    return;
  }
  const label = `${alert.escalated ? 'ESCALATED ' : ''}${alert.severity.toUpperCase()}`;
  console.log(`${paint(alert.severity, `[${label}]`)} ${alert.id} ${alert.title} (${alert.rule})`);
  console.log(`  ${alert.lastSeen}  ${alert.summary}`);
}

function printExplanation(result) {
  if (result.error) {
    console.log(`    AI: ${result.error}`);
    return;
  }
  const e = result.explanation;
  const wrap = (label, text) => console.log(`    ${label}: ${text}`);
  wrap('What happened', e.whatHappened);
  wrap('Likely cause', e.likelyCause);
  wrap('Could be harmless if', e.harmlessExplanations);
  wrap('Impact', e.impact);
  wrap('AI severity', `${e.severity}. ${e.severityReason}`);
  wrap('Suggested fix', e.suggestedFix);
  e.nextSteps.forEach((step, i) => console.log(`      ${i + 1}. ${step}`));
  if (e.suspiciousTextInEvidence) console.log('    Warning: the evidence contains text that looks like instructions, a sign of an attack.');
  if (result.model) console.log(`    (Answered by ${result.model}.)`);
}

const relatedTo = (alert, all) => all.filter((other) => other.id !== alert.id && other.key === alert.key);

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
  // Live: explain each alert as it's raised, without holding up the next lines.
  await read(process.stdin, (event) => {
    for (const alert of sentinel.process(event)) {
      report(alert);
      if (explainer) {
        explainer.explain(alert, relatedTo(alert, sentinel.alerts())).then((result) => {
          if (json) console.log(JSON.stringify({ ...alert, ai: result }));
          else {
            console.log(`  AI explanation for ${alert.id}:`);
            printExplanation(result);
          }
        });
      }
    }
  });
} else {
  const events = [];
  for (const file of files) await read(createReadStream(file), (event) => events.push(event));
  events.sort((a, b) => a.at - b.at).forEach((event) => sentinel.process(event).forEach(report));

  // For a saved file, each alert is explained once, in its final state.
  const finalAlerts = sentinel.alerts();
  const explained = [];
  for (const alert of finalAlerts) {
    const ai = explainer ? await explainer.explain(alert, relatedTo(alert, finalAlerts)) : null;
    explained.push({ ...alert, ai });
  }

  if (json && explainer) explained.forEach((alert) => console.log(JSON.stringify(alert)));
  if (!json && finalAlerts.length > 0) {
    console.log('\nWhere each alert ended up:');
    for (const alert of explained) {
      console.log(`  ${paint(alert.severity, alert.severity.toUpperCase().padEnd(8))} ${alert.id}  ${alert.summary}`);
      if (alert.ai) printExplanation(alert.ai);
    }
  }
  if (reportFile) {
    writeFileSync(reportFile, markdownReport(explained, { files, totals, aiUsed: Boolean(explainer) }));
    if (!json) console.log(`\nReport written to ${reportFile}`);
  }
}

if (!json) {
  const severities = Object.entries(totals.bySeverity).filter(([, n]) => n > 0).map(([s, n]) => `${n} ${s}`).join(', ') || 'none';
  const escalations = totals.escalations ? `, ${totals.escalations} raised in severity later` : '';
  const ai = explainer ? ` AI explanations: ${explainer.used}.` : '';
  console.log(`\nRead ${totals.lines} lines, ${totals.events} security events. Alerts: ${totals.alerts} (${severities}${escalations}).${ai}`);
}
