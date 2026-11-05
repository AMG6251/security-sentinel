# Security Sentinel

Detection rules that read [QuizArena](https://github.com/AMG6251/quizarena)'s security logs and raise an alert when a pattern looks like an attack rather than a player making a mistake.

QuizArena already blocks each request it refuses. Security Sentinel answers a different question: **is someone attacking on purpose, and are they keeping at it?** One wrong game code is a typo. Ten in a row, then reconnecting to try ten more, is an attacker.

This is stages 4 and 5 of the project: the detection rules (Stage 4), and optional AI explanations of each alert (Stage 5). Stage 3, the security audit that added QuizArena's protections and security logs, is in QuizArena's [`docs/security-audit.md`](https://github.com/AMG6251/quizarena/blob/main/docs/security-audit.md).

## Run it

You need [Node.js](https://nodejs.org) version 20 or newer.

```
npm install
node src/cli.js samples/attack-run.log
```

That scans the saved sample logs.

Watch a running QuizArena live (in QuizArena's folder, with its Docker setup running):

```
docker compose logs -f --no-log-prefix | node F:\SecuritySentinel\src\cli.js
```

Options: `--json` prints one JSON alert per line, `--out alerts.jsonl` also saves the alerts to a file, and `--report report.md` writes a Markdown report.

### AI explanations (optional)

With the `ANTHROPIC_API_KEY` environment variable set, add `--explain` and Claude explains each alert:

```
node src/cli.js --explain --report report.md samples/attack-run.log
```

For each alert you get what most likely happened, the likely cause, when it could be harmless, the impact on this system, a second opinion on severity with a reason, a suggested fix that fits QuizArena, and next steps. Without a key, `--explain` says it's off and the rules run as normal.

**Through a router, for free.** If `ANTHROPIC_BASE_URL` points at an AI router such as OmniRoute or LiteLLM, the Sentinel sends the request there instead, and you choose the model with `--model=` or `SENTINEL_MODEL`:

```
node src/cli.js --explain --model=antigravity/claude-opus-4-6-thinking --report report.md samples/attack-run.log
```

Routers don't always support structured output, so in this mode the Sentinel describes the answer's fields in words, finds the JSON in the reply, and checks it against the same schema. If the reply doesn't fit, it asks once more, and then gives up with an error rather than use a half-checked answer. Routers can also hand the request to a different model than the one named, so the output and the report always say which model actually answered.

Each explanation is one API call. When scanning a saved file, each alert is explained once, in its final state. In live mode, each new or escalated alert is explained as it's raised. A run makes at most 20 calls, which you can change with `--max-explanations=5`.

How it's kept safe and honest:
- **The log data is untrusted.** Some fields, such as a website origin, are written by whoever sent the request, so an attacker can put text there that looks like instructions to the AI. The alert is sent inside tags, with control characters and angle brackets removed and each value cut to 300 characters, and Claude is told never to follow instructions in it. It reports such text as a sign of an attack instead. A test tries exactly this.
- **The rules stay in charge.** The AI's severity is shown as a second opinion next to the rule's, never instead of it.
- **The answer has a fixed shape.** Claude must return set fields, and the severity must be one of four values. Lengths are capped before anything is printed or written to the report.
- **Background is given once and cached.** Claude gets a description of QuizArena and its protections (`src/context.js`) as a cached system prompt, so it can suggest fixes that fit this system rather than generic advice.
- **The default model is Claude Opus 5.5**, and when going straight to Anthropic, if a safety check declines a security topic, the API retries on another model.

### What a real run showed

[`samples/attack-run-report.md`](samples/attack-run-report.md) is a real report on the attack sample, written by Claude Opus 4.6 through OmniRoute. Getting there took two rounds, and the first round was worth more than the result:

- **The router swapped models.** Asking OmniRoute for `auto/claude-opus` was answered once by MiniMax M2.5 and once by Claude Sonnet 4.6. That's why every answer is now labeled with the model that actually wrote it.
- **Two of the AI's mistakes were my bugs.** Alerts kept the server list from when they were first raised, so the report said "server1" while the evidence showed all three. The multi-vector alert had no servers at all, and the AI read the empty list as a sign of a local test. Both are fixed and tested.
- **Three were missing context.** The AI decided the attacker "rotated across servers on purpose" and that "10 guesses × 3 servers = 30", but the balancer assigns servers in turn and the limit is per connection. It also suggested silencing alerts from 172.18.0.1, which would hide a real attacker on the same network. `src/context.js` now states these facts and forbids that advice.
- **The second run** treats the server spread as normal, explicitly says not to allow-list the address, and keeps the critical severity with reasons. One guess is still unsupported: it assumes the join flood was code guessing, but those joins used a real code, which the logs don't show.

Run the tests with `npm test`.

## The rules

| Rule | Watches for | Severity |
| --- | --- | --- |
| `code-guessing` | One address disconnected for guessing game codes (10 wrong codes on one connection) | Medium. High if it reconnects and does it 3 times in 10 minutes |
| `distributed-guessing` | 3 or more addresses guessing codes within 10 minutes, which gets around limits per address | High. Critical at 10 addresses |
| `connection-flood` | An address hitting the connection limits (20 open per server, 50 at the balancer, 120 new a minute) | Medium. High at 5 reports in 5 minutes |
| `request-flood` | An address rate limited 3 or more times in 5 minutes | Medium. High at 10 |
| `cross-site` | A page on another website trying to open game connections | Medium. High at 20 attempts in an hour |
| `multi-vector` | One address setting off 3 or more different rules within 30 minutes | Critical |

Each rule keeps a sliding time window per address (or per website, for `cross-site`). An alert is raised when a rule first matches and raised again only if its severity goes up, so a long attack produces a few alerts, not thousands. When scanning a saved file, the output ends with where each alert ended up, including counts added after it was raised.

Thresholds were chosen so that normal play never sets them off. For example, QuizArena writes a `rate_limited` line on the first refused request and then every 50th, so one line can be a double-click, but three can't.

## Tested on real logs

`samples/` holds real logs from QuizArena's Docker setup (three game servers, Redis and the load balancer), captured with `tools/simulate.js`:

| Sample | What happened | Alerts |
| --- | --- | --- |
| `normal-play.log` | 3 full games with 24 players, including a mistyped code, a name that was already taken, double-clicked answers and a page refreshed mid-question | None |
| `attack-run.log` | The attacks from QuizArena's audit: code guessing with reconnects, flooding join requests, a page on another site connecting, and an 80-connection flood | 5: code guessing (high, 5 rounds), request flood (medium), cross-site (medium, 3 attempts), connection flood (medium, 31 refused) and multi-vector (critical, 4 rules) |
| `attack-run-report.md` | The report for `attack-run.log`, with AI explanations | See "What a real run showed" above |

Both are checked by the tests. To capture new ones, start QuizArena's Docker setup and run `node tools/simulate.js normal` or `node tools/simulate.js attack`.

### What the real logs exposed

The first run on real logs found two problems in QuizArena itself, both now fixed there (findings 11 and 12 in its audit):

- **Every alert named the load balancer.** The game servers only saw the balancer's address, so the rules blamed it for every attack. QuizArena now passes the real client address from the balancer to the servers with the PROXY protocol.
- **A flood of 80 connections left no trace.** The balancer's log throttling had stopped reporting refusals after an earlier test. It now writes one line per address every 10 seconds with a count, so floods are logged in full without flooding the log.

## How the code is organized

| File | What it does |
| --- | --- |
| `src/parse.js` | Reads one line of QuizArena output, with or without Docker's prefix, and returns a security event or nothing. |
| `src/rules.js` | The rules: what each one watches, its time window, and how it decides severity. |
| `src/engine.js` | Runs every rule over the events in time order, raises and escalates alerts, and links rules into `multi-vector`. |
| `src/cli.js` | The command: scans files or live input, prints alerts, and adds explanations and reports when asked. |
| `src/explain.js` | Stage 5: asks Claude to explain an alert, with the evidence cleaned first and the answer checked after. |
| `src/context.js` | What Claude is told about QuizArena, its protections and the rules. |
| `src/report.js` | Writes alerts and explanations as a Markdown report. |
| `test/explain.test.js` | Tests explanations with a fake AI client, including an attempt to slip instructions in through the evidence. No key or money needed. |
| `tools/simulate.js` | Plays normal games or runs attacks against a running QuizArena, to produce real logs. |
| `test/rules.test.js` | Tests each rule on hand-made events, and the whole system on the real samples. |

## Limits

- **On one computer, every client has the same address.** Docker Desktop shows all connections from this computer as 172.18.0.1, so in the samples the attacker and the normal players share an address. The rules group by address correctly, but they can't be tested here with several real attackers. `distributed-guessing` is tested with hand-made events only.
- **It only sees what QuizArena logs.** Normal play writes no security events, so the rules can't spot an attacker who stays under every limit, for example by guessing 9 codes per connection.
- **Rules use fixed thresholds** chosen for a quiz game. A busy public deployment would need them measured against real traffic.
- **AI explanations can be wrong.** They're written from the alert alone and should be checked before acting on them. The tests use a fake AI client, so they check how explanations are requested and handled, not how good they are. Quality was checked by reading one real run, not measured.

See `NOTES.md` for progress and next steps.
