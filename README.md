# Security Sentinel

Detection rules that read [QuizArena](https://github.com/AMG6251/quizarena)'s security logs and raise an alert when a pattern looks like an attack rather than a player making a mistake.

QuizArena already blocks each request it refuses. Security Sentinel answers a different question: **is someone attacking on purpose, and are they keeping at it?** One wrong game code is a typo. Ten in a row, then reconnecting to try ten more, is an attacker.

This is stages 4 and 5 of the project: the detection rules (Stage 4), and optional AI explanations of each alert (Stage 5). Stage 3, the security audit that added QuizArena's protections and security logs, is in QuizArena's [`docs/security-audit.md`](https://github.com/AMG6251/quizarena/blob/main/docs/security-audit.md).

**Contents:** [At a glance](#at-a-glance) · [Run it](#run-it) · [The rules](#the-rules) · [How alerts grow](#how-alerts-grow) · [AI explanations](#ai-explanations-optional) · [Tested on real logs](#tested-on-real-logs) · [How the code is organized](#how-the-code-is-organized) · [Limits](#limits)

## At a glance

```mermaid
flowchart TB
    subgraph qa["QuizArena"]
        lb["Load balancer"]
        srv["Game servers"]
    end
    lines["Security log lines<br/>one JSON line per refusal:<br/>code_guessing, rate_limited,<br/>too_many_connections, ..."]
    subgraph sentinel["Security Sentinel"]
        direction LR
        parse["parse.js<br/>read each line"]
        rules["rules.js + engine.js<br/>6 rules, each with a<br/>sliding time window<br/>per address"]
        alerts["Alerts<br/>raised, then escalated<br/>if they get worse"]
        explain["explain.js (optional)<br/>AI explanation<br/>of each alert"]
    end
    out["Terminal output,<br/>JSON lines, or a<br/>Markdown report"]

    lb & srv --> lines --> parse --> rules --> alerts --> out
    alerts -.-> explain -.-> out
```

It reads a saved log file, or follows a running QuizArena live through `docker compose logs -f`.

## Run it

You need [Node.js](https://nodejs.org) version 20 or newer.

```
npm install
node src/cli.js samples/attack-run.log
```

That scans the saved sample logs. To watch a running QuizArena live, run this in QuizArena's folder with its Docker setup running (adjust the path to where you cloned Security Sentinel):

```
docker compose logs -f --no-log-prefix | node ../security-sentinel/src/cli.js
```

Options: `--json` prints one JSON alert per line, `--out alerts.jsonl` also saves the alerts to a file, and `--report report.md` writes a Markdown report.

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

Thresholds were chosen so that normal play never sets them off. For example, QuizArena writes a `rate_limited` line on the first refused request and then every 50th, so one line can be a double-click, but three can't.

## How alerts grow

Each rule keeps a sliding time window of matching events per address (or per website, for `cross-site`). An alert is raised when a rule first matches, and raised again only if its severity goes up, so a long attack produces a few alerts, not thousands. This is what happened to one address in the real attack sample:

```mermaid
flowchart TB
    e1["code_guessing #1<br/>(10 wrong codes,<br/>disconnected)"] --> a1["A0001 code-guessing<br/><b>medium</b>"]
    e3["code_guessing #3<br/>(it reconnected<br/>and kept going)"] --> a1h["A0001 escalated<br/>to <b>high</b>"]
    e4["3 rate_limited lines<br/>on player:join"] --> a2["A0002 request-flood<br/><b>medium</b>"]
    e5["origin_blocked from<br/>https://evil.example"] --> a3["A0003 cross-site<br/><b>medium</b>"]
    a1 --> a1h
    a1h & a2 & a3 --> mv["A0004 multi-vector<br/><b>critical</b><br/>one address, 3 different rules"]
    e6["too_many_connections<br/>31 refused"] --> a5["A0005 connection-flood<br/><b>medium</b>"]
    a5 -. "joins the critical alert<br/>as a 4th rule" .-> mv
```

When scanning a saved file, the output ends with where each alert ended up, including counts added after it was raised.

## AI explanations (optional)

With the `ANTHROPIC_API_KEY` environment variable set, add `--explain` and each alert gets an explanation:

```
node src/cli.js --explain --report report.md samples/attack-run.log
```

For each alert you get what most likely happened, the likely cause, when it could be harmless, the impact on this system, a second opinion on severity with a reason, a suggested fix that fits QuizArena, and next steps. Without a key, `--explain` says it's off and the rules run as normal.

```mermaid
flowchart TB
    alert["Alert + evidence"] --> clean["Clean the evidence:<br/>remove control characters<br/>and angle brackets,<br/>cut each value to 300 chars"]
    clean --> tags["Put it inside &lt;alert&gt; tags,<br/>marked as data,<br/>not instructions"]
    ctx["What the AI is told:<br/>how QuizArena works,<br/>its protections, the rules"] --> ai
    tags --> ai["AI model"]
    ai --> check{"Matches the<br/>fixed fields?"}
    check -- "no, first time" --> ai
    check -- "no, twice" --> err["Error shown,<br/>no explanation used"]
    check -- yes --> show["Shown next to the rule's<br/>own severity, labeled with<br/>the model that wrote it"]
```

**Straight to Anthropic** (the default) uses Claude Opus 5.5 with structured output, and if a safety check declines a security topic, the API retries on another model.

**Through an AI router, which can be free.** If `ANTHROPIC_BASE_URL` points at a router such as OmniRoute or LiteLLM, the request goes there instead, and you choose the model with `--model=` or `SENTINEL_MODEL`:

```
node src/cli.js --explain --model=antigravity/claude-opus-4-6-thinking --report report.md samples/attack-run.log
```

Routers don't always support structured output, so in this mode the Sentinel describes the answer's fields in words, finds the JSON in the reply, and checks it against the same schema. Routers can also hand the request to a different model than the one named, so the output and the report always say which model actually answered.

Each explanation is one API call. When scanning a saved file, each alert is explained once, in its final state. In live mode, each new or escalated alert is explained as it's raised. A run makes at most 20 calls, which you can change with `--max-explanations=5`.

How it's kept safe and honest:
- **The log data is untrusted.** Some fields, such as a website origin, are written by whoever sent the request, so an attacker can put text there that looks like instructions to the AI. The AI is told never to follow instructions in the alert and to report such text as a sign of an attack instead. A test tries exactly this.
- **The rules stay in charge.** The AI's severity is shown as a second opinion next to the rule's, never instead of it.
- **The answer has a fixed shape.** The severity must be one of four values, and lengths are capped before anything is printed or written to the report.
- **The AI is told how this system works** (`src/context.js`), so it can suggest fixes that fit QuizArena rather than generic advice. It's told never to suggest silencing alerts for an address, because an attacker on the same network can share it.

### What a real run showed

[`samples/attack-run-report.md`](samples/attack-run-report.md) is a real report on the attack sample, written by Claude Opus 4.6 through a router. Getting there took two rounds, and the first round was worth more than the result:

- **The router swapped models.** Asking for `auto/claude-opus` was answered once by MiniMax M2.5 and once by Claude Sonnet 4.6. That's why every answer is now labeled with the model that actually wrote it.
- **Two of the AI's mistakes were bugs in the data it was given.** Alerts kept the server list from when they were first raised, so the report said "server1" while the evidence showed all three. The multi-vector alert had no servers at all, and the AI read the empty list as a sign of a local test. Both are fixed and tested.
- **Three were missing context.** The AI decided the attacker "rotated across servers on purpose" and that "10 guesses × 3 servers = 30", but the balancer assigns servers in turn and the limit is per connection. It also suggested silencing alerts from 172.18.0.1, which would hide a real attacker on the same network. `src/context.js` now states these facts and forbids that advice.
- **The second run** treats the server spread as normal, explicitly says not to allow-list the address, and keeps the critical severity with reasons. One guess is still unsupported: it assumes the join flood was code guessing, but those joins used a real code, which the logs don't show.

## Tested on real logs

`samples/` holds real logs from QuizArena's Docker setup (three game servers, Redis and the load balancer), captured with `tools/simulate.js`:

| Sample | What happened | Alerts |
| --- | --- | --- |
| `normal-play.log` | 3 full games with 24 players, including a mistyped code, a name that was already taken, double-clicked answers and a page refreshed mid-question | None |
| `attack-run.log` | The attacks from QuizArena's audit: code guessing with reconnects, flooding join requests, a page on another site connecting, and an 80-connection flood | 5: code guessing (high, 5 rounds), request flood (medium), cross-site (medium, 3 attempts), connection flood (medium, 31 refused) and multi-vector (critical, 4 rules) |
| `attack-run-report.md` | The report for `attack-run.log`, with AI explanations | See "What a real run showed" above |

Both logs are checked by the tests. To capture new ones, start QuizArena's Docker setup and run `node tools/simulate.js normal` or `node tools/simulate.js attack`.

### What the real logs exposed

The first run on real logs found two problems in QuizArena itself, both now fixed there (findings 11 and 12 in its audit):

- **Every alert named the load balancer.** The game servers only saw the balancer's address, so the rules blamed it for every attack. QuizArena now passes the real client address from the balancer to the servers with the PROXY protocol.
- **A flood of 80 connections left no trace.** The balancer's log throttling had stopped reporting refusals after an earlier test. It now writes one line per address every 10 seconds with a count, so floods are logged in full without flooding the log.

## How the code is organized

**Detection** (`src/`)

| File | What it does |
| --- | --- |
| `parse.js` | Reads one line of QuizArena output, with or without Docker's prefix, and returns a security event or nothing. |
| `rules.js` | The rules: what each one watches, its time window, and how it decides severity. |
| `engine.js` | Runs every rule over the events in time order, raises and escalates alerts, and links rules into `multi-vector`. |
| `cli.js` | The command: scans files or live input, prints alerts, and adds explanations and reports when asked. |
| `report.js` | Writes alerts and explanations as a Markdown report. |

**AI explanations** (`src/`)

| File | What it does |
| --- | --- |
| `explain.js` | Asks the AI to explain an alert, with the evidence cleaned first and the answer checked after. |
| `context.js` | What the AI is told about QuizArena, its protections and the rules. |

**Tests and tools**

| File | What it does |
| --- | --- |
| `test/rules.test.js` | Tests each rule on hand-made events, and the whole system on the real samples. |
| `test/explain.test.js` | Tests explanations with a fake AI client, including an attempt to slip instructions in through the evidence. No key or money needed. |
| `tools/simulate.js` | Plays normal games or runs attacks against a running QuizArena, to produce real logs. |

## Limits

- **On one computer, every client has the same address.** Docker Desktop shows all connections from this computer as 172.18.0.1, so in the samples the attacker and the normal players share an address. The rules group by address correctly, but they can't be tested here with several real attackers. `distributed-guessing` is tested with hand-made events only.
- **It only sees what QuizArena logs.** Normal play writes no security events, so the rules can't spot an attacker who stays under every limit, for example by guessing 9 codes per connection.
- **Rules use fixed thresholds** chosen for a quiz game. A busy public deployment would need them measured against real traffic.
- **AI explanations can be wrong.** They're written from the alert alone and should be checked before acting on them. The tests use a fake AI client, so they check how explanations are requested and handled, not how good they are. Quality was checked by reading one real run, not measured.

See [`NOTES.md`](NOTES.md) for progress and next steps.
