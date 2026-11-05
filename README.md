# Security Sentinel

Detection rules that read [QuizArena](https://github.com/AMG6251/quizarena)'s security logs and raise an alert when a pattern looks like an attack rather than a player making a mistake.

QuizArena already blocks each request it refuses. Security Sentinel answers a different question: **is someone attacking on purpose, and are they keeping at it?** One wrong game code is a typo. Ten in a row, then reconnecting to try ten more, is an attacker.

This is stages 4 and 5 of the project. Stage 3, the security audit that added QuizArena's protections and security logs, is in QuizArena's [`docs/security-audit.md`](https://github.com/AMG6251/quizarena/blob/main/docs/security-audit.md).

## Run it

You need [Node.js](https://nodejs.org) version 20 or newer. The rules need nothing else.

Scan the saved sample logs:

```
node src/cli.js samples/attack-run.log
```

Watch a running QuizArena live (in QuizArena's folder, with its Docker setup running):

```
docker compose logs -f --no-log-prefix | node F:\SecuritySentinel\src\cli.js
```

Options: `--json` prints one JSON alert per line, and `--out alerts.jsonl` also saves the alerts to a file.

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
| `src/cli.js` | The command: scans files or live input and prints alerts. |
| `tools/simulate.js` | Plays normal games or runs attacks against a running QuizArena, to produce real logs. |
| `test/rules.test.js` | Tests each rule on hand-made events, and the whole system on the real samples. |

## Limits

- **On one computer, every client has the same address.** Docker Desktop shows all connections from this computer as 172.18.0.1, so in the samples the attacker and the normal players share an address. The rules group by address correctly, but they can't be tested here with several real attackers. `distributed-guessing` is tested with hand-made events only.
- **It only sees what QuizArena logs.** Normal play writes no security events, so the rules can't spot an attacker who stays under every limit, for example by guessing 9 codes per connection.
- **Rules use fixed thresholds** chosen for a quiz game. A busy public deployment would need them measured against real traffic.

See `NOTES.md` for progress and next steps.
