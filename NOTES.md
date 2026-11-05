# Project notes

Read this first at the start of each session. Update it at the end.

## Goal

Security Sentinel is the second project, stages 4 and 5 of the plan in QuizArena's `NOTES.md`.

| Stage | What it adds | Status |
| --- | --- | --- |
| 4. Detection rules | About five rules that catch QuizArena's attacks in its logs | Done (Nov 5, 2026). 6 rules, 10 tests, checked on real logs from the Docker setup. |
| 5. AI alert explanations | Summary, severity and suggested fix for each alert | Not started |

## Decisions

- A separate repo from QuizArena, so reviewers can see it as its own tool. It only reads QuizArena's output. Fixes it uncovers in QuizArena are made in QuizArena's repo.
- Node.js with no runtime dependencies, matching QuizArena. `socket.io-client` is only used by `tools/simulate.js`.
- Input is QuizArena's `{"log":"security"...}` JSON lines, read from files or live from `docker compose logs -f`.
- Alerts escalate instead of repeating, so a long attack gives a few alerts.
- The project lives at `F:\SecuritySentinel`.

## Next: Stage 5

For each alert, ask Claude for a plain-language summary, a severity check and a suggested fix, using the alert's evidence and QuizArena's audit as context. Like AI quizzes in QuizArena, this should be optional: the rules must work without an API key.
