# Project notes

Read this first at the start of each session. Update it at the end.

## Goal

Security Sentinel is the second project, stages 4 and 5 of the plan in QuizArena's `NOTES.md`.

| Stage | What it adds | Status |
| --- | --- | --- |
| 4. Detection rules | About five rules that catch QuizArena's attacks in its logs | Done (Nov 5, 2026). 6 rules, checked on real logs from the Docker setup. |
| 5. AI alert explanations | Summary, severity and suggested fix for each alert | Done (Nov 5, 2026). Works straight with Anthropic or through an AI router. Real run reviewed, fixed and saved as `samples/attack-run-report.md`. |

## Decisions

- A separate repo from QuizArena, so reviewers can see it as its own tool. It only reads QuizArena's output. Fixes it uncovers in QuizArena are made in QuizArena's repo.
- Node.js, matching QuizArena. The rules need no packages. The Anthropic SDK and zod are only for AI explanations, and `socket.io-client` only for `tools/simulate.js`.
- Input is QuizArena's `{"log":"security"...}` JSON lines, read from files or live from `docker compose logs -f`.
- Alerts escalate instead of repeating, so a long attack gives a few alerts.
- Stage 5 explanations are optional (`--explain`, needs `ANTHROPIC_API_KEY`). The AI's severity is a second opinion and never replaces the rule's. Log fields are treated as attacker-controlled: cleaned, shortened and sent inside tags.
- Claude gets a fixed description of QuizArena (`src/context.js`) as a cached system prompt. Keep it in step with QuizArena's `docs/security-audit.md`.
- With `ANTHROPIC_BASE_URL` set, explanations go through that AI router and ask for JSON in words. Every answer is labeled with the model that actually wrote it.

## Next

- Make both repos public.
