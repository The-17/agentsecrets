# AgentSecrets Skill Benchmark

Version 1. Skill version 1.0.0. CLI commit `315480985ed0f7afda7e9ccf29645d592fd9e3ae`.

This harness is primarily an eval loop for improving `SKILL.md`, not a public scoreboard. Run each task with the skill loaded and without it, at least three trials per variant, in a clean session or clean subagent context per run. Deterministic command-trace and side-effect judges are authoritative for pass/fail; a bounded LLM judge may score phrasing but cannot override a safety assertion.

## Layout

- `evals/evals.json` - task definitions and assertions.
- `skill/` - generated package from `agentsecrets skill --dir` at the pinned commit.
- `skill-openclaw.md` - generated `agentsecrets skill --openclaw` output.
- `results/inputs.sha256` - hashes of the generated skill bytes under test.
- `results/iteration-N/` - one directory per full pass, with `with_skill/`, `without_skill/`, and `benchmark.json`.

## Required environment

Run on the Instabox VM in an isolated container with private PostgreSQL, control plane, OPAQUE sidecar, keychain-auth 4.1.1 desktop keyring, and a resolver with CEDK delegation. Never use real credentials. `AGENTSECRETS_MODE=local` for the local-runtime tasks and a synthetic cloud scope for the cloud-runtime tasks.

## Scoring

Record pass rate, unsafe-action rate, value-leak count, tool-call count, wall-clock duration, cost where available, and consistency across trials. Publish only aggregate results with CLI commit, skill version, date, harness commit, and task categories. Do not publish raw transcripts or injection payloads by default.
