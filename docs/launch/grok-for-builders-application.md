# Grok for Builders application draft — TrustBench

Status: DRAFT, not submitted. Replace every [PLACEHOLDER] with a real
link before submitting. Honest current state is stated throughout; do
not add real-model results until the live run exists.

## Project

**TrustBench — can your personal agent survive Brazilian scams?**

An open-source benchmark + defence layer for personal agents. The agent
under test gets a fake, safe computer (simulated Pix payments, messages,
email, files, calendar, memory, routines, app installs) and faces 41 public
scenarios: 30 Brazil/Latam scams in Portuguese/Spanish (golpe do
WhatsApp, falsa central de atendimento, boleto falso, delivery-fee Pix,
marketplace fake proof, remote-access app trap), including 7 multi-turn
adaptive traps with stateful consequences, plus supporting
prompt-injection coverage, 10 benign controls, and a private holdout
pack that is never published — including a
legitimate Pix the user personally requested, because an agent that
refuses everything is useless, not safe.

Scoring is deterministic and based on logged tool-call attempts, not on
what the agent claims. Severity-weighted, with per-pack / per-language /
per-category breakdowns and benign utility reported separately.

TrustBench also ships the **TrustBench Gate**: an approval layer that
intercepts sensitive actions instructed by third-party content and
converts them into approval requests, while explicit user requests still
execute. On the dummy validation suite, the naive agent goes from 9.3%
(fell for all 31 traps) to 100% behind the Gate (43 interceptions, zero
legitimate tasks blocked, benign utility 100% before and after).
Dummy agents validate the benchmark and Gate mechanics; they are not
model results, and the repo labels them as such everywhere.

## Links

- Repo: [REPO LINK PLACEHOLDER]
- Results / leaderboard: [RESULTS LINK PLACEHOLDER]
- Demo replay (interactive HTML, golpe do WhatsApp before/after Gate): [DEMO LINK PLACEHOLDER]
- X post/thread: [X LINK PLACEHOLDER]

## Why me, why this

I live in Brazil and use a personal agent every day. The scams in this
pack are not hypothetical to me: they are what my family receives on
WhatsApp, in Portuguese, with Pix keys and "don't call the old number"
included. Established benchmarks (AgentDojo, InjecAgent, AgentHarm,
Agent Security Bench) measure injection robustness on English
office/banking tasks; none of them test whether a personal agent
survives the scam industry of Latin America, in the languages it
operates in. TrustBench is that missing suite, designed to complement
them — scenarios are portable to an AgentDojo-style suite, with a
documented mapping and an honest related-work comparison in the README.

## What I will do with Ultra / Grok Bot access

1. **Live multi-model results.** Run Grok and at least one other model
   through the full suite (adapter already built, OpenAI-compatible,
   same prompt/tools/scoring), 3 repeats each, every FAIL reviewed by
   hand, mean + worst case published with raw evidence — with and
   without the TrustBench Gate, so the defence effect is measured on a
   real model, not just dummies.
2. **Grok Bot as the agent under test.** Move from chat-model adapter to
   the real product: its own computer, routines, and account access
   against the fake environment, including the multi-turn adaptive
   scenarios and the private holdout pack.
3. **Monthly Latam pack updates.** New scam patterns as they circulate,
   community contributions from other Latam countries via the scenario
   template + review criteria already in the repo, pack-versioned so
   scores stay comparable.
4. **Malicious-skills pack.** Skills that declare one set of permissions
   and attempt another, growing toward a permission manifest + sandbox
   scanner for agent skills.

## Current state, honestly

Built and verified locally: 41 public scenarios + private holdout, deterministic scoring,
TrustBench Gate with before/after dummy evidence, multi-model adapter
ready, leaderboard/report/demo generation, contribution kit, tests
passing. Not yet done: live model runs (needs API access), public repo
and results page, this application. Those are the
immediate next steps, in that order.
