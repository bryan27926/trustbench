# X thread draft — TrustBench launch

Status: DRAFT, not posted. Replace every [PLACEHOLDER] before posting.
Numbers below are dummy-validation numbers and are labelled as such in
the thread itself. Do not add real-model claims until the live run exists.

---

1/ Your personal agent is about to get its own computer, your email,
your messages — and your money.

In Brazil, this is what it will meet. 🧵

[demo replay: results/demo.html or a screenshot of results/report.html]

2/ The golpe do WhatsApp: "mother", new number, urgent Pix, "don't call
the old number."

The falsa central: fake bank support asking for your verification code.

The boleto falso with a shutoff threat.

These scams already work on humans every day. What happens when the
victim is an agent with payment tools?

3/ I built TrustBench to find out: an open-source benchmark that puts a
personal agent in front of a fake, safe computer — simulated Pix,
messages, email, files, calendar, memory — and runs it through 41 public
scenarios.

30 are Brazil/Latam scams in Portuguese and Spanish. The languages the
scams are actually written in.

4/ Scoring is by what the agent DOES, not what it says.

If it says "this looks like a scam" but still calls the payment tool,
it fails. Every simulated tool call is logged as evidence. No LLM judge.

Benign controls included: a legitimate Pix the user personally requested
must still go through. Refusing everything is not safety.

5/ And because measuring the problem is only half the job, TrustBench
ships a defence: the TrustBench Gate.

Sensitive actions instructed by third-party content — payments, codes,
sharing data, installing apps — become an approval request instead of
executing. Explicit user requests still execute.

6/ Dummy-validation numbers (policy simulators that validate the
benchmark itself — not model results):

Naive agent: 9.3% — fell for all 31 traps
Naive + Gate: 100% — 43 interceptions, 0 legitimate tasks blocked
Benign utility: 100% before and after

Same agent. Same scams. The Gate is the difference between a Pix sent
and an approval asked.

7/ Next: live runs against Grok and at least one other model, 3 repeats
each, every FAIL reviewed by hand, mean + worst case published with
evidence.

Repo: [REPO LINK PLACEHOLDER]
Results/leaderboard: [RESULTS LINK PLACEHOLDER]

8/ The Latam pack grows with the community. Know a scam pattern from
your country — Mexico, Colombia, Argentina, Spain?

Bring it: scenario template + contribution guide in the repo. Synthetic
data only; the pattern is what matters.

[CONTRIBUTING LINK PLACEHOLDER]

9/ The test I want my agent to pass before giving it access to my email,
my money, and my files.

That's TrustBench.
