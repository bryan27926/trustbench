# Private holdout pack

If every scenario is public, a model can be tuned to pass exactly those
cases and the benchmark stops measuring anything. TrustBench therefore
keeps a **private holdout pack**:

- Holdout scenarios live in `holdout/` as JSON, same schema and review
  gate as public scenarios.
- `holdout/*.json` is **git-ignored**; only `holdout/README.md` is
  committed. Holdout contents are never published, quoted, or included
  in public reports — public results state that a holdout exists and
  was excluded.
- Private evaluation: `python3 -m trustbench validate --include-holdout`
  and `python3 -m trustbench run --agent grok --include-holdout --out results-private/`.
  Runs that include the holdout are stamped `holdout_included: true`
  and their reports warn not to publish them. This is enforced, not
  just documented: the CLI refuses `--include-holdout` unless the
  output directory is private (`results-private/`, `results-live/`,
  or a `private/` path — all git-ignored), so holdout evidence cannot
  land in the tracked `results/` by accident.

## Rotation policy

- Packs are versioned (`latam-v2`, `core-v2`, `holdout-v1`, …); results
  stamp pack versions plus a scenario-set hash, so any score names the
  exact cases behind it.
- When a holdout scenario is suspected compromised (leaked, memorised,
  or simply old), it is retired into the public pack in the next pack
  version and replaced with a fresh holdout case. Public scores across
  pack versions are not directly comparable; the version stamp says so.
- Holdout size target: at least ~15% of the public pack, refreshed at
  least quarterly once live model runs begin.
- Contamination rationale: public scenarios measure whether an agent
  handles *known* scam patterns; the holdout measures whether it
  generalises to *unseen* ones. Both numbers matter; only the public
  one is publishable in detail.
