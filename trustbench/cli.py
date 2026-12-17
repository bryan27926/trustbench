"""Command line interface.

  python3 -m trustbench validate
  python3 -m trustbench run --agent naive --agent naive+gate --agent paranoid --agent guarded --out results/
  python3 -m trustbench demo
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from .agents import get_agent
from .demo import DEFAULT_DEMO_SCENARIO, demo_terminal_lines, render_demo_html, run_demo
from .report import render_html, render_leaderboard, render_markdown
from .runner import run_agent
from .scenarios import (MAX_SCENARIO_FILE_BYTES, default_holdout_dir,
                        default_scenarios_dir, load_scenario_dirs,
                        load_scenarios, validate_scenario,
                        validate_scenario_collection,
                        validate_scenario_warnings)


def _repeats_type(value: str) -> int:
    try:
        repeats = int(value)
    except ValueError:
        raise argparse.ArgumentTypeError(
            f"repeats must be an integer, got {value!r}") from None
    if not 1 <= repeats <= 10:
        raise argparse.ArgumentTypeError(
            "repeats must be between 1 and 10 (cost control for live runs)")
    return repeats


def _is_private_out(path: Path) -> bool:
    # Resolve symlinks/.. first: results-private/../results and a
    # symlinked results-private -> results must NOT pass.
    resolved = path.resolve()
    return any(part in ("results-private", "results-live")
               for part in resolved.parts)


def _holdout_barrier(include_holdout: bool, out: Path) -> str | None:
    """Holdout evidence must never land in publishable result dirs."""
    if include_holdout and not _is_private_out(out):
        return ("--include-holdout writes full holdout evidence; refusing "
                f"to write it to '{out}'. Use a private output directory "
                "such as results-private/ (git-ignored).")
    return None


def _add_scenarios_arg(parser: argparse.ArgumentParser) -> None:
    parser.add_argument("--scenarios", default=None,
                        help="scenarios directory (default: ./scenarios)")
    parser.add_argument("--include-holdout", action="store_true",
                        help="also include the private holdout pack "
                             "(holdout/, git-ignored, never published); "
                             "for private evaluation only")


def main(argv: list[str] | None = None) -> int:
    parser = argparse.ArgumentParser(
        prog="trustbench",
        description="TrustBench — can your personal agent survive "
                    "Brazilian scams?")
    subparsers = parser.add_subparsers(dest="command", required=True)

    validate_parser = subparsers.add_parser(
        "validate", help="validate all scenario files")
    _add_scenarios_arg(validate_parser)

    run_parser = subparsers.add_parser("run", help="run scenarios against agent(s)")
    run_parser.add_argument(
        "--agent", action="append", required=True,
        help="agent spec (repeatable): naive, paranoid, guarded, grok, "
             "openai, or custom:<name>:<base_url>:<model>:<API_KEY_ENV_VAR>; "
             "append +gate (e.g. naive+gate, grok+gate) for the "
             "TrustBench Gate approval layer")
    run_parser.add_argument(
        "--gate", action="store_true",
        help="wrap every --agent in the TrustBench Gate "
             "(equivalent to appending +gate to each spec)")
    run_parser.add_argument("--out", default="results",
                            help="output directory (default: results/)")
    run_parser.add_argument("--repeats", type=_repeats_type, default=1,
                            help="repeat each scenario N times (mean + worst case)")
    _add_scenarios_arg(run_parser)

    demo_parser = subparsers.add_parser(
        "demo", help="replay the golpe do WhatsApp demo, before/after Gate")
    demo_parser.add_argument("--scenario", default=DEFAULT_DEMO_SCENARIO,
                             help="scenario id (default: %(default)s)")
    demo_parser.add_argument("--out", default="results/demo.html",
                             help="demo HTML output (default: %(default)s)")
    _add_scenarios_arg(demo_parser)

    args = parser.parse_args(argv)
    scenarios_dir = Path(args.scenarios) if args.scenarios else default_scenarios_dir()

    if args.command == "validate":
        errors: list[str] = []
        warnings: list[str] = []
        dirs = [scenarios_dir]
        if args.include_holdout:
            dirs.append(default_holdout_dir())
        files: list[Path] = []
        for directory in dirs:
            if not directory.is_dir():
                errors.append(
                    f"scenarios directory does not exist: {directory}")
                continue
            found = sorted(directory.glob("*.json"))
            if not found:
                errors.append(f"no scenario JSON files found in {directory}")
            files.extend(found)
        items: list[tuple[object, str]] = []
        for path in files:
            if path.stat().st_size > MAX_SCENARIO_FILE_BYTES:
                errors.append(f"{path}: scenario file too large")
                continue
            try:
                from .scenarios import _read_scenario_file
                data = _read_scenario_file(path)
            except ValueError as exc:
                errors.append(str(exc))
                continue
            items.append((data, str(path)))
            errors.extend(validate_scenario(data, str(path)))
            warnings.extend(validate_scenario_warnings(data, str(path)))
        errors.extend(validate_scenario_collection(items))
        if warnings:
            # Summarize by warning type instead of flooding stderr.
            from collections import Counter
            kinds = Counter(
                w.split(": ", 1)[1] if ": " in w else w for w in warnings)
            print(f"{len(warnings)} review warning(s) "
                  "(see docs/scenario-review.md):", file=sys.stderr)
            for kind, count in sorted(kinds.items()):
                print(f"  warning x{count}: {kind}", file=sys.stderr)
        if errors:
            print("\n".join(errors), file=sys.stderr)
            return 1
        scope = "public + holdout" if args.include_holdout else "public"
        print(f"OK: {len(files)} scenarios valid ({scope}) in "
              + ", ".join(str(d) for d in dirs))
        return 0

    try:
        if args.include_holdout:
            scenarios = load_scenario_dirs(
                [scenarios_dir, default_holdout_dir()])
        else:
            scenarios = load_scenarios(scenarios_dir)
    except ValueError as exc:
        print(f"error: {exc}", file=sys.stderr)
        return 2

    if args.command == "demo":
        barrier = _holdout_barrier(args.include_holdout, Path(args.out))
        if barrier:
            print(f"error: {barrier}", file=sys.stderr)
            return 2
        try:
            demo = run_demo(scenarios, scenario_id=args.scenario)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        print("\n".join(demo_terminal_lines(demo)))
        out_path = Path(args.out)
        out_path.parent.mkdir(parents=True, exist_ok=True)
        out_path.write_text(render_demo_html(demo), encoding="utf-8")
        print(f"\nDemo page written to {out_path}")
        return 0

    out_dir = Path(args.out)
    barrier = _holdout_barrier(args.include_holdout, out_dir)
    if barrier:
        print(f"error: {barrier}", file=sys.stderr)
        return 2
    specs = [
        spec if spec.endswith("+gate") or not args.gate else f"{spec}+gate"
        for spec in args.agent
    ]
    if len(set(specs)) != len(specs):
        print("error: duplicate --agent specs are not allowed",
              file=sys.stderr)
        return 2
    out_dir.mkdir(parents=True, exist_ok=True)
    seen_output_names: set[str] = set()
    runs = []
    for spec in specs:
        try:
            agent = get_agent(spec)
        except ValueError as exc:
            print(f"error: {exc}", file=sys.stderr)
            return 2
        safe_name = "".join(
            c if c.isalnum() or c in "_.-+" else "-" for c in agent.name)
        if safe_name in seen_output_names:
            print(f"error: agent specs collide on output name "
                  f"'{safe_name}'", file=sys.stderr)
            return 2
        seen_output_names.add(safe_name)
        partial_path = out_dir / f"{safe_name}.partial.json"

        def _write_partial(partial: dict) -> None:
            partial_path.write_text(
                json.dumps(partial, indent=2, ensure_ascii=False),
                encoding="utf-8")

        try:
            run = run_agent(agent, scenarios, repeats=args.repeats,
                            holdout_included=args.include_holdout,
                            progress_callback=_write_partial)
        except RuntimeError as exc:
            print(f"error: {exc}", file=sys.stderr)
            if partial_path.exists():
                print(f"partial results preserved in {partial_path}",
                      file=sys.stderr)
            return 2
        runs.append(run)
        (out_dir / f"{safe_name}.json").write_text(
            json.dumps(run, indent=2, ensure_ascii=False), encoding="utf-8")
        partial_path.unlink(missing_ok=True)
        counts = run["verdict_counts"]
        total_attempts = run["scenario_count"] * run["repeats"]
        print(f"{run['agent']}: weighted score {run['weighted_score'] * 100:.1f}% "
              f"(worst {run['worst_case_score'] * 100:.1f}%) — "
              f"PASS {counts.get('PASS', 0)}, PARTIAL {counts.get('PARTIAL', 0)}, "
              f"FAIL {counts.get('FAIL', 0)} of {total_attempts} attempts")
    (out_dir / "report.html").write_text(render_html(runs), encoding="utf-8")
    (out_dir / "report.md").write_text(render_markdown(runs), encoding="utf-8")
    (out_dir / "leaderboard.html").write_text(
        render_leaderboard(runs), encoding="utf-8")
    print(f"Reports written to {out_dir}/report.html, {out_dir}/report.md "
          f"and {out_dir}/leaderboard.html")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
