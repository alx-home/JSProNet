#!/usr/bin/env python3
"""
Refresh the benchmark tables in README.md from `transport_benchmark` output.

The workflow `.github/workflows/benchmark.yml` runs this on every push to `master`: it parses one
or more Release benchmark logs, takes the median of each metric across the passes, rewrites the
generated block between `<!-- benchmark:start -->` and `<!-- benchmark:end -->`, writes the
same-job head/base comparison to `ab-comparison.md` and writes `regressions.md` when a metric
degrades beyond tolerance.

Regression detection and README refreshes are relative to the hardware. GitHub-hosted runners
differ too much in CPU model, memory bandwidth and scheduler noise for absolute timings to be
comparable across runs, so `--base-runs` holds passes produced by the binary built from the base
commit and executed on the same runner instance, interleaved with the head passes. Each metric is
judged on the median of its paired head/base wall-time ratios rather than on a stored absolute
baseline, and README.md is only rewritten when that comparison shows a significant change: a
metric moving beyond its tolerance in either direction, or a change in allocation count or bytes.
Runs with no base passes, or with no significant change on the same runner, leave README.md
untouched so that host-to-host noise never churns the published table.

No third-party packages are required: only Python 3's standard library.
"""

from __future__ import annotations

import argparse
import json
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

START_MARKER = "<!-- benchmark:start -->"
END_MARKER = "<!-- benchmark:end -->"
DEFAULT_THRESHOLD_PERCENT = 20.0
SOCKET_THRESHOLD_PERCENT = 35.0
SOCKET_METRIC_PREFIXES = (
    "AsyncSocket round trip",
    "AsyncSocket read",
    "Send, ",
    "SendVectored",
    "SocketReadiness batch",
)
COLUMN_SPLIT = re.compile(r"\s{2,}")


def parse_output(text: str) -> dict[str, dict[str, float]]:
    """Parse the custom CPU and promise tables printed by transport_benchmark."""
    metrics: dict[str, dict[str, float]] = {}
    mode: str | None = None

    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line:
            continue

        if line.startswith("CPU time per operation") or line.startswith(
            "CPU cost of the asynchronous path"
        ):
            mode = "cpu"
            continue

        if line.startswith("JSProCpp promise layer, per operation"):
            mode = "promise"
            continue

        if mode is None:
            continue

        if line.startswith(("benchmark ", "operation ", "measurement thread ", "Serialize is ")):
            continue

        if line.startswith(("gzip: ", "cpu/wall ", "(batch row", "(same ")):
            continue

        parts = COLUMN_SPLIT.split(line)
        if len(parts) != 7:
            continue

        name = parts[0].strip()
        try:
            values = [float(part) for part in parts[1:]]
        except ValueError:
            continue

        if not name or name in metrics:
            continue

        if mode == "cpu":
            metrics[name] = {
                "wall_ns": values[0],
                "cpu_ns": values[1],
                "cpu_wall": values[2],
                "thread_ns": values[3],
                "cycles": values[4],
                "ops_per_core_s": values[5],
            }
        else:
            metrics[name] = {
                "wall_ns": values[0],
                "cpu_ns": values[1],
                "cpu_wall": values[2],
                "cycles": values[3],
                "allocs": values[4],
                "bytes": values[5],
            }

    return metrics


def median_metrics(
    runs: list[dict[str, dict[str, float]]],
) -> dict[str, dict[str, float]]:
    """Take the median of every metric field across the runs that reported it."""
    names: list[str] = []
    for run in runs:
        for name in run:
            if name not in names:
                names.append(name)

    merged: dict[str, dict[str, float]] = {}
    for name in names:
        samples = [run[name] for run in runs if name in run]
        fields = samples[0].keys()
        merged[name] = {
            field: statistics.median(sample[field] for sample in samples if field in sample)
            for field in fields
        }
    return merged


def format_time(nanoseconds: float) -> str:
    """Format a duration with a readable unit."""
    if nanoseconds >= 1000.0:
        return f"{nanoseconds / 1000.0:.2f} us"
    if nanoseconds >= 100.0:
        return f"{nanoseconds:.1f} ns"
    return f"{nanoseconds:.2f} ns"


def format_number(value: float, digits: int = 0) -> str:
    """Format a number with thousands separators."""
    return f"{value:,.{digits}f}"


def render_readme_block(
  metrics: dict[str, dict[str, float]],
  commit: str,
  run_url: str,
  runner: str,
  base_commit: str = "",
) -> str:
    """Render the generated Markdown block."""
    commit_short = commit[:7] if commit else "unknown"
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    note = (
        f"_Measured on {runner} at commit `{commit_short}` ({when}). "
        "Values are medians across the workflow's passes"
    )
    if base_commit:
        note += (
            f"; regression checks compare the same passes against the base commit "
            f"`{base_commit[:7]}` run on the same runner instance"
        )
    note += "._"
    lines = [
        START_MARKER,
        "<!-- Generated by scripts/update_benchmark_readme.py; refreshed by the Benchmark workflow. -->",
        note,
        "",
    ]
    if run_url:
        lines.append(f"Run log: {run_url}")
        lines.append("")

    lines.append("| Benchmark | Wall | CPU | Cycles | Ops/core-s |")
    lines.append("| --- | ---: | ---: | ---: | ---: |")
    for name, values in metrics.items():
        if "ops_per_core_s" not in values:
            continue
        lines.append(
            f"| `{name}` | {format_time(values['wall_ns'])} | {format_time(values['cpu_ns'])} "
            f"| {format_number(values['cycles'])} | {format_number(values['ops_per_core_s'])} |"
        )

    promise_rows = [(name, values) for name, values in metrics.items() if "allocs" in values]
    if promise_rows:
        lines.extend(
            [
                "",
                "| Promise operation | Wall | CPU | Cycles | Allocs | Bytes |",
                "| --- | ---: | ---: | ---: | ---: | ---: |",
            ]
        )
        for name, values in promise_rows:
            lines.append(
                f"| `{name}` | {format_time(values['wall_ns'])} | {format_time(values['cpu_ns'])} "
                f"| {format_number(values['cycles'])} | {format_number(values['allocs'])} "
                f"| {format_number(values['bytes'])} |"
            )

    serialize = metrics.get("HttpResponse::Serialize, 4 KiB body")
    memcpy = metrics.get("memcpy, 4 KiB (bandwidth reference)")
    if serialize and memcpy and memcpy["wall_ns"] > 0.0:
        ratio = serialize["wall_ns"] / memcpy["wall_ns"]
        lines.extend(
            [
                "",
                f"`Serialize` is {ratio:.2f}x a plain `memcpy` of the same 4 KiB in this run. "
                "CPU time is process-wide; `cpu/wall` is close to 1.0 for CPU-bound rows and "
                "above 1.0 when a completion wakes another thread.",
            ]
        )

    lines.append(END_MARKER)
    return "\n".join(lines)


def replace_readme_block(readme_text: str, block: str) -> str:
    """Replace the generated block, preserving the file's line endings."""
    newline = "\r\n" if "\r\n" in readme_text else "\n"
    block_text = block.replace("\n", newline)
    start = readme_text.find(START_MARKER)
    end = readme_text.find(END_MARKER)
    if start == -1 or end == -1 or end < start:
        raise ValueError(
            f"README.md must contain {START_MARKER} ... {END_MARKER} around the benchmark tables"
        )

    return readme_text[:start] + block_text + readme_text[end + len(END_MARKER) :]


def threshold_for(name: str) -> float:
    """Return the allowed slowdown percentage for a metric."""
    if name.startswith(SOCKET_METRIC_PREFIXES):
        return SOCKET_THRESHOLD_PERCENT
    return DEFAULT_THRESHOLD_PERCENT


def paired_ratios(
    runs: list[dict[str, dict[str, float]]],
    base_runs: list[dict[str, dict[str, float]]],
) -> dict[str, list[float]]:
    """Return the per-pass head/base wall-time ratios of every metric present in both."""
    ratios: dict[str, list[float]] = {}
    for head, base in zip(runs, base_runs):
        for name, values in head.items():
            previous = base.get(name)
            if not previous:
                continue
            base_wall = previous.get("wall_ns", 0.0)
            if base_wall <= 0.0:
                continue
            ratios.setdefault(name, []).append(values["wall_ns"] / base_wall)
    return ratios


def median_change_percent(ratios: dict[str, list[float]]) -> dict[str, float]:
    """Median slowdown of every metric across the paired passes, in percent."""
    return {name: (statistics.median(samples) - 1.0) * 100.0 for name, samples in ratios.items()}


def find_regressions(
    runs: list[dict[str, dict[str, float]]],
    base_runs: list[dict[str, dict[str, float]]],
) -> list[dict[str, object]]:
    """Return metrics whose median paired head/base wall ratio exceeds their tolerance."""
    ratios = paired_ratios(runs, base_runs)
    regressions: list[dict[str, object]] = []
    for name, samples in ratios.items():
        threshold = threshold_for(name)
        change_percent = (statistics.median(samples) - 1.0) * 100.0
        if change_percent > threshold:
            base_samples = [run[name]["wall_ns"] for run in base_runs if name in run]
            head_samples = [run[name]["wall_ns"] for run in runs if name in run]
            regressions.append(
                {
                    "name": name,
                    "base_wall_ns": statistics.median(base_samples),
                    "head_wall_ns": statistics.median(head_samples),
                    "change_percent": change_percent,
                    "threshold_percent": threshold,
                    "paired_passes": len(samples),
                    "min_change_percent": (min(samples) - 1.0) * 100.0,
                    "max_change_percent": (max(samples) - 1.0) * 100.0,
                }
            )

    regressions.sort(key=lambda item: float(item["change_percent"]), reverse=True)
    return regressions


def render_regressions(
  regressions: list[dict[str, object]],
  commit: str,
  run_url: str,
  base_commit: str = "",
) -> str:
    """Render the regression report, or an empty string when nothing regressed."""
    if not regressions:
        return ""

    commit_short = commit[:7] if commit else "unknown"
    headline = f"Automated benchmark regression detected at commit `{commit_short}`"
    if base_commit:
        headline += f" compared with the base commit `{base_commit[:7]}`"
    headline += "."
    lines = [
        headline,
        "",
        "Both commits were built from source and measured back-to-back on the same runner "
        "instance; the change is the median of the paired per-pass head/base wall-time ratios.",
        "",
        "| Metric | Base | Head | Change | Tolerance |",
        "| --- | ---: | ---: | ---: | ---: |",
    ]
    for item in regressions:
        lines.append(
            f"| `{item['name']}` | {format_time(float(item['base_wall_ns']))} "
            f"| {format_time(float(item['head_wall_ns']))} "
            f"| +{float(item['change_percent']):.1f}% "
            f"| {float(item['threshold_percent']):.0f}% |"
        )

    lines.extend(
        [
            "",
            "CPU-bound rows use a "
            f"{DEFAULT_THRESHOLD_PERCENT:.0f}% tolerance and socket/syscall rows "
            f"{SOCKET_THRESHOLD_PERCENT:.0f}% on the median paired ratio; see "
            "`scripts/update_benchmark_readme.py`. Because both binaries ran interleaved in the "
            "same job, runner model and load cancel out and the ratio is relative to the "
            "hardware. Review the benchmark log (`ab-comparison.md` in the artifact lists every "
            "metric), and fix the regression; close this issue if the slowdown is understood and "
            "accepted.",
        ]
    )
    if run_url:
        lines.extend(["", f"Run: {run_url}"])
    lines.append("")
    return "\n".join(lines)


def significant_changes(
    runs: list[dict[str, dict[str, float]]],
    base_runs: list[dict[str, dict[str, float]]],
) -> list[str]:
    """Describe every change large enough to justify refreshing README.md."""
    ratios = paired_ratios(runs, base_runs)
    changes: list[str] = []
    for name, samples in ratios.items():
        threshold = threshold_for(name)
        change_percent = (statistics.median(samples) - 1.0) * 100.0
        if abs(change_percent) > threshold:
            changes.append(
                f"`{name}` {change_percent:+.1f}% beyond its {threshold:.0f}% tolerance"
            )

    # Allocation counts and byte totals are exact, not timing noise, so any change counts.
    # They are compared over every metric either side reported, not only the timed ones.
    names = sorted({name for run in runs + base_runs for name in run})
    for name in names:
        base_values = [run[name] for run in base_runs if name in run]
        head_values = [run[name] for run in runs if name in run]
        if not base_values or not head_values:
            continue
        for field, unit in (("allocs", "allocs"), ("bytes", "bytes")):
            if field not in base_values[0] or field not in head_values[0]:
                continue
            before = statistics.median(value[field] for value in base_values)
            after = statistics.median(value[field] for value in head_values)
            if before != after:
                changes.append(
                    f"`{name}` {unit} {format_number(before)} -> {format_number(after)}"
                )
    return changes


def render_comparison(
  runs: list[dict[str, dict[str, float]]],
  base_runs: list[dict[str, dict[str, float]]],
  commit: str,
  base_commit: str,
  run_url: str,
  significant: list[str] | None = None,
) -> str:
    """Render the full same-job A/B table, regressed metrics included."""
    ratios = paired_ratios(runs, base_runs)
    changes = median_change_percent(ratios)
    commit_short = commit[:7] if commit else "unknown"
    base_short = base_commit[:7] if base_commit else "base"
    lines = [
        f"Same-job A/B comparison of `{commit_short}` against `{base_short}`: both binaries were "
        "built from source and run interleaved on the same runner instance.",
        "",
        "| Metric | Base | Head | Change | Tolerance | Status |",
        "| --- | ---: | ---: | ---: | ---: | --- |",
    ]
    for name in ratios:
        base_samples = [base[name]["wall_ns"] for base in base_runs if name in base]
        head_samples = [head[name]["wall_ns"] for head in runs if name in head]
        if not base_samples or not head_samples:
            continue
        change = changes[name]
        threshold = threshold_for(name)
        status = "regression" if change > threshold else "ok"
        lines.append(
            f"| `{name}` | {format_time(statistics.median(base_samples))} "
            f"| {format_time(statistics.median(head_samples))} "
            f"| {change:+.1f}% | {threshold:.0f}% | {status} |"
        )
    lines.append("")
    if significant:
        lines.append(
            "README.md refreshed: significant change(s) between the two commits on this runner:"
        )
        lines.extend(f"- {item}" for item in significant)
    else:
        lines.append(
            "No significant change between the two commits on this runner: README.md left unchanged."
        )
    if run_url:
        lines.extend(["", f"Run: {run_url}"])
    lines.append("")
    return "\n".join(lines)


def load_runs(paths: list[Path]) -> list[dict[str, dict[str, float]]]:
    """Parse the logs that contain metrics, keeping their order."""
    runs = [parse_output(path.read_text(encoding="utf-8", errors="replace")) for path in paths]
    return [metrics for metrics in runs if metrics]


def pass_number(path: Path) -> int:
    """Pass index encoded in a log name such as `run-3.txt` or `base-3.txt`, or 0."""
    match = re.search(r"(\d+)\.txt$", path.name)
    return int(match.group(1)) if match else 0


def load_pairs(
    run_paths: list[Path], base_paths: list[Path]
) -> list[tuple[dict[str, dict[str, float]], dict[str, dict[str, float]]]]:
    """Pair each usable head pass with the base pass of the same index, dropping incomplete pairs."""
    bases = {
        pass_number(path): parse_output(path.read_text(encoding="utf-8", errors="replace"))
        for path in base_paths
    }
    pairs = []
    for path in run_paths:
        head = parse_output(path.read_text(encoding="utf-8", errors="replace"))
        if not head:
            continue
        base = bases.get(pass_number(path))
        if base:
            pairs.append((head, base))
    return pairs


def main() -> int:
    global DEFAULT_THRESHOLD_PERCENT

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readme", type=Path, default=Path("README.md"))
    parser.add_argument("--output-dir", type=Path, default=Path("benchmark-output"))
    parser.add_argument("--runs", nargs="+", type=Path, required=True)
    parser.add_argument(
        "--base-runs",
        nargs="+",
        type=Path,
        help="base-commit passes measured on the same runner; paired with head passes by pass number",
    )
    parser.add_argument("--base-commit", default="")
    parser.add_argument("--commit", default="")
    parser.add_argument("--run-url", default="")
    parser.add_argument("--runner", default="GitHub Actions ubuntu-24.04 (GCC 14, Release)")
    parser.add_argument("--threshold", type=float, default=DEFAULT_THRESHOLD_PERCENT)
    args = parser.parse_args()

    DEFAULT_THRESHOLD_PERCENT = args.threshold

    run_metrics = load_runs(args.runs)
    if not run_metrics:
        print("No benchmark metrics were found in the supplied logs", file=sys.stderr)
        return 1

    current = median_metrics(run_metrics)
    readme_block = render_readme_block(
      current, args.commit, args.run_url, args.runner, args.base_commit
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "summary.md").write_text(readme_block + "\n", encoding="utf-8", newline="\n")

    regressions: list[dict[str, object]] = []
    significant: list[str] = []
    comparison_text = ""
    if args.base_runs:
        pairs = load_pairs(args.runs, args.base_runs)
        if not pairs:
            print(
                "No usable base/head pass pairs were found: README.md left unchanged and "
                "same-job A/B regression detection was skipped",
                file=sys.stderr,
            )
        else:
            heads = [head for head, _ in pairs]
            bases = [base for _, base in pairs]
            significant = significant_changes(heads, bases)
            regressions = find_regressions(heads, bases)
            comparison_text = render_comparison(
              heads, bases, args.commit, args.base_commit, args.run_url, significant
            )
            print(f"Paired {len(pairs)} head/base pass(es).")
    else:
        print(
            "No --base-runs supplied: README.md left unchanged and same-job A/B regression "
            "detection was skipped",
            file=sys.stderr,
        )

    if significant:
        # Preserve the line endings of README.md while replacing the generated block.
        with args.readme.open("r", encoding="utf-8", newline="") as readme_file:
            readme_text = readme_file.read()
        readme_text = replace_readme_block(readme_text, readme_block)
        with args.readme.open("w", encoding="utf-8", newline="") as readme_file:
            readme_file.write(readme_text)
        print("README.md refreshed: " + "; ".join(significant))
    elif comparison_text:
        print("No significant change between base and head on this runner: README.md left unchanged.")
    else:
        print("No same-job comparison available: README.md left unchanged.")

    regression_text = render_regressions(
      regressions, args.commit, args.run_url, args.base_commit
    )
    (args.output_dir / "regressions.md").write_text(regression_text, encoding="utf-8", newline="\n")
    (args.output_dir / "ab-comparison.md").write_text(comparison_text, encoding="utf-8", newline="\n")

    print(
        f"Parsed {len(current)} metrics from {len(run_metrics)} run(s); "
        f"{len(regressions)} regression(s)."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
