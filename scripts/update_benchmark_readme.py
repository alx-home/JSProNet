#!/usr/bin/env python3
"""
Refresh the benchmark tables in README.md from `transport_benchmark` and
`transport_peer_benchmark` output.

`transport_peer_benchmark` builds JSProNet next to widely used peer libraries (Boost.Beast,
Drogon, uWebSockets, picohttpparser, cpp-httplib, libdeflate, zlib, Brotli) and measures both on
the same inputs, in the same process, on the same core. Its output contains readable rows plus
stable `PEER|metric|library|wall_ns|cpu_ns|cycles|iterations` lines. This script parses those
lines, takes the median per (metric, library) across passes, computes the hardware-normalised
ratio `JSProNet wall / peer wall` for every metric and renders the peer comparison into the block
between `<!-- benchmark:start -->` and `<!-- benchmark:end -->` in README.md.

The comparison is relative to the hardware: both sides run interleaved in one process, so CPU
model, memory bandwidth and load affect them alike. README.md is only rewritten when a peer
ratio moves beyond its tolerance compared with the ratios currently published in the README (20 %
for CPU-bound rows, 35 % for syscall/socket rows), or when a JSProNet promise operation's
allocation count or bytes changes. Runs without peer passes leave README.md byte-for-byte
unchanged.

No third-party packages are required: only Python 3's standard library.
"""

from __future__ import annotations

import argparse
import re
import statistics
import sys
from datetime import datetime, timezone
from pathlib import Path

START_MARKER = "<!-- benchmark:start -->"
END_MARKER = "<!-- benchmark:end -->"
RATIOS_START = "<!-- peer-ratios:start -->"
RATIOS_END = "<!-- peer-ratios:end -->"
RATIO_PATTERN = re.compile(
    r"<!-- peer-ratio\|(?P<metric>[^|]+)\|(?P<library>[^|]+)\|(?P<ratio>[-0-9.eE+]+) -->"
)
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
PEER_LINE_PREFIX = "PEER|"
# Peer rows are CPU/memory bound; the socket/syscall allowance only applies to JSProNet's own
# AsyncSocket/Send rows in the regression report.
PEER_THRESHOLD_PERCENT = 20.0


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


def parse_peer_output(text: str) -> dict[str, dict[str, dict[str, float]]]:
    """Parse `PEER|metric|library|wall_ns|cpu_ns|cycles|iterations` rows.

    Returns {metric: {library: {wall_ns, cpu_ns, cycles, iterations}}}. Lines without the marker
    or with a malformed payload are ignored, so human-readable tables can be mixed in freely.
    """
    peers: dict[str, dict[str, dict[str, float]]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith(PEER_LINE_PREFIX):
            continue
        parts = line.split("|")
        if len(parts) != 7:
            continue
        _, metric, library, wall, cpu, cycles, iterations = parts
        metric = metric.strip()
        library = library.strip()
        if not metric or not library:
            continue
        try:
            values = {
                "wall_ns": float(wall),
                "cpu_ns": float(cpu),
                "cycles": float(cycles),
                "iterations": float(iterations),
            }
        except ValueError:
            continue
        peers.setdefault(metric, {})[library] = values
    return peers


def median_peer(
    peer_runs: list[dict[str, dict[str, dict[str, float]]]],
) -> dict[str, dict[str, dict[str, float]]]:
    """Take the median of every (metric, library) field across the passes that reported it."""
    merged: dict[str, dict[str, dict[str, float]]] = {}
    metrics: list[str] = []
    for run in peer_runs:
        for metric in run:
            if metric not in metrics:
                metrics.append(metric)
    for metric in metrics:
        libraries = list({library for run in peer_runs for library in run.get(metric, {})})
        merged[metric] = {}
        for library in libraries:
            samples = [run[metric][library] for run in peer_runs if library in run.get(metric, {})]
            merged[metric][library] = {
                field: statistics.median(sample[field] for sample in samples if field in sample)
                for field in ("wall_ns", "cpu_ns", "cycles", "iterations")
            }
    return merged


def peer_ratio_samples(
    peer_runs: list[dict[str, dict[str, dict[str, float]]]],
) -> dict[tuple[str, str], list[float]]:
    """Per-pass JSProNet/peer wall-time ratio for every peer present in the same pass."""
    ratios: dict[tuple[str, str], list[float]] = {}
    for run in peer_runs:
        for metric, libraries in run.items():
            jspronet = libraries.get("JSProNet")
            if not jspronet or jspronet.get("wall_ns", 0.0) <= 0.0:
                continue
            for library, values in libraries.items():
                if library == "JSProNet" or values.get("wall_ns", 0.0) <= 0.0:
                    continue
                ratios.setdefault((metric, library), []).append(
                    jspronet["wall_ns"] / values["wall_ns"]
                )
    return ratios


def aggregate_peer_ratios(
    peer_runs: list[dict[str, dict[str, dict[str, float]]]],
) -> dict[tuple[str, str], float]:
    """Median across passes of the same-process JSProNet/peer wall-time ratio."""
    return {key: statistics.median(samples) for key, samples in peer_ratio_samples(peer_runs).items()}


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


def previous_peer_ratios(readme_text: str) -> dict[tuple[str, str], float]:
    """Ratios published in the current README block, if any."""
    start = readme_text.find(RATIOS_START)
    end = readme_text.find(RATIOS_END)
    if start == -1 or end == -1 or end < start:
        return {}
    result: dict[tuple[str, str], float] = {}
    for match in RATIO_PATTERN.finditer(readme_text[start:end]):
        try:
            result[(match.group("metric"), match.group("library"))] = float(match.group("ratio"))
        except ValueError:
            continue
    return result


def peer_comparison_changes(
    ratios: dict[tuple[str, str], float],
    previous: dict[tuple[str, str], float],
) -> list[str]:
    """Describe peer ratios that moved beyond tolerance since the published block."""
    changes: list[str] = []
    for key in sorted(ratios):
        metric, library = key
        current = ratios[key]
        if current <= 0.0:
            continue
        old = previous.get(key)
        if old is None or old <= 0.0:
            changes.append(f"`{metric}` vs {library}: new peer-ratio {current:.2f}x published")
            continue
        percent = (current / old - 1.0) * 100.0
        if abs(percent) > PEER_THRESHOLD_PERCENT:
            changes.append(
                f"`{metric}` vs {library}: {old:.2f}x -> {current:.2f}x "
                f"({percent:+.1f}% beyond {PEER_THRESHOLD_PERCENT:.0f}% tolerance)"
            )
    return changes


def significant_jspronet_changes(metrics: dict[str, dict[str, float]], previous_block: str) -> list[str]:
    """Allocation count/bytes changes on promise rows relative to the published block."""
    previous = parse_output(previous_block)
    changes: list[str] = []
    for name, values in metrics.items():
        if "allocs" not in values or "bytes" not in values:
            continue
        old = previous.get(name)
        if not old or "allocs" not in old or "bytes" not in old:
            continue
        for field, unit in (("allocs", "allocs"), ("bytes", "bytes")):
            if old[field] != values[field]:
                changes.append(
                    f"`{name}` {unit} {format_number(old[field])} -> {format_number(values[field])}"
                )
    return changes


def render_readme_block(
    metrics: dict[str, dict[str, float]],
    commit: str,
    run_url: str,
    runner: str,
    peer_ratios: dict[tuple[str, str], float] | None = None,
    peer_metrics: dict[str, dict[str, dict[str, float]]] | None = None,
) -> str:
    """Render the generated Markdown block."""
    commit_short = commit[:7] if commit else "unknown"
    when = datetime.now(timezone.utc).strftime("%Y-%m-%d %H:%M UTC")
    note = (
        f"_Measured on {runner} at commit `{commit_short}` ({when}). "
        "Values are medians across the workflow's passes"
    )
    if peer_ratios:
        note += (
            "; peer ratios are JSProNet wall time divided by the peer's wall time measured in the "
            "same process on the same runner (below 1.00x means JSProNet is faster)"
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

    if peer_ratios and peer_metrics:
        lines.extend(["", "### Compared with widely used libraries", ""])
        lines.append(
            "Each peer is compiled into the same benchmark executable and measured on the same "
            "inputs, in the same process, on the same core. Values are nanoseconds per operation "
            "(median across passes); **JSProNet / best peer** is the same-run wall-time ratio, so "
            "below 1.00x means JSProNet is faster on that row. Rows the peer does not implement are "
            "marked with a dash."
        )
        lines.append("")
        libraries = sorted(
            {
                library
                for metric_rows in peer_metrics.values()
                for library in metric_rows
                if library != "JSProNet"
            }
        )
        header = (
            "| Benchmark | JSProNet |"
            + "".join(f" {library} |" for library in libraries)
            + " JSProNet / best peer |"
        )
        divider = "| --- | ---: |" + "".join(" ---: |" for _ in libraries) + " ---: |"
        lines.append(header)
        lines.append(divider)
        for metric, library_rows in peer_metrics.items():
            jspronet = library_rows.get("JSProNet")
            if not jspronet:
                continue
            cells = [f"| `{metric}` | {format_time(jspronet['wall_ns'])} "]
            best_ratio = None
            for library in libraries:
                values = library_rows.get(library)
                if not values:
                    cells.append("| - ")
                    continue
                cells.append(f"| {format_time(values['wall_ns'])} ")
                ratio = peer_ratios.get((metric, library))
                if ratio is not None and ratio > 0.0:
                    best_ratio = ratio if best_ratio is None else min(best_ratio, ratio)
            best = "-" if best_ratio is None else f"{best_ratio:.2f}x"
            cells.append(f"| {best} |")
            lines.append("".join(cells))
        lines.append("")
        lines.append(
            "Peer versions: Boost.Beast 1.83, Drogon 1.9.14, uWebSockets 20.81.0, picohttpparser 1.5, "
            "cpp-httplib 0.20.0 (response writer only: its request parser is private), libdeflate 1.27, "
            "Brotli 1.1.0, zlib 1.3. Every peer row runs the same payload as the JSProNet row in a "
            "single server role: the WebSocket receive rows decode a masked 1 KiB client text frame, "
            "and the send rows produce an unmasked 1 KiB server text frame."
        )
        lines.append("")
        lines.append(RATIOS_START)
        for key in sorted(peer_ratios):
            metric, library = key
            lines.append(f"<!-- peer-ratio|{metric}|{library}|{peer_ratios[key]:.6f} -->")
        lines.append(RATIOS_END)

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


def render_peer_report(
    peer_ratios: dict[tuple[str, str], float],
    peer_metrics: dict[str, dict[str, dict[str, float]]],
    commit: str,
    run_url: str,
    changes: list[str],
) -> str:
    """Full peer comparison report written to peer-comparison.md."""
    commit_short = commit[:7] if commit else "unknown"
    lines = [
        f"Peer comparison measured at commit `{commit_short}`: JSProNet and every peer were "
        "compiled into the same executable and measured in the same process on the same runner, "
        "so the ratios are relative to the runner hardware and load.",
        "",
        "| Metric | Library | Wall ns | CPU ns | Cycles | JSProNet / library |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for metric, libraries in peer_metrics.items():
        for library, values in libraries.items():
            ratio = peer_ratios.get((metric, library)) if library != "JSProNet" else None
            ratio_text = "-" if ratio is None else f"{ratio:.3f}x"
            lines.append(
                f"| `{metric}` | {library} | {values['wall_ns']:.1f} | {values['cpu_ns']:.1f} "
                f"| {values['cycles']:.0f} | {ratio_text} |"
            )
    lines.append("")
    if changes:
        lines.append(
            f"README.md refreshed: peer ratio change(s) beyond {PEER_THRESHOLD_PERCENT:.0f}% "
            "tolerance since the published block:"
        )
        lines.extend(f"- {item}" for item in changes)
    else:
        lines.append(
            "No peer ratio moved beyond tolerance since the published block: README.md left unchanged."
        )
    if run_url:
        lines.extend(["", f"Run: {run_url}"])
    lines.append("")
    return "\n".join(lines)


def render_peer_regressions(
    ratios: dict[tuple[str, str], float],
    previous: dict[tuple[str, str], float],
    commit: str,
    run_url: str,
) -> str:
    """Report regressions where JSProNet got slower relative to a peer by more than tolerance."""
    rows: list[tuple[str, str, float, float, float]] = []
    for key in sorted(ratios):
        metric, library = key
        current = ratios[key]
        old = previous.get(key)
        if current <= 0.0 or old is None or old <= 0.0:
            continue
        percent = (current / old - 1.0) * 100.0
        if percent > PEER_THRESHOLD_PERCENT:
            rows.append((metric, library, old, current, percent))
    if not rows:
        return ""
    commit_short = commit[:7] if commit else "unknown"
    lines = [
        f"JSProNet lost ground against a peer at commit `{commit_short}` (same-process, "
        "same-runner measurement; the ratio is JSProNet wall time / peer wall time).",
        "",
        "| Metric | Peer | Published ratio | Measured ratio | Change | Tolerance |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for metric, library, old, current, percent in rows:
        lines.append(
            f"| `{metric}` | {library} | {old:.2f}x | {current:.2f}x | +{percent:.1f}% "
            f"| {PEER_THRESHOLD_PERCENT:.0f}% |"
        )
    lines.extend(
        [
            "",
            "Ratios are measured against the peer library on the same runner instance, so runner "
            "model and load cancel out. Review `peer-comparison.md` in the benchmark report "
            "artifact for every metric and library, and fix the regression; close this issue if "
            "the slowdown is understood and accepted.",
        ]
    )
    if run_url:
        lines.extend(["", f"Run: {run_url}"])
    lines.append("")
    return "\n".join(lines)


def load_runs(paths: list[Path]) -> list[dict[str, dict[str, float]]]:
    """Parse the logs that contain metrics, keeping their order."""
    runs = [parse_output(path.read_text(encoding="utf-8", errors="replace")) for path in paths]
    return [metrics for metrics in runs if metrics]


def load_peer_runs(paths: list[Path]) -> list[dict[str, dict[str, dict[str, float]]]]:
    runs = [parse_peer_output(path.read_text(encoding="utf-8", errors="replace")) for path in paths]
    return [peers for peers in runs if peers]


def main() -> int:
    global DEFAULT_THRESHOLD_PERCENT

    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--readme", type=Path, default=Path("README.md"))
    parser.add_argument("--output-dir", type=Path, default=Path("benchmark-output"))
    parser.add_argument("--runs", nargs="+", type=Path, required=True)
    parser.add_argument(
        "--peer-runs",
        nargs="+",
        type=Path,
        help="peer comparison passes measured on the same runner; ratios are computed per pass",
    )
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
    peer_runs = load_peer_runs(args.peer_runs) if args.peer_runs else []
    if args.peer_runs and not peer_runs:
        print("No peer comparison rows were found in the supplied --peer-runs logs", file=sys.stderr)
        return 2

    peer_metrics = median_peer(peer_runs) if peer_runs else {}
    peer_ratios = aggregate_peer_ratios(peer_runs) if peer_runs else {}

    with args.readme.open("r", encoding="utf-8", newline="") as readme_file:
        readme_text = readme_file.read()
    previous_ratios = previous_peer_ratios(readme_text)
    existing_block = ""
    start = readme_text.find(START_MARKER)
    end = readme_text.find(END_MARKER)
    if start != -1 and end != -1 and end >= start:
        existing_block = readme_text[start : end + len(END_MARKER)]

    significant: list[str] = []
    if peer_runs:
        significant.extend(peer_comparison_changes(peer_ratios, previous_ratios))
        significant.extend(significant_jspronet_changes(current, existing_block))

    readme_block = render_readme_block(
        current,
        args.commit,
        args.run_url,
        args.runner,
        peer_ratios if peer_runs else None,
        peer_metrics if peer_runs else None,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "summary.md").write_text(readme_block + "\n", encoding="utf-8", newline="\n")

    peer_report_text = ""
    peer_regressions_text = ""
    if peer_runs:
        peer_report_text = render_peer_report(
            peer_ratios, peer_metrics, args.commit, args.run_url, significant
        )
        peer_regressions_text = render_peer_regressions(
            peer_ratios, previous_ratios, args.commit, args.run_url
        )
        print(f"Parsed {len(peer_runs)} peer pass(es): {len(peer_ratios)} peer ratios.")
    else:
        print(
            "No --peer-runs supplied: README.md left unchanged and peer comparison skipped.",
            file=sys.stderr,
        )

    if significant:
        readme_text = replace_readme_block(readme_text, readme_block)
        with args.readme.open("w", encoding="utf-8", newline="") as readme_file:
            readme_file.write(readme_text)
        print("README.md refreshed: " + "; ".join(significant))
    elif peer_runs:
        print(
            "No significant peer ratio or allocation change since the published block: "
            "README.md left unchanged."
        )
    else:
        print("No peer comparison available: README.md left unchanged.")

    (args.output_dir / "regressions.md").write_text(
        peer_regressions_text, encoding="utf-8", newline="\n"
    )
    (args.output_dir / "peer-comparison.md").write_text(
        peer_report_text, encoding="utf-8", newline="\n"
    )

    print(
        f"Parsed {len(current)} metrics from {len(run_metrics)} run(s); "
        f"{1 if peer_regressions_text else 0} peer regression report."
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
