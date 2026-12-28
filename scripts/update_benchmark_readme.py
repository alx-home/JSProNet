#!/usr/bin/env python3
"""
Refresh the benchmark tables in docs/PERFORMANCE.md from `transport_benchmark` and
`transport_peer_benchmark` output.

`transport_peer_benchmark` builds JSProNet next to widely used peer libraries (Boost.Beast,
Drogon, uWebSockets, picohttpparser, cpp-httplib, libdeflate, zlib, Brotli) and measures both on
the same inputs, in the same process, on the same core. Its output contains readable rows plus
`PEER|metric|library|wall_ns|cpu_ns|cycles|iterations|rounds|ghz` lines (older logs with only the
first seven fields, or the intermediate ten-field layout, are still accepted) and a final `PASS|ok`
or `PASS|unstable` line. A pass whose rounds were mostly cut short by the wall-time cap is
ignored. This script parses those lines, takes the median per (metric, library) across passes,
computes the hardware-normalised ratio `JSProNet wall / peer wall` for every metric and renders
the peer comparison into the block between `<!-- benchmark:start -->` and `<!-- benchmark:end -->`
in docs/PERFORMANCE.md (overridable with `--page`). Each `wall_ns` is already the median of the row's per-round minimum batch times
reported by the executable; this script takes the median of those across passes.

The comparison is relative to the hardware: both sides run interleaved in one process, so CPU
model, memory bandwidth and load affect them alike. docs/PERFORMANCE.md is only rewritten when a
peer metric's ratio against the fastest peer (the largest `JSProNet / peer` ratio, i.e. the
smallest peer wall time) moves beyond tolerance (20 % and at least 0.05x in absolute terms, so
a far-ahead ratio such as 0.09x -> 0.13x does not churn the table) compared with the ratios
currently published in the page, or when a JSProNet promise operation's allocation count or
bytes changes. Gating on the fastest peer per metric rather than on every peer keeps runner
microarchitecture noise on rows where JSProNet is far ahead of a particular peer (large ratios
such as Boost.Beast response serialization) from churning the page. Runs without peer passes
leave the page byte-for-byte unchanged.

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
# A ratio far below 1 (JSProNet already many times faster than the fastest peer) can move by a
# large percentage while the absolute change is tiny and irrelevant to the comparison; require a
# minimum absolute ratio move as well.
PEER_MIN_ABSOLUTE_CHANGE = 0.05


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
    """Parse `PEER|metric|library|wall_ns|cpu_ns|cycles|iterations[|batches|spread|ghz]` rows.

    Returns {metric: {library: {wall_ns, cpu_ns, cycles, iterations}}}. A pass marked
    `PASS|unstable` by the benchmark executable is ignored entirely: its rows are not reliable
    enough to contribute to the median. Lines without the marker or with a malformed payload are
    ignored, so human-readable tables can be mixed in freely.
    """
    if any(line.strip().startswith("PASS|unstable") for line in text.splitlines()):
        return {}
    peers: dict[str, dict[str, dict[str, float]]] = {}
    for raw_line in text.splitlines():
        line = raw_line.strip()
        if not line.startswith(PEER_LINE_PREFIX):
            continue
        parts = line.split("|")
        if len(parts) not in (7, 9, 10):
            continue
        _, metric, library, wall, cpu, cycles, iterations = parts[:7]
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


def previous_peer_ratios(page_text: str) -> dict[tuple[str, str], float]:
    """Ratios published in the current benchmark block, if any."""
    start = page_text.find(RATIOS_START)
    end = page_text.find(RATIOS_END)
    if start == -1 or end == -1 or end < start:
        return {}
    result: dict[tuple[str, str], float] = {}
    for match in RATIO_PATTERN.finditer(page_text[start:end]):
        try:
            result[(match.group("metric"), match.group("library"))] = float(match.group("ratio"))
        except ValueError:
            continue
    return result


def best_peer_ratios(
    ratios: dict[tuple[str, str], float],
) -> dict[str, tuple[float, str]]:
    """For each metric the largest JSProNet/peer ratio, i.e. the fastest peer's, and its library.

    A ratio is JSProNet wall time divided by peer wall time, so the peer with the smallest wall
    time produces the largest ratio (the hardest comparison for JSProNet on that metric).
    """
    best: dict[str, tuple[float, str]] = {}
    for (metric, library), ratio in ratios.items():
        if ratio <= 0.0:
            continue
        current = best.get(metric)
        if current is None or ratio > current[0]:
            best[metric] = (ratio, library)
    return best


def peer_comparison_changes(
    ratios: dict[tuple[str, str], float],
    previous: dict[tuple[str, str], float],
) -> list[str]:
    """Describe metrics whose ratio against the fastest peer moved beyond tolerance.

    Every peer is still measured and reported per pass; gating uses the fastest peer per metric
    (the largest ratio, i.e. the smallest peer wall time) because that is the competitive
    reference published as "JSProNet / best peer". On rows where JSProNet is many times faster
    than a particular library its tiny ratio is very sensitive to runner microarchitecture, so
    only the hardest comparison drives gating.
    """
    current_best = best_peer_ratios(ratios)
    previous_best = best_peer_ratios(previous)
    changes: list[str] = []
    for metric in sorted(current_best):
        current, library = current_best[metric]
        old = previous_best.get(metric)
        if old is None:
            changes.append(f"`{metric}`: new best peer {library} at {current:.2f}x published")
            continue
        old_ratio, old_library = old
        percent = (current / old_ratio - 1.0) * 100.0
        if abs(percent) > PEER_THRESHOLD_PERCENT and abs(current - old_ratio) >= PEER_MIN_ABSOLUTE_CHANGE:
            peer_note = library if library == old_library else f"{library}, was {old_library}"
            changes.append(
                f"`{metric}` vs best peer ({peer_note}): {old_ratio:.2f}x -> {current:.2f}x "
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


def render_benchmark_block(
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
        lines.extend(["", "## Compared with widely used libraries", ""])
        lines.append(
            "Each peer is compiled into the same benchmark executable and measured on the same "
            "inputs, in the same process, on the same core. Cells are wall times in nanoseconds per "
            "operation (median across passes); **JSProNet / best peer** is `JSProNet wall / fastest "
            "peer wall` on that row (the fastest peer is the one with the smallest wall time), so "
            "below 1.00x means JSProNet beats every peer there. Columns a peer does not implement "
            "show a dash."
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
                    best_ratio = ratio if best_ratio is None else max(best_ratio, ratio)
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


def replace_benchmark_block(page_text: str, block: str) -> str:
    """Replace the generated block, preserving the file's line endings."""
    newline = "\r\n" if "\r\n" in page_text else "\n"
    block_text = block.replace("\n", newline)
    start = page_text.find(START_MARKER)
    end = page_text.find(END_MARKER)
    if start == -1 or end == -1 or end < start:
        raise ValueError(
            f"The benchmark page must contain {START_MARKER} ... {END_MARKER} around the tables"
        )

    return page_text[:start] + block_text + page_text[end + len(END_MARKER) :]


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
            f"The benchmark page refreshed: peer ratio change(s) beyond {PEER_THRESHOLD_PERCENT:.0f}% "
            "tolerance since the published block:"
        )
        lines.extend(f"- {item}" for item in changes)
    else:
        lines.append(
            "No peer ratio moved beyond tolerance since the published block: the benchmark page is left unchanged."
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
    """Report metrics where JSProNet got slower relative to the fastest peer beyond tolerance."""
    current_best = best_peer_ratios(ratios)
    previous_best = best_peer_ratios(previous)
    rows: list[tuple[str, str, str, float, float, float]] = []
    for metric in sorted(current_best):
        current, library = current_best[metric]
        old = previous_best.get(metric)
        if old is None:
            continue
        old_ratio, old_library = old
        percent = (current / old_ratio - 1.0) * 100.0
        if percent > PEER_THRESHOLD_PERCENT and (current - old_ratio) >= PEER_MIN_ABSOLUTE_CHANGE:
            rows.append((metric, library, old_library, old_ratio, current, percent))
    if not rows:
        return ""
    commit_short = commit[:7] if commit else "unknown"
    lines = [
        f"JSProNet lost ground against the fastest peer at commit `{commit_short}` (same-process, "
        "same-runner measurement; the ratio is JSProNet wall time / fastest peer wall time, so "
        "higher is worse).",
        "",
        "| Metric | Fastest peer | Published ratio | Measured ratio | Change | Tolerance |",
        "| --- | --- | ---: | ---: | ---: | ---: |",
    ]
    for metric, library, old_library, old_ratio, current, percent in rows:
        peer = library if library == old_library else f"{library} (was {old_library})"
        lines.append(
            f"| `{metric}` | {peer} | {old_ratio:.2f}x | {current:.2f}x | +{percent:.1f}% "
            f"| {PEER_THRESHOLD_PERCENT:.0f}% |"
        )
    lines.extend(
        [
            "",
            "Ratios are measured against the peer libraries on the same runner instance, so runner "
            "model and load largely cancel out. Review `peer-comparison.md` in the benchmark report "
            "artifact for every metric and library (including the peers behind the fastest one), "
            "and fix the regression; close this issue if the slowdown is understood and accepted.",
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
    parser.add_argument("--page", type=Path, default=Path("docs/PERFORMANCE.md"))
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

    with args.page.open("r", encoding="utf-8", newline="") as page_file:
        page_text = page_file.read()
    previous_ratios = previous_peer_ratios(page_text)
    existing_block = ""
    start = page_text.find(START_MARKER)
    end = page_text.find(END_MARKER)
    if start != -1 and end != -1 and end >= start:
        existing_block = page_text[start : end + len(END_MARKER)]

    significant: list[str] = []
    if peer_runs:
        significant.extend(peer_comparison_changes(peer_ratios, previous_ratios))
        significant.extend(significant_jspronet_changes(current, existing_block))

    page_block = render_benchmark_block(
        current,
        args.commit,
        args.run_url,
        args.runner,
        peer_ratios if peer_runs else None,
        peer_metrics if peer_runs else None,
    )

    args.output_dir.mkdir(parents=True, exist_ok=True)
    (args.output_dir / "summary.md").write_text(page_block + "\n", encoding="utf-8", newline="\n")

    peer_report_text = ""
    peer_regressions_text = ""
    if peer_runs:
        peer_report_text = render_peer_report(
            peer_ratios, peer_metrics, args.commit, args.run_url, significant
        )
        peer_regressions_text = render_peer_regressions(
            peer_ratios, previous_ratios, args.commit, args.run_url
        )
        print(
            f"Parsed {len(peer_runs)} stable peer pass(es) of {len(args.peer_runs)} supplied: "
            f"{len(peer_ratios)} peer ratios."
        )
    else:
        print(
            f"No --peer-runs supplied: {args.page} left unchanged and peer comparison skipped.",
            file=sys.stderr,
        )

    if significant:
        page_text = replace_benchmark_block(page_text, page_block)
        with args.page.open("w", encoding="utf-8", newline="") as page_file:
            page_file.write(page_text)
        print(f"{args.page} refreshed: " + "; ".join(significant))
    elif peer_runs:
        print(
            "No significant peer ratio or allocation change since the published block: "
            f"{args.page} left unchanged."
        )
    else:
        print(f"No peer comparison available: {args.page} left unchanged.")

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
