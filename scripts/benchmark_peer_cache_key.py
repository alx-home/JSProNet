#!/usr/bin/env python3
"""
Compute the cache key of the prebuilt `transport_peer_benchmark` executable.

The Benchmark workflow restores the executable produced by an earlier run when nothing that is
compiled into it changed, instead of fetching the peer libraries and rebuilding them. The key is a
SHA-256 over every effective input:

  * `tests/PeerBenchmark.cpp` (the comparison harness),
  * `CMakeLists.txt` and `cmake/PeerBenchmarkDependencies.cmake` (peer pins and build wiring),
  * JSProNet headers and sources under `include/` and `src/`,
  * the pinned JSProCpp revision (declared in `CMakeLists.txt`),
  * the fixed toolchain/platform string: Ubuntu 24.04, x86_64, GCC 14, Release, configure flags.

Documentation, workflow files and other tests are deliberately excluded: touching them must not
invalidate the executable. Output is GitHub Actions friendly (`key=...`, `hash=...`, plus a
`metadata.json` when `--metadata` is given).

No third-party packages are required: only Python 3's standard library.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import platform
import re
import subprocess
import sys
from pathlib import Path

KEY_PREFIX = "benchmark-peer-Linux-X64-ubuntu24.04-gcc14"
# Every configure option that changes the bytes compiled into transport_peer_benchmark.
CONFIGURE_FLAGS = (
    "CMAKE_BUILD_TYPE=Release",
    "JSPRONET_BUILD_TESTS=OFF",
    "JSPRONET_COMPRESSION=zlib",
    "JSPRONET_BROTLI=ON",
    "JSPRONET_BUILD_PEER_BENCHMARK=ON",
    "JSPRONET_CLANG_TIDY=OFF",
    "JSPRONET_CLANGD=OFF",
    "JSPROCPP_BUILD_TESTS=OFF",
)
INCLUDED_SOURCES = ("tests/PeerBenchmark.cpp", "CMakeLists.txt",
                    "cmake/PeerBenchmarkDependencies.cmake")
INCLUDED_TREES = (("include", (".h", ".hpp", ".hh", ".hxx", ".inl")),
                  ("src", (".h", ".hpp", ".hh", ".hxx", ".c", ".cc", ".cpp", ".cxx")))
JSPROCPP_TAG = re.compile(
    r"FetchContent_Declare\(jsprocpp\s+GIT_REPOSITORY\s+\S+\s+GIT_TAG\s+([0-9a-f]{40})", re.S)
PEER_COMMIT = re.compile(
    r'set\(JSPRONET_PEER_[A-Z0-9_]+_COMMIT\s+([0-9a-f]{40})\)')


def compiler_version(compiler: str) -> str:
    """Version string of the compiler that builds the executable (first line of --version)."""
    try:
        result = subprocess.run(
            [compiler, "--version"], capture_output=True, text=True, check=False, timeout=15
        )
        if result.returncode == 0 and result.stdout:
            return result.stdout.splitlines()[0].strip()
    except (OSError, subprocess.SubprocessError):
        pass
    return "unknown"


def tree_files(root: Path) -> list[Path]:
    """Every source/header file compiled into JSProNet, sorted for determinism."""
    files: list[Path] = []
    for directory, suffixes in INCLUDED_TREES:
        base = root / directory
        if not base.is_dir():
            continue
        for path in sorted(base.rglob("*")):
            if path.is_file() and path.suffix in suffixes:
                files.append(path)
    return files


def snapshot(root: Path) -> list[tuple[str, bytes]]:
    """Relative path and bytes of every input that affects the executable."""
    entries: list[tuple[str, bytes]] = []
    for relative in INCLUDED_SOURCES:
        path = root / relative
        if path.is_file():
            entries.append((relative, path.read_bytes()))
    for path in tree_files(root):
        entries.append((path.relative_to(root).as_posix(), path.read_bytes()))
    return entries


def compute_hash(root: Path, compiler: str = "gcc-14", platform_string: str | None = None) -> tuple[str, list[str]]:
    """SHA-256 over all effective inputs, and the list of included paths."""
    digest = hashlib.sha256()
    included: list[str] = []
    for name, payload in snapshot(root):
        # Length-prefixed framing so concatenated files cannot collide with different splits.
        digest.update(name.encode("utf-8"))
        digest.update(b"\0")
        digest.update(str(len(payload)).encode("ascii"))
        digest.update(b"\0")
        digest.update(payload)
        included.append(name)

    cmake_text = (
        root / "CMakeLists.txt").read_text(encoding="utf-8", errors="replace")
    jsprocpp = JSPROCPP_TAG.search(cmake_text)
    digest.update(b"\0jsprocpp:" + (jsprocpp.group(1)
                  if jsprocpp else "unknown").encode("ascii"))

    manifest = (root / "cmake" / "PeerBenchmarkDependencies.cmake").read_text(
        encoding="utf-8", errors="replace")
    digest.update(
        b"\0peers:" + ",".join(sorted(PEER_COMMIT.findall(manifest))).encode("ascii"))

    plat = platform_string or f"{platform.system()} {platform.machine()}"
    digest.update(b"\0platform:" + plat.encode("utf-8"))
    digest.update(b"\0compiler:" + compiler_version(compiler).encode("utf-8"))
    digest.update(b"\0flags:" + " ".join(CONFIGURE_FLAGS).encode("utf-8"))
    return digest.hexdigest(), included


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--root", type=Path,
                        default=Path(__file__).resolve().parent.parent)
    parser.add_argument("--compiler", default="gcc-14")
    parser.add_argument("--platform", default="Linux x86_64")
    parser.add_argument("--metadata", type=Path,
                        help="write key metadata as JSON")
    args = parser.parse_args()

    digest, included = compute_hash(args.root, args.compiler, args.platform)
    key = f"{KEY_PREFIX}-{digest[:24]}"
    print(f"hash={digest}")
    print(f"key={key}")
    print(f"files={len(included)}")
    if args.metadata:
        metadata = {
            "key": key,
            "hash": digest,
            "compiler": compiler_version(args.compiler),
            "platform": args.platform,
            "configure_flags": list(CONFIGURE_FLAGS),
            "inputs": included,
        }
        args.metadata.write_text(json.dumps(
            metadata, indent=2) + "\n", encoding="utf-8", newline="\n")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
