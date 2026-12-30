# ClusterFuzzLite seed corpus

This directory is the seed corpus consumed by `.clusterfuzzlite/build.sh`.

The same seeds are mirrored in `fuzz/corpus/`, which is stored as Git LFS pointers. ClusterFuzzLite
clones the repository without `git-lfs`, so it would otherwise receive pointer files rather than
inputs; keeping the real bytes here makes the seed corpus available to ClusterFuzzLite runs.

- `http-*.bin` → `FuzzHttpRequestParser`
- `ws-handshake-*.bin` → `FuzzWebSocketHandshake`
- `ws-frame-*.bin` → `FuzzWebSocketProtocol`
- `security-*.bin` → `FuzzSecurityParsers`
