#!/bin/bash -eu
# Copyright 2026 Alexandre GARCIN
#
# Licensed under the Apache License, Version 2.0 (the "License");
# you may not use this file except in compliance with the License.
# You may obtain a copy of the License at
#
#      http://www.apache.org/licenses/LICENSE-2.0
#
# Unless required by applicable law or agreed to in writing, software
# distributed under the License is distributed on an "AS IS" BASIS,
# WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
# See the License for the specific language governing permissions and
# limitations under the License.
#
################################################################################
# ClusterFuzzLite build script for alx-home/JSProNet.
#
# The four harnesses live in fuzz/ and the seed corpus in .clusterfuzzlite/corpus; this script
# configures the library with the ClusterFuzzLite toolchain and links each harness against
# $LIB_FUZZING_ENGINE.

# The OSS-Fuzz toolchain exports CXXFLAGS with -stdlib=libc++; its libc++ lacks the C++23
# std::move_only_function used by JSProCpp, so build against the image's libstdc++.
CXXFLAGS="${CXXFLAGS//-stdlib=libc++/}"
CXXFLAGS="$CXXFLAGS -static-libstdc++ -Wno-unused-command-line-argument"

cd "$SRC/jspronet"

BUILD_DIR="$WORK/jspronet-build"
cmake -S . -B "$BUILD_DIR" -G Ninja \
  -DCMAKE_BUILD_TYPE=RelWithDebInfo \
  -DCMAKE_C_COMPILER="$CC" \
  -DCMAKE_CXX_COMPILER="$CXX" \
  -DCMAKE_C_FLAGS="$CFLAGS" \
  -DCMAKE_CXX_FLAGS="$CXXFLAGS" \
  -DJSPRONET_BUILD_TESTS=OFF \
  -DJSPRONET_BUILD_EXAMPLES=OFF \
  -DJSPRONET_BUILD_FUZZERS=ON \
  -DJSPRONET_OSSFUZZ=ON \
  -DJSPRONET_CLANG_TIDY=OFF \
  -DJSPRONET_CLANGD=OFF \
  -DOPENSSL_USE_STATIC_LIBS=ON

HARNESSES=(
  FuzzHttpRequestParser
  FuzzWebSocketHandshake
  FuzzWebSocketProtocol
  FuzzSecurityParsers
)

for harness in "${HARNESSES[@]}"; do
  cmake --build "$BUILD_DIR" --target "$harness" -j"$(nproc)"
  cp "$BUILD_DIR/$harness" "$OUT/$harness"
done

# One seed corpus archive per target. The corpus lives outside fuzz/corpus because that path is
# stored as Git LFS pointers, while ClusterFuzzLite clones the repository without git-lfs.
CORPUS="$SRC/jspronet/.clusterfuzzlite/corpus"
for harness in "${HARNESSES[@]}"; do
  case "$harness" in
    FuzzHttpRequestParser)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$CORPUS"/http-*.bin > /dev/null
      ;;
    FuzzWebSocketHandshake)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$CORPUS"/ws-handshake-*.bin > /dev/null
      ;;
    FuzzWebSocketProtocol)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$CORPUS"/ws-frame-*.bin > /dev/null
      ;;
    FuzzSecurityParsers)
      zip -j "$OUT/${harness}_seed_corpus.zip" "$CORPUS"/security-*.bin > /dev/null
      ;;
  esac
done
