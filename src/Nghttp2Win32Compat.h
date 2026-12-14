/*
MIT License

Copyright (c) 2026 Alexandre GARCIN

Permission is hereby granted, free of charge, to any person obtaining a copy
of this software and associated documentation files (the "Software"), to deal
in the Software without restriction, including without limitation the rights
to use, copy, modify, merge, publish, distribute, sublicense, and/or sell
copies of the Software, and to permit persons to whom the Software is
furnished to do so, subject to the following conditions:

The above copyright notice and this permission notice shall be included in all
copies or substantial portions of the Software.

THE SOFTWARE IS PROVIDED "AS IS", WITHOUT WARRANTY OF ANY KIND, EXPRESS OR
IMPLIED, INCLUDING BUT NOT LIMITED TO THE WARRANTIES OF MERCHANTABILITY,
FITNESS FOR A PARTICULAR PURPOSE AND NONINFRINGEMENT. IN NO EVENT SHALL THE
AUTHORS OR COPYRIGHT HOLDERS BE LIABLE FOR ANY CLAIM, DAMAGES OR OTHER
LIABILITY, WHETHER IN AN ACTION OF CONTRACT, TORT OR OTHERWISE, ARISING FROM,
OUT OF OR IN CONNECTION WITH THE SOFTWARE OR THE USE OR OTHER DEALINGS IN THE
SOFTWARE.
*/

#pragma once

/**
 * @file Nghttp2Win32Compat.h
 * @brief Supply the POSIX types nghttp2 expects, which its own build provides through `config.h`.
 *
 * nghttp2 is written against POSIX and relies on its build system for `ssize_t`. Compiling its
 * sources directly, as this project does to avoid its CMake project flipping `BUILD_SHARED_LIBS`
 * for every other dependency, leaves the type undefined and the header will not parse.
 *
 * Included with `/FI` on MSVC and `-include` elsewhere, so it applies before any nghttp2 header.
 */

#if defined(_WIN32)
#   include <basetsd.h>
#   include <stddef.h>

#   if defined(__cplusplus)
using ssize_t = SSIZE_T;
#   else
typedef SSIZE_T ssize_t;
#   endif
#endif
