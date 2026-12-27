# Third-Party Notices & Acknowledgments

## Go Standard Library (`internal/text/sais.go`)

`internal/text/sais.go` adapts the pure-Go 32-bit induced-sorting suffix array
implementation (`index/suffixarray/sais.go` and 32-bit helpers from `sais2.go`)
from the Go standard library to operate on reusable workspace slices without
reflection or `unsafe` casts. It is governed by the Go Authors' BSD 3-Clause
License:

```text
Copyright 2019 The Go Authors. All rights reserved.

Redistribution and use in source and binary forms, with or without
modification, are permitted provided that the following conditions are
met:

   * Redistributions of source code must retain the above copyright
notice, this list of conditions and the following disclaimer.
   * Redistributions in binary form must reproduce the above
copyright notice, this list of conditions and the following disclaimer
in the documentation and/or other materials provided with the
distribution.
   * Neither the name of Google Inc. nor the names of its
contributors may be used to endorse or promote products derived from
this software without specific prior written permission.

THIS SOFTWARE IS PROVIDED BY THE COPYRIGHT HOLDERS AND CONTRIBUTORS
"AS IS" AND ANY EXPRESS OR IMPLIED WARRANTIES, INCLUDING, BUT NOT
LIMITED TO, THE IMPLIED WARRANTIES OF MERCHANTABILITY AND FITNESS FOR
A PARTICULAR PURPOSE ARE DISCLAIMED. IN NO EVENT SHALL THE COPYRIGHT
OWNER OR CONTRIBUTORS BE LIABLE FOR ANY DIRECT, INDIRECT, INCIDENTAL,
SPECIAL, EXEMPLARY, OR CONSEQUENTIAL DAMAGES (INCLUDING, BUT NOT
LIMITED TO, PROCUREMENT OF SUBSTITUTE GOODS OR SERVICES; LOSS OF USE,
DATA, OR PROFITS; OR BUSINESS INTERRUPTION) HOWEVER CAUSED AND ON ANY
THEORY OF LIABILITY, WHETHER IN CONTRACT, STRICT LIABILITY, OR TORT
(INCLUDING NEGLIGENCE OR OTHERWISE) ARISING IN ANY WAY OUT OF THE USE
OF THIS SOFTWARE, EVEN IF ADVISED OF THE POSSIBILITY OF SUCH DAMAGE.
```

## Algorithmic & Research Acknowledgments

`zd` is a clean-room pure-Go implementation drawing algorithmic inspiration from:

- **bsdiff** (Colin Percival, *"Naive differences of executable code"*, 2003) —
  approximate alignment across shifted pointer tables and bytewise difference
  coding (`zd` replaces `bsdiff`'s single-threaded suffix sort and dense `bzip2`
  stream with parallel 12-byte anchor tables, sampled ARM64/x86-64 branch
  pre-filtering, 64-bit SWAR zero-byte scoring, and 5-stream sparse residual
  decomposition).
- **FastCDC** (Wen Xia et al., USENIX ATC 2016) — normalized dual-mask 64-bit
  Gear-hash content-defined chunking.
- **rsync & zsync** (Andrew Tridgell & Paul Mackerras; Colin Phipps) — 2-party
  remote directory synchronization over SSH pipes and client-driven HTTP `Range`
  synchronization against static servers.
- **zz** (`github.com/townsendmerino/zz`, Apache-2.0) — zero-dependency SIMD
  `Cdf16` 16-lane rANS, table-Huffman `quick`, and SA-IS `BWT` internal entropy
  coding primitives.
