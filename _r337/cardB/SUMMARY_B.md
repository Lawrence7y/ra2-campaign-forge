# R337 Card B Summary - GetVersion global readers

Verdict: H1. The three GetVersion-derived globals at 0xb781d0, 0xb781cc, 0xb781c8 have zero decoded reader rows in the whole corpus outside their own writer instructions. No wider static consumer can be named from this corpus.

## Evidence

- Corpus: rows 1392706, parse failures 0, sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (match true).
- PE: sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (match true), image base 0x400000, .text VA 0x401000, raw 0x1000.
- IAT slot 0x7e1288 resolves to KERNEL32.dll GetVersion via pefile.
- Whole-corpus census: 0xb781d0 refs=1 reads=0 writes=1; 0xb781cc refs=1 reads=0 writes=1; 0xb781c8 refs=1 reads=0 writes=1. Ambiguous rows: 0.
- Exact reader counts after writer exclusion: 0 total. Reader list: NONE.
- Writer rows: 0x7cd84d mov dword ptr [0xb781d0], ecx; 0x7cd858 mov dword ptr [0xb781cc], ecx; 0x7cd861 mov dword ptr [0xb781c8], eax.
- Ret-bounded reader bodies: not applicable because reader count is zero. No body can be tested for heap-path or GetVersion-body overlap.
- PE anchors: writer encodings 890dd081b700 at VA 0x7cd84d file offset 0x3cd84d; 890dcc81b700 at VA 0x7cd858 file offset 0x3cd858; a3c881b700 at VA 0x7cd861 file offset 0x3cd861. Each appears exactly once in .text. Reader encodings 8b0dd081b700, 8b0dcc81b700, a1c881b700 appear zero times.
- PE 32-byte window hashes: 0x7cd84d 6d6c647e400debf161574fc8ae7e18648a88eba580478d255cd39e03e8248a7e; 0x7cd858 d97d9980419d43ded189a81dfdeb4ed829912a9e589a4ff32fb08ebc839fa736; 0x7cd861 ac4fb397883c68c341718de6aed3f201f796339efa7923cc3e56573a925e238c.
- Controls: both hashes match; row count matches 1392706; parse failures zero; each writer row unique in TSV; fake addresses 0x7cd84e, 0x7cd859, 0x7cd862 absent; each writer byte string unique; reader byte strings absent.

## Interpretation limits

H1 is supported only for decoded static rows and exact raw-byte encodings searched. No runtime execution-order claim is made. No causal claim from stored values to HeapCreate flags is made because no decoded data path from a reader exists.

## Files

- evidence.py: one bounded TSV streaming pass, bounded PE byte reads, pefile imports only.
- result.txt: complete emitted evidence, 115 lines, zero CR, zero backticks.

Requested turn count: 80. Actual assistant turns used: 9 including this summary.
