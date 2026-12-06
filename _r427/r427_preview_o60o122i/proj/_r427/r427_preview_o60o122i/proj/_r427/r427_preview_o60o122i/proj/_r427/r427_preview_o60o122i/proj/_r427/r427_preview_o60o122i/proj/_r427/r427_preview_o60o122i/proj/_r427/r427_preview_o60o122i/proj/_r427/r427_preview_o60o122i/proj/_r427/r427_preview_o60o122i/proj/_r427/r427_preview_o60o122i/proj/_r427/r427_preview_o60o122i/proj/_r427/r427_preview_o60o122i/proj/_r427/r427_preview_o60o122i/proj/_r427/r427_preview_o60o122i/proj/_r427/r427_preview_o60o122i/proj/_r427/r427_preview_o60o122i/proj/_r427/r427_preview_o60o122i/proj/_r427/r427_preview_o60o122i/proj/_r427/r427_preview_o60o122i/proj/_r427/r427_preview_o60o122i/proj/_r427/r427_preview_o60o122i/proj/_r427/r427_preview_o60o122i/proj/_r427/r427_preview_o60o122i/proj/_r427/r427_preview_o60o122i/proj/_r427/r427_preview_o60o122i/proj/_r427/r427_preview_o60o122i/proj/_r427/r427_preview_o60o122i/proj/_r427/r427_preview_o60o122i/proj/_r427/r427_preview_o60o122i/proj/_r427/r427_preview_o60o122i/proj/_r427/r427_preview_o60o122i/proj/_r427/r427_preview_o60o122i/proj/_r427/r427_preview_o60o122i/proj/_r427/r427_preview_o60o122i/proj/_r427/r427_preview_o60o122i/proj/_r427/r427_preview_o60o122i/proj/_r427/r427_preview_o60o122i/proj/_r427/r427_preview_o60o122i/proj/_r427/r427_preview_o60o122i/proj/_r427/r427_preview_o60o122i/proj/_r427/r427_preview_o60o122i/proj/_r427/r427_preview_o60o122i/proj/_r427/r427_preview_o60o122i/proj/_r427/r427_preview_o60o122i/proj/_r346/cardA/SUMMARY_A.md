# S346 R346 Card A Summary

Verdict: H1

The ret-bounded caller body containing the direct call at 0x7c9484 is 0x7c946e through the ret at 0x7c94bb. The preceding ret is 0x7c946d. The body has 30 decoded rows and a 78-byte address span. Its entry 0x7c946e has exactly one direct rel32 in-edge in the corpus, from 0x7c944d with bytes e81c000000.

At 0x7c9484 the row is exactly e88a660000 and decodes to call 0x7cfb13 with disp32 0x668a. TSV and PE bytes agree at both 0x7c9484 and 0x7cfb13.

## Body edges

In-edge to body entry:
- 0x7c944d e81c000000 call 0x7c946e, disp32 0x1c.

Direct E8/E9 edges emitted by the body:
- 0x7c947e e872450000 call 0x7cd9f5, disp32 0x4572.
- 0x7c9484 e88a660000 call 0x7cfb13, disp32 0x668a.
- 0x7c948d e8c4450000 call 0x7cda56, disp32 0x45c4.

Indirect call emitted by the body:
- 0x7c94b3 ff1578127e00 call dword ptr [0x7e1278].
- PE import resolution: 0x7e1278 is KERNEL32.dll HeapAlloc.
- The .rdata operand slot at VA 0x7e1278 has raw32 700c4100. The import descriptor RVA for HeapAlloc is 0x7e1278; the pefile import address is 0xbe1278 after applying image base 0x400000.
- No runtime claim is made about the loaded value in the slot.

Other direct callers of 0x7cfb13 in the corpus:
- 0x7c9484 e88a660000.
- 0x7d0fb6 e858ebffff.
- 0x7d33ab e863c7ffff.

## Tracked globals inside the body

- 0xb78b88: 0 references, 0 reads, 0 writes.
- 0xb78b90: 0 references, 0 reads, 0 writes.
- 0xb78b98: 0 references, 0 reads, 0 writes.
- Total: 0 references, 0 reads, 0 writes.
- Known vtable-like immediate hits: 0; known vtable-like immediate writes: 0.
- Known direct allocator or initializer calls excluding the target 0x7cfb13: 0.
- Known allocator IAT calls: 1, the HeapAlloc call at 0x7c94b3.

H1 is selected because the strict body contains a direct call to KERNEL32.dll HeapAlloc. The card's H1 rule names a call into a known allocator as sufficient. H2 is rejected because the body is not a thin forwarder with only the E8 and stack cleanup: it also has a guarded internal-pool path, an allocator import call, and size-alignment setup. No tracked-global write and no vtable immediate was observed; the H1 basis is the allocator call only.

## Controls

- TSV sha256 measured 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, expected match PASS.
- PE sha256 measured 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, expected match PASS.
- TSV physical lines 1392706, parsed rows 1392706, expected row count PASS, parse failures 0.
- Target row count at 0x7c9484 is exactly 1.
- Call bytes e88a660000 PASS.
- Decoded E8 target 0x7cfb13 PASS.
- Fake E8 targets 0x7c9485 and 0x7cfb14 both have zero exact matches.
- PE and TSV bytes agree at 0x7c9484 and 0x7cfb13.
- Body boundary resolved True; body segment overflow False.

## Files and reproducibility

- Script: /home/t628/projects/ra2-campaign-forge/_r346/cardA/evidence.py
- Result: /home/t628/projects/ra2-campaign-forge/_r346/cardA/result.txt
- Result lines: 155.
- Evidence script sha256: bac34d77968eb7fc77c6665b2adf44709de03838e7f9d5a6048078f5895752a8.
- Result sha256: 44cf637a622c0796e0bc94260acf085d86b640b2ab4d64d44b5fd5b2056568d7.
- Image base 0x400000.
- Capstone version 5.0.7.
- Both output files are LF only, zero CR bytes, zero backticks.
- Requested budget: 80 turns. Actual turns used by this executor: 22.
