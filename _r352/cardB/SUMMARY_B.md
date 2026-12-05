# R352 Card B SUMMARY

## Verdict

**H2 — unrelated or partial (specifically partial: one global is base, the other is only a count, and neither has a corpus store connecting it to the 0x7cd9f5 allocation family).**

H1 is rejected because its required store-provenance condition fails: no corpus instruction writes either 0xb78b94 or 0xb78b98 from a value derived from the 0x7cd9f5 allocator family. H3 is rejected because static bytes distinguish the two globals' roles and the absence of allocator-derived stores.

## Exact body range

0x7cf7bd .. 0x7cf7e7, 14 rows, closed by ret at 0x7cf7e7 (TSV lines 1368088..1368101, byte addresses 8189885..8189927).

Key rows proving 0x14-byte stride, base and count, and zero-miss:

text
7cf7bd  a1948bb700       mov   eax, dword ptr [0xb78b94]      ; count N
7cf7c2  8d0c80           lea   ecx, [eax + eax*4]             ; ecx = 5*N
7cf7c5  a1988bb700       mov   eax, dword ptr [0xb78b98]      ; base B
7cf7ca  8d0c88           lea   ecx, [eax + ecx*4]             ; ecx = B + 20*N
7cf7cd  3bc1             cmp   eax, ecx                       ; B vs end
7cf7cf  7314             jae   0x7cf7e5                       ; miss -> zero
7cf7d1  8b542404         mov   edx, dword ptr [esp + 4]       ; key argument
7cf7d5  2b500c           sub   edx, dword ptr [eax + 0xc]     ; record key at +0xc
7cf7d8  81fa00001000     cmp   edx, 0x100000
7cf7de  7207             jb    0x7cf7e7                       ; in-range -> return B
7cf7e0  83c014           add   eax, 0x14                      ; stride = 20 = 0x14
7cf7e3  ebe8             jmp   0x7cf7cd
7cf7e5  33c0             xor   eax, eax                       ; zero on miss
7cf7e7  c3               ret


Arithmetic is emitted only as static operand relationships; no runtime values are inferred. The 0x14 stride is explicit at 0x7cf7e0. Zero-on-miss is explicit at 0x7cf7e5.

## Global cross-reference tables

G1 = 0xb78b94: 16 references; 4 stores (and dword ptr [G1],0; dec; inc; dec), 12 loads.
G2 = 0xb78b98: 13 references; 2 stores (mov dword ptr [G2], eax), 11 loads.

Stores to G1 (all emitted with exact bytes and nearest preceding ret):

| addr | bytes | insn | prev ret |
|---|---|---|---|
| 0x7cf7a3 | 8325948bb70000 | and dword ptr [0xb78b94], 0 | 0x7cf79b@ret |
| 0x7cfae1 | ff0d948bb700 | dec dword ptr [0xb78b94] | 0x7cf7e7@ret |
| 0x7cfebc | ff05948bb700 | inc dword ptr [0xb78b94] | 0x7cfe1b@ret |
| 0x7d0381 | ff0d948bb700 | dec dword ptr [0xb78b94] | 0x7d02bd@ret |

Stores to G2:

| addr | bytes | insn | prev ret |
|---|---|---|---|
| 0x7cf794 | a3988bb700 | mov dword ptr [0xb78b98], eax | 0x7cf77e@ret |
| 0x7cfe55 | a3988bb700 | mov dword ptr [0xb78b98], eax | 0x7cfe1b@ret |

## Store provenance

- G2 store at 0x7cf794 sits in the preceding function 0x7cf77f..0x7cf7bc; its eax comes from call dword ptr [0x7e1278] at 0x7cf78c (imported call, not from 0x7cd9f5).
- G2 store at 0x7cfe55 is a mov dword ptr [0xb78b98], eax whose preceding-ret context is 0x7cfe1b@ret; the exact rows are in result.txt section 3.
- G1 stores are only and 0 / inc / dec — counter/flag manipulation, never a pointer derived from an allocator.
- ALLOC_FAMILY_REFS = 0 for both globals: no row within 0x7cd9f5 +/- 0x400 references either global absolutely.
- The allocator family does call the caller 0x7c93e8 at 0x7cd9c1, 0x7cda3c, and 0x7cdd24 (3 emitted ALLOC_CALLS_CALLER rows), but this is a control-flow link, not a store to either global.

Classification from emitted store provenance only:

- 0xb78b98 = **base pointer** of the 0x14-byte record table (used as loop start eax at 0x7cf7c5, incremented by 0x14 at 0x7cf7e0). Its store source is an imported call, not the 0x7cd9f5 family.
- 0xb78b94 = **count/index** (used as 5*N multiplier for the end address at 0x7cf7c2/0x7cf7ca, and mutated only by and 0/inc/dec).
- Key/index argument to 0x7cf7bd is dword ptr [esp+4] — the push esi at the call site — **not** either global.

## Call-site windows

Exact E8 call rows to 0x7cf7bd: 3 sites.

1. 0x7c93f9 (bytes e8bf630000) — 12 prior rows emitted. Immediately preceded by push 9; call 0x7cd9f5 then push esi. This is inside the 0x7c93e8 body.
2. 0x7d0f88 (bytes e830e8ffff) — 12 prior rows emitted; preceded by push 9; call 0x7cd9f5; push ebx.
3. 0x7d108a (bytes e82ee7ffff) — 12 prior rows emitted; preceded by push 9; call 0x7cd9f5; push esi.

## Exact argument propagation from 0x7c93e8 to the call

Window 0x7c93e8..0x7c93f9 (8 rows):

text
0x7c93e8  push  esi                        ; save callee-saved
0x7c93e9  mov   esi, dword ptr [esp + 8]    ; esi = first stack argument
0x7c93ed  test  esi, esi
0x7c93ef  je    0x7c942e
0x7c93f1  push  9                           ; argument to allocator 0x7cd9f5
0x7c93f3  call  0x7cd9f5
0x7c93f8  push  esi                         ; sole pushed argument to 0x7cf7bd (key)
0x7c93f9  call  0x7cf7bd


No instruction in this window loads 0xb78b94 or 0xb78b98; those globals are read inside 0x7cf7bd itself. The argument values are not inferred beyond the emitted operands.

## Controls

- TSV SHA256 3677ef4c...b3555bd6e — match True.
- PE SHA256 73201cc0...f67476 — match True.
- TSV physical lines 1392706 — match True; parse failures 0; CR 0.
- PE image base 0x400000 — match True; 5 sections emitted.
- PE/TSV byte agreement: all 3 call rows and all 29 global-reference rows agree (True).
- Fake controls: 0xb78b95 and 0xb78b99 (one byte past each real global) emit no corpus reference; their PE bytes are marked BSS_NO_FILE_BYTES(section=.data) because the addresses lie in the uninitialized part of .data (VirtualSize extends past RawSize). Real vs fake controls printed explicitly in section 3 of result.txt.
- Positive controls (hash/rowcount/imagebase/byte-agreement) all Pass; negative controls (parse failures, CR lines) all zero.

## Hashes

- TSV: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PE: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- result.txt: 322 lines, 18908 bytes, CR 0, backtick 0.

## Turn count

Requested 80 turns. Actual main-session turns used for this card: 11 (inspection 3, script write/repair 4, execution/verification 3, summary 1). No dynamic execution, no whole-text detail disassembly, one bounded TSV streaming pass and one PE parse per successful run.
