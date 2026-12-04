# R307A Card B Summary - external readers of the 0xb78bc4 object-address table

Role: executor, family hy4. Static-only: decoded TSV, bounded PE byte seeks, symbols.json. No gamemd.exe launch, no whole-text detail disassembly.

## Verdicts (one run, from emitted result.txt)

All four named sites are H1: each loads the global at 0xb78bc4 inside its strict body and consumes the 20-entry address table with 4-byte (dword-address) indexing within a bound consistent with 20 entries. H2 is not supported for any named site.

Site 0x7d2dc3 (H1): strict body from ret 0x7d2da5 to ret 0x7d2e6d (256 rows printed). Body loads global 6 times (eax, ecx). Indexed reads: 9, e.g. 7d2dc8 mov eax, dword ptr [eax + esi*4], 7d2de4 mov eax, dword ptr [ecx + esi*4], 7d2e01 mov edi, dword ptr [ecx + esi*4], and byte-index reads 7d2e1f/7d2e35/7d2e47 mov/mov edi, dword ptr [esi + eax] reached via 7d2e08 shl esi, 2. Scale 4 present; displacements 0, 4, 12 within 0x00..0x60; 7d2e26 add eax, 0x20 reaches the 0x20-byte object; dynamic bound cmp esi, dword ptr [0xb79be0]. Field bytes 0x0c tested at 7d2dcf/7d2de7. No reason for H2.

Site 0x7d2e42 (H1): same body as 0x7d2dc3 (same ret boundaries). Body loads global 6 times. Indexed reads: 9, including 7d2e47 mov edi, dword ptr [esi + eax] where esi was shifted left 2 at 7d2e08, plus shl-derived byte index 4. Displacements 0, 4, 12; add 0x20 object stride; dynamic bound via 0xb79be0. Direct consumption of the table slot at the named site is mov edi, [esi + eax] followed by field writes to [edi+0x10], [edi+4], [edi+0xc], [edi+8], [edi], [edi+0x1c] - all within the 0x20-byte object. No reason for H2.

Site 0x7d3419 (H1): strict body from ret 0x7d33fc to ret 0x7d3481. Body loads global 4 times (eax). Indexed reads: 5, including 7d3423 mov eax, dword ptr [esi + eax] where 7d3420 shl esi, 2 converts index to a 4-byte table byte offset, plus 7d3447 mov eax, [esi + eax], 7d3459 push dword ptr [esi + eax], 7d3467 and dword ptr [esi + eax], 0. Explicit bound 7d343d cmp edi, 0x14 (20 entries) and loop bound cmp edi, [0xb79be0]; 7d344a add eax, 0x20; field test [eax+0xc]. Displacements 0, 12. This is the strongest H1 case (literal 0x14 bound). No reason for H2.

Site 0x7d57d8 (H1): strict body from ret 0x7d5790 to ret 0x7d57fd. Body loads global 3 times (eax). Indexed reads: 5, all with explicit scale 4: 7d57ac mov eax, [eax + esi*4], 7d57c1 mov eax, [eax + esi*4], 7d57dd push dword ptr [eax + esi*4] (at the named site itself), plus 7d57c4 test byte ptr [eax+0xc],0x83 and 7d57ca cmp dword ptr [eax+0x1c],0 - object fields inside the 0x20-byte object. Displacements 4, 12, 28 (0x1c), all within 0x00..0x60. Dynamic bound cmp esi, dword ptr [0xb79be0] at 7d57e9. No explicit add 0x20 appears, but the 4-byte index stride is the table stride (80 bytes / 20 addresses = 4), and field offsets 0x0c/0x1c confirm the same 0x20-byte object reached through the table slot. No reason for H2.

Terminology note: the card phrase "stride-0x20 indexing" is interpreted as the 0x20-byte object reached by dereferencing a table slot; the table itself is 20 dword ADDRESSES, so its element stride is 4 (index*4, equivalently shl index,2). Sites using [base+idx*4] and sites using shl idx,2 then [base+idx] are the same 4-byte table stride.

## Counts and census

- Corpus rows: 1392706 (matches card).
- b78bc4 token hits in decoded TSV: 19; roles: 17 loads/reads, 2 writes (mov dword ptr [0xb78bc4], eax at 0x7cb365 and 0x7cb37e). All 19 are mov; strict-decoded operands carrying literal 0xb78bc4 are listed in result.txt item 1.
- Fake token b78bc5: 0 hits.
- Strict bodies printed: 4 (one per named site), each capped at 256 instructions; 0x7d2dc3 and 0x7d2e42 share the same function body.
- Indexed reads found across bodies: 28 total (9+9+5+5), 19 distinct read addresses.
- Symbol vfunc matches for the four named sites: 0 (symbols.json parsed: 988 classes, 13204 vfunc entries).

## PE anchors (VA - 0x400000 mapping, 32 bytes each)

Image base 0x400000. .text section VA 0x1000, raw off 0x1000; all named/indexed sites are in .text and map to file offset = VA - 0x400000. Bounded page reads (page-aligned, 32-byte slice) all returned 32 bytes.

Named sites:
- 0x7d2dc3 off 0x3d2dc3 hex a1c48bb7008b04b03bc37437f6400c8375215056e84c86ffff59598b0dc48bb7
- 0x7d2e42 off 0x3d2e42 hex a1c48bb7008b3c063bfb7412834f10ff895f04895f0c895f08891f895f1c6a02
- 0x7d3419 off 0x3d3419 hex a1c48bb7008bf7c1e6028b040685c07441f6400c83740d50e82573ffff83f8ff
- 0x7d57d8 off 0x3d57d8 hex a1c48bb700ff34b056e8945cffff5959463b35e09bb7007cb66a02e85e82ffff

Known stores (also anchored):
- 0x7cb365 off 0x3cb365 hex a3c48bb70085c05975216a04568935e09bb700e8f77f000059a3c48bb70085c0
- 0x7cb37e off 0x3cb37e hex a3c48bb70085c05975086a1ae8882500005933c9b850bf87008b15c48bb70089

Distinct indexed-read sites (19): 7d2dc8, 7d2dcf, 7d2de4, 7d2de7, 7d2e01, 7d2e17, 7d2e1f, 7d2e35, 7d2e47, 7d3423, 7d342a, 7d3447, 7d3459, 7d3467, 7d57ac, 7d57c1, 7d57c4, 7d57ca, 7d57dd. Full 32-byte hex for each is in result.txt section ITEM 4c.

## Controls

- Positive: known store row at 0x7cb365 present exactly once, a3c48bb700 mov dword ptr [0xb78bc4], eax; appears in token census.
- Positive: PE anchors return 32 bytes for all 19 token sites; VA-minus-0x400000 mapping asserted in result.txt.
- Positive: symbols.json parses (988 classes, 13204 vfunc entries).
- Negative: fake token b78bc5 has 0 hits.
- Negative: fake site 0x7d2dc4 yields no body load of 0xb78bc4.
- Result file: 463 rows, 0 CR, 0 backticks (RESULT_CR_COUNT=0, RESULT_BACKTICK_COUNT=0).

## Hashes

- TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (matches card).
- PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (matches card).
- Symbols sha256: 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 (matches card).
- result.txt sha256: 7777b5a4d7651b8f7d5b7c4bb9f7ac413cf2bcde55b3e4f409d6988b2178fed4.
- evidence.py sha256: 4ff8db8890b7994e881e46badf0b89b0c8560d95eb3bae7e2bc7b822bf5b6f55.

## Turn accounting

Requested budget: 80 turns. Actual turns used by this executor before deliverable: 11 (reconnaissance x2, dir setup, script write, and six corrective runs fixing backtick emission, PE section-table offset, ret-field index, stride/shl detection in three passes). Final evidence is from one reproducible run of evidence.py after the last correction; all corrections were to the collector logic only, not to the underlying data.
