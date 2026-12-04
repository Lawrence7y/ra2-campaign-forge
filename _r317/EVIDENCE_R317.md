# R317 EVIDENCE — gamemd.exe static reverse engineering

## Questions and discriminating observations

Q1: Is the sequence at 0x7d4888/0x7d488d/0x7d4890 a copy-on-write guard that copies the shared table at 0x87cb20 into a private buffer at [esi+0x50] via allocator 0x7c9430 and memcpy 0x7d0a20, or only a reference/count operation?
Discriminator: H1 requires a decoded call to 0x7c9430, a decoded call to 0x7d0a20, a decoded write to [esi+0x50], and argument setup tying 0x87cb20 to the copy source; absence of any of these means H2.

Q2: Is there a static writer of the count at 0x87cba4, or is the count only an on-disk initialized value?
Discriminator: H1 requires a decoded write with destination 0x87cba4 or a concrete pointer initializer in .data/.rdata; otherwise H2.

## Corpus integrity (lead rule-D, one streaming pass + bounded pefile reads)

- insn.tsv sha256 = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e MATCH
- gamemd.exe sha256 = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 MATCH
- symbols.json sha256 = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688 MATCH
- physical TSV rows = 1392706; malformed = 0; blank = 0
- image base = 0x400000; sections .text/.rdata/.data/.rsrc/.detour as previously published

## Q1 — COPY-ON-WRITE GUARD: VERDICT H1 (confirmed by lead rule-D, executor 1879, auditor 1881)

Complete decoded window 0x7d4870..0x7d48d0 (address, bytes, mnemonic, operands):

    7d4871 740e       je     0x7d4881
    7d4873 83fb04     cmp    ebx, 4
    7d4876 7409       je     0x7d4881
    7d4878 83fb0b     cmp    ebx, 0xb
    7d487b 0f85e1000000 jne 0x7d4962
    7d4881 e885cbffff call   0x7d140b
    7d4886 8bf0       mov    esi, eax
    7d4888 bf20cb8700 mov    edi, 0x87cb20
    7d488d 397e50     cmp    dword ptr [esi + 0x50], edi
    7d4890 7527       jne    0x7d48b9
    7d4892 ff35a0cb8700 push  dword ptr [0x87cba0]
    7d4898 e8934bffff call   0x7c9430
    7d489d 85c0       test   eax, eax
    7d489f 59         pop    ecx
    7d48a0 894650     mov    dword ptr [esi + 0x50], eax
    7d48a3 0f84b9000000 je   0x7d4962
    7d48a9 ff35a0cb8700 push  dword ptr [0x87cba0]
    7d48af 57         push   edi
    7d48b0 50         push   eax
    7d48b1 e86ac1ffff call   0x7d0a20
    7d48b6 83c40c     add    esp, 0xc
    7d48b9 ff7650     push   dword ptr [esi + 0x50]
    7d48bc 53         push   ebx
    7d48bd e8d0020000 call   0x7d4b92
    7d48c2 59         pop    ecx
    7d48c3 85c0       test   eax, eax
    7d48c5 59         pop    ecx
    7d48c6 0f8496000000 je   0x7d4962
    7d48cc 8b7808     mov    edi, dword ptr [eax + 8]
    7d48cf 395804     cmp    dword ptr [eax + 4], ebx

Decoded chain:
1. 0x7d4888 loads shared table base 0x87cb20 into edi.
2. 0x7d488d compares the object field [esi+0x50] with edi; 0x7d4890 jumps to 0x7d48b9 when already private (not equal), skipping the copy.
3. 0x7d4892 pushes size [0x87cba0]; 0x7d4898 calls allocator 0x7c9430, returning the new buffer in eax.
4. 0x7d48a0 writes the allocated buffer into the object field, mov [esi+0x50], eax.
5. 0x7d48a9 pushes [0x87cba0] as size, 0x7d48af pushes edi (0x87cb20) as source, 0x7d48b0 pushes eax (new buffer) as destination, 0x7d48b1 calls 0x7d0a20; 0x7d48b6 add esp,0xc confirms a 3-argument cdecl call.
6. Both paths converge at 0x7d48b9, which pushes [esi+0x50] into the subsequent 0x7d4b92 lookup.

Exact-token counts in the whole TSV: 0x87cb20 = 3 (0x7d13fc, 0x7d14ed, 0x7d4888); 0x87cba0 = 2 (0x7d4892, 0x7d48a9); 0x7c9430 = 54 direct call xrefs; 0x7d0a20 = 11 direct call xrefs. Bounded PE read: .data at 0x87cb20 and 0x87cba0 with file offsets and 32 bytes recorded in _r317/lead_recompute.py output.

Controls: POS-A1 PASS (call 0x7c9430 at 0x7d4898 and call 0x7d0a20 at 0x7d48b1 in window); POS-A2 PASS (mov [esi+0x50], eax at 0x7d48a0); NEG-A1 PASS (fake 0x7d4891 has zero operand rows); NEG-A2 PASS (exact token 0x87cba4 absent from window 0x7d4870..0x7d48d0).

Not established: runtime branch direction; that 0x7c9430 is an allocator and 0x7d0a20 is memcpy by body semantics (the label rests on argument order, shared source, size global and cdecl cleanup); unit of 0x87cba0; thread safety.

## Q2 — COUNT WRITER: VERDICT H2 (confirmed by lead rule-D, executor 1880, auditor 1881)

- Exact-token 0x87cba4 appears in exactly three decoded rows: 0x7d48de, 0x7d4b96, 0x7d5a32; all are mov ecx, dword ptr [0x87cba4] reads.
- Zero decoded rows have a write mnemonic with destination 0x87cba4. Fake token 0x87cba5 has zero rows.
- Bounded PE read: .data dword at 0x87cba4 = 0x0000000a, file offset 0x47cba4, stable across two reads.
- 4-byte-aligned bounded scan of .data and .rdata for dwords equal to 0x7d48de, 0x7d4b92, 0x7d5a2e or 0x7d0a20 returned zero matches; no virtual table or initializer points to these functions.
- Controls: POS-B1 PASS (exactly three rows); POS-B2 PASS (stable disk dword 0xa); NEG-B1 PASS (zero writes); NEG-B2 PASS (fake 0x87cba5 zero).

Not established: how and when the count becomes 0xa at runtime; whether an indirect writer outside insn.tsv coverage exists. No static write is observable from the available corpus.

## Subagent accounting

- Executor 1879 (free HY4 Flash Free): 25 turns, 5.17 min, no overtime, DELIVERED copy-on-write chain H1 with full window rows, token counts, xref counts and PE anchors.
- Executor 1880 (free HY4 Flash Free): 29 turns, 5.10 min, no overtime, DELIVERED count-writer H2 with exact-token rows, zero writes, disk dword 0xa and zero pointer hits.
- Auditor 1881 (free HY4 Flash Free): 24 turns, 10.7 min, OVERTIME against 8.0 min, delivered Q1 H1 Q2 H2; all conclusions recomputed by lead rule-D.
- Lead rule-D independently reproduced three hashes, 1392706 rows, eight controls, all token counts, xref sets, PE bounded reads and the aligned pointer scan. One predicate typo ([esi+0x50] spacing) was corrected after inspecting raw window rows; no conclusion changed.

Scope: static evidence only; no gamemd launch, no whole-text detail disassembly, no dynamic values, no gate or FACT_INDEX change, no orphan processes.
