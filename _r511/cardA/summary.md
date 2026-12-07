# S511-R511-A static forensic summary

## PE baseline

- sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- size: 4825360, image base: 0x00400000
- sections: .text, .rdata, .data, .rsrc, .detour
- entry 0x69E580 bytes8: 83 EC 70 55 57 8B F9 89 (starts with 83 EC 70: True)
- wrong-anchor plus1/plus2 do not match 83 EC 70: True / True
- deadbeef in signature window: False

## Global mapping

- g_b077b4: section=.data raw=False note=uninitialized tail: file has no raw bytes at this VA
- g_b077b8: section=.data raw=False note=uninitialized tail: file has no raw bytes at this VA
- g_b077bc: section=.data raw=False note=uninitialized tail: file has no raw bytes at this VA

## Function 0x69E580 control flow

- instruction count: 140, end: 0x0069E735
- ret count: 5 at 0x0069E598, 0x0069E5A8, 0x0069E5BF, 0x0069E701, 0x0069E735
- internal basic-block jump targets: 0x0069E599, 0x0069E5A9, 0x0069E5C0, 0x0069E606, 0x0069E61E, 0x0069E64D, 0x0069E65B, 0x0069E668, 0x0069E677, 0x0069E680, 0x0069E697, 0x0069E6B3, 0x0069E6C7, 0x0069E702
- global refs inside body: 11 (R510 scope through 0x69E701: {"g_b077b4": 5, "g_b077b8": 3, "g_b077bc": 2}; full body: {"g_b077b4": 5, "g_b077b8": 3, "g_b077bc": 3})
- scope note: R510 baseline counted refs only up to ret 0x69E701 (b077b4=5, b077b8=3, b077bc=2). The full function contains one additional b077bc write at 0x69E706 on the error-return path.
  - 0x0069E5A9 mov eax, dword ptr [0xb077bc] (g_b077bc)
  - 0x0069E5B5 mov eax, dword ptr [0xb077b4] (g_b077b4)
  - 0x0069E5EE mov eax, dword ptr [0xb077b4] (g_b077b4)
  - 0x0069E607 mov dword ptr [0xb077b8], eax (g_b077b8)
  - 0x0069E614 mov dword ptr [0xb077b4], eax (g_b077b4)
  - 0x0069E61E cmp dword ptr [0xb077b8], ebx (g_b077b8)
  - 0x0069E6A6 mov dword ptr [0xb077b4], eax (g_b077b4)
  - 0x0069E6AB mov dword ptr [0xb077b8], ebx (g_b077b8)
  - 0x0069E6C2 mov eax, dword ptr [0xb077b4] (g_b077b4)
  - 0x0069E6CC mov dword ptr [0xb077bc], ecx (g_b077bc)
  - 0x0069E706 mov dword ptr [0xb077bc], ebp (g_b077bc)
- ret preconditions:
  - 0x0069E598 <- je 0x69e599 | mov eax, edi | pop edi | pop ebp | add esp, 0x70
  - 0x0069E5A8 <- je 0x69e5a9 | mov eax, dword ptr [edi + 0xc] | pop edi | pop ebp | add esp, 0x70
  - 0x0069E5BF <- jne 0x69e5c0 | mov eax, dword ptr [0xb077b4] | pop edi | pop ebp | add esp, 0x70
  - 0x0069E701 <- pop esi | pop ebx | pop edi | pop ebp | add esp, 0x70
  - 0x0069E735 <- call 0x431b80 | pop edi | xor eax, eax | pop ebp | add esp, 0x70

## Five callsites

- 0x0069E7A0 near E8 to 69E580: 0x0069E7A0, field reads: 6, rets in window: 0x0069E7CD,0x0069E7D5,0x0069E826,0x0069E852
    - 0x0069E7AA movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E7B9 lea ecx, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E7C1 mov ecx, dword ptr [ecx + 0x14] -> record_plus14_offset
    - 0x0069E7E9 movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E7ED mov ecx, dword ptr [esp + 8] -> record_plus8_bits
    - 0x0069E7F8 lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
- 0x0069E7E0 near E8 to 69E580: 0x0069E7A0, field reads: 8, rets in window: 0x0069E826,0x0069E852,0x0069E8A8,0x0069E8C7
    - 0x0069E7E9 movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E7ED mov ecx, dword ptr [esp + 8] -> record_plus8_bits
    - 0x0069E7F8 lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E80E movsx edi, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E81D mov dword ptr [ebx + 8], esi -> record_plus8_bits
    - 0x0069E820 mov dword ptr [ebx + 0xc], edi -> record_plus0c_lowbyte
    - 0x0069E846 mov dword ptr [edx + 8], ecx -> record_plus8_bits
    - 0x0069E84F mov dword ptr [edx + 0xc], ecx -> record_plus0c_lowbyte
- 0x0069E861 near E8 to 69E580: 0x0069E861, field reads: 11, rets in window: 0x0069E8A8,0x0069E8C7,0x0069E8F6,0x0069E8FB,0x0069E928,0x0069E92D
    - 0x0069E86C movsx esi, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E870 mov ecx, dword ptr [esp + 0xc] -> record_plus0c_lowbyte
    - 0x0069E87B lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E886 mov dl, byte ptr [eax + 0xc] -> record_plus0c_lowbyte
    - 0x0069E889 mov al, byte ptr [eax + 0xe] -> record_plus0e_highbyte
    - 0x0069E890 mov ecx, dword ptr [esp + 8] -> record_plus8_bits
    - 0x0069E894 mov byte ptr [esp + 0xc], dl -> record_plus0c_lowbyte
    - 0x0069E898 mov si, word ptr [esp + 0xc] -> record_plus0c_lowbyte
    - 0x0069E8AB mov eax, dword ptr [esp + 8] -> record_plus8_bits
    - 0x0069E8AF mov byte ptr [esp + 0xc], dl -> record_plus0c_lowbyte
    - 0x0069E8B7 mov si, word ptr [esp + 0xc] -> record_plus0c_lowbyte
- 0x0069E8D0 near E8 to 69E580: 0x0069E8D0, field reads: 6, rets in window: 0x0069E8F6,0x0069E8FB,0x0069E928,0x0069E92D,0x0069E9A7
    - 0x0069E8D9 movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E8E8 lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E8F0 mov al, byte ptr [eax + 8] -> record_plus8_bits
    - 0x0069E909 movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E918 lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E920 mov al, byte ptr [eax + 8] -> record_plus8_bits
- 0x0069E900 near E8 to 69E580: 0x0069E8D0, field reads: 5, rets in window: 0x0069E928,0x0069E92D,0x0069E9A7,0x0069E9D3,0x0069E9ED
    - 0x0069E909 movsx edx, word ptr [eax + 6] -> header_plus6_count
    - 0x0069E918 lea eax, [eax + ecx*8 + 8] -> record_plus8_bits
    - 0x0069E920 mov al, byte ptr [eax + 8] -> record_plus8_bits
    - 0x0069E940 mov ecx, dword ptr [esi + 0xc] -> record_plus0c_lowbyte
    - 0x0069E94E mov dword ptr [esi + 0xc], 0 -> record_plus0c_lowbyte

## First-word -1 checks at callers

- 0x0069E7A0 word [record] -1 compare: False
- 0x0069E7E0 word [record] -1 compare: False
- 0x0069E861 word [record] -1 compare: False
- 0x0069E8D0 word [record] -1 compare: False
- 0x0069E900 word [record] -1 compare: True

## Global scan and E8 inbound

- 64KB chunks: 62
- lite global hits: {"0x00B077B4": 9, "0x00B077B8": 5, "0x00B077BC": 5}
- detail verified: {"0x00B077B4": 9, "0x00B077B8": 5, "0x00B077BC": 5}
- E8 to 69E580 byte/lite: 5/5, to 69E7E0 byte: 54
- wrong anchors E8 counts: {"0x0069E581": 0, "0x0069E582": 0, "0xDEADBEEF": 0}

## Controls

- positive: {"func_69e580_instruction_count": 140, "func_69e580_ret_count": 5, "three_global_exact_refs_total": 19, "e8_inbound_69e580_count": 5, "e8_inbound_69e7e0_count": 54}
- negative: {"wrong_anchor_plus1_e8_count": 0, "wrong_anchor_plus2_e8_count": 0, "wrong_anchor_deadbeef_e8_count": 0, "signature_plus1_matches_expected": false, "signature_plus2_matches_expected": false, "deadbeef_in_signature_window": false}

## Hypotheses

- H1 pure gate: False. H1 pure gate: only a first-word -1 compare in the caller and 0 or 2 rets, no global refs. Measured ret_count=5, global_refs_in_func=11, callers doing word [record] -1 compare=1/5.
- H2 cache state machine: True. H2 cache state machine predicts multiple rets (5 measured), global refs inside the function (11 measured), and multiple internal conditional branches (True).
- H3 field semantics converged: True. H3 field semantics statically converging predicts distinct record offsets consumed across callsites. Observed distinct fields: header_plus6_count, record_plus0c_lowbyte, record_plus0e_highbyte, record_plus14_offset, record_plus8_bits.

## Static conclusion

Static evidence supports H2 over H1: 0x69E580 is not a pure forwarding gate. It has 5 rets, 11 internal global refs, and multiple branches.
H3 is partially supported: distinct record offsets are read at callsites, but business names remain unproven statically.

## Still needed from win-main

- Business names of record fields (count/bits/word/offset) require live object inspection.
- Confirm whether the three globals are a cache/index and whether allocation paths actually run.
- Determine which concrete ret path a given runtime call takes.

digest: cf47ef230a02a56805bf88ecf8d8c8c1e23f00f7be25a11453db619feecdd14f
