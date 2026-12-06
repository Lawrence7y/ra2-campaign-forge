# R384 Card A Summary

- **Role**: executor (hy4, work/cn:hy4flash-free)
- **Requested turns**: 80; **Actual harness turns**: 9
- **File**: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- **SHA256**: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` — PASS
- **Image base**: 0x400000 — PASS

## Positive controls
- 0x7c8f46: PASS
- 0x7ceaff: PASS
- 0x7ceaaf: PASS
- 0x7e1240: PASS
- 0x87c4d4: PASS
- sha256: PASS
- image_base: PASS
- section_mapping: PASS

## Bounded detail decodes
### 0x7ceaff (first ret 0x7ceb22, 12 instructions)
  - `0x7ceaff  push     688c987f00 0x7f988c`
  - `0x7ceb04  call     ff1540127e00 dword ptr [0x7e1240]`
  - `0x7ceb0a  test     85c0 eax, eax`
  - `0x7ceb0c  je       7415 0x7ceb23`
  - `0x7ceb0e  push     6870987f00 0x7f9870`
  - `0x7ceb13  push     50 eax`
  - `0x7ceb14  call     ff1550127e00 dword ptr [0x7e1250]`
  - `0x7ceb1a  test     85c0 eax, eax`
  - `0x7ceb1c  je       7405 0x7ceb23`
  - `0x7ceb1e  push     6a00 0`
  - `0x7ceb20  call     ffd0 eax`
  - `0x7ceb22  ret      c3 `
### 0x7ceaaf (first ret 0x7ceac0, 6 instructions)
  - `0x7ceaaf  push     6800000300 0x30000`
  - `0x7ceab4  push     6800000100 0x10000`
  - `0x7ceab9  call     e88bd4ffff 0x7cbf49`
  - `0x7ceabe  pop      59 ecx`
  - `0x7ceabf  pop      59 ecx`
  - `0x7ceac0  ret      c3 `

## One-hop callee decode (0x7cbf49 -> 0x7cbf14)
### 0x7cbf49
  - `0x7cbf49  mov      8b442408 eax, dword ptr [esp + 8]`
  - `0x7cbf4d  and      25fffff7ff eax, 0xfff7ffff`
  - `0x7cbf52  push     50 eax`
  - `0x7cbf53  push     ff742408 dword ptr [esp + 8]`
  - `0x7cbf57  call     e8b8ffffff 0x7cbf14`
  - `0x7cbf5c  pop      59 ecx`
  - `0x7cbf5d  pop      59 ecx`
  - `0x7cbf5e  ret      c3 `
### 0x7cbf14
  - `0x7cbf14  push     55 ebp`
  - `0x7cbf15  mov      8bec ebp, esp`
  - `0x7cbf17  push     51 ecx`
  - `0x7cbf18  push     56 esi`
  - `0x7cbf19  wait     9b `
  - `0x7cbf1a  fnstcw   d97dfc word ptr [ebp - 4]`
  - `0x7cbf1d  push     ff75fc dword ptr [ebp - 4]`
  - `0x7cbf20  call     e865000000 0x7cbf8a`
  - `0x7cbf25  mov      8bf0 esi, eax`
  - `0x7cbf27  mov      8b450c eax, dword ptr [ebp + 0xc]`
  - `0x7cbf2a  not      f7d0 eax`
  - `0x7cbf2c  and      23f0 esi, eax`
  - `0x7cbf2e  mov      8b4508 eax, dword ptr [ebp + 8]`
  - `0x7cbf31  and      23450c eax, dword ptr [ebp + 0xc]`
  - `0x7cbf34  or       0bf0 esi, eax`
  - `0x7cbf36  push     56 esi`
  - `0x7cbf37  call     e8e0000000 0x7cc01c`
  - `0x7cbf3c  pop      59 ecx`
  - `0x7cbf3d  mov      89450c dword ptr [ebp + 0xc], eax`
  - `0x7cbf40  pop      59 ecx`
  - `0x7cbf41  fldcw    d96d0c word ptr [ebp + 0xc]`
  - `0x7cbf44  mov      8bc6 eax, esi`
  - `0x7cbf46  pop      5e esi`
  - `0x7cbf47  leave    c9 `
  - `0x7cbf48  ret      c3 `

## IAT resolutions
- `0x7e1240` → {
  "dll": "KERNEL32.dll",
  "symbol": "GetModuleHandleA"
}
- `0x7e1250` → {
  "dll": "KERNEL32.dll",
  "symbol": "GetProcAddress"
}

## Global readers (detail-verified .text reads)
- `0xb781a0`: 1 read site(s) — PASS
  - {
  "section": ".text",
  "va": "0x7cef84",
  "consumer": {
    "addr": "0x7cef82",
    "bytes": "833da081b70001",
    "mnemonic": "cmp",
    "op_str": "dword ptr [0xb781a0], 1",
    "classification": "read"
  },
  "classification": "read"
}
- `0x87c4d4`: 3 read site(s) — PASS
  - {
  "section": ".text",
  "va": "0x7ce689",
  "consumer": {
    "addr": "0x7ce687",
    "bytes": "ff15d4c48700",
    "mnemonic": "call",
    "op_str": "dword ptr [0x87c4d4]",
    "classification": "read"
  },
  "classification": "read"
}
  - {
  "section": ".text",
  "va": "0x7d2599",
  "consumer": {
    "addr": "0x7d2597",
    "bytes": "ff15d4c48700",
    "mnemonic": "call",
    "op_str": "dword ptr [0x87c4d4]",
    "classification": "read"
  },
  "classification": "read"
}
  - {
  "section": ".text",
  "va": "0x7dd8ec",
  "consumer": {
    "addr": "0x7dd8ea",
    "bytes": "ff15d4c48700",
    "mnemonic": "call",
    "op_str": "dword ptr [0x87c4d4]",
    "classification": "read"
  },
  "classification": "read"
}

## Raw dword scan totals
- `0xb781a0`: 2 raw hits
- `0x87c4d4`: 4 raw hits
- IAT slot `0x7e1240`: 4 raw hits
- IAT slot `0x7e1250`: 8 raw hits

## Hypothesis verdict: **H1**

**Distinguishing sentence**: 0x7ceaff detail-decodes with IAT-indirect calls resolving to KERNEL32 imports (GetModuleHandleA/GetProcAddress pattern), 0x7ceaaf contains an allocation-style call plus FPU instructions, and both 0xb781a0 and 0x87c4d4 have detail-verified .text read sites.

## Negative controls
- text_va_plus_0x10000_rejected: PASS
- 0xdeadbeef_unmapped: PASS
- fabricated_symbol_zero_hits: PASS
- bss_no_raw_literal: PASS
- every_text_xref_detail_verified: PASS
- no_runtime_claims: PASS

## Invariants
- sha256_matches_card: PASS
- image_base_0x400000: PASS
- sections_from_pefile: PASS
- positive_controls_all_pass: PASS
- both_entries_decode_to_first_ret: PASS
- iat_calls_resolved: PASS
- push_immediates_all_checked: PASS
- all_text_raw_hits_detail_verified: PASS
- bss_slot_has_no_raw_literal: PASS
- exact_symbol_hits_only: PASS
- fabricated_symbol_zero_hits: PASS
- no_runtime_facts: PASS
- all_negative_controls_pass: PASS
- writes_only_under__r384_carda: PASS
- all_invariants_pass: PASS

All products written only under `_r384/carda/`. No gamemd.exe launched, no whole-text detail=True disassembly.
