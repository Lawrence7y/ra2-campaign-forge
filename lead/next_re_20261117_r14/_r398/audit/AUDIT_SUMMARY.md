# S398 R398 AUDIT - independent recompute (auditor=deepseek, magpie-anthropic)

- Binary: ra2bench/gamemd.exe, 4825360 bytes
- SHA256 measured `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` vs card `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` -> match=True
- symbols.json: 531890 bytes, 30691 structural atoms
- One bounded pass in 2.497s. detail=True on 27 single instructions only; every window uses skipdata, detail=False.
- No gamemd.exe launch, no subprocess; writes confined to _r398/audit
- **Harness turns at script run: 25**

## Claim verdicts

| Claim | Verdict | Measured |
|---|---|---|
| A1 hash + PE mapping | **CONFIRMED** | sha match=True; ImageBase=0x400000; .text 0x401000/0x1000/0x3e0000; .data 0x812000/0x412000/0x6c000 |
| A2 ten byte strings | **CONFIRMED** | 10/10 exact |
| A3 three E8 -> 0x7d06e8 | **CONFIRMED** | 0x7c9461 e882720000->0x7d06e8; 0x7d1063 e880f6ffff->0x7d06e8; 0x7d33df e804d3ffff->0x7d06e8 |
| A4 pattern census | **CONFIRMED** | e882720000 count=1 at ['0x7c9461']; 83e6f0 count=5 at ['0x7c94a7', '0x7cffe5', '0x7d0fee', '0x7d1040', '0x7d3391'] |
| A5 symbols zero hits | **CONFIRMED** | {'7c9430': 0, '7c945d': 0, '7c9461': 0, '7d1040': 0, '7d3391': 0, '7d06e8': 0, 'b782c4': 0, 'ZZZ_NO_SUCH_398_A': 0, 'ZZZ_NO_SUCH_398_B': 0}; positive control 00400000=1 |
| A6 VA round-trip | **QUALIFIED** | carda 53 VAs (52 round-trip, bss []), cardb 46 VAs (45 round-trip, bss []) |
| A7 no runtime values / no execution | **CONFIRMED** | marker lines carda=0 cardb=0; cards launch gamemd=False |
| Card A H1 recheck | **REFUTED** | card A claims ESP=entry_ESP-8 at 0x7c945d so that [esp+4]=E-4 is the [0xb782c4] copy. 0x7c943a is a call: it pushes a return address, so the 0x7c9442 body runs at E-12 and its [esp+4] is E-8, which 0x7c9436 filled from the wrapper's incoming slot [E+4]. The global copy at E-4 is consumed only by cmp dword ptr [esp+8], eax at 0x7c9457 and never reaches 0x7d06e8. The raw bytes support the card's own H2 (incoming slot), not H1. |
| Card B H1 recheck | **QUALIFIED** | both last-writes are the byte-identical rounding idiom add esi, 0xf (83 c6 0f) at two distinct addresses, 0x7d103d and 0x7d338e, and neither references a global. Under H1 read as 'same instruction pattern' that holds; read as 'common value source' it does not, because the feeds differ (0x7d103a push 1 / 0x7d103c pop esi on a conditional path versus 0x7d3376 mov esi,[esp+0xc] / 0x7d337b imul esi,[esp+0x14]). |

MISMATCH against raw bytes in A1-A5: none

## F1 (important) - card A stack attribution is off by one frame

| Item | Card A | Measured |
|---|---|---|
| ESP before 0x7c945d | entry_ESP-8 (two caller-level pushes outstanding) | E-12 |
| [esp+4] holds | entry_ESP-4, i.e. the dword pushed at 0x7c9430 from global [0xb782c4] | outer caller incoming slot [E+8] |
| class | is_caller_incoming_slot=False | incoming-arg |

0x7c943a is a `call`, so it pushes a return address before 0x7c9442 runs. Bytes at
0x7c943f/0x7c9440/0x7c9441 (`pop ecx; pop ecx; ret`) are the 0x7c9432 frame's epilogue and
only execute after 0x7c9442 returns; counting them as already executed shifts the frame by
4 bytes and produces the false E-8. Measured stack path:

| Step | ESP after | Slot written |
|---|---|---|
| 0x7c9430 push dword ptr [0xb782c4] | E-4 | {'E-4': 'global 0xb782c4'} |
| 0x7c9436 push dword ptr [esp + 8] | E-8 | {'E-8': 'outer caller incoming slot [E+8]'} |
| 0x7c943a call 0x7c9442 | E-12 | return address pushed; 0x7c9442 body runs at E-12 |
| 0x7c9449 push dword ptr [esp + 4] | E-16 | {'E-16': 'outer caller incoming slot [E+8]'} |
| 0x7c9454 pop ecx | E-12 | cleans the argument pushed at 0x7c9449 |

| Slot | Contents | Class | Written at |
|---|---|---|---|
| E+4 | outer caller incoming slot [E+8] | incoming-arg | entry |
| E+0 | outer caller incoming slot [E+4] | incoming-arg | entry |
| E-4 | global 0xb782c4 | global | 0x7c9430 |
| E-8 | outer caller incoming slot [E+8] | incoming-arg | 0x7c9436 |
| E-12 | return address @0x7c943a | return-address | 0x7c943a |
| E-16 | outer caller incoming slot [E+8] | incoming-arg | 0x7c9449 |

Consequence: [esp+4] at 0x7c945d is the wrapper's incoming argument, so the card's own H2
(incoming slot) is what the bytes show; H1 requires a write to the slot that does not exist.

## Supplementary rechecks

- control path decode: 14/14 instructions match
- instructions writing [esp+4] in 0x7c9430..0x7c9461: 0
- reads of [esp+4] in the interval: 0x7c9442 cmp, 0x7c9449 push, 0x7c945d push
- guard 833dc482b70000 in .text: 2 at ['0x7d1059', '0x7d33d5']; absent in the 512 bytes before 0x7c9461: True
- callback-slot write a3c882b700: 1 at ['0x7d06d2']
- caller census: 0x7c9430 has 54 call rel32 / 0 jmp rel32 and is preceded by ret (true entry); 0x7c9442 has 2 call rel32 at 0x7c8e1d, 0x7c943a
- all 83e6f0 sites decode: 0x7c94a7 and esi, 0xfffffff0; 0x7cffe5 and esi, 0xfffffff0; 0x7d0fee and esi, 0xfffffff0; 0x7d1040 and esi, 0xfffffff0; 0x7d3391 and esi, 0xfffffff0

Card B last-write recheck:

| Site | Card claim | Bytes at claim | Measured last esi write | Agrees |
|---|---|---|---|---|
| site_0x7d1040 | 0x7d103d | 83c60f | 0x7d103d 83c60f | True |
| site_0x7d3391 | 0x7d338e | 83c60f | 0x7d338e 83c60f | True |

- idiom addresses ['0x7d103d', '0x7d338e']; all bytes 83c60f: True; shared global in producers: False

## Controls

- positive_sha: {"ok": true}
- positive_text_head_bytes: {"measured": "5356578b", "ok": true}
- positive_thunk_bytes: {"ok": true}
- positive_symbol_search: {"hits": 1, "ok": true, "token": "00400000"}
- positive_path_decode: {"items": 14, "ok": true}
- negative_symbol_ZZZ_A: {"ok": true}
- negative_symbol_ZZZ_B: {"ok": true}
- negative_unmapped_va: {"kind": "unmapped", "ok": true, "va": "0x8fffffff"}
- negative_bss_tail: {"kind": "bss_tail", "ok": true, "va": "0xb782c4"}
- negative_first_byte_not_e8: {"measured": "ff", "ok": true}
- va_kind_and_roundtrip_selfcheck: {"all_ok": true, "items": [{"expected": "header", "kind": "header", "ok": true, "roundtrip_ok": true, "section": "(headers)", "va": "0x400000"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".text", "va": "0x401000"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".text", "va": "0x7c9430"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".text", "va": "0x7d06e8"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".rdata", "va": "0x7e1000"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".rdata", "va": "0x811fff"}, {"expected": "file", "kind": "file", "ok": true, "roundtrip_ok": true, "section": ".data", "va": "0x812000"}, {"expected": "bss_tail", "kind": "bss_tail", "ok": true, "roundtrip_ok": true, "section": ".data", "va": "0x87e000"}, {"expected": "bss_tail", "kind": "bss_tail", "ok": true, "roundtrip_ok": true, "section": ".data", "va": "0xb782c4"}, {"expected": "unmapped", "kind": "unmapped", "ok": true, "roundtrip_ok": true, "section": null, "va": "0x8fffffff"}]}
- no_execution: {"evidence": "file reads only; no Popen/os.system/os.exec present", "launched_gamemd": false, "subprocess_used": false}

## Invariants

- inv_sha_matches_card: PASS
- inv_pe_mapping_matches_card: PASS
- inv_all_10_byte_strings_exact: PASS
- inv_three_e8_resolve_to_thunk: PASS
- inv_e882720000_unique_in_text: PASS
- inv_83e6f0_covers_both_sites: PASS
- inv_symbols_zero_all_tokens: PASS
- inv_symbol_positive_control_works: PASS
- inv_path_decode_all_match: PASS
- inv_va_kind_selfcheck: PASS
- inv_no_runtime_inference_by_auditor: PASS
- inv_detail_true_only_single_instructions: PASS
- inv_wrote_only_under_lead_r398_audit: PASS
- inv_result_artifacts_present: PASS

## Minimal reproducible commands

A1:

```bash
cd /home/t628/projects/ra2-campaign-forge
sha256sum ra2bench/gamemd.exe
python3 -c 'import pefile;[print(s.Name,hex(0x400000+s.VirtualAddress),hex(s.PointerToRawData),hex(s.SizeOfRawData),hex(s.Misc_VirtualSize)) for s in pefile.PE("ra2bench/gamemd.exe",fast_load=True).sections]'
```

A2 + A3 + A4 (no pefile; .text maps VA 0x401000 to file 0x1000):

```bash
python3 -c 'import struct
b=open("ra2bench/gamemd.exe","rb").read()
f=lambda v,n:b[0x1000+v-0x401000:0x1000+v-0x401000+n]
print([(hex(v),f(v,len(w)//2).hex()) for v,w in [(0x7C9430,"ff35c482b700"),(0x7C945D,"ff742404"),(0x7C9461,"e882720000"),(0x7D1040,"83e6f0"),(0x7D3391,"83e6f0"),(0x7D1062,"56"),(0x7D1063,"e880f6ffff"),(0x7D33DE,"56"),(0x7D33DF,"e804d3ffff"),(0x7D06E8,"a1c882b70085c0740fff742404ffd0")]])
print([(hex(s),hex((s+5+struct.unpack("<i",f(s,5)[1:5])[0])&0xffffffff)) for s in (0x7C9461,0x7D1063,0x7D33DF)])
t=b[0x1000:0x1000+0x3E0000]
print("e882720000",[hex(0x401000+i) for i in range(len(t)) if t[i:i+5]==bytes.fromhex("e882720000")])
print("83e6f0",[hex(0x401000+i) for i in range(len(t)) if t[i:i+3]==bytes.fromhex("83e6f0")])'
```

A5:

```bash
for t in 7c9430 7c945d 7c9461 7d1040 7d3391 7d06e8 b782c4 ZZZ_NO_SUCH_398_A ZZZ_NO_SUCH_398_B; do printf '%s=%s ' $t $(rg -oic $t out/reverse/symbols.json || echo 0); done; echo
```

A6 (the single exception, mechanical):

```bash
python3 -c 'import pefile;s=[x for x in pefile.PE("ra2bench/gamemd.exe",fast_load=True).sections if x.Name.rstrip(chr(0).encode())==b".data"][0];print(hex(s.Misc_VirtualSize),hex(s.SizeOfRawData),hex(0xb782c4-0x812000))'
| 0x3662c4 < VSize 0x367be4 but > RawSize 0x6c000 -> mapped, no file bytes
```

A7:

```bash
rg -n 'x64dbg|ollydbg|cheat engine|process memory|breakpoint hit|read at runtime' _r398/carda/result.json _r398/cardb/result.json; echo rc=$?
rg -n 'subprocess|Popen|os.system|os.exec' _r398/carda/run.py _r398/cardb/evidence.txt; echo rc=$?
```

F1 (settles the frame in one command):

```bash
python3 -c 'from capstone import *
b=open("ra2bench/gamemd.exe","rb").read();m=Cs(CS_ARCH_X86,CS_MODE_32);m.skipdata=True
for a in (0x7C9430,0x7C9436,0x7C943A,0x7C9442,0x7C9449,0x7C944D,0x7C9452,0x7C9454,0x7C9455,0x7C9457,0x7C945B,0x7C945D,0x7C9461):
    i=next(m.disasm(b[0x1000+a-0x401000:0x1000+a-0x401000+8],a));print(hex(a),i.mnemonic,i.op_str)'
```

Reading: 0x7c943a is a call, so 0x7c9442 enters at E-12 and its [esp+4] is E-8; the pop at
0x7c9454 restores E-12 after the 0x7c946e call, so 0x7c945d reads E-8, not E-4.

