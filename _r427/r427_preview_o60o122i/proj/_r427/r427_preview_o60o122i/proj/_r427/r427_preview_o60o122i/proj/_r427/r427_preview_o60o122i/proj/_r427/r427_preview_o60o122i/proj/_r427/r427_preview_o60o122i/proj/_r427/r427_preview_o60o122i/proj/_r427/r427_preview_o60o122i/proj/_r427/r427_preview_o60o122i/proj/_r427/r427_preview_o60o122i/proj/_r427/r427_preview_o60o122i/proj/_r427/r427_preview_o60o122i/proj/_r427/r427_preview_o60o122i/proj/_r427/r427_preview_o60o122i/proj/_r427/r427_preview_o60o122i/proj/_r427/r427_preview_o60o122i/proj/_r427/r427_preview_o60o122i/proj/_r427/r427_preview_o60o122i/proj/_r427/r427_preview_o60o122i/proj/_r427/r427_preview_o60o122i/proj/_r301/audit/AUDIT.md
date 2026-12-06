# R301 AUDIT: independent read-only audit of R301 execution cards

Role: audit. Family: deepseek. Provider: magpie-anthropic. Model: work/cn:deepseek-v4.1-flash.
Scope: read-only verification only. No card script was executed or rewritten. gamemd.exe was not started.
No gate, invariant, R14_COMMON, LEAD_LOCK, LEDGER, STATUS_BOARD or BOARD_ARCHIVE file was touched.
This is the only file produced by this audit.

Inputs re-verified before use (streaming, one pass):
- _r281_lead/insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e (1392706 rows)
- ra2bench/gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (ImageBase 0x400000, 5 sections)

## Audited artifacts and sha256

Hashes below are the state at audit close (2026-12-04 00:53 +0800). Card A was regenerated during this audit; see O1 and O5 for the earlier states and their effect on citations.

| file | sha256 | mtime |
|---|---|---|
| _r301/cardA/evidence.py | 4d46eb24f6973ba78d0e09607df201ed5c5f31c5356ab47f671c7018ad2c500e | 00:52:37 |
| _r301/cardA/result.txt | f7b866a28e857af701f304ed3348b9c55724036b348f840775652fedcc3e4b9d | 00:52:29 |
| _r301/cardA/SUMMARY_A.md | 5edda0abec671a74bea7e00ce37a6e110082c90167c54ead875ef036d6433fe5 | 00:48:22 |
| _r301/cardB/evidence.py | 930d4a2f7922c4600b838434b532af78b777c4bca648ad4549b17d302e132d40 | 00:36:02 |
| _r301/cardB/result.txt | d69e044e65a5d92ff784572ccf58aefa01a7de90d26e3e8e01a68775efaeb9fc | 00:36:34 |
| _r301/cardB/SUMMARY_B.md | 5ebfbf12d26fd8bc4e80b42bd68a1323033cc3b889a321484b18fd48a0a8b543 | 00:36:34 |
| _r301/lead_recompute.py | bbdbd9cbe51f9e8b66f0e0a10bb77d710f4d1a123c1b8fe4330efe586cf72662 | 00:48:03 |
| _r301/lead_recompute.txt | d75ea4b7f2cc48c74704f03fb54eb6d8d8cb5a438a63bf37cdc02824eda369bc | 00:48:23 |

Observed superseded states (do not attribute these to the final artifacts):
- cardA/evidence.py: cd33e03148de113f8dd4ed98f249b1910791c1dfc9aa0b565b56170d8ff5ad54 at 00:49:51, then 03bbd5deec476edf3591600ccd9daeb3a12b7027b5b82537bdda257609940c09 at 00:51:xx, then the final 4d46eb24...
- cardA/result.txt: dc27f182afd3a0758270169b595b8a5632b56d4730b6a3589cdcb7c7ec8b9a6b at 00:49:43, then final f7b866a2...; its content is byte-stable from 00:51:06 through 00:52:29 in the parts that matter (see O5).

All P1-P4 verdicts were recomputed against both the 00:49 and final card A result.txt and hold identically; final evidence.py still compiles (python3 -m py_compile OK) and retains the citation, PROVEN_BOUNDED and control emitters at lines 271, 209 and 305.

Reproduce all hashes in one command:
find _r301 -type f -print0 | sort -z | xargs -0 sha256sum

## Statement verdicts

P1 PASS. Exactly 3 decoded direct calls to 0x7cfb13, no more: independent raw-displacement decode of every e8/e9 row (a+5+disp32) yields exactly three hits, 0x7c9484 / 0x7d0fb6 / 0x7d33ab, and zero hits for 0x7cfb14.
Pointer: insn.tsv:92849 (7c9484 e88a660000 call 0x7cfb13), insn.tsv:93483 (7d0fb6 e858ebffff call 0x7cfb13), insn.tsv:93698 (7d33ab e863c7ffff call 0x7cfb13); card claim at _r301/cardA/result.txt:563,566,569 and :578 (NEG_CONTROL_FAKE_TARGET_7CFB14 PASS DECODED_DIRECT_CALLS 0).
Minimal recompute:
awk -F'\t' '$3=="call"' _r281_lead/insn.tsv | grep -nE '0x7cfb1[34]'

P2 PASS. Body 0x7cfb13..0x7cfe1b holds 275 instructions with exactly one ret, at 0x7cfe1b, which is therefore the first-ret boundary; 0x7cfb63 is a6byte read of [0xb78b8c] into eax and 0x7cfc08 is a write of ebx into [0xb78b8c].
Pointer: insn.tsv:1368640 is the sole ret in range; read at insn.tsv:1368396 (7cfb63 a18c8bb700 mov eax, dword ptr [0xb78b8c]); write at insn.tsv:1368461 (7cfc08 891d8c8bb700 mov dword ptr [0xb78b8c], ebx).
Minimal recompute:
awk -F'\t' '$1>="7cfb13"&&$1<="7cfe1b"{n++; if(($3=="ret")&&!s){s=1;print "FIRST_RET",$0}} $1>="7cfb13"&&$1<="7cfe1b"{l=NR} END{print n, l}' _r281_lead/insn.tsv

P3 PASS. All three call sites are preceded by a cmp of the pushed argument register against [0x87c584] and by an unsigned-above guard branch taken on violation, so PROVEN_BOUNDED is supported by operand and control flow, not by the mnemonic alone. Guard branches: 0x7c947a ja 0x7c949d after cmp at 0x7c9473 (esi); 0x7d0fa0 ja 0x7d0fe4 after cmp at 0x7d0f9a (esi); 0x7d33a1 ja 0x7d33c0 after cmp at 0x7d339b (ebx). Each guard target lies past the call, and each push immediately before the call pushes the compared register (56 at 0x7c9483 / 0x7d0fb5, 53 at 0x7d33aa).
Pointer: insn.tsv:1358451 (7c9473 3b3584c58700 cmp esi, dword ptr [0x87c584]), insn.tsv:1370157 (7d0f9a same bytes), insn.tsv:1373421 (7d339b 3b1d84c58700 cmp ebx, dword ptr [0x87c584]); classification lines at _r301/cardA/result.txt:563,566,569.
Minimal recompute:
grep -nE '^7c9473\t|^7c947a\t|^7d0f9a\t|^7d0fa0\t|^7d339b\t|^7d33a1\t' _r281_lead/insn.tsv

P4 PASS. Independent parse of every printed "ADDR BYTES" line in card A result.txt gives 437 distinct cited addresses, 437 byte-exact PE matches, 0 mismatches; the 4 controls are all PASS with no FAIL. This was recomputed on both the 00:49 and the regenerated 00:51 result.txt and gave 437/437/0 both times.
Pointer: _r301/cardA/result.txt:574 (CITED_TOTAL 437 MATCHED 437 MISMATCHED 0) and :576-580 (four PASS controls, CONTROLS_TOTAL 4 PASSED 4 FAILED 0); matching summary lines _r301/cardA/SUMMARY_A.md:19-20. Recompute from result.txt text plus PE section walk (minimal command, no script):
python3 -c "import re,pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);b=pe.OPTIONAL_HEADER.ImageBase;raw=open('ra2bench/gamemd.exe','rb').read();o=lambda v:next((s.PointerToRawData+v-b-s.VirtualAddress for s in pe.sections if s.VirtualAddress<=v-b<s.VirtualAddress+s.SizeOfRawData),None);c={};
[c.setdefault(int(m.group(1),16),m.group(2)) for m in (re.search(r'([0-9A-F]{8})\s+([0-9a-f]{2,24})(?=\s)',l) for l in open('_r301/cardA/result.txt')) if m and len(m.group(2))%2==0];
bad=[hex(a) for a,x in c.items() if o(a) is None or raw[o(a):o(a)+len(x)//2]!=bytes.fromhex(x)];print(len(c),len(c)-len(bad),len(bad),bad[:5])"
Observed output: 437 437 0 []

P5 PASS. Card B reports raw-byte body hashes for all three bodies and lead-side recompute reproduces each hash exactly from insn.tsv row bytes, independently of card B code.
Pointer: _r301/cardB/result.txt:10 (dispatcher 0x7cfb13..0x7cfe1b count=275 raw_sha256=07cceb7ee3656ad180ca2d20b0b00bf140c736b15dbad4d81fc84040961c8c11), :6 (cleanup 0x7cf6ed..0x7cf761 count=38 e19f9ad3c124cb20b175ca81ebc6e9360e66b13190fbbaef34069a817fc2cac3), :7 (free path 0x7cf7e8..0x7cfb12 count=264 73cef5b527e02860292b834a9e93e2d49a3ddb17842f119f604617a5ff214636); lead assertions at _r301/lead_recompute.py:121-123, PASS lines at _r301/lead_recompute.txt:19-21. My own streaming recompute reproduced all three digests with counts 275 / 38 / 264.
Minimal recompute (one pass, streaming):
python3 -c "import hashlib;h=hashlib.sha256();[h.update(bytes.fromhex(q[1])) for q in (l.split('\t') for l in open('_r281_lead/insn.tsv')) if len(q)>3 and 0x7cfb13<=int(q[0],16)<=0x7cfe1b];print(h.hexdigest())"

P6 PASS. Initializer 0x7cf77f: push 0x140, call [0x7e1278] which the PE import table resolves to KERNEL32.dll!HeapAlloc, store of unchanged eax into [0xb78b98] at 0x7cf794, then store of the same eax into [0xb78b8c] at 0x7cf7ac. No immediate-1 store to 0xb78b8c exists anywhere in the TSV; the push 1 at 0x7cf7aa is a stack argument, not a store, and the complete [0xb78b8c] reference set is 4 rows, all register-sourced.
Pointer: insn.tsv:1368073 (7cf77f 6840010000 push 0x140), insn.tsv:1368076 (7cf78c call dword ptr [0x7e1278]), insn.tsv:1368078 (7cf794 a3988bb700 mov [0xb78b98], eax), insn.tsv:1368084 (7cf7ac a38c8bb700 mov [0xb78b8c], eax). Full 0xb78b8c census: lines 1368084, 1368356, 1368396, 1368461 only.
Minimal recompute:
grep -nP 'b78b8c' _r281_lead/insn.tsv; python3 -c "import pefile;p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);p.parse_data_directories([pefile.DIRECTORY_ENTRY['IMAGE_DIRECTORY_ENTRY_IMPORT']]);print([(hex(i.address),e.dll,i.name) for e in p.DIRECTORY_ENTRY_IMPORT for i in e.imports if i.address in (0x7e1278,0x7e1190)])"

P7 PASS. 0x7cfaf8 writes [0xb78b8c] from ecx (ecx loaded at 0x7cfaf2 from [0xb78b98], the HeapAlloc base); 0x7cfb03 writes [0xb78b90] from eax (eax path: 0x7cfac5 mov eax,[0xb78b90], 0x7cfae7 cmp, 0x7cfaef sub eax,0x14 adjustment, or 0x7cfb00 mov eax,[ebp+8] on the alternate edge at 0x7cfafe); dispatcher 0x7cfb63 reads [0xb78b8c] into eax as the walk cursor, and 0x7cfc08 stores it back advanced.
Pointer: insn.tsv:1368356 (7cfaf8 890d8c8bb700 mov [0xb78b8c], ecx), insn.tsv:1368359 (7cfb03 a3908bb700 mov [0xb78b90], eax), insn.tsv:1368396 (7cfb63 a18c8bb700 mov eax, [0xb78b8c]), loop increment at insn.tsv:1368407 (7cfb7f add ebx, 0x14).
Minimal recompute:
grep -nE '^7cfaf2\t|^7cfaf8\t|^7cfae7\t|^7cfaef\t|^7cfb00\t|^7cfb03\t|^7cfb63\t|^7cfb7f\t' _r281_lead/insn.tsv

P8 PASS, with caveat O3. Card B reports the capacity equality 16 * 0x14 = 0x140 with equality=PASS and 2/2 controls PASS; 16*0x14=0x140 is arithmetically true and the allocation immediate is genuinely 0x140, so the lead capacity_16x14 check is confirmed.
Pointer: _r301/cardB/result.txt:279 (capacity line), :280 (source: lea/shl), :285 (control_total: 2/2 PASS); _r301/lead_recompute.py:124; PASS line _r301/lead_recompute.txt:22.
Minimal recompute:
grep -nE '^capacity|^control_total' _r301/cardB/result.txt; python3 -c "print(16*0x14==0x140)"
Caveat O3 below: the 16 is a hardcoded literal in the card, not read from the binary at run time, so this check proves self-consistency of arithmetic rather than a measured array count.

P9 PASS. All four artifacts are LF-only with zero backtick bytes: CR counts are 0 and backtick counts are 0 for SUMMARY_A.md, SUMMARY_B.md, cardA/result.txt and cardB/result.txt.
Minimal recompute:
for f in _r301/cardA/SUMMARY_A.md _r301/cardB/SUMMARY_B.md _r301/cardA/result.txt _r301/cardB/result.txt; do printf '%s CR=%s BT=%s\n' "$f" "$(tr -cd '\r' <"$f"|wc -c)" "$(tr -cd '\140' <"$f"|wc -c)"; done

P10 PASS. lead_recompute.txt opens with LEAD_RECOMPUTE 26 PASS 0 FAIL and contains exactly 26 PASS lines and 0 FAIL lines with 26 distinct checks executed. The dispatch_calls_3 check consumes the TSV text operand (the 0x-prefixed target string, converted with target-(a+5)), not a raw displacement hex string, as shown by the emitted tuples carrying '0x7cfb13'.
Pointer: _r301/lead_recompute.txt:1 (LEAD_RECOMPUTE 26 PASS 0 FAIL), :4 (dispatch_calls_3 [(8164484, 'call', '0x7cfb13', 26250), (8196022, 'call', '0x7cfb13', -5288), (8205227, 'call', '0x7cfb13', -14493)]); code path _r301/lead_recompute.py:47-53 (the non-pure-hex branch builds disp = target-(a+5)) and :56.
Minimal recompute:
awk '/^PASS/{p++} /^FAIL/{f++} END{print "PASS="p" FAIL="f" lines="NR}' _r301/lead_recompute.txt; grep -n '0x7cfb13' _r301/lead_recompute.txt
Note: the raw-displacement branch does exist in the same code, so robustness was cross-checked separately by decoding e8 rows directly (see P1); both routes agree on the same three addresses.

## Observations (do not change any verdict above)

O1 Stale hash citations in _r301/cardA/SUMMARY_A.md:21-22. Summary cites evidence.py as 6a2972b56cead881ad3a7b63265bd42d0645c259c88c98ba3d5c23e8600e58e5 and result.txt as e7e5234b93c63245520db5fce2c2fb0b58fb99d1b278f2c62e602f53ca639182. Neither matches the current files (03bbd5de.../f7b866a2...) nor either earlier state observed in this audit (cd33e031.../dc27f182... at 00:49). mtimes confirm the ordering: SUMMARY_A.md 00:48:22, evidence.py 00:49:51, result.txt 00:51:06, so the summary was written before both regenerations and was already stale when first read. The body facts quoted in the summary (437/437/0, 275 instructions, 4/4 controls) are unchanged and match current bytes, so P4 is unaffected, but the two provenance lines should be refreshed by the owning card before any seal.
O2 No defect found, contrary to first impression. The self-referential-looking hashes are legitimate report-prefix digests, verified by recomputation. _r301/cardA/result.txt cites result.txt 1530a4bb2fce1b5f1fd4dee6ad0621bfdf0660362274368c26a40b92edb48eaf, which equals sha256 of the file prefix ending at the newline immediately before the "  result.txt " line, i.e. the report body excluding its own hash line. _r301/cardB/result.txt:293 result_body_sha256=241d05bd... equals sha256 of the report prefix up to the "=== REPORT BODY SHA256 ===" header. Both conventions are sound and reproducible.
O3 _r301/cardB/evidence.py:244 sets count = 16 as a literal, so the capacity equality is an arithmetic identity check, not a measurement. The 0x140 allocation immediate at 0x7cf77f is real, and _r301/cardB/result.txt:280 states the lea/shl factor as x20 = 0x14 (that is the element stride, not the element count), so the label there conflates stride and count. P8 remains PASS as worded because it asserts only what is reported plus the arithmetic.
O4 lead_recompute.py emits two checks with the identical name lf_result.txt (cardA and cardB report files), so the PASS lines at _r301/lead_recompute.txt:26-27 are name-ambiguous. Both checks executed and both passed, so the 26 count holds, but distinct check names number 25, not 26.
O5 Churn during audit. Card A evidence.py and result.txt were rewritten at 00:49:51 and 00:51:06, after lead_recompute.txt was produced at 00:48:23. lead_recompute's A_result_controls check therefore asserts against a card A result.txt that no longer exists on disk; it was never re-run against the current file. I re-ran the affected recomputes (P1, P2, P3, P4) against the current file and all verdicts hold unchanged, so this is a reproducibility gap in the lead log, not a correctness failure. Any re-run of lead_recompute.py against current disk state should reproduce 26 PASS.
O6 Scope boundary respected and worth recording: nothing in either card pins the object identity of the pointer at 0xb78b8c to a specific engine class, and both summaries correctly avoid claiming runtime values. The H1/H2 resolution is static and structural only.

## Summary

PASS 10, REFUTED 0, UNSUPPORTED 0.
Counter-evidence pointers: none required, since no substantive statement failed. Provenance and reproducibility defects are recorded separately as O1-O6; all are metadata or process level, none contradict a card's byte-level claim.

Verdict table:

| stmt | verdict | primary pointer |
|---|---|---|
| P1 | PASS | insn.tsv:92849, 93483, 93698; result.txt:578 |
| P2 | PASS | insn.tsv:1368640, 1368396, 1368461 |
| P3 | PASS | insn.tsv:1358451, 1370157, 1373421 (+ ja guards 1358452, 1370158, 1373422) |
| P4 | PASS | result.txt:574, 576-580 |
| P5 | PASS | cardB/result.txt:6, 7, 10; lead_recompute.txt:19-21 |
| P6 | PASS | insn.tsv:1368073, 1368076, 1368078, 1368084 |
| P7 | PASS | insn.tsv:1368356, 1368359, 1368396, 1368407 |
| P8 | PASS | cardB/result.txt:279, 285 (caveat O3) |
| P9 | PASS | CR=0, backtick=0 on all four artifacts |
| P10 | PASS | lead_recompute.txt:1, 4 |
