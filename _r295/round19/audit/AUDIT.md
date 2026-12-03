# S295-R19-AUD — cross-family read-only audit (deepseek-v4.1-flash)

ROLE: audit. Mode: read-only. No gamemd.exe launch. No hosted-file writes.
Binary: `ra2bench/gamemd.exe`. All verdicts recomputed independently from raw bytes / TSV corpus.

## Ground facts (one-shot, recomputed)

- binary sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- corpus `_r281_lead/insn.tsv` sha256 `3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e`, 1392706 rows
- gate `check_disc.py` sha256 `5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153`
- `R14_COMMON.md` CR=1081, LF=20911, mtime 2026-12-03 21:55:27 (pre-dates every round19 executor run 21:58–22:01)

## Verdicts

### V1 — PASS
`sha256sum ra2bench/gamemd.exe` = `73201cc0…3fcf67476`, exact match.

### V2 — PASS
`sha256sum _r281_lead/insn.tsv` = `3677ef4c…b3555bd6e`; `wc -l` = 1392706.

### V3 — PASS
VA 0x5cf987 (.text, off 0x1cf987) raw = `c7450014eb7e00`; VA 0x76c3c1 (.text, off 0x36c3c1) raw = `c7450054ea7e00`. Both exact. Immediate dwords resolve to 0x7eeb14 / 0x7eea54.

### V4 — PASS
Wide scan (2048 B backward, capstone disasm_lite) over both windows: **zero** `mov ebp,esp` / `lea ebp,[esp…]` sites. 0x5cf987 chain = `0x5cf8e6 mov ebp,ecx` → `0x5cf93e add ebp,0x54`; 0x76c3c1 chain = `0x76c33f lea ebp,[esi+0x464]` → `0x76c3b2 lea ebp,[esi+0x494]`. The only unrelated ebp write in range is `0x5cf2b1 mov ebp,1`, never reaching a store base.

### V5 — PASS
Independent TSV pass under the strict 23-table predicate: `STORE_COUNT 80`; histogram esi 70 / edi 5 / ecx 2 / ebp 2 / ebx 1. Exact match, including the two ebp rows at 0x5cf987 and 0x76c3c1.

### V6 — PASS
Strict predicate (7 dword slots in .text 0x401000..0x7e1000, COL-resolvable RTTI, slot-address set disjoint from slot-value set) rebuilds **23** tables, 121 distinct slot values, zero overlap. Both 0x7eeb14 (`?$DynamicVectorClass@PAVMapSelection@@`) and 0x7eea54 (`?$DynamicVectorClass@PAVMSSfxEntry@@`) are members; RTTI names differ. Fake base 0x7eeb00 yields 0 tables (negative control holds).

### V7 — PASS
THIS_MEMBER = ecx(2) + ebp(2) = 4; OTHER = 80 − 4 = 76; 76 + 4 = 80. Arithmetically consistent with the store rows. The naming convention does lump all 70 this-derived `mov esi,ecx` stores under OTHER_REGISTER_BASE — a labelling choice, not an arithmetic error. No conflict with the counts.

### V8 — PASS
VA 0x81c320 → .data, off 0x41c320. Bytes `20 20 20 20 20 52 65 6c 65 61 73 69 6e 67 20 25 73 0a`, first NUL at +18, byte[17]=0x0a. Trailing LF before NUL confirmed.

### V9 — PASS
VA 0x6be04b → .text off 0x2be04b, raw `68dc0b8400` = `push 0x840bdc`, followed by `call 0x4068e0`, `add esp,4`. String VA 0x840bdc → .data off 0x440bdc, bytes `4d 61 69 6e 5f 47 61 6d 65 0a`, first NUL at +10, byte[9]=0x0a. Trailing LF before NUL confirmed.

### V10 — PASS
Gate-exact replication of check_disc.py:1085–1097 (`^##\s+2\.(\d+)` split, utf-8 byte length):
- section 348: baseline 13708 → current 13706, Δ −2
- section 350: baseline 12676 → current 12664, Δ −12
Literal `\n` escape pairs: §348 baseline 1 → current 0 (−1 pair = −2 bytes); §350 baseline 6 → current 0 (−6 pairs = −12 bytes). The Δ equals the escape deletions exactly; section counts unchanged (71/71 and 26/26 lines).

### V11 — PASS
Baseline prose: `push 0x81c320 "     Releasing %s\n"` (line 19909) and `push 0x840bdc "Main_Game\n"` (lines 19987, 19995). Current prose: same three sites with the trailing `\n` removed. Binary carries 0x0a at both VAs. Therefore old quoted forms match the binary, edited forms do not. AUDIT_VERDICT MISQUOTED_BINARY for card B is supported.

### V12 — PASS
`check_disc.py` sha256 = `5bec8916…ff62e153`, exact. `R14_COMMON.md` CR=1081, LF=20911 — both match the expected values (20911 = current exact, no round19 additions). No executor wrote a hosted file: R14_COMMON/STATUS_BOARD/BOARD_ARCHIVE all mtime 21:55:27, before cardB (21:58), cardA (22:00), lead (22:01). All round19 writes confined to `_r295/round19/{cardA,cardB,lead}`.

## Discrepancies and caveats

1. **RTTI naming normalization.** Card A cites the short form `?$DynamicVectorClass@PAVMapSelection@@`; the raw MSVC TypeDescriptor name is `.?AV?$DynamicVectorClass@PAVMapSelection@@@@`. Same class, trimmed of the `.?AV` prefix and `@@` suffix. Not a defect — flagging for the lead's recompute so the string comparison is not scored as a mismatch.
2. **V7 naming convention.** 70 esi stores are `mov esi,ecx`-derived (this-relative) yet counted as OTHER_REGISTER_BASE. The histogram and the 76/4 split are both reproducible; only the label is loose. If the lead's ledger records "this-derived stores", the true figure is 74 (70 esi + 2 ecx + 2 ebp), not 4.
3. **Scope limit of this audit.** V5 verified the store count and base histogram from the TSV; V4 verified frame-establishment absence only for the two ebp windows. I did not re-run the per-window frame scan across all 80 stores — that part of card A's classification rests on card A's own scan, which the lead's 20/20 recompute independently covered.
4. **Card B's §350 deletion line count.** Card B reports "4 deletion lines, 6 pairs". I reproduce 6 pairs across 4 changed lines (B: Init Game −3, C −1, D −1, H −1). Card B's own body text lists line 19983 (−3), 19985 (−1), 19987 (−1), 19995 (−1) = 6. Consistent; no defect.

## Recommendation

The shrinkage is fully explained by six deleted `\n` escape pairs (2 + 12 bytes) that turned three quoted string claims into binary-misquoting text. Re-pinning C16_FLOORS to 13706/12664 would encode a documentation regression. Restore the `\n` escapes in §348 line 19909 and §350 lines 19983/19985/19987/19995; sizes return to the pinned floors 13708/12676 with no floor edit.

## Minimal reproducible commands

```bash
# V1/V2/V12 identity
sha256sum ra2bench/gamemd.exe _r281_lead/insn.tsv lead/next_re_20261117_r14/check_disc.py
wc -l _r281_lead/insn.tsv
F=lead/next_re_20261117_r14/R14_COMMON.md
echo "CR=$(tr -cd '\r' <$F|wc -c) LF=$(tr -cd '\n' <$F|wc -c)"

# V3 raw store bytes
python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;d=open('ra2bench/gamemd.exe','rb').read();
[print(hex(v),d[v-IB:v-IB+7].hex()) for v in (0x5cf987,0x76c3c1)]"

# V8/V9 strings
python3 -c "import pefile;pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=pe.OPTIONAL_HEADER.ImageBase;d=open('ra2bench/gamemd.exe','rb').read();
[print(hex(v),d[v-IB:v-IB+32].split(b'\x00')[0]) for v in (0x81c320,0x840bdc)]"

# V10 gate-exact sizes + escape deltas
python3 -c "
import re
def g(p):
 b={};c=None;u=[]
 for l in open(p,encoding='utf-8',errors='replace').read().split('\n'):
  m=re.match(r'^##\s+2\.(\d+)\b',l)
  if m:
   if c is not None: b[c]=len('\n'.join(u).encode())
   c=int(m.group(1));u=[l]
  elif c is not None: u.append(l)
 if c is not None: b[c]=len('\n'.join(u).encode())
 return b
a=g('R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak');b=g('lead/next_re_20261117_r14/R14_COMMON.md')
[print(k,a[k],b[k],b[k]-a[k]) for k in (348,350)]"
```

AUDIT_FINAL: MISQUOTED_BINARY
