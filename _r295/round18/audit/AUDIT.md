# AUDIT S295-R18 — cross-family read-only recompute of cardA / cardB (R295 round18)

auditor: deepseek (work/cn:deepseek-v4.1-flash) · role=audit · task_id 1487 · parent 1484
scope: _r295/round18/cardA/{SUMMARY_A.md,evidence_a.py,result_a.txt}, _r295/round18/cardB/{SUMMARY_B.md,evidence_b.py,result_b.txt}
method: read-only. No gamemd.exe run, no dynamic injection, no file inside cardA/cardB modified, no write to R14_COMMON / check_disc.py / LEAD_LOCK / LEDGER / STATUS_BOARD / BOARD_ARCHIVE / FACT_INDEX.
all conclusions below were recomputed from raw bytes or from the live gate source, not copied from the executor summaries.

---

## 0. Deliverable inventory (as audited)

| file | bytes | sha256 |
|---|---:|---|
| cardA/evidence_a.py | 21766 | b34ae286000a128bd02f1cc56ccb90196867b94f879398362aa4e7c715b47b3e |
| cardA/result_a.txt | 864560 | 30c50518d6c8d5048e0c9a1b1c1aa8e676a13cd97ca434823cc8d24fdf459015 |
| cardA/SUMMARY_A.md | 2021 | 9d8cd31f048c4d3100e21ba9e2d92ffab5d2ef133bc226e14d84db5287a7432f |
| cardA/_stdout.txt (extra) | 864844 | abc748b7c0a63142312b173d08b96c4df348170b5b08d37eaaadceb3b6062f38 |
| cardB/evidence_b.py | 15144 | 099f2a9765ed5492194693a6578393d130291b26db84a92c9407a49955d197b3 |
| cardB/result_b.txt | 20533 | a47a956ccf6aa3569f4576a4cc5b6b43a5dcbf607610d46ae060778cbaf72de1 |
| cardB/SUMMARY_B.md | 4877 | 9b3a0763446925487ad584e61f4f8c7b7a90d32766ea49fddca0dd1e57ade90d |

Both summaries' self-declared script/output sha256 recompute exactly (cardA: b34ae286…/30c50518…; cardB: 099f2a97…) — no post-hoc file swap.

Live gate under test (unchanged by both cards):
check_disc.py 78648 B sha256 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153
R14_COMMON.md 3382821 B sha256 96393a7b0f525d74718d67ee53ffc1d23ba56a6eb2fe09cebf99fccff4ca150a CR=1081 CRLF=1081

---

## 1. Card A — recompute

### 1.1 Numbers that DO hold (independently recalculated from ra2bench/gamemd.exe)

raw-byte recount, 7 dwords at offsets 0,4,8,12,16,20,24 of each of the 23 vts listed in result_a.txt:

  tables 23 · slot_addresses 161 · slot_entries 161 · distinct_slot_values 121 · addr/val overlap 0 · all slot values inside .text

All four of cardA's Q1 header numbers (23 / 161 / 121 / 0) reproduce exactly. 0x7eeb14 slot[2] = 0x5d0ec0 matches the claimed slot_value.

The three chain instructions are byte-exact:

  0x5cf987  c7450014eb7e00  mov dword ptr [ebp], 0x7eeb14
  0x5d0012  8b5500          mov edx, dword ptr [ebp]
  0x5d001c  ff5208          call dword ptr [edx + 8]

disp 8 = slot_index 2 * 4, consistent. Linear Capstone decode of the claimed window 0x5cf8d5..0x5d006c yields 589 instructions reaching the call with no ret/int3 in the stream; instructions between the load and the call are (add ecx,eax / push 0 / push ecx / mov ecx,ebp) — none writes edx. So the register-liveness leg of the predicate is sound.

The 89 table-base immediate stores also reproduce, once the parser asymmetry is accounted for: 88 stores match the standard form `dword ptr [reg]` / `[reg + d]`, and the 89th is 0x656a41 `c740f854eb7e00` = `mov dword ptr [eax - 8], 0x7eeb54`, which cardA's parse_mem accepts via its `-` branch. 88 + 1 = 89. Not a discrepancy.

### 1.2 The H1 verdict does not survive the card's own definition

The card's H1 condition requires leg (1) to be "an immediate store of that exact table base into a **stack slot**". eval_a.py classifies a store as a stack store purely by base register name — evidence_a.py:294 and evidence_a.py:341 both test `mem[1] in ('esp','ebp')` — and never checks whether ebp is actually a frame pointer in that function.

For the single H1 chain the ebp in `[ebp]` is a repurposed object pointer, not a stack slot:

  0x5cf8e4  push ebp
  0x5cf8e6  mov  ebp, ecx        <- ebp := thiscall ecx (this)
  0x5cf93e  add  ebp, 0x54       <- ebp := this + 0x54 (member sub-object)
  0x5cf987  mov  dword ptr [ebp], 0x7eeb14   <- writes the vtable pointer into that member
  ...
  0x5d0012  mov  edx, dword ptr [ebp]
  0x5d001a  mov  ecx, ebp        <- passes the same member as the thiscall arg
  0x5d001c  call dword ptr [edx + 8]

There is no `mov ebp, esp` anywhere in 0x5cf8d5..0x5d006c, and ebp is written exactly twice before the call (0x5cf8e6, 0x5cf93e). This is a constructor-style **member-object vtable dispatch**, i.e. a store into this+0x54, not a stack-slot spill. Confirmed independently against raw PE bytes.

The same misclassification affects the only other "stack" store in the 89: 0x76c3c1 `c7450054ea7e00` = `mov dword ptr [ebp], 0x7eea54`, where ebp = `lea ebp, [esi + 0x494]` at 0x76c3b2 — again an object field.

With the card's stack-slot requirement enforced, there are **0** usable leg-(1) candidates: across all 89 table-base stores, esp-based stores = 0, ebp-based stores = 2, and both ebp stores are object-pointer writes. Independent confirmation from _r281_lead/insn.tsv: 0 esp, 2 ebp, 86 other-base.

So the correct verdict for the question actually asked (fully qualified **stack-slot** dispatch chains over 121 values and disp 0..24) is H2 / 0 chains — the same result round17 reported, and cardA's own negative expectations for every non-ebp case are consistent with that. SUMMARY_A.md:3 `CHAIN_VERDICT=H1` and SUMMARY_A.md:13 `fully_qualified_chains=1` are therefore unsupported under the card's definition. The chain is a genuine code pattern, but it belongs to a different question (member-sub-object dispatch), and the summary never states that distinction.

### 1.3 Function-window boundary regressed versus round17

evidence_a.py:301-311 `enclosing()` starts the window at `prev_ret + 1` and skips only 0x90/0xcc. round17's version (round17 evidence_a.py:187-196 `corrected_entry`) additionally advanced past a 0xC2 (`ret imm16`) by +3 and past 0xC3 by +1.

For the very function that produced the H1 chain the boundary byte is 0x5cf8d4 = `c2 04 00`, so round18's window start 0x5cf8d5 lands **inside** the ret instruction; the decode begins with the garbage pair `add al,0` / nops before resynchronising at 0x5cf8e0. round17's rule would have started at 0x5cf8d7. The card told the executor to rebuild round17's predicate, so this is a silent regression across all 6677 windows, and it is the reason the emitter reports the window as 0x5cf8d5-0x5d006c rather than a real entry point.

### 1.4 Call-count change 4307 -> 6677 is real but unexplained

Recomputed both figures from the same corpus:

  round17 regex (hex displacement only)      -> 4307
  cardA parse_mem (hex or decimal displacement) -> 6677

Difference is the decimal-displacement branch of parse_mem (evidence_a.py:189-209), which round17's CALL_RE (round17 evidence_a.py:313) did not accept. hex-only 4307 + decimal-only 3187 - overlap 817 = 6677. Both numbers are internally correct, but SUMMARY_A.md:12 prints 6677 under the same label round17 printed 4307 for, with no note that the tokenizer changed. A reader comparing the two rounds will read this as +2370 new calls.

### 1.5 Controls — present, but the one that would have caught 1.2 is missing

  positive 0x5cbd8d c70638e97e00 = `mov dword ptr [esi], 0x7ee938`  — PASS, but this is an *indirect* (esi) store. It exercises leg (1) only in the "immediate store of an exact base" sense, never the stack-slot sense.
  synthetic c7042438e97e00 / 8b0c24 / ff11 — PASS, recovered_chains=1, but the synthetic slot is [esp], so it only exercises the esp branch.
  negative 0x7eeb00 — PASS (rtti_ok=False, 0 tables, 0 stores, 0 chains). Weak: dwords at 0x7eeb00 are 0x5d1550,0x5d1580,0x5d15c0,0x5d07e0,0x806af0,0x5d1850,0x5d0d40 — all valid .text pointers, so rejection rests solely on RTTI name resolution and never tests the addr/value-disjointness leg.
  byte selfcheck cited=6769 mismatch=0 — PASS, matches result_a.txt:6829.

No control anywhere distinguishes frame-ebp from object-ebp. That is the precise gap that let the 1.2 false positive through, and it should be added before this predicate is reused.

### 1.6 Minor

  cardA wrote a fourth file `_stdout.txt` although the card specified exactly three outputs (minor spec deviation, harmless).
  SUMMARY_A.md reports result lines=6832; `wc -l` gives 6831 because the file ends with a newline (split-based count 6832). Convention difference, not an error.

---

## 2. Card B — recompute

### 2.1 Every claimed number reproduces

Baseline gate (live file, executed read-only from repo root): exit 1, exactly 2 FAIL lines

  FAIL C16 hollowed: [(348, 13706, 13708), (350, 12664, 12676)]
  FAIL C16b unpinned 48 > 2 (ids [416..423] ...)

Gate-exact measurement, using the gate's own algorithm (split on "\n", join with "\n", utf-8) at check_disc.py:1085-1097: 348 = 13706 (floor 13708, -2), 350 = 12664 (floor 12676, -12). Unpinned set = exactly ids 416..463, 48 ids, matching the claim.

All 48 newly-pinned measured sizes in SUMMARY_B.md:48-63 reproduce byte-for-byte (48/48, zero mismatches).

Proposed floor table (403 -> 451 pinned) normalised sha256 recomputes to
855db998d42e03ac8bf2ffab3ee289c4856b0f7b9da394289cce911fe93e8754 — matches SUMMARY_B.md:38 and result_b.txt:57.
Original table normalises to 73e67ae6616d9bb864081268b8227342316a7a84f1da7ce9cfb50fca6291b56d — matches the pinned C16_FLOORS_SHA256 at check_disc.py:1074.

### 2.2 The exit-0 claim is true, and I reproduced it without writing anything

I re-ran the gate in-process with the floor table and the pin constant substituted in memory (no temp file created, no live file touched):
  baseline  exit 1, 2 FAIL lines
  simulated exit 0, 0 FAIL lines, "PASS structure/paths/sections/self all ok"
  positive  exit 1, 1 FAIL line — C16 hollowed 348 only, TAMPERED absent

NOTE sets: baseline 20, simulated 20. Exactly 2 differ, both C16-owned:
  baseline-only  "C16d floor-table pin: 73e67ae6616d9bb8 (OK)" / "C16 per-section floors: ... pinned 403, hollow 2, unpinned 48, min margin -12"
  simulated-only "C16d floor-table pin: 855db998d42e03ac (OK)" / "C16 per-section floors: ... pinned 451, hollow 0, unpinned 0, min margin 0"
The other 18 NOTEs are byte-identical. So SUMMARY_B.md:73-77 "no other gate check changed" holds in the strong sense: identical NOTE multiset modulo the two C16 lines.

GATE_VER R166 and FREEZE_SHA256 5fc21cfe… are byte-identical in the variant source (verified by literal comparison, not by trusting the CTRL lines). R14_COMMON.md and check_disc.py unchanged before/after (78748/78648 B, sha256 5bec8916…, CR 1081, CRLF 1081 all reproduce). No leftover _sim_check_disc_*.py in the gate directory.

So the mechanical answer to card B's question is YES: the re-pin is complete (exit 0) and minimal (two literals: the C16_FLOORS dict and its C16_FLOORS_SHA256 pin, check_disc.py:663 and check_disc.py:1074).

### 2.3 What B did not check, and one real gap

B executed the discriminator mechanically but never inspected *why* 348 and 350 shrank, which is what the card's framing actually asked it to discriminate. I diffed both sections against the pinned baseline R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak:

  348: 13708 -> 13706 (-2)  = 1 line, one deletion of the two-character literal \n
  350: 12676 -> 12664 (-12) = 4 lines, 6 deletions of the two-character literal \n (1116->1110 is 3 of them)

All shrinkage is removal of literal backslash-n escape sequences inside the prose, not byte-count padding. Both sections lost semantic content, not just escaping:

  348: `push 0x81c320 "     Releasing %s\n"` -> `push 0x81c320 "     Releasing %s"` — the printf format string claimed to be pushed by 0x4068e0 lost its trailing LF.
  350: `push "Main_Game\n"` -> `push "Main_Game"` — same shape, the byte string claimed to be pushed by 0x6be04b lost its trailing LF.

These are edits to byte-level claims inside the very sections the floors were pinning. The lead should decide whether those edits are authorised before re-pinning the floors that would otherwise have caught them — re-pinning to the post-edit size pins the edited claim in place. B does not mention this at all.

Secondary observation (not a defect): after the re-pin every one of the 451 sections is pinned at its exact current size, min margin 0. Any future 1-byte shrink in any section now FAILs immediately. That matches existing practice (old floors were also exact-at-time), but it makes the gate maximally brittle and is worth stating in SUMMARY_B, which currently reports min margin 0 without comment.

Nit: SUMMARY_B.md:5 and evidence_b.py:245 say "exactly the three reported FAIL groups" while the gate prints "2 FAIL". Defensible if "groups" means (348, 350, C16b); the phrasing is ambiguous but the FAIL lines quoted in the same file are correct.

---

## 3. Discrepancy list (numbered, all checkable)

1. **cardA H1 verdict unsupported under the card's own predicate.** SUMMARY_A.md:3 `CHAIN_VERDICT=H1`, :13 `fully_qualified_chains=1`, :18 and result_a.txt:6819-6821 report the chain at 0x5d001c against table 0x7eeb14. The leg-(1) store at 0x5cf987 writes into `[ebp]` where ebp = `mov ebp,ecx` (0x5cf8e6) then `add ebp,0x54` (0x5cf93e) — an object member field, not a stack slot. No `mov ebp,esp` exists in the window. Under the card's required stack-slot reading the answer is 0 chains / H2. Cause: evidence_a.py:294 and evidence_a.py:341 classify stack-ness by base register name only.

2. **The misclassification is not an isolated case.** The only other ebp-based store among the 89, 0x76c3c1 `mov dword ptr [ebp],0x7eea54`, is likewise an object write (ebp = `lea ebp,[esi+0x494]` at 0x76c3b2). esp-based stores among the 89 = 0. Independently: 0 esp / 2 ebp / 86 other base. So no usable stack-slot leg-(1) candidate exists at any slot index.

3. **Function-window start regressed versus round17.** evidence_a.py:301-311 `enclosing()` drops round17's 0xC2/+3 and 0xC3/+1 handling (round17 evidence_a.py:187-196). For the reported chain the boundary byte 0x5cf8d4 is `c2 04 00`, so the reported window start 0x5cf8d5 lies inside the ret instruction and the decode opens on `add al,0` garbage. The card instructed rebuilding round17's predicate.

4. **Call-candidate count changed definition silently.** SUMMARY_A.md:12 / result_a.txt:43 report `register_indirect_calls_disp0_24=6677`; round17 reported 4307 for the same label. Both reproduce exactly under their own tokenizers (hex-only 4307; hex-or-decimal 6677; overlap 817). The tokenizer widened at evidence_a.py:189-209 and the summary does not say so.

5. **No control exercises the esp-versus-ebp-as-frame distinction, which is why #1 survived.** The positive control (SUMMARY_A.md:24, result_a.txt:6823) is `mov dword ptr [esi],0x7ee938` — an indirect store; the synthetic control (SUMMARY_A.md:25, result_a.txt:6825) uses `[esp]` only. Neither exercises a repurposed-ebp window.

6. **Negative control is weaker than it reads.** SUMMARY_A.md:26 rejects 0x7eeb00 only via RTTI name resolution; its seven dwords (0x5d1550,0x5d1580,0x5d15c0,0x5d07e0,0x806af0,0x5d1850,0x5d0d40) are all valid .text pointers, so the addr/value-disjointness leg is never exercised negatively.

7. **cardB did not examine the cause of the shrinkage it re-pinned.** The card framed the task as discriminating genuine content shrinkage from an artificial padding fix. Re-pinning 348 (13708->13706) and 350 (12676->12664) pins sizes that changed solely by deletion of literal `\n` escape pairs (1 deletion in 348, 6 in 350). Two of those deletions altered byte-level claims, not just escaping: 348 `push 0x81c320 "     Releasing %s\n"` -> `"     Releasing %s"`, and 350 `push "Main_Game\n"` -> `push "Main_Game"`. Neither SUMMARY_B.md nor result_b.txt mentions the edit or its cause.

8. **cardB over-states the FAIL count in prose.** SUMMARY_B.md:5 and evidence_b.py:245 say "exactly the three reported FAIL groups"; the gate prints "[exit 1] 2 FAIL". The quoted FAIL lines themselves are correct; only the count wording is loose.

9. **cardA wrote an extra artefact.** _r295/round18/cardA/_stdout.txt exists although the card specified exactly three outputs (minor).

---

## 4. Minimal reproducible commands (lead-side recompute)

card A stack-slot falsification (decisive, read-only, ~1 s):

    cd /home/t628/projects/ra2-campaign-forge
    python3 -c "
    import pefile
    from capstone import Cs,CS_ARCH_X86,CS_MODE_32
    D=open('ra2bench/gamemd.exe','rb').read();md=Cs(CS_ARCH_X86,CS_MODE_32)
    PE=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=PE.OPTIONAL_HEADER.ImageBase
    S=[(s.VirtualAddress+IB,s.Misc_VirtualSize,s.PointerToRawData) for s in PE.sections]
    def rd(v,n):
        for b,vs,pr in S:
            if b<=v<b+vs: return D[pr+v-b:pr+v-b+n]
    for i in md.disasm(rd(0x5cf8d5,0x5d006c-0x5cf8d5),0x5cf8d5):
        if i.address>0x5d001c: break
        if i.op_str.split(',')[0].strip()=='ebp' or ('[ebp]' in i.op_str and '+' not in i.op_str.split('[')[1].split(']')[0]):
            print(hex(i.address),i.mnemonic,i.op_str)
    print('mov ebp,esp present:',any('ebp, esp' in i.op_str for i in md.disasm(rd(0x5cf8d5,0x5d006c-0x5cf8d5),0x5cf8d5)))
    "
    # expected output: 5cf8e6 mov ebp, ecx / 5cf93e add ebp, 0x54 / 5cf987 mov dword ptr [ebp],0x7eeb14 / 5d0012 mov edx,dword ptr [ebp]
    # mov ebp,esp present: False   -> [ebp] is an object field, not a stack slot

card A boundary regression (decisive, read-only):

    cd /home/t628/projects/ra2-campaign-forge && python3 -c "
    import pefile
    D=open('ra2bench/gamemd.exe','rb').read();PE=pefile.PE('ra2bench/gamemd.exe',fast_load=True);IB=PE.OPTIONAL_HEADER.ImageBase
    for s in PE.sections:
        b=s.VirtualAddress+IB
        if b<=0x5cf8d4<b+s.Misc_VirtualSize:
            o=s.PointerToRawData+(0x5cf8d4-b); print(D[o:o+3].hex())
    "
    # expected: c20400  (ret 4) -> round18 window start 0x5cf8d5 is inside the ret; round17 rule gives 0x5cf8d7

card B gate-exact re-run (baseline, read-only):

    cd /home/t628/projects/ra2-campaign-forge && python3 lead/next_re_20261117_r14/check_disc.py ; echo EXIT=$?
    # expected: EXIT=1, FAIL C16 [(348,13706,13708),(350,12664,12676)] and FAIL C16b 48 > 2

card B floor-sha recompute (read-only):

    cd /home/t628/projects/ra2-campaign-forge && python3 -c "
    import re,hashlib,ast
    src=open('lead/next_re_20261117_r14/check_disc.py').read()
    F=[ast.literal_eval(n.value) for n in ast.parse(src).body if isinstance(n,ast.Assign) and any(getattr(t,'id',None)=='C16_FLOORS' for t in n.targets)][0]
    t=open('lead/next_re_20261117_r14/R14_COMMON.md','rb').read().decode();d={};c=None;b=[]
    for l in t.split(chr(10)):
        m=re.match(r'^##\s+2\.(\d+)\b',l)
        if m:
            if c is not None: d[c]=len((chr(10).join(b)).encode())
            c=int(m.group(1));b=[l]
        elif c is not None: b.append(l)
    d[c]=len((chr(10).join(b)).encode())
    n=dict(F)
    for i in d:
        if i not in F or i in (348,350): n[i]=d[i]
    print(hashlib.sha256(chr(10).join('%d:%d'%(k,n[k]) for k in sorted(n)).encode()).hexdigest())
    "
    # expected: 855db998d42e03ac8bf2ffab3ee289c4856b0f7b9da394289cce911fe93e8754

card B shrinkage cause:

    cd /home/t628/projects/ra2-campaign-forge && diff <(awk '/^## 2\.348/{f=1} /^## 2\.349/{f=0} f' R17_LEAD_BASELINE/20261203T054914_R14_COMMON_R293AM.bak) <(awk '/^## 2\.348/{f=1} /^## 2\.349/{f=0} f' lead/next_re_20261117_r14/R14_COMMON.md)
    # expected: one line differing only by the removed two-character \n ; same for 350 (6 removals, one of them inside push "Main_Game\n")

---

## 5. Summary of judgement

cardB: mechanical claim CONFIRMED (exit 0, two-literal minimal edit, 18/20 NOTEs identical, FREEZE_SHA256 and GATE_VER untouched, real files unchanged), with an unaddressed gap: it re-pinned without checking that the shrinkage was benign, and two of the deleted escapes edit quoted byte-string claims (`Releasing %s\n`, `Main_Game\n`). That is a lead call, not a cardB arithmetic error.

cardA: counts and control execution CONFIRMED, but the headline H1 verdict is a false positive of the executor's own predicate. The single "qualified chain" stores into an object member through a repurposed ebp, not into a stack slot. For the question the card actually asked, the answer is 0 chains, and the window-boundary regression plus the missing ebp/esp control mean the number itself is not yet trustworthy.

AUDIT_VERDICT PARTIAL
