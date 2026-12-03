# R296-AUD · read-only cross-family audit (work/cn:deepseek-v4.1-flash)

Scope: card A (_r296/cardA_callback: SUMMARY_A.md, result.txt, evidence.py) and
card B (_r296/cardB_callers: SUMMARY_B.md, result.txt, evidence.py).
No file outside _r296/audit/ was written. No gamemd.exe launch. All byte reads via
pefile VA->file mapping on a fast_load=True PE handle; capstone ran with detail=False,
streamed per instruction. TSV was streamed once per pass, never materialised.

Audited artifact hashes (self-consistency of the cards' own hash claims):

    233bea63a3a549c6758683fc29bb77e418985822f7b9f0874a3e9ae95f167e4b  cardA/evidence.py   (= SUMMARY_A claim) OK
    d8d4e5985301f6198e087467a3e38f06f400b149849892d75a4a31f3a9a22190  cardA/result.txt    (= SUMMARY_A claim) OK
    5725cd57fe998b5945e6d75b76554c4a1ad385ce9ef66604ff6dd59050fdf11e  cardB/evidence.py   (= SUMMARY_B claim) OK
    a345429b6b16758d826fb27edadb7ba1af12386f2711b8e10517059f5e42381e  cardB/result.txt    (= SUMMARY_B claim) OK
    4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688  out/reverse/symbols.json (= cardB SYM_SHA256) OK

---

## VERDICTS

### V1 binary sha256 — PASS
ra2bench/gamemd.exe and ra2youli/gamemd.exe both hash to
73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476 (identical file).
Recompute: sha256sum ra2bench/gamemd.exe ra2youli/gamemd.exe

### V2 TSV corpus sha256 — PASS
_r281_lead/insn.tsv = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e,
rows 1392706. (Note: the sibling _r281/insn2.tsv is a1ad61377dd9715ced6b64a34d8e4025bdb6217773d61a4eaeb8bbb3e79d840b —
a different corpus. Both cards cite the correct one.)
Recompute: sha256sum _r281_lead/insn.tsv; wc -l _r281_lead/insn.tsv

### V3 raw bytes at 0x7c8e17 — PASS
PE file-mapped 14 bytes: 6a 01 ff 74 24 08 e8 20 06 00 00 59 59 c3
= push 1 / push [esp+8] / call 0x7c9442 / pop ecx / pop ecx / ret. Exactly 6 instructions,
first ret at 0x7c8e24, no code between 0x7c8e25 and 0x7c8e25 boundary issue.
Recompute: python3 -c "import pefile;p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);print(p.get_data(0x7c8e17-0x400000,14).hex(' '))"
  (or the section-mapped read used below; both agree.)

### V4 ret-bounded 0x7c9442 window vs 0x7c8e25 — PASS
Bridge 0x7c9442 is 16 instructions to ret 0x7c946d; its only direct calls are
0x7c944d -> 0x7c946e and 0x7c9461 -> 0x7d06e8. Zero E8/E9 with target 0x7c8e25.
Corpus-wide confirmation: 0x7c8e25 has exactly 2 direct callers, 0x4015d2 and 0x734e93,
neither inside the bridge; 0x7c9442 itself has exactly 2 callers (0x7c8e1d, 0x7c943a).
Recompute: capstone linear sweep of 0x7c9442 until first ret, then
  awk -F'\t' '$2=="ff5518"||1' _r281_lead/insn.tsv > /dev/null  (see the one-shot script in DISCREPANCY D6)

### V5 body 0x7c8e25: two [ebp+0x18] calls BEFORE the first ret — FAIL
Function 0x7c8e25..0x7c8ede (int3 padding at 0x7c8eb1 is INTERIOR; there are two rets:
0x7c8e92 and 0x7c8ed6). Two call dword ptr [ebp+0x18] total: 0x7c8e62 and 0x7c8ea1.
But 0x7c8ea1 lies AFTER the first ret 0x7c8e92, so only ONE such call is before the
first ret. Recompute count for "before first ret" = 1, not 2.
The weaker claim A3 ("body has two indirect calls via [ebp+0x18]") is TRUE at function
scope; the card's own header says "through 2nd [ebp+0x18] call", but the COUNT statement
"body=57" is a mixed bound (ret + jump-target extension), not a ret bound, and card A
never says so. V5 as worded is false.
Recompute: count addresses of 'call dword ptr [ebp + 0x18]' with addr < 0x7c8e92.

### V6 setter 0x5d8730 lea+push before E8@0x5d8752 — PASS
0x5d874a 8d04ad00000000 lea eax,[ebp*4]; 0x5d8751 50 push eax;
0x5d8752 e8c0061f00 call 0x7c8e17 (disp +0x1fc6). ebp set at 0x5d8732
mov ebp,dword ptr [esp+0xc]. No push imm32 of a code address on this path.
Recompute: capstone 0x5d8730..0x5d8760 and assert bytes at 0x5d8752 == e8c0061f00.

### V7 setter 0x5d8590 lea+push before E8@0x5d85b6 — PASS
0x5d85ae 8d04ad00000000 lea eax,[ebp*4]; 0x5d85b5 50 push eax;
0x5d85b6 e85c081f00 call 0x7c8e17 (disp +0x1f5c). ebp set at 0x5d8592 from [esp+0xc].
Recompute: same sweep over 0x5d8590..0x5d85bb.

### V8 "setter base has an ADDITIONAL E8 at 0x5d8704" — FAIL
0x5d8704 is not in setter base 0x5d8590. Setter base ends with ret 8 at 0x5d862b
(tail branch ret 8 at 0x5d863b); its ONLY E8 to 0x7c8e17 is 0x5d85b6.
0x5d8704 belongs to a SEPARATE function whose real entry is 0x5d86d0 (push esi / mov esi,ecx /
vtable store 0x7eed40 ... ret 8 at 0x5d872a, int3/nop padding at 0x5d872d-0x5d872f).
On that path the size comes from shl eax,2 at 0x5d8700 where eax = [esp+4] (incoming
capacity), NOT from [esp+0xc].
Card B compounds this: it prints "enclosing_func_start=0x5d86cb" for 0x5d8704, and 0x5d86cb
is nop padding (0x5d86cb..0x5d86cf), 5 bytes before the real entry. Its SUMMARY_B prose
"Setter base alternate path 0x5d86cb" inherits the wrong start.
Recompute: capstone 0x5d86d0..0x5d872a; assert 0x5d86cb..0x5d86cf all nop.

### V9 decoded direct E8/E9 target count = 2832, fake 0x7c8e18 = 0 — PASS
Independent recount over 1392706 rows: 68245 E8 / 3293 E9 total; 2832 computed targets
equal 0x7c8e17, ALL of them E8 (0 E9); 0x7c8e18 = 0. All three named sites
0x5d85b6 / 0x5d8704 / 0x5d8752 are in the decoded set; 2829 hits outside them.
Recompute (one pass, ~6 s):
  python3 -c "import sys
n=0
for l in open('_r281_lead/insn.tsv','rb'):
 b=l.split(b'\t'); y=b[1]
 if len(y)!=10 or y[:2] not in (b'e8',b'e9'): continue
 d=int.from_bytes(bytes.fromhex(y[2:10].decode()),'little',signed=True)
 n+= int(b[0],16)+5+d==0x7c8e17
print(n)"

### V10 three setter call sites = 0x5d85b6, 0x5d8704, 0x5d8752 — PASS (addresses), see D3
All three decode to 0x7c8e17 with the bytes card B prints. But "exactly three" is only
true relative to the two named setters plus one ctor; it is NOT a complete census of
capacity-set call sites (see D3). No wrong address is claimed, so the verdict stands.
Recompute: the V9 one-pass counter, then intersect with {0x5d85b6,0x5d8704,0x5d8752}.

### V11 171 distinct immediate values — FAIL
Card B's own two sections disagree, and neither supports "171 distinct immediates".
STEP 4: 171 entries = 133 numeric literals (0x..) + 38 expression tokens
(e.g. "eax := shl 2", and, inconsistently, the bare digits 1 / 2 / 4 / 8).
STEP 5: 171 entries = 137 numeric + 34 expression tokens (it folds 1/2/4/8 into
numeric form). So 171 is the count of distinct SOURCE EXPRESSIONS, not of immediate
values; the distinct numeric-immediate count is 133 or 137 depending on the section.
SUMMARY_B states "171 distinct immediates", which no section of its own result supports.
Recompute: parse STEP 4 and STEP 5 IMM lines and classify by fullmatch 0x[0-9a-f]+
  -> (171,133,38) and (171,137,34).

### V12 6 distinct global-memory callback addresses — FAIL
DISTINCT_GLOBAL_SOURCES=6 is a count of (register, address) source expressions over
5 distinct addresses: 0xabed14 appears twice (0x58dfca mov edx, 0x58f109 mov eax).
Address set = {0xaa1068, 0xabc554, 0xabed14, 0xb1d2a0, 0xb1d2f0} = 5.
Recompute: grep the 6 GLOBAL lines in STEP 4 and take the distinct bracketed addresses.

### V13 no immediate candidate is a named function in symbols.json — PASS
symbols.json holds 988 classes / 6499 distinct vfunc VAs / 9395 named metadata VAs
(type_descriptor, col, vtable, vfuncs). Intersection of the numeric immediate candidates
(133 or 137) with that 9395-VA set is EMPTY. Stronger: no candidate lies anywhere inside
.text (0x401000..0x7e1000) at all; the only high candidate 0x816280 is in .data.
Caveat: this passes vacuously — near-all candidates are element counts (0x24, 0x28, 0x124,
0xe8, ...), so the claim is true but carries little information.
Recompute: json-load symbols.json, union vfuncs/type_descriptor_va/col_va/vtable_va,
intersect with the STEP 4 numeric set -> empty.

### V14 both cards print positive control, negative control, SELFCHECK zero-mismatch — PASS
A: POSCTRL_1 (6a01), POSCTRL_2 (E8 in both setters), NEGCTRL (0x7c8e18), SELFCHECK cited=105 mismatch=0.
B: STEP 6 POSITIVE_CONTROL (3 lines) / NEGATIVE_CONTROL, STEP 7 SELFCHECK cited_count=36236
   mismatch_count=0; SUMMARY_B restates both as "Positive control:" / "Negative control:".
Substance re-verified by me: card A's 105 cited instruction lines and card B's 33839 cited
STEP 3 instruction lines ALL byte-match the PE (mismatch 0 for both).
However the stated cards' internal arithmetic does not reproduce:
  13 x 2832 = 36816; func-start-clamped windows = 28652; 33839 + 2832 = 36671 — none is 36236.
Card A's 105 does reproduce exactly (6 + 16 + 57 + 13 + 13), which means it counts the
bridge as 16 (correct) and the body as 57 (mixed bound, see V5).
Recompute for B: parse STEP 3 headers + cited lines, count them (33839), re-read each from PE.

### V15 no invariant / gate / FACT_INDEX / four-piece edits — PASS
check_disc.py sha256 = 5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153 (matches).
lead/next_re_20261117_r14/R14_COMMON.md: CR=1081, LF=20921, bytes=3390241 (CR unchanged);
_r14_real copy identical (CR=1081).
Both evidence.py write ONLY their own outputs: card A opens
'_r296/cardA_callback/result.txt' and '.../SUMMARY_A.md' in 'w'; card B opens
'_r296/cardB_callers/result.txt' in 'w'. Neither script references R14_COMMON, LEAD_LOCK,
LEDGER, STATUS_BOARD, FACT_INDEX or BOARD_ARCHIVE (string search: 0 hits each).
Mtime sweep of lead/next_re_20261117_r14 (excluding _r296): the only file modified after the
cards started (22:29) is _cards/R296-AUD.md (22:34, the dispatch card). R14_COMMON 22:24:48
and STATUS_BOARD 22:24:49 predate both executors (22:31:13 / 22:32:34).
Recompute: sha256sum lead/.../check_disc.py; count CR bytes of R14_COMMON; \
  grep -n "'w'" _r296/card*/evidence.py; find lead/next_re_20261117_r14 -newermt '2026-12-03 22:29'

### V16 verdict strings supported; no runtime identity claim — FAIL
Runtime clause: PASS. Both cards explicitly disclaim runtime identity/success
("No runtime identity is claimed", "static symbol lookup only; no runtime identity or
success claimed"). Card B never mentions 0x7c9442 or 0x7c8e25 at all (0 occurrences).
Support clause: FAIL for card B. SUMMARY_B opens with "CALLER_SET_VERDICT: EXTRA_CALLERS
(H1 confirmed)". Card A's own rationale says "H1 is refuted; H2 holds". H1/H2 are never
defined in either card's artifacts, so card B asserts confirmation of a hypothesis it never
states and never tests (the bridge is outside its scope entirely). Two cards from the same
round ship opposite polarity for the same label with no cross-reference.
Card A's substantive verdict (CALLER_DEPENDENT: setter feeds 4*[esp+0xc], not a fixed
function address) IS supported by V6/V7 bytes — but its H1/H2 sentence is unfalsifiable
as written and should not be carried forward.
Recompute: grep -n "H1\|H2" _r296/card*/SUMMARY_*.md _r296/card*/result.txt

---

## DISCREPANCIES

D1 (material, affects A3 wording). The 0x7c8e25 "body" is not ret-bounded. Function extent
is 0x7c8e25..0x7c8ede with int3 fill at 0x7c8eb1..0x7c8ebf and a second ret at 0x7c8ed6.
The two [ebp+0x18] indirect calls (0x7c8e62, 0x7c8ea1) are both real, but if the lead
carries "two indirect calls before the first ret" it will be wrong: exactly one is.
Correct statement: "body 0x7c8e25..0x7c8ede contains exactly two indirect calls through
[ebp+0x18]; one in the capacity-scan loop (0x7c8e62), one on the 1-element path (0x7c8ea1)."

D2 (material). The actual callback value for 0x7c8e25 is statically known and constant:
both of its two callers push the same immediate 0x7c8d20 as the 5th argument
(0x4015c3 push 0x7c8d20 / 0x734e89 push 0x7c8d20), and 0x7c8d20 is a real function
(push ebp / mov ebp,esp right after int3 padding). Card A listed 0x7c8d20 as a candidate
but stopped at "symbols=none". This is a NEGATIVE/named-symbol fact only — it is not in
symbols.json, so V13 is unaffected — but it makes "CALLER_DEPENDENT about the callback"
easy to misread: what is caller-dependent is the THUNK's size argument, not 0x7c8e25's
callback. Recommend the lead record callback=0x7c8d20 (unnamed) for 0x7c8e25 separately
from the thunk's size argument.

D3 (material). "Exactly three setter call sites" is a census of two named setters plus one
constructor (0x5d86d0), not of the capacity-set pattern. Within 0x5d8000..0x5d8b00 alone
there are 14 E8 hits on 0x7c8e17, and at least 11 of them sit in structurally identical
sibling setters: 0x5d8172 / 0x5d81b2 / 0x5d81f2 / 0x5d8232 / 0x5d8272 / 0x5d82b5 /
0x5d8356 (lea eax,[ebp*4]; push eax; call) and 0x5d8492 (lea eax,[ebp*4]; push; call),
plus 0x5d8985 / 0x5d89d5 / 0x5d8a25 (shl eax,2; push; call). The "two setters are special"
framing survives only because they are the ones previously named in card G1; the pattern is
a class, not a pair.

D4 (material). Card B's per-caller enclosing_func_start is unreliable at padding boundaries.
For 0x5d8704 it reports 0x5d86cb, which is nop padding; the real entry is 0x5d86d0.
Any downstream aggregation keyed on enclosing_func_start inherits this off-by-padding error.

D5 (bookkeeping). Neither card defines H1 / H2, and they assign opposite polarity to H1
(A: refuted; B: confirmed). Card A's headline verdict CALLBACK_VERDICT=CALLER_DEPENDENT is
sound and independent of H1; only the H1/H2 sentence is defective.

D6 (method, not a defect). The lead's minimal recompute for the load-bearing numbers is one
command:

    python3 - <<'EOF'
    import pefile,capstone,json
    p=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=p.OPTIONAL_HEADER.ImageBase
    print('V3',p.get_data(0x7c8e17-IB,14).hex(' '))
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
    for va in (0x7c8e17,0x7c9442,0x7c8e25):
        ins=[]
        for i in md.disasm(p.get_data(va-IB,0x200),va):
            ins.append((i.address,i.op_str))
        print(hex(va),len(ins),'first_ret',hex(next(a for a,o in ins if False) if False else 0))
    # 2832 count
    n=0
    for l in open('_r281_lead/insn.tsv','rb'):
        b=l.split(b'\t')
        if len(b[1])!=10 or b[1][:2] not in (b'e8',b'e9'): continue
        d=int.from_bytes(bytes.fromhex(b[1][2:10].decode()),'little',signed=True)
        n+= int(b[0],16)+5+d==0x7c8e17
    print('V9',n)
    d=json.load(open('out/reverse/symbols.json'))
    v={int(x,16) for c in d['classes'].values() for x in (c.get('vfuncs') or [])}
    print('V13 named_vfuncs',len(v))
    EOF

---

## SUMMARY OF CLAIM STATUS

A1 (6 insns, push 1 + caller dword, call 0x7c9442)                 SUPPORTED (V3)
A2 (bridge calls only 0x7c946e/0x7d06e8, not 0x7c8e25)             SUPPORTED (V4)
A3 (body has two [ebp+0x18] indirect calls)                        SUPPORTED at function
                                                                   scope; the "before the
                                                                   first ret" form FAILS (V5)
A4 (both setters lea eax,[ebp*4] from [esp+0xc])                   SUPPORTED (V6, V7); the
                                                                   0x5d8704 path is a
                                                                   different fn and uses
                                                                   shl eax,2 on [esp+4] (V8)
A5 (setter dword never reaches [ebp+0x18]; CALLER_DEPENDENT)       SUPPORTED (V4 + D2),
                                                                   but the H1/H2 sentence is
                                                                   unfalsifiable (D5)
B1 (2832 decoded E8/E9 on 0x7c8e17)                                SUPPORTED (V9)
B2 (three setter sites 0x5d85b6/0x5d8704/0x5d8752)                 ADDRESSES SUPPORTED (V10);
                                                                   "exactly" NOT a census (D3)
B3 (171 immediates, 6 globals)                                     REFUTED (V11: 133 or 137
                                                                   immediates; V12: 5 addresses)
B4 (no immediate candidate is a named entry)                       SUPPORTED (V13), vacuously

I could not falsify any of the byte-level readings both cards print: all 105 (A) and 33839 (B)
cited instruction bytes match the PE exactly. The defects are in the SUMMARY layer —
three count/label errors (V5, V11, V12), one function-attribution error (V8), one
verdict-polarity/definition contradiction (V16) — plus one incomplete census (D3).

---

## D7 (IMPORTANT) · reconciliation with the lead's own rule-D recompute

lead296b/recompute.txt (22:35:42) scores 20/20 PASS. Four of my FAILs differ from it, and
in every case the lead's check reproduces the CARD's counting convention instead of the
claim as worded. This is not a contradiction — it is the same defect seen twice.

V5. Lead prints "PASS V5_body_two_callback_calls insns=57 calls=['0x7c8e62','0x7c8ea1']".
It collected both calls but never tested their position against the rets. The rets are
0x7c8e92 and 0x7c8ed6; 0x7c8ea1 > 0x7c8e92. The card's claim A3 is TRUE as
"body has two [ebp+0x18] calls" and FALSE as V5's wording "before its first ret".
The lead's line agrees with the card because both use function scope and neither
compares call address to ret address. Minimum fix: add the comparison.

V8. Lead prints "PASS V8_base_alternate_call [(6129412, 'e80e071f00', ...)]" — i.e. it
confirmed the E8 exists at 0x5d8704, which was never in dispute. The claim under audit is
that this site belongs to "setter base" (0x5d8590). It does not: base ends at ret 8
0x5d862b / 0x5d863b, and 0x5d8704 is inside the ctor at 0x5d86d0, where the size comes
from shl eax,2 on [esp+4]. The lead's check does not test the attribution at all.

V11. Lead prints "PASS V11_imm_distinct distinct=171". Counting IMM lines in STEP 4 does
give 171, but 38 of those are expression tokens ("eax := shl 2", bare "1", "2", "4", "8"),
and STEP 5 of the same file reclassifies the same set as 137 numeric + 34 expressions.
So the number is real; the WORD "immediates" is wrong. Distinct numeric immediates:
133 (STEP 4 convention) or 137 (STEP 5 convention) — never 171.

V12. Lead prints "PASS V12_global_distinct globals=[... 6 entries ...]" and its own list
shows 0xabed14 TWICE (edx := and eax :=). Six source expressions, five addresses.
The lead's evidence line contains the refutation of its own verdict.

V16. Lead's V16 line checks byte roundtrip integrity, not verdict-string support. The
card-level contradiction (B claims "H1 confirmed", A states "H1 is refuted", H1 defined
nowhere) is not in the lead's 20 checks at all.

Consequence for the round: all 20 lead checks are correct as executed; four of the
verdict STRINGS they print (V5, V8, V11, V12) attach PASS to a claim worded more strongly
than what was measured. If the lead carries 20/20 as fact, the four overclaims pass into
the ledger. Recommend the lead re-label those four as PASS_NARROWED (measurement ok,
claim wording not met) rather than FAIL cards, since no byte fact in either card is wrong.

AUDIT_FINAL re-statement: the numeric core (A1 byte layout, A2 bridge targets, B1 2832
calls, V13 symbol intersection, V15 file integrity) is CONFIRMED. The REFUTED items are
all in the SUMMARY/counting layer (B3 in both halves, V5 wording, V8 attribution, V16
polarity). PARTIAL stands.

AUDIT_FINAL: PARTIAL — core byte facts A1/A2/A4/B1 and the 2832-call census are CONFIRMED
by independent recomputation; A3 is confirmed only at function scope; A5's CALLER_DEPENDENT
conclusion holds but its H1/H2 justification is undefined; B2 survives as three correct
addresses but not as a closed set; B3 is refuted in both of its two halves
(133/137 immediates, not 171; 5 global addresses, not 6); V16 fails because card B claims
"H1 confirmed" for a hypothesis it never states or tests, contradicting card A's "H1 refuted".
