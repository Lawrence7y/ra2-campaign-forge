# R295 round13 audit: constructor write sites and caller graph

AUDIT_VERDICT PASS

Role audit, family deepseek, model work/cn:deepseek-v4.1-flash, provider magpie-anthropic.
Read-only pass over _r295/round13/a and _r295/round13/b. No file in a/ or b/ was edited, no
gamemd.exe launch, no whole-text detail disassembly, no backticks in this file.

Method: re-derived every predicate from the card text rather than importing the two card scripts,
then ran one streaming recompute against the raw PE section table plus the corpus TSV. Inputs
confirmed independently: PE sha256 7320...f67476; corpus _r281_lead/insn.tsv sha256
3677...bd6e with 1392706 lines. Artifact hashes observed (16-hex prefix): evidence_a
034732c3259310b6, result_a 3dacfc352b8a516a, SUMMARY_A 0a6b3ec1d3a989f9, evidence_b
1a62395aec6662f5, result_b 03e1fb96628b5e0d, SUMMARY_B ca0f47291bb5e725.

## Per-claim verdicts

| # | Claim | Verdict | Independent measurement |
|---|---|---|---|
| 1 | raw+RTTI predicate yields 23 valid COL-prefixed seven-slot tables in 0x7ee800..0x7eec00 | PASS | 23 tables, 23 unique TypeDescriptor names, 0 near misses |
| 2 | 89 decoded immediate-to-memory writes cover all 23 tables, 55 ret-bounded bodies, 4 constructor-like bodies, 12 of 23 tables covered | PASS | 89 writes, 23 distinct tables, 0 uncovered, 55 bodies, 4 constructor-like, 12 covered / 11 uncovered |
| 3 | canonical window 0x5cf8d7..0x5cf98e has exactly three table writes; full body 0x5cf8d5..0x5d006c | PASS | writes 0x5cf94e / 0x5cf967 / 0x5cf987 only; end 0x5d006c; no ret or jmp strictly inside; bound is real (see C1) |
| 4 | card B H2 supported: four constructor-like bodies have real E8 callers, shared callees 0x7b4620 / 0x7b46f0 / 0x7b6760 / 0x7c8b3d write no three tables, no direct call reaches the eight round11 slot functions | PASS (with C3) | callers 2 / 3 / 1 / 1 at 0x5cedd0 / 0x5cee60 / 0x5cf8e0 / 0x5d0070; 0 table writes in all four callee bodies; round11 direct callers total 0 |
| 5 | positive control 0x5d0626 to 0x7c8b3d and negative control 0x7eeb00 valid; no backticks in any output | PASS | raw e8 12 85 1f 00 plus 5 plus rel equals 0x7c8b3d; 0x7eeb00 vt-4 = 0x5d14a0 in .text sig 0x6c8b5553; backtick scan of _r295/round13 hit 0 files |

## Claim 1

Full predicate over 0x7ee800..0x7eec00 step 4: vt-4 in .rdata or .data, COL signature 0, cdoffset 0,
pTD in .rdata or .data, TypeDescriptor name at td+8 beginning .?AV or .?AU and ending @@, pCHD in
.rdata with signature 0, and all seven dwords inside .text. Result: exactly 23 tables, one per
0x24-aligned block 0x7ee814 .. 0x7eebe4, names all distinct. 86 addresses in the range have seven
consecutive .text dwords, but only these 23 also carry a valid COL header, and no address passed the
COL test yet failed only on the name or CHD field. Card B widens the same test to 0x7eefdc and reports
39 tables; its 23 CORE rows equal card A's list address for address and name for name, so the
difference is range only.

## Claim 2

Table-valued immediates: 89 corpus rows whose right-hand operand is a hex literal equal to one of the
23 table addresses. Operand census for those immediates is exactly one bucket, mov with memory
destination, so no register-immediate or non-mov form is being silently dropped. Heaviest tables
0x7ee8e8 (21 writes), 0x7eeb74 (9), 0x7ee910 (8), 0x7eeb54 (6); lightest classes 1 write. Every table
has at least one write. Grouping sites by preceding-ret and following-ret boundaries yields 55 distinct
ranges. Four ranges carry three distinct tables and none carries four or more (maximum distinct per body
is 3):
- 0x5cedd0..0x5cee55 -> 0x7eea54, 0x7eea74, 0x7eea94
- 0x5cee60..0x5ceee3 -> 0x7eeab4, 0x7eead4, 0x7eeaf4
- 0x5cf8d5..0x5d006c -> 0x7eeb14, 0x7eeb34, 0x7eeb54
- 0x5d006d..0x5d0188 -> 0x7eeb74, 0x7eeb94, 0x7eebb4
Covered 12 of 23; the 11 uncovered are 0x7ee814, 0x7ee8e8, 0x7ee910, 0x7ee938, 0x7ee960, 0x7ee988,
0x7ee9b0, 0x7ee9d8, 0x7eea00, 0x7eea2c, 0x7eebe4. Hits inside constructor-like bodies 12, outside 77.
The ret-boundary partition is unaffected by the start-label defect in C1, because grouping is keyed on
pairs of ret addresses, so all counts here stand.

## Claim 3

Inside 0x5cf8d7..0x5cf98e the only table-valued store immediates are 0x5cf94e (c7 07 54 eb 7e 00,
0x7eeb54), 0x5cf967 (c7 06 34 eb 7e 00, 0x7eeb34) and 0x5cf987 (c7 45 00 14 eb 7e 00, 0x7eeb14):
three writes, three distinct tables. The enclosing range ends at 0x5d006c, raw 5b 83 c4 2c c2 08 00, a
real ret 8. No ret row and no jmp row lies strictly inside 0x5cf8d5..0x5d006c, and no corpus call
target lies inside it other than its own entry, so the range is one body. Exact claim as written holds.

## Claim 4

Card B's four bodies are card A's four bodies under the true entry labels 0x5cedd0, 0x5cee60, 0x5cf8e0,
0x5d0070. Direct E8 callers of those entries: 0x5cedd0 <- 0x5add27, 0x5ade44; 0x5cee60 <- 0x5add7d,
0x5ade9f, 0x5ae5b1; 0x5cf8e0 <- 0x5cf007; 0x5d0070 <- 0x5cf68e. Each entry is itself a corpus
instruction boundary and a corpus call target, and none appears as a vtable slot. Shared callees across
bodies: 0x7b4620 (0x5cedd0, 0x5cf8e0), 0x7b46f0 (0x5cee60, 0x5cf8e0, 0x5d0070), 0x7b6760 (0x5cf8e0,
0x5d0070), 0x7c8b3d (0x5cee60, 0x5d0070). Scanning each callee body for the 23 table addresses gives
zero table stores in all four, so the shared-helper route to H1 is excluded. Direct callers of the eight
round11 slot functions 0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0, 0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460
sum to 0 over the corpus, and no constructor body nor any direct-callee body holds a direct call to any
of them, so H3 is excluded. H2 as card B states it is supported.

## Claim 5

Positive control: corpus row 0x5d0626 is e8 12 85 1f 00 call 0x7c8b3d, raw PE bytes at 0x5d0626 are the
same five bytes, and 0x5d0626 + 5 + 0x1f8512 = 0x7c8b3d, so TSV and raw agree. Negative control: dword at
0x7eeb00 - 4 is 0x5d14a0, in .text, whose first dword is 0x6c8b5553, so the COL signature test fails;
the slot list starts 0x5d1550, 0x5d1580, 0x5d15c0, 0x5d07e0, 0x806af0, the last being a .rdata address
so the seven-text-slot test fails too; zero table stores and zero operand hits. Backtick scan over
_r295/round13 (six card artifacts plus the lead directory) found no file containing byte 0x60.

## Caveats and concrete discrepancies

C1 (real but count-neutral). Card A body starts are computed as previous-ret-address plus one byte, but
the preceding terminators are three-byte near returns. 44 of the 55 reported starts are therefore not
instruction boundaries: each is the third byte of a c2 disp16 ret. Examples: start 0x5cf8d5 follows
0x5cf8d4 = c2 04 00 (the next real instruction boundary is 0x5cf8e0); start 0x5d006d follows
0x5d006c = c2 08 00 (next boundary 0x5d0070); start 0x5cb3d2 follows c2 5e c6 (next 0x5cb3d4); start
0x5cc2e1 likewise. Only 11 of the 55 starts happen to be call targets, and the four that matter are
0x5cedd0, 0x5cee60 plus the mislabelled canonical and fourth bodies whose true entries are 0x5cf8e0 and
0x5d0070. Consequence: read literally at card A's start column, two of four constructor-like bodies
show zero direct callers; read at the true entries, all four have callers as claim 4 asserts. Claim 3's
published range 0x5cf8d5..0x5d006c is still safe as a containment range with a real end, but
0x5cf8d5 is NOP padding in the middle of 0x5cf8d4 = c2 04 00, not a function entry, and should not be
quoted as one. No count in either card changes.

C2 (vacuous control, card B). In evidence_b.py the CTRL_BOUNDARY_CALLS checks compute missing as
corpus calls absent from ins_set, but those calls come from corpus rows, so missing is empty by
construction and the PASS lines cannot fail. The informative companion nonboundary_hits (2 for
0x5cf8e0, 2 for 0x5d0070) is printed but never asserted. This does not weaken claim 4, which I
re-verified from the caller map directly.

C3 (predicate weaker than conclusion, card B). H2 support is computed as candidates greater or equal 2
and bodies with direct callers greater or equal 2, which by itself does not exclude a shared-helper
explanation. The exclusion actually rests on CALLEES_THAT_THEMSELVES_WRITE_3PLUS_TABLES being 0, which I
reconfirmed as zero table stores in every shared callee body. Verdict sound, stated test not sufficient.

C4 (cosmetic, card A). evidence_a.py carries a dead expression on the all_imm line (sum over an empty
filter, unused) and enclosing() reads the module-level name a rather than its site argument, which
would misreport the jmp tail if the helper were reused with a different argument. All 89 rows print
jmp_tail NO, so no body end here is an upper bound and nothing downstream is affected.

Input-hash note: both cards pin PE sha256 7320...f67476 and corpus sha256 3677...bd6e, and neither
script writes outside its own directory. Card B's positive hash block for summary and self is
confirmed by my own sha256 of those files.

## Minimal reproduction commands (two, both self-contained, both run and verified here)

Shared prologue P (raw PE bytes via the section table, guarded reads so no exception on out-of-section
addresses, NUL via bytes(1) so the command survives a double-quoted shell string):
  P="import bisect,struct,pefile;d=open('ra2bench/gamemd.exe','rb').read();p=pefile.PE('ra2bench/gamemd.exe',fast_load=True);B=0x400000;S=[(B+s.VirtualAddress,B+s.VirtualAddress+s.Misc_VirtualSize,s.PointerToRawData) for s in p.sections];rd=lambda v,k:([d[o+v-a:o+v-a+k] for a,e,o in S if a<=v<e]+[bytes(k)])[0];w=lambda v:struct.unpack('<I',rd(v,4))[0];n=lambda t:rd(t+8,180).split(bytes(1))[0];T=[v for v in range(0x7ee800,0x7eec00,4) if w(w(v-4))==0 and w(w(w(v-4)+16))==0 and n(w(w(v-4)+12))[:4] in (b'.?AV',b'.?AU') and all(0x401000<=w(v+4*i)<0x7e1000 for i in range(7))]"

Command 1 (claim 1). Measured output: 23 with the address list 0x7ee814 .. 0x7eebe4.
  python3 -c "$P;print(len(T),[hex(x) for x in T])"

Command 2 (claims 2 and 3), one streaming corpus pass. Measured output:
TABLES 23 WRITES 89 DISTINCT 23 RETS 31082 BODIES 55 CTOR 4 COVERED 12, then
CANON_WRITES 0x5cf94e 0x5cf967 0x5cf987 BODY 0x5cf8d5 0x5d006c.
  python3 -c "$P;R=[l.rstrip(chr(10)).split(chr(9)) for l in open('_r281_lead/insn.tsv',encoding='utf-8',errors='replace')];R=[x for x in R if len(x)>=4];RET=[int(x[0],16) for x in R if x[2].startswith('ret')];W=[(int(x[0],16),int(x[3].rsplit(',',1)[1],16)) for x in R if x[2]=='mov' and 'ptr [' in x[3] and ',' in x[3] and x[3].rsplit(',',1)[1].strip().startswith('0x') and int(x[3].rsplit(',',1)[1],16) in T];bs=lambda a:(lambda pr:next(s for s in list(range(pr+1,a+1)) if rd(s,1)[0]!=0x90))(RET[bisect.bisect_right(RET,a)-1]);be=lambda a:RET[bisect.bisect_left(RET,a)];D={};[D.setdefault((bs(a),be(a)),set()).add(t) for a,t in W];C=[k for k,v in D.items() if len(v)>=3];print('TABLES',len(T),'WRITES',len(W),'DISTINCT',len(set(t for a,t in W)),'RETS',len(RET),'BODIES',len(D),'CTOR',len(C),'COVERED',len(set().union(*[D[k] for k in C])));print('CANON_WRITES',[hex(a) for a,t in W if 0x5cf8d7<=a<=0x5cf98e],'BODY',hex(bs(0x5cf94e)),hex(be(0x5cf94e)))"

C5 (corpus parsing trap, affects any reimplementation, not the two cards). 173281 of 1392706 corpus
rows carry an empty operand field, 14670 of them ret rows. Stripping with a bare rstrip() eats the
trailing tab, so those rows fall to three fields and are dropped by the len(x)>=4 guard: my first
attempt at command 2 returned BODIES 52 and CTOR 3 instead of 55 and 4. Stripping only chr(10) is
required. Both cards already do this correctly, evidence_a.py:163 and evidence_b.py:124 strip only the
0x0a byte, so their 55 and 4 are sound. This
note exists so that a future reviewer reproducing the numbers does not mistake a parser artefact for a
card defect.

## Bottom line

All five claims reproduce from raw PE bytes plus the read-only corpus. The two cards agree on every
count, every table address, every write site, the canonical triple, the four constructor-like bodies,
the caller sets and both controls. The concrete defects are card A's mid-instruction body start labels
(44 of 55, C1) and one tautological control plus one under-strength support test in card B (C2, C3);
none of them changes a published number or a verdict. AUDIT_VERDICT PASS.
