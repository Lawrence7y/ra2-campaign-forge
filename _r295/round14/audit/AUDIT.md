# R295 round14 cross-family audit: slot rewrite verdicts

Role audit, family deepseek, model work/cn:deepseek-v4.1-flash. Read only. No file edits, no gamemd.exe launch, no whole-text detail disassembly. Independent re-derivation from raw PE bytes plus _r281_lead/insn.tsv, plus reading the four scripts and four outputs.

AUDIT_VERDICT PASS

## Headline

The two card verdicts (A SLOT_REWRITE_VERDICT H2, B SLOT_CONTEXT_VERDICT H2) reproduce under an independently written parser and an independently written table predicate. Claim 1, 2, 3, 4, 7 hold as stated. Claims 5 and 6 hold in substance but each carries one bookkeeping defect that does not change the verdict; both are listed in the Contradictions section and must be recorded as non-blocking at round level.

## Input identity (recomputed)

- gamemd.exe sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, matches all four scripts.
- insn.tsv sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, 1392706 lines, recomputed by full stream hash.
- .text 0x401000..0x7e038d, .rdata 0x7e1000..0x811074, .data 0x812000..0xb79be4, raw images consistent with the PE section table.
- Decoded byte coverage of .text 4060045 of 4060045 bytes (100.0 percent), so absence statements below are corpus-complete, not sample-limited.
- Ret boundaries 31082.

## Claim 1: 23 strict tables and 161 slot targets

Yes. Scanning 0x7ee800..0x7eebff at dword stride yields 86 addresses whose seven dwords are all inside .text. Applying the strict predicate (vt-4 COL in .rdata or .data with signature 0 and cdoffset 0, TypeDescriptor in .rdata or .data named .?AV or .?AU ending @@, CHD in .rdata with signature 0) narrows that to 23. Exactly one further address, 0x7eebd4 name .?AVMSEngine@@, passes every RTTI clause but has a non-.text third slot 0x806c50 in .rdata, so the seven-text-slot condition is doing real work rather than being vacuous. 23 times 7 offsets gives 161 targets with zero collisions and all 161 inside 0x7ee800..0x7eec00. Table list matches card A and card B address for address, including 0x7ee938 MSFadeAnim with the identical seven slots.

## Claim 2: the destination operand form is what separates the two readings

The distinction is real and card A's parser tests it correctly. My separate implementation of the left-hand-side classification found exactly zero rows in the whole corpus of the form a bare bracketed absolute address with no size prefix, and 18141 rows of the size-prefixed absolute form. So the corpus format is uniform and the card A left-hand-side regex, the card B candidate regex, and the lead regex are all equivalent on this corpus, none of them silently misses a form.

The 89 round13 table-address stores: my count of rows whose immediate right-hand side lies in 0x7ee800..0x7eec00 is 91, not 89. The two extras are 0x5d1b01 mov dword ptr [ebx], 0x7eebd4 and 0x5d1b39 mov dword ptr [esi], 0x7eebd4; both target 0x7eebd4, the rejected MSEngine candidate, so they are correctly outside the 23-table base set and outside its 161 slots. Restricted to the 23 accepted bases the count is exactly 89, and all 89 are mov, all 89 have a register-indirect or register+displacement destination (71 esi, 5 edi, 2 ecx, 2 ebp, 2 ebx, 2 esi+0x44, and singles at esi+0x2c, esi+0x54, esi+0x3c, esi+0x24, edi+0x125c, eax-8), and zero have an absolute destination. So the substantive claim is confirmed: no round13 store is an absolute slot write. The conclusion the cards draw does not depend on the off-by-two label.

## Claim 3: zero decoded writes and zero text-immediate writes into any slot

Yes, and stronger than claimed. Decoded absolute immediate-to-memory writes anywhere in the corpus: 889, matching card A exactly. Of those, zero have a destination inside 0x7ee800..0x7eec00 and zero hit any of the 161 slot addresses. Six decoded instructions in the whole corpus use a bracketed absolute operand inside that range and none is a slot target or a write: 0x5cb1c6 fdiv qword ptr [0x7ee800], 0x5cb200, 0x5cb220, 0x5cb240 fld qword ptr [0x7ee808], 0x5ce12a and 0x5ce222 fmul dword ptr [0x7eea24], all reads. Zero absolute writes to the 161 slots, and zero writes of any text immediate into any slot because the slot-destination write set is empty.

Independent encoding cross-check on raw .text bytes: c7 05 plus each little-endian slot target occurs 0 times, a3 plus each slot target occurs 0 times, against 1971 total c7 05 and 7731 total a3 encodings in .text. The 89 raw-byte rows that card A excludes are exactly the c7 06 and c7 01 register-indirect stores of a table address, so the exclusion is justified rather than cosmetic. 24 of the 161 targets appear as raw little-endian dwords somewhere in the file, which is consistent with the dword values being operand bytes of the register-indirect stores, not with slot writes.

## Claim 4: card A H2 and card B H2 are supported

Yes. Both cards' H1 is falsified by the same measurement and neither card's control failed, so neither is H3. Card A's H2 wording (no decoded immediate-to-memory store has an absolute target equal to a strict table address plus a seven-slot offset) and card B's H2 wording (no decoded in-place slot writes exist) are both satisfied. Card B's extra claim that no body or caller pattern remains to classify follows correctly from an empty hit set; its body-group machinery is unreachable at zero hits and is therefore not evidence either way, which card B states honestly.

## Claim 5: controls

Positive control, card A: forced target 0x87e848. The two source rows are real and byte-verified at 0x409393 c7 05 48 e8 87 00 c0 93 40 00 (mov dword ptr [0x87e848], 0x4093c0) and 0x4093a1 c7 05 48 e8 87 00 f0 93 40 00 (mov dword ptr [0x87e848], 0x4093f0), both .text immediates. The forced map is outside the accepted set, so it cannot contaminate Q3. Valid.

Positive control, card B write: 0x5cbd8d c7 06 38 e9 7e 00 decodes to mov dword ptr [esi], 0x7ee938, a value store into an object field, not an absolute slot write. This is the exact discriminator instance named in the task and it behaves as the task describes. Valid.

Positive control, card B call: 0x5d0626 e8 12 85 1f 00, rel32 0x001f8512, target 0x5d0626+5+0x1f8512 = 0x7c8b3d. Valid.

Negative control 0x7eeb00: vt-4 gives COL 0x5d14a0 which is in .text with signature 0x6c8b5553, cdoffset 0xf18b57ed, TypeDescriptor pointer 0x8c840f in .data with empty name, CHD 0x5c8b0000 not mapped; strict predicate fails. Zero slot hits. Valid as a control, with the caveat below.

## Claim 6: lead recompute

lead_recompute.txt reports FAILED_CHECKS 0 and every printed PASS line, and its numbers agree with both cards: 23 tables, 0 slot absolute destinations, 0 slot text-value writes, 89 out-of-line stores, negative control fails, 24 of 161 targets with raw bytes. Its detector is also equivalent to the cards' on this corpus, since the bare-bracket left-hand-side form it tests occurs zero times, meaning its zero hit count is not an artifact of a laxer regex. See contradiction C2 for the check-design caveat.

## Claim 7: no backticks

Confirmed by per-file count over all eight scheduled input files: 0 backticks in evidence_a.py, result_a.txt, SUMMARY_A.md, evidence_b.py, result_b.txt, SUMMARY_B.md, lead_recompute.py, lead_recompute.txt. Note that the two lead scratch files wait_execs.txt and wait_audit.txt, which are not outputs of the four scheduled cards, do contain backticks (2 lines, both in agent chatter). This audit file contains none.

## Contradictions

C1, non-blocking, hash bookkeeping. The result-file sha256 lines printed inside the result files do not match the bytes now on disk for the result files themselves, while both SUMMARY hashes do match.
- Card A: result_a.txt on disk is 70e0e18bc603600bc7c09d1ac428ad85a447296f7cc5aa66f1344970efa8a78b, 8216 bytes, but the file records 2fbde82880cd17b4d899f255797d6b21c771fb420c69fbcf2b095bd7ff60045d. No byte prefix of the file, with or without a trailing newline and at any length, hashes to the recorded value; the reason is that evidence_a.py computes this digest before appending the reporting block, so the recorded digest covers a shorter stream that was never the final file. SUMMARY_A.md digest 93821d44... matches on disk.
- Card B: result_b.txt on disk is f233e851abd844fbd1f89c8ae09832fe958257961bc9eb952441ee4eafcc25a4, 6472 bytes, but the file records 98bdeb08c28fc3b52d81d8d082a03c83397970a832df7d88abaaca9ce4789413; that digest is the hash of the first 6330 bytes of the file, i.e. the stream had one further emit appended after the hash was taken. SUMMARY_B.md digest d3771949... matches on disk.
This is a self-attestation defect only. It affects no measured number and neither verdict, but any downstream ledger that cites the recorded result hashes will fail verification. The reproducible fix in both cases is to hash the file after the final write; I did not apply it, I am read-only.

C2, non-blocking, one lead check is tautological. lead_recompute.py line 159, ctrl ALL_ABSOLUTE_DESTINATIONS, asserts that every element of the hits list has target_kind equal to the literal string absolute_memory_destination, but that literal is the only value the loop at line 143 ever appends. The check cannot fail and should not be counted as an independent confirmation. Its sibling at line 161, CTRL_NO_NON_MOV_ABSOLUTE_WRITES, is likewise vacuous at zero hits. The independent confirmation of H2 in the lead run comes from lines 13 to 15 and 144 plus the raw-byte context at 203, not from these two. Card A and card B have the structurally analogous zero-hit-tautology checks (card A CTRL_HIT_TARGETS_ARE_STRICT_SLOTS, card B CTRL_ALL_HITS_STRICT_MEMORY_WRITES and CTRL_DECODED_SUBSET_OF_RAW), so this is a family-wide pattern worth noting, not a card-specific error. Because the informative controls (forced target recovery, negative RTTI failure, direct call target arithmetic, negative zero-hit) all pass independently, FAILED_CHECKS 0 remains a true statement.

C3, informational, negative control address choice. 0x7eeb00 is itself table 0x7eeaf4 plus 12, i.e. the "index" field of the accepted VectorClass PAVMSSfxEntry table, so the negative control sits inside the accepted target set rather than outside it. It still fails the structural predicate and still has zero hits, so it does what it claims, but as a control it is marginally weaker than a truly out-of-set address would be. The card A forced-target control at 0x87e848 already supplies the needed out-of-set positive anchor, so the pair together is adequate.

C4, informational, card A's raw-byte exclusion count. Card A reports RAW_BYTE_SUBSTRING_ROWS_NOT_USED 89, meaning 89 corpus rows contain a little-endian encoding of some slot target. That number is a coincidence of the same 89 register-indirect stores; it is not an independent set. The card's phrasing already treats it as context and not as evidence, so no correction is needed, only an awareness that 89 appearing twice is not two independent measurements.

## Reproduce (single command, ~40 s, read only)

python3 - <<'EOF'
import re,struct,hashlib,pefile
R='/home/t628/projects/ra2-campaign-forge'
D=open(R+'/ra2bench/gamemd.exe','rb').read()
P=pefile.PE(R+'/ra2bench/gamemd.exe',fast_load=True); IB=P.OPTIONAL_HEADER.ImageBase
S=[(s.Name.rstrip(b'\x00').decode(),IB+s.VirtualAddress,IB+s.VirtualAddress+s.Misc_VirtualSize,s.PointerToRawData,s.PointerToRawData+s.SizeOfRawData) for s in P.sections]
def rd(v,n):
  for nm,a,b,p0,p1 in S:
    if a<=v<b: return D[p0+(v-a):p0+(v-a)+n]
def dw(v):
  b=rd(v,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
def td(t):
  b=rd(t+8,180); return b.split(b'\x00')[0].decode('latin1','replace') if b else ''
T=[v for v in range(0x7EE800,0x7EEC00,4)
   if dw(v-4) and rd(dw(v-4),4)==b'\0\0\0\0'
   and dw(dw(v-4)+8)==0
   and td(dw(dw(v-4)+12)).startswith(('.?AV','.?AU'))
   and td(dw(dw(v-4)+12)).endswith('@@')
   and rd(dw(dw(v-4)+16),4)==b'\0\0\0\0'
   and all(dw(v+4*i) and 0x401000<=dw(v+4*i)<0x7E1000 for i in range(7))]
G={v+o for v in T for o in (0,4,8,12,16,20,24)}
H0=hashlib.sha256(); rows=hits=vst=0
for line in open(R+'/_r281_lead/insn.tsv','rb'):
  H0.update(line); rows+=1
  p=line.rstrip(b'\n').decode('utf-8','replace').split('\t')
  if len(p)<4 or ',' not in p[3]: continue
  l,r=p[3].strip().rsplit(',',1); m=re.search(r'\[(0x[0-9a-f]+)\]',l)
  if m and int(m.group(1),16) in G: hits+=1
  if re.fullmatch(r'0x[0-9a-f]+',r.strip()) and int(r,16) in G: vst+=1
print(len(T),len(G),rows,hits,vst,H0.hexdigest())
EOF

Expected: 23 161 1392706 0 89 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
AUDIT_DONE
