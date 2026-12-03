# R295 round11 audit: shared slot bodies and sibling vt origin

Role audit, family deepseek, model work/cn:deepseek-v4.1-flash. Read-only.
No gamemd.exe launch. No invariant-file writes. No whole-text detail disassembly.

AUDIT_VERDICT: PASS

Path note: the card cites _r295 under lead/next_re_20261117_r14/, but the files
live at the repo root /home/t628/projects/ra2-campaign-forge/_r295/round11/.
That path and /mnt/ssd/projects/ra2-campaign-forge/_r295/round11 share
dev:inode 2065:2885857, so there is no artifact-identity ambiguity.

Inputs audited, sha256 prefix and line count, each matching the value printed
inside its own producer: a/evidence_a.py ca311f664acf9b97 345; a/result_a.txt
1e9333e86726397b 246; a/SUMMARY_A.md e0212ab4ad1ca981 56; b/evidence_b.py
9610b159ca56e065 515; b/result_b.txt 729bf4e1c2060f95 437; b/SUMMARY_B.md
3f4ebba5f4fb0154 71; lead/lead_recompute.py 7fdd0fdf3bf28b9f 161;
lead/lead_recompute.txt e688869fe454e518 76.

PE sha256 re-derived: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476.
Corpus _r281_lead/insn.tsv 3677ef4c...bd6e, 1392706 lines. Sections re-derived:
.text 401000..7e038d, .rdata 7e1000..811074, .data 812000..b79be4.

## C1 first-ret counts and 4+4 semantic split: PASS

Each 256-byte window decoded twice, as a stop-at-first-ret loop and as the lead
truncation of the full list at the first ret index. Both agree and both equal the
headline 10,4,4,4,35,26,26,26 for 0x5d05f0, 0x5d0660, 0x5d06c0, 0x5d07e0,
0x5d07f0, 0x5d0ae0, 0x5d0d40, 0x5d1460. Window ends are 0x5d0609, 0x5d066a,
0x5d06ca, 0x5d07ea, 0x5d0836, 0x5d0b13, 0x5d0d73, 0x5d1493.

Class labels were re-derived from mnemonics alone, not read off the report:
COMPARISON_HELPER iff the body has cmp or test plus a backward jump;
CALL_HELPER iff it contains call; FIELD_ACCESSOR otherwise. The rule reproduces
all eight labels and both controls. Back-edges exist at 0x5d082e to 0x5d0813 and
inside the 26-instruction trio. The four accessors contain no cmp, no test, no
branch, no call. Controls: 0x401000 is CALL_HELPER at 71 instructions, 0x5d0611
is CALL_HELPER at 18, as reported.

## C2 23-table family and slot positions: PASS, one scope caveat

Independent enumeration over 0x7ee800..0x7eec00, step 4, requiring a valid RTTI
chain and seven .text slots, yields exactly 23 tables (0x7ee814 through 0x7eebe4,
all listed in the script output). Count matches.

Slot positions reproduce exactly: four FIELD_ACCESSOR at slot 6, four
COMPARISON_HELPER at slot 1, each function in exactly two tables, each pairing one
DynamicVectorClass with one VectorClass of the same element type.

Caveat: minimum inter-table spacing is 0x20, so a table could hide just below the
0x7ee800 floor. Widening to 0x7ee400..0x7ef200 finds 44 tables, exactly 23 inside
the cited range, 4 below and 17 above. The 23 is correct for the stated range but
is a range artefact, not a closed family. No member table of the eight functions
lies outside it, so C1 and C2 stand; the wording should read "the 23 tables in
0x7ee800..0x7eec00" rather than "the 23-table family".

## C3 seven RTTI chains, nbase 2 versus 1, fakes fail: PASS

Full Classic Layout chain re-walked: COL at vt-4, five dwords
signature/offset/ctor_disp/pTD/pCHD; CHD four dwords
signature/attributes/num_base_classes/pBaseClassArray; first BCD dword equal to
the TypeDescriptor. All seven real tables chain cleanly and all seven sit inside
the 23-table range. nbase 2 for 0x7eeb54 0x7eeb34 0x7eeb14 0x7eea54, nbase 1 for
0x7eeb74 0x7eeb94 0x7eebb4, with DynamicVectorClass and VectorClass names and
correct element types. Fakes 0x7eeb04 and 0x7eebc4 both return no chain: their
vt-4 dword is 0x5d1550 and 0x5d0e30, inside .text rather than .rdata, which is
exactly why they fail. See D1 on an unsupported signature sentence in B.

## C4 sibling write counts 9/3/3, zero in canonical window: PASS

Corpus ground truth, filtered to mov whose last operand is the vt immediate:
0x7eeb74 count 9 at 0x5d011c 0x5d16c6 0x5d1716 0x652c33 0x652c5b 0x6587d3
0x6587fb 0x658d7c 0x6ac8ec; 0x7eeb94 count 3 at 0x5d00f7 0x5d1766 0x5d17b6;
0x7eebb4 count 3 at 0x5d00d2 0x5d1806 0x5d1856. In all 15 cases the two bytes
before the immediate are the displacement tail of a C7 /0 memory-immediate form.

Zero-fall-inside checked three independent ways against 0x5cf8d7..0x5cf98e:
validated writes 0, raw dword occurrences 0, and corpus vt immediates across the
wider 0x5cf8d7..0x5cf9c7 are only 0x5cf94e/0x5cf967/0x5cf987, the three round10
targets themselves. Corpus confirms the canonical constructor: 0x5cf8e0 sub
esp,0x2c, nearest preceding ret 0x5cf8d4, so 0x5cf8d7 is the instruction after
it. 0x5cf98e is a mid-body instruction where the lead window truncates, which can
only shrink the searched interval and cannot manufacture the zero.

## C5 lead 66 PASS 0 FAIL is not self-deceptive: PASS, with reservations

The checks do test their named quantities. Lines 58 and 59 truncate the full
capstone list at the first ret, which I showed is equivalent to the stop loop.
The EXP_COUNT table at line 52 does copy C1's answers, but line 65 independently
re-checks each window's first 16 bytes against the A-side signature, and both
agree with my own decode, so the copy is corroborated rather than trusted. The
VT_CHAIN plus R10_DYNAMIC plus SIB_VECTOR trio jointly requires zero signature,
TD in .data, CHD in .rdata, rdata BCD, name prefix, first BCD equal to TD and
nbase 2/1: a real chain walk, not a string grep. SLOTPOS derives membership from
the enumerated tables. CORPUS_LINES is re-read from disk, not carried from A.

Reservations, none verdict-flipping: SIB_WRITE_* tests only len greater than 0,
so the 9/3/3 figures cannot fail that check and are carried only by the closing
summary lines 73 to 75. SIBLING_WRITES_IN_CANONICAL_FUNC and CANON_WRITES_PRESENT
both consume the same self-built hit list rather than the corpus; I re-derived
both from corpus ground truth, 15 of 15 writes and 0 in window, and the
conclusion survives. SLOTPOS asserts cardinality two by construction, but my
recomputed membership is two for all eight, so the assertion happens to hold.

## Concrete contradictions in card B

D1 result_b.txt is self-inconsistent on two sites. The Q2 RAW line reports 9
sites for 0x7eeb74 including 0x652c61 and 0x658801, while the decoded table labels
those two BRANCH_FALSE_POSITIVE as je 0x652c4e and je 0x6587ee and still
enumerates them under HIT. A branch is never a vt write. Corpus ground truth: the
only 0x7eeb74 write there is 0x652c5b, bytes c7 87 5c120000 74eb7e00, mov dword
ptr [edi + 0x125c], 0x7eeb74, ending at 0x652c62, so 0x652c61 is not an
instruction boundary. Parallel case: 0x6587fb writes dword ptr [edi + 0x125c] and
0x658801 does not exist. The total 9 is right; the printed address list is wrong
at two positions. The lead reached 9 by a different path with raw residue
addresses 0x652c35/0x652c61/0x6587d5/0x658801, so C4's count survives. Cosmetic
for the verdict, material for anyone reusing B's address list.

D2 B reports FUNC_OVERLAP=1. Line 380 puts 0x5d011c in 0x5d006f..0x5d0189 and line
392 puts 0x5d00d2 in 0x5cf7d2..0x5d0112; the windows overlap. SUMMARY_B line 20
calls 0x5d0070 a destructor while result_b.txt line 392 calls that window
0x5cf7d2. The overlap is real and unexplained in B, but neither window contains
any of the seven vts, so no vt write attribution is affected.

D3 SUMMARY_B line 5 defines the sibling set as 0x7eeb74/94/b4, but 0x7eeaf4 is
also a live sibling: it hosts slot 1 and slot 6 of 0x5d1460 and 0x5d07e0 per card
A lines 39 and 40, and its chain is valid, col 0x806a20, nbase 1, name
VectorClass@PAVMSSfxEntry. B never claims otherwise and C3 as stated covers only
seven tables, so no numeric claim breaks, but the sibling set is four wide.

## Disposition

C1 through C5 PASS. AUDIT_VERDICT PASS. D1's two bad addresses and the D2/D3
boundary and set wording should be corrected in the round11 artifacts before any
downstream card quotes B's address list instead of its counts.

Read-only, no writes, no gamemd launch, detail decoding confined to 256-byte
windows. Run from the repo root; columns start at 0 so the heredoc closes.
Expected tail: FAMILY 23; WRITES 0x7eeb74 n=9 in_canon=0; 0x7eeb94 n=3
in_canon=0; 0x7eebb4 n=3 in_canon=0; both FAKE rows None with .text COL.

python3 - <<'PY'
import struct,pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
from capstone.x86 import X86_OP_IMM
PE='ra2bench/gamemd.exe'; C='_r281_lead/insn.tsv'
pe=pefile.PE(PE); B=pe.OPTIONAL_HEADER.ImageBase; D=open(PE,'rb').read()
S=[(B+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.Name.rstrip(b'\0').decode('latin1')) for s in pe.sections]
sec=lambda v:next((n for a,z,p,n in S if a<=v<a+z),None)
off=lambda v:next((p+(v-a) for a,z,p,n in S if a<=v<a+z),None)
u32=lambda v:(struct.unpack_from('<I',D,off(v))[0] if off(v) is not None else None)
rd=lambda v,n:(D[off(v):off(v)+n] if off(v) is not None else b'')
def chain(vt):
    c=u32(vt-4)
    if c is None or sec(c)!='.rdata': return None
    b=rd(c,20); cb=rd(u32(c+16),16)
    if len(b)<20 or len(cb)<16: return None
    s,o,d,td,ch=struct.unpack('<5I',b)
    cs,at,nb,pb=struct.unpack('<4I',cb)
    if s or cs or nb<1 or sec(td)!='.data' or sec(ch)!='.rdata' or sec(pb)!='.rdata': return None
    nm=rd(td+8,136); nm=nm[:nm.find(b'\0')].decode('latin1','replace')
    if not nm.startswith(('.?AV','.?AU')) or u32(u32(pb))!=td: return None
    return {'nb':nb,'nm':nm}
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
F=[0x5d05f0,0x5d0660,0x5d06c0,0x5d07e0,0x5d07f0,0x5d0ae0,0x5d0d40,0x5d1460]
for va in F:
    q=[]
    for i in md.disasm(rd(va,256),va,256):
        q.append(i)
        if i.mnemonic=='ret': break
    m=[i.mnemonic for i in q]
    bk=any(i.mnemonic[0]=='j' and i.operands and i.operands[0].type==X86_OP_IMM and i.operands[0].imm<i.address for i in q)
    cls='COMPARISON_HELPER' if (('cmp' in m or 'test' in m) and bk) else ('CALL_HELPER' if 'call' in m else 'FIELD_ACCESSOR')
    print('FUNC %#x n=%d %s'%(va,len(q),cls))
fam={}; vt=0x7ee800
while vt+28<=0x7eec00:
    w=[u32(vt+4*k) for k in range(7)]
    if chain(vt) and all(x and sec(x)=='.text' for x in w): fam[vt]=w
    vt+=4
print('FAMILY',len(fam))
for va in F:
    print('SLOT %#x'%va,[(hex(t),k) for t,w in fam.items() for k,x in enumerate(w) if x==va])
for v in (0x7eeb74,0x7eeb94,0x7eebb4,0x7eeaf4,0x7eeb54,0x7eeb34,0x7eeb14,0x7eea54):
    c=chain(v); print('VT %#x nb=%s %s'%(v,c['nb'],c['nm']))
for f in (0x7eeb04,0x7eebc4): print('FAKE %#x'%f,chain(f),hex(u32(f-4)),sec(u32(f-4)))
gt={v:[] for v in (0x7eeb74,0x7eeb94,0x7eebb4)}
for ln in open(C,encoding='latin1'):
    p=ln.rstrip('\n').split('\t')
    if len(p)<4 or p[2].strip()!='mov': continue
    try: a=int(p[0].rstrip(':'),16)
    except: continue
    t=p[3].strip().split(',')[-1].strip()
    for v in gt:
        if t=='0x%x'%v: gt[v].append(a)
for v in gt: print('WRITES %#x n=%d in_canon=%d'%(v,len(gt[v]),len([a for a in gt[v] if 0x5cf8d7<=a<0x5cf98e])))
print('DONE')
PY

DONE
