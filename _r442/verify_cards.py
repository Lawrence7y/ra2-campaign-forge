#!/usr/bin/env python3
"""R442 rule-D independent recomputation. Expected values fixed from raw bytes measured before writing."""
from pathlib import Path
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
CARDS = ROOT/'_r442'
p = EXE.read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def raw(va, n): return p[va-0x400000:va-0x400000+n]
def le4(va): return struct.unpack('<I', raw(va,4))[0]
def lit_hits(val):
    needle=struct.pack('<I',val); out=[]; pos=0
    while True:
        k=p.find(needle,pos)
        if k<0: break
        out.append(0x400000+k); pos=k+1
    return out

results=[]
def chk(name, ok):
    results.append((name, bool(ok)))
    print(('PASS' if ok else 'FAIL'), name)

# ---- identity ----
chk('EXE_SIZE', len(p)==4825360)
chk('EXE_SHA', sha(p)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# ---- card artifacts: LF, no backticks, round placeholders ----
CARD_DIR=ROOT/'lead/next_re_20261117_r14/_cards/_r442'
for tag,card in (('A','r442_a.md'),('B','r442_b.md')):
    b=(CARD_DIR/card).read_bytes()
    chk(f'{tag}_CARD_LF', b.count(b'\r')==0)
    chk(f'{tag}_CARD_NO_BT', b.count(b'`')==0)
for tag in ('A','B'):
    d=CARDS/f'S442-R442-{tag}'
    for f in ('evidence.py','result.txt','EVIDENCE.md',f'SUMMARY_{tag}.md'):
        b=(d/f).read_bytes()
        chk(f'{tag}_{f}_LF', b.count(b'\r')==0)

# =========== CARD A : 0xB78B90 / 0xB78B88 read-side ===========
LITS90=[0x7CF79E,0x7CFA15,0x7CFA48,0x7CFA57,0x7CFA6D,0x7CFA78,0x7CFA8A,
        0x7CFA9D,0x7CFAC6,0x7CFAE9,0x7CFB04,0x7CFDF7,0x7CFE0A,0x7D02BF,
        0x7D02EF,0x7D02FE,0x7D0314,0x7D031F,0x7D0331,0x7D0369,0x7D0389]
LITS88=[0x7CFA23,0x7CFA43,0x7CFA5D,0x7CFB0A,0x7CFE02,0x7D02CD,0x7D02EA,0x7D0304]
chk('A_LITS90_COUNT_21', lit_hits(0xB78B90)==LITS90 and len(LITS90)==21)
chk('A_LITS88_COUNT_8', lit_hits(0xB78B88)==LITS88 and len(LITS88)==8)
# corrected negative control: 0xB78B8C is REAL (4 refs), so card's negctrl premise was wrong
chk('A_B78B8C_IS_REAL_4', lit_hits(0xB78B8C)==[0x7CF7AD,0x7CFAFA,0x7CFB64,0x7CFC0A])
chk('A_NEGCTRL_B78B8D_ZERO', lit_hits(0xB78B8D)==[])
# positive controls: R441 tail writes
chk('A_POS_WRITE90_0x7CFB03', raw(0x7CFB03,5).hex()=='a3908bb700')
chk('A_POS_WRITE88_0x7CFB08', raw(0x7CFB08,6).hex()=='8935888bb700')
# bounded-window full classifier recompute of read/write buckets
# classify each literal site by the opcode prefix immediately before the disp32
def classify(L, slot):
    pre=raw(L-2,2)
    b1=raw(L-1,1)[0]
    if b1==0xA1 and slot==0xB78B90: return 'READ90'
    if b1==0xA3 and slot==0xB78B90: return 'WRITE90'
    if pre==b'\x8b\x0d' and slot==0xB78B88: return 'READ88'
    if pre==b'\x89\x35' and slot==0xB78B88: return 'WRITE88'
    if pre==b'\x3b\x0d' and slot==0xB78B88: return 'READ88'   # card bucketed OTHER; semantically read
    if pre in (b'\x83\x25',b'\x3b\x05',b'\x3b\x1d') and slot==0xB78B90: return 'READ90'
    return 'OTHER'
buckets={k:0 for k in ('READ90','WRITE90','READ88','WRITE88','OTHER')}
for L in LITS90: buckets[classify(L,0xB78B90)]+=1
for L in LITS88: buckets[classify(L,0xB78B88)]+=1
# recomputed: card's 20/1/6/1/OTHER=1 becomes 20/1/7/1/OTHER=0
chk('A_BUCKETS', buckets=={'READ90':20,'WRITE90':1,'READ88':7,'WRITE88':1,'OTHER':0})
chk('A_OTHER_IS_CMP_ECX_0x7CFE00', raw(0x7CFE00,6).hex()=='3b0d888bb700')
# H1 evidence: cluster B same-function read of both slots + shared arithmetic chain
chk('A_B_R90_0x7D02BE', raw(0x7D02BE,5).hex()=='a1908bb700')
chk('A_B_R88_0x7D02CB', raw(0x7D02CB,6).hex()=='8b0d888bb700')
chk('A_B_CHAIN_ADD_0x7D02D9', raw(0x7D02D9,3).hex()=='03480c')
chk('A_B_CHAIN_OR_0x7D02FA', raw(0x7D02FA,3).hex()=='095008')
chk('A_B_CHAIN_AND_0x7D030B', raw(0x7D030B,8).hex()=='83a488c400000000')
# verify boundary: cluster B function 0x7D02B0..ret then 0x55, bounded 0x100 each, no whole-section
def first_ret_then_55(start, limit=0x100):
    for i in md.disasm(raw(start,limit),start):
        if i.mnemonic=='ret':
            nb=raw(i.address+i.size,1)
            if nb and nb[0]==0x55: return i.address, i.size
    return None
chk('A_CLUSTER_B_BOUNDARY_0x7D038E', first_ret_then_55(0x7D02B0)==(0x7D038E,1))
# bounded detail disasm: both slot reads and the shared chain sit inside that one function
ins_b=list(md.disasm(raw(0x7D02B0,0x100),0x7D02B0))
ins_b=[i for i in ins_b if i.address<0x7D038E]
addrs_b={i.address for i in ins_b}
chk('A_H1_SAME_FUNCTION', all(a in addrs_b for a in (0x7D02BE,0x7D02CB,0x7D02D9,0x7D02FA,0x7D030B)))
chk('A_POS_CTRL_0x7CF79C', raw(0x7CF79C,7).hex()=='8325908bb70000')

# =========== CARD B : 0xB782C4 scalar vs pointer ===========
chk('B_LITS_COUNT_3', lit_hits(0xB782C4)==[0x7C9432,0x7D105B,0x7D33D7])
chk('B_NEGCTRL_B782C5_ZERO', lit_hits(0xB782C5)==[])
chk('B_POS_PUSH_0x7C9430', raw(0x7C9430,6).hex()=='ff35c482b700')
chk('B_CMP1_0x7D1059', raw(0x7D1059,7).hex()=='833dc482b70000')
chk('B_CMP2_0x7D33D5', raw(0x7D33D5,7).hex()=='833dc482b70000')
# 0x7C9442 body: 16 insns, first ret 0x7C946D, no [eax]/[ecx] deref, no LEA
body_b=raw(0x7C9442,0x2C)
ins_b2=list(md.disasm(body_b,0x7C9442))
chk('B_BODY_INSNS_16', len(ins_b2)==16 and ins_b2[-1].address==0x7C946D and ins_b2[-1].bytes.hex()=='c3')
chk('B_ENTRY_CMP_ESP4', raw(0x7C9442,5).hex()=='837c2404e0')
def deref_of(insns):
    out=[]
    for i in insns:
        for o in i.operands:
            if o.type==3 and o.mem.base in (1,5):  # x86 REG_EAX=1? verify via name below
                out.append(hex(i.address))
    return out
# use names to avoid register-id ambiguity
deref=[]; lea=[]
for i in ins_b2:
    if i.mnemonic=='lea': lea.append(hex(i.address))
    for o in i.operands:
        if o.type==3:
            nm=i.reg_name(o.mem.base) if o.mem.base else ''
            if nm in ('eax','ecx') and o.mem.base!=0:
                deref.append(hex(i.address))
chk('B_BODY_NO_DEREF', deref==[])
chk('B_BODY_NO_LEA', lea==[])
# cmp windows: nearest ret inside each bounded 0x80; the [eax+0xc] at 0x7D342A is AFTER ret 0x7D33FC
chk('B_RET_AFTER_CMP2_0x7D33FC', raw(0x7D33FC,2).hex()=='c333')
chk('B_BYTE_AFTER_RET_0x33', raw(0x7D33FD,1).hex()=='33')
win2=list(md.disasm(raw(0x7D33D5,0x80),0x7D33D5))
ret2=next(i.address for i in win2 if i.mnemonic=='ret')
chk('B_CMP2_FIRST_RET_0x7D33FC', ret2==0x7D33FC)
chk('B_DEREF_0x7D342A_AFTER_RET', 0x7D342A>ret2)
win1=list(md.disasm(raw(0x7D1059,0x80),0x7D1059))
ret1=next(i.address for i in win1 if i.mnemonic=='ret')
chk('B_CMP1_RET_BOUNDED', ret1<0x7D1059+0x80)

# ---- invariants guard ----
B=ROOT/'lead/next_re_20261117_r14'
for name,path,cr in [('R14',B/'R14_COMMON.md',1081),('LOCK',ROOT/'lead/LEAD_LOCK',137),
                     ('LEDGER',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
                     ('BOARD',B/'STATUS_BOARD.md',0),('ARCHIVE',B/'BOARD_ARCHIVE.md',2952)]:
    chk(f'CR_{name}', path.read_bytes().count(b'\r')==cr)

print('CHECKS_TOTAL',len(results),'PASS',sum(1 for _,v in results if v),'FAIL',sum(1 for _,v in results if not v))
sys.exit(0 if all(v for _,v in results) else 1)
