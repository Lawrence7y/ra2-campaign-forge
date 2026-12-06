#!/usr/bin/env python3
"""R443 rule-D independent recomputation. Expected values fixed from raw bytes measured BEFORE writing four-piece set."""
from pathlib import Path
import hashlib, struct, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT/'ra2bench/gamemd.exe'
p = EXE.read_bytes()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True

def sha(b): return hashlib.sha256(b).hexdigest()
def raw(va, n): return p[va-0x400000:va-0x400000+n]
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

# ---- card artifacts: LF, no backticks (card faces must have zero backticks) ----
CARD_DIR=ROOT/'lead/next_re_20261117_r14/_cards/_r443'
for tag,card in (('A','r443_a.md'),('B','r443_b.md')):
    b=(CARD_DIR/card).read_bytes()
    chk(f'{tag}_CARD_LF', b.count(b'\r')==0)
    chk(f'{tag}_CARD_NO_BT', b.count(b'`')==0)
for tag in ('A','B'):
    d=ROOT/'_r443'/f'S443-R443-{tag}'
    for f in ('evidence.py','result.txt','EVIDENCE.md',f'SUMMARY_{tag}.md'):
        b=(d/f).read_bytes()
        chk(f'{tag}_{f}_LF', b.count(b'\r')==0)

# =========== CARD A : boundary + object source + third slot ===========
# five R442 anchors (unchanged from prior round)
for name,va,h in [('A_ANCHOR_BE',0x7D02BE,'a1908bb700'),('A_ANCHOR_CB',0x7D02CB,'8b0d888bb700'),
                  ('A_ANCHOR_D9',0x7D02D9,'03480c'),('A_ANCHOR_FA',0x7D02FA,'095008'),
                  ('A_ANCHOR_0B',0x7D030B,'83a488c400000000')]:
    chk(name, raw(va,len(h)//2).hex()==h)
# boundary correction: 0x7D02BC leave / 0x7D02BD ret ends previous function; true entry 0x7D02BE, ret 0x7D038E followed by 0x55
chk('A_PREV_LEAVE', raw(0x7D02BC,1).hex()=='c9')
chk('A_PREV_RET', raw(0x7D02BD,1).hex()=='c3')
chk('A_TRUE_ENTRY_A1', raw(0x7D02BE,5).hex()=='a1908bb700')
chk('A_FUNC_RET_THEN_55', raw(0x7D038E,2).hex()=='c355')
# bounded disasm of 0x7D02BE.. first 0x60: EAX/ECX definition chain, all bytes independently verified
seq=list(md.disasm(raw(0x7D02BE,0x60),0x7D02BE))
BY={i.address:i for i in seq}
chk('A_EAX_FROM_GLOBAL', BY[0x7D02BE].mnemonic=='mov' and BY[0x7D02BE].op_str=='eax, dword ptr [0xb78b90]')
chk('A_TEST_EAX_JE_RET', BY[0x7D02C3].bytes.hex()=='85c0' and BY[0x7D02C5].bytes.hex()=='0f84c3000000' and 0x7D02C5+6+0xC3==0x7D038E)
chk('A_ECX_FROM_88', BY[0x7D02CB].bytes.hex()=='8b0d888bb700')
chk('A_SHL_ECX_0F', BY[0x7D02D6].bytes.hex()=='c1e10f')
chk('A_ADD_ECX_EAX_C', BY[0x7D02D9].bytes.hex()=='03480c')
chk('A_INDIRECT_CALL_7E1290', BY[0x7D02E2].bytes.hex()=='ff1590127e00' and 0x7E1290-0x400000 < len(p))
chk('A_SECOND_88_READ', BY[0x7D02E8].bytes.hex()=='8b0d888bb700')
chk('A_SECOND_90_READ', BY[0x7D02EE].bytes.hex()=='a1908bb700')
chk('A_OR_EAX8', BY[0x7D02FA].bytes.hex()=='095008')
chk('A_THIRD_88_READ', BY[0x7D0302].bytes.hex()=='8b0d888bb700')
chk('A_SECOND_LEVEL_EAX10', BY[0x7D0308].bytes.hex()=='8b4010')
chk('A_AND_EAX_ECX4_C4', BY[0x7D030B].bytes.hex()=='83a488c400000000')
# no stack-parameter/ecx-this prologue at true entry
window=list(md.disasm(raw(0x7D02B0,0x100),0x7D02B0))
fn=[i for i in window if 0x7D02BE<=i.address<=0x7D038E]
prologue=[i for i in fn if i.mnemonic in ('push','mov') and ('ebp' in i.op_str)]
chk('A_NO_EBP_PROLOGUE', prologue==[])
chk('A_NO_ECX_THIS_ENTRY', not any(i.address==0x7D02BE and ('ecx' in i.op_str or 'esp' in i.op_str) for i in fn))
# third slot 0xB78B8C: real 4 refs, each decoded directly; negative control 0xB78B8E zero
chk('A_8C_REFS_4', lit_hits(0xB78B8C)==[0x7CF7AD,0x7CFAFA,0x7CFB64,0x7CFC0A])
chk('A_8E_NEGCTRL_ZERO', lit_hits(0xB78B8E)==[])
for name,va,h in [('A_8C_WRITE_A3',0x7CF7AC,'a38c8bb700'),('A_8C_WRITE_890D',0x7CFAF8,'890d8c8bb700'),
                  ('A_8C_READ_A1',0x7CFB63,'a18c8bb700'),('A_8C_WRITE_891D',0x7CFC08,'891d8c8bb700')]:
    chk(name, raw(va,len(h)//2).hex()==h)
# 8C refs are outside the 0x7D02BE function range (different bounded functions)
chk('A_8C_OUTSIDE_READER', all(not (0x7D02BE<=v<=0x7D038E) for v in lit_hits(0xB78B8C)))

# =========== CARD B : scalar slot downstream calls / argument semantics ===========
chk('B_POS_PUSH', raw(0x7C9430,6).hex()=='ff35c482b700')
chk('B_POS_CMP_ESP4', raw(0x7C9442,5).hex()=='837c2404e0')
chk('B_NEGCTRL_B782C5_ZERO', lit_hits(0xB782C5)==[])
body=list(md.disasm(raw(0x7C9442,0x2C),0x7C9442))
chk('B_BODY_INSNS_16', len(body)==16 and body[-1].address==0x7C946D and body[-1].bytes.hex()=='c3')
BYB={i.address:i for i in body}
chk('B_JA_UNSIGNED', BYB[0x7C9447].bytes.hex()=='7722' and BYB[0x7C9447].op_str=='0x7c946b')
chk('B_JA_TARGET_XOR_RET', BYB[0x7C946B].bytes.hex()=='33c0')
chk('B_CALL_946E', BYB[0x7C944D].bytes.hex()=='e81c000000' and 0x7C944D+5+0x1C==0x7C946E)
chk('B_CALL_7D06E8', BYB[0x7C9461].bytes.hex()=='e882720000' and 0x7C9461+5+0x7282==0x7D06E8)
chk('B_JNE_BACKEDGE', BYB[0x7C9469].bytes.hex()=='75de' and 0x7C9469+2-0x22==0x7C9449)
# direct E8 callers of 0x7C9442, byte-level rel32 scan (disasm_lite unusable on this sample)
callers=[]
for k in range(len(p)-5):
    if p[k]==0xE8 and (0x400000+k+5+struct.unpack('<i',p[k+1:k+5])[0])==0x7C9442:
        callers.append(0x400000+k)
chk('B_CALLERS_2', callers==[0x7C8E1D,0x7C943A])
# caller 0x7C8E1D: tiny leaf, push 1 / push [esp+8] / call / pop pop / ret
chk('B_CALLER_8E17_PUSH1', raw(0x7C8E17,2).hex()=='6a01')
chk('B_CALLER_8E19_PUSH', raw(0x7C8E19,4).hex()=='ff742408')
chk('B_CALLER_8E1D_REL32', raw(0x7C8E1D,5).hex()=='e820060000' and 0x7C8E1D+5+0x620==0x7C9442)
chk('B_CALLER_8E16_RET', raw(0x7C8E16,1).hex()=='c3')
# callee 0x7C946E: size/alignment structure (cmp esi,[0x87C584]; ja; add esi,0xf; and esi,~0xf; push esi)
chk('B_946E_CMP_GLOBAL', raw(0x7C9473,6).hex()=='3b3584c58700')
chk('B_946E_JA', raw(0x7C947A,2).hex()=='7721')
chk('B_946E_ALIGN', raw(0x7C94A4,8).hex()=='83c60f83e6f0566a')
chk('B_87C584_REAL', len(lit_hits(0x87C584))==5)
# callee 0x7D06E8: runtime callback via [0xB782C8], returns 0/1
chk('B_7D06E8_INDIRECT', raw(0x7D06E8,18).hex()=='a1c882b70085c0740fff742404ffd085c059')
chk('B_B782C8_REAL', lit_hits(0xB782C8)==[0x7D06CC,0x7D06D3,0x7D06E3,0x7D06E9])
# lead-side semantic correction: cmp [esp+4],-0x20 uses JA (unsigned), so it is NOT a signed -32 comparison
chk('B_LEAD_CORRECTION_JA_UNSIGNED', BYB[0x7C9447].mnemonic=='ja')

# ---- invariants guard (pre-write baseline) ----
B=ROOT/'lead/next_re_20261117_r14'
for name,path,cr in [('R14',B/'R14_COMMON.md',1081),('LOCK',ROOT/'lead/LEAD_LOCK',137),
                     ('LEDGER',ROOT/'lead/GOAL_THREE_TARGETS_20261018.md',337),
                     ('BOARD',B/'STATUS_BOARD.md',0),('ARCHIVE',B/'BOARD_ARCHIVE.md',2952)]:
    chk(f'CR_{name}', path.read_bytes().count(b'\r')==cr)

print('CHECKS_TOTAL',len(results),'PASS',sum(1 for _,v in results if v),'FAIL',sum(1 for _,v in results if not v))
sys.exit(0 if all(v for _,v in results) else 1)
