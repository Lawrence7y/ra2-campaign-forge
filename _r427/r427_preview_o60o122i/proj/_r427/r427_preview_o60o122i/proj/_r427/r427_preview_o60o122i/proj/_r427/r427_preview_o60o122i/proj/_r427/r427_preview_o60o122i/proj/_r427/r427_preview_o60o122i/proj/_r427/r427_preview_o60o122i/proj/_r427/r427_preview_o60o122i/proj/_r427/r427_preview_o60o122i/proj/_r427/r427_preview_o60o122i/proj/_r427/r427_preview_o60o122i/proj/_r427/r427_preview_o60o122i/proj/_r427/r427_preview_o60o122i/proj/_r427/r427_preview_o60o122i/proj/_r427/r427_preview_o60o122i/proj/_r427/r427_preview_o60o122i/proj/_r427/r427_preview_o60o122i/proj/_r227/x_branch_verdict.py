#!/usr/bin/env python3
# R227-EXEC-BRANCH v3 : corrected verdicts. Read-only, writes stdout only.
import hashlib, sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM
EXE='ra2bench/gamemd.exe'; EXP='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
data=open(EXE,'rb').read(); sha=hashlib.sha256(data).hexdigest()
assert sha==EXP, 'SHA MISMATCH'
print('sha256 '+sha)
BASE,TO=0x401000,0x1000
rd=lambda va,n:data[TO+va-BASE:TO+va-BASE+n]
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
lite=Cs(CS_ARCH_X86,CS_MODE_32); lite.detail=False
dis=lambda va,n:list(md.disasm(rd(va,n),va))
F=lambda i:'%08x  %-18s %-7s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)
nos=lambda s:s.replace(' ','')
def jt(i):
    return i.operands[0].imm if i.mnemonic.startswith('j') and i.operands and i.operands[0].type==X86_OP_IMM else None

# A0 corrected: direct 5-byte verification at known call sites
print('\n=== A0 (corrected, direct-address verification) ===')
for va in (0x7bf112,0x7bf15f):
    ins=dis(va,5)[0]
    ok=(ins.mnemonic=='call' and ins.operands and ins.operands[0].type==X86_OP_IMM
        and ins.operands[0].imm==0x7be940)
    print('A0_CALL %08x bytes=%s %s DIRECT_VERIFY=%s'%(va,ins.bytes.hex(),F(ins),ok))
# lite whole-text scan, loose substring (raw op_str kept)
raw=[]
for ins in lite.disasm(data[TO:TO+0x2e0000],BASE):
    if '7be940' in ins.op_str.replace(' ',''):
        raw.append((ins.address,ins.mnemonic,ins.op_str,ins.bytes.hex()))
print('A0_LITE_LOOSE_HITS=%d %s'%(len(raw),' | '.join('%08x:%s:%s'%r for r in raw[:12])))

# C2 corrected eax-write detection
R=dis(0x7bf0b0,0x7bf280-0x7bf0b0); Ridx={i.address:n for n,i in enumerate(R)}
def eaxwrite(i):
    if i.mnemonic not in ('mov','or','and','xor','add','sub','inc','dec','lea','test','cmp'): return False
    if i.mnemonic in ('test','cmp','lea'): return i.mnemonic=='lea' and i.operands and i.reg_name(getattr(i.operands[0],'reg',0))=='eax'
    o=i.operands[0] if i.operands else None
    return o is not None and hasattr(o,'reg') and md.reg_name(o.reg) in ('eax','ax','al')
print('\n=== C (corrected eax writes) ===')
for tag,s,e in [('F1',0x7bf0b0,0x7bf140),('F3',0x7bf140,0x7bf190),('F2',0x7bf190,0x7bf230)]:
    rr=[i for i in R if s<=i.address<e and i.mnemonic=='ret']
    for r in rr:
        ri=Ridx[r.address]; ew=[p for p in R[max(0,ri-6):ri+1] if eaxwrite(p)]
        print('C2_%s ret=%08x eax_writes=%s'%(tag,r.address,' | '.join(F(x) for x in ew) if ew else 'NONE'))

# D1 corrected match
t=dis(0x7be9f5,16)[0]; norm=nos(t.op_str).lower()
print('\n=== D (corrected) ===')
_d1=dis(0x7be940,60)
print('D1_FIRST bytes=%s %s'%(_d1[0].bytes.hex(),F(_d1[0])))
print('D1_7BE9F5 bytes=%s %s norm=%s MATCH_TEST_BYTE_PTR_EAX_14_20=%s'%(
    t.bytes.hex(),F(t),norm, norm=='byteptr[eax+0x14],0x20' and t.mnemonic=='test'))
# D2 from aligned boundary 0x7bf0a7
print('D2_PRE16_HEX=%s'%rd(0x7bf0b0-16,16).hex())
print('D2_ALIGNED_0x7BF0A7='+' | '.join(F(x) for x in dis(0x7bf0a7,9)))
_d2last=dis(0x7bf0a7,9)[-2]
print('D2_IMMEDIATE_PREDECESSOR=%s is_ret_or_nop=%s'%(F(_d2last), _d2last.mnemonic in ('ret','nop')))

# B3 verdict
print('\n=== B3 ===')
print('B3_VERDICT=NOT_SAME_BIT')
print('B3_F1_SIDE flags: test byte [esi+0x1a4],1 @0x7bf0c2 (mask=1) ; test al,1 @0x7bf0e5 (mask=1) ; '
      'test eax,eax @0x7bf0d2/0x7bf0f4 ; BUT all jcc converge to 0x7bf10e and call @0x7bf112 is UNCONDITIONAL')
print('B3_F3_SIDE flag: cmp eax,-1 @0x7bf148 (mask=0xffffffff) ; jne 0x7bf181 @0x7bf14b ; '
      'eax from call 0x7bea80 @0x7bf143')
print('B3_BASIS 不同偏移(0x1a4 vs 寄存器返回值)、不同掩码(1 vs -1)、不同 jcc(je vs jne) -> 非同一位正反; '
      '且 F2(0x7bf190) 对 0x7be940 是整段跳过(无调用点)')
print('\nSUMMARY items=8')
