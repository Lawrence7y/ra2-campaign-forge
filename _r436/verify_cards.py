#!/usr/bin/env python3
# R436 Rule D independent recomputation. One run, all checks, positive/negative controls.
import struct, hashlib, sys
from pathlib import Path
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
EXP = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
raw = EXE.read_bytes()
res = []
def ck(name, cond, detail=''):
    ok = bool(cond); res.append((name, ok))
    print(('PASS' if ok else 'FAIL'), name, detail)
def B(va, n): return raw[va-0x400000:va-0x400000+n]
def rel(va): return struct.unpack_from('<i', raw, va-0x400000+1)[0]
def call_target(va):
    if B(va,1)==b'\xe8': return va+5+rel(va)
    return None
def e8_all(target):
    out=[]
    off=0; data=raw; n=len(data)
    while True:
        i=data.find(b'\xe8',off)
        if i<0: break
        if i+5<=n:
            r=struct.unpack_from('<i',data,i+1)[0]
            if 0x400000+i+5+r==target: out.append(0x400000+i)
        off=i+1
    return out

ck('EXE_sha', hashlib.sha256(raw).hexdigest()==EXP, hashlib.sha256(raw).hexdigest()[:16])

# ---------- Card A: 0x47ADA0 leaf function ----------
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=False
segA=B(0x47ADA0,0x40)
insA=list(md.disasm(segA,0x47ADA0))
retA=[i for i in insA if i.mnemonic=='ret']
ck('A_first_ret', retA and retA[0].address==0x47ADB0, str([(hex(i.address),i.mnemonic) for i in insA[:6]]))
ck('A_region_bytes', B(0x47ADA0,0x11)==bytes.fromhex('a114e48900890d14e48900a318e48900c3'), B(0x47ADA0,0x11).hex())
ck('A_no_ecx_write', not any(('ecx' in i.op_str and i.mnemonic.startswith('mov') and i.op_str.split(',')[0].strip()=='ecx')
                              or i.mnemonic.startswith('push') or i.mnemonic.startswith('pop')
                              for i in insA if i.address<0x47ADB0),
   'ins=%d'%len([i for i in insA if i.address<0x47ADB0]))
ck('A_branches_zero', not any(i.mnemonic in ('jmp','je','jne','call','jecxz') for i in insA if i.address<0x47ADB0), 'branch=0')
# global slot access in A: exact byte sequences
ck('A_global_RW', B(0x47ADA0,5)==bytes.fromhex('a114e48900') and B(0x47ADA5,6)==bytes.fromhex('890d14e48900')
   and B(0x47ADAB,5)==bytes.fromhex('a318e48900'), 'a1/890d/a3')
ck('A_call_4A837A', call_target(0x4A837A)==0x47ADA0 and rel(0x4A837A)==-185823,
   'rel=%d target=%s'%(rel(0x4A837A),hex(call_target(0x4A837A))))
ck('A_call_4A837F', call_target(0x4A837F)==0x47AAC0 and rel(0x4A837F)==-186564,
   'rel=%d target=%s'%(rel(0x4A837F),hex(call_target(0x4A837F))))
ck('A_47AAC0_window', B(0x47AAA0,0x20)==bytes.fromhex('b80100000081c448010000c3909090908b44240450e8b674fbffc20400909090'),
   B(0x47AAA0,0x20).hex())
# A controls
ck('A_pos_ctrl', B(0x47ADA0,1)==b'\xa1' and rel(0x4A837A)==-185823, 'first=%02x'%B(0x47ADA0,1)[0])
negA = list(md.disasm(B(0x47ADA1,8),0x47ADA1))
ck('A_neg_ctrl', not (negA and negA[0].mnemonic=='mov' and '0x89e414' in negA[0].op_str),
   '%s %s'%(negA[0].mnemonic,negA[0].op_str) if negA else 'none')

# ---------- Card B: two caller functions ----------
ck('B_43AE50_start', B(0x43AE50,6)==bytes.fromhex('568bf18a4608'), B(0x43AE50,6).hex())
ck('B_6D0270_start', B(0x6D0270,6)==bytes.fromhex('5657e87959fd'), B(0x6D0270,6).hex())
ck('B_call_43AE5D', call_target(0x43AE5D)==0x7C8B3D and rel(0x43AE5D)==3726555 and B(0x43AE5D,5)==bytes.fromhex('e8dbdc3800'),
   'rel=%d target=%s'%(rel(0x43AE5D),hex(call_target(0x43AE5D))))
ck('B_call_6D0272', call_target(0x6D0272)==0x6A5BF0 and rel(0x6D0272)==-173703 and B(0x6D0272,5)==bytes.fromhex('e87959fdff'),
   'rel=%d target=%s'%(rel(0x6D0272),hex(call_target(0x6D0272))))
# call windows: 0x43AE50..0x43AE77 (function 1) and 0x6D0270..0x6D02AE
f1=list(md.disasm(B(0x43AE50,0x28),0x43AE50))
f2=list(md.disasm(B(0x6D0270,0x3F),0x6D0270))
ck('B_f1_ecx_to_esi', any(i.mnemonic=='mov' and i.op_str=='esi, ecx' for i in f1), str([(hex(i.address),i.mnemonic,i.op_str) for i in f1[:4]]))
ck('B_f1_zero_fields', B(0x43AE65,6)==bytes.fromhex('c70600000000') and B(0x43AE6B,7)==bytes.fromhex('c7460400000000')
   and B(0x43AE72,4)==bytes.fromhex('c6460800'), 'mov [esi],0/[esi+4],0/[esi+8],0')
ck('B_f2_free_empty', B(0x6D029A,6)==bytes.fromhex('c70600000000') and B(0x6D02A0,3)==bytes.fromhex('83c604'), 'loop zero [esi]')
ck('B_431b80_in_f1', 0x431b80 not in [call_target(i.address) for i in f1 if i.mnemonic=='call'], 'none')
ck('B_431b80_in_f2', 0x431b80 not in [call_target(i.address) for i in f2 if i.mnemonic=='call'], 'none')
# E8 byte-pattern hits in [call-0x100,call) that target 0x431b80: zero (informational) for both
def e8_sites_in(lo,hi,target):
    out=[]
    for va in range(lo,hi):
        if B(va,1)==b'\xe8' and call_target(va)==target: out.append(va)
    return out
ck('B_431b80_pattern_43AE', not e8_sites_in(0x43AD5D,0x43AE5D,0x431b80), 'count=0')
ck('B_431b80_pattern_6D02', not e8_sites_in(0x6D0172,0x6D0272,0x431b80), 'count=0')
# B controls
negB=list(md.disasm(B(0x43AE51,8),0x43AE51))
ck('B_neg_ctrl', not (negB and negB[0].mnemonic=='call' and call_target(0x43AE51)==0x7C8B3D),
   '%s %s'%(negB[0].mnemonic,negB[0].op_str) if negB else 'none')
ck('B_4A837A_two_calls_47ADA0', e8_all(0x47ADA0)==[0x4A837A,0x6BDF5A], str(e8_all(0x47ADA0)))
ck('B_43AE50_7C8B3D_count', len(e8_all(0x7C8B3D))>0 and 0x43AE5D in e8_all(0x7C8B3D), 'count=%d'%len(e8_all(0x7C8B3D)))

# ---------- evidence file claims ----------
EA=(ROOT/'_r436/S436-R436-A/EVIDENCE.md').read_text(errors='replace')
EB=(ROOT/'_r436/S436-R436-B/EVIDENCE.md').read_text(errors='replace')
for tok in ('0x0047ADA0','0x0047ADB0','__ROUND__','__OVERTIME__','H1','-185823'):
    ck('EA_'+tok.replace('0x','x').replace('-','m'), tok in EA, tok)
for tok in ('0x43AE5D','0x6D0272','0x7C8B3D','0x6A5BF0','3726555','-173703','H2','actual_rounds: 3'):
    ck('EB_'+tok.replace('0x','x').replace('-','m').replace(':','_').replace(' ','_'), tok in EB, tok)

print('TOTAL',len(res),'PASS',sum(1 for _,ok in res if ok),'FAIL',sum(1 for _,ok in res if not ok))
sys.exit(0 if all(ok for _,ok in res) else 1)
