# -*- coding: utf-8 -*-
import sys,struct,json
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r211/s0'); import pe_x as X
R=X.RAW
calls=json.load(open('_r212/r4_calls.json'))
print('== 0x6be0cb E8 callers ==', calls['calls'].get('0x6be0cb'))
print('== .data init table around VA 0x415db0 ==')
for va in range(0x415d90,0x415dd0,4):
    o=X.r2o(va); print('%08x %08x'%(va,struct.unpack_from('<I',R,o)[0]))
print('== 0x7cbded / 0x87c2a4 / 0x7d06e8 / 0x7cfb13 head ==')
for va,n,lab in [(0x7cbded,60,'0x7cbded'),(0x7d06e8,50,'0x7d06e8'),(0x7c946e,40,'0x7c946e')]:
    print('--- %s'%lab)
    for i in list(X.md_d.disasm(R[X.r2o(va):X.r2o(va)+200],va))[:14]:
        print('   %08x %-9s %s'%(i.address,i.mnemonic,i.op_str))
print('0x87c2a4 =',hex(struct.unpack_from('<I',R,X.r2o(0x87c2a4))[0]),'0x87c2a0 =',hex(struct.unpack_from('<I',R,X.r2o(0x87c2a0))[0]))
print('== callers of 0x7d386a context ==')
for s in (0x7d5a71,0x7d5acd,0x7d5b8b):
    ins=list(X.md_d.disasm(R[X.r2o(s)-20:X.r2o(s)+8],s-20))
    print('  site %08x: %s'%(s,' ; '.join('%s %s'%(i.mnemonic,i.op_str) for i in ins[-4:])))
print('== 0x7d386a callers belong to which functions (back-scan for prologue) ==')
def prologue(va):
    o=X.r2o(va)
    for back in range(va-1,max(va-3000,0x401000),-1):
        ob=X.r2o(back)
        if ob is None: continue
        if R[ob]==0x55 and R[ob+1]==0x8b and R[ob+2]==0xec:
            hits=calls['calls'].get(hex(back))
            return back,hits
    return None,None
for s in (0x7d5a71,0x7d5acd,0x7d5b8b):
    b,h=prologue(s); print('  %08x -> prologue %s callers=%s'%(s,hex(b) if b else None,h))
print('== 0x87c950 bytes ==',R[X.r2o(0x87c950):X.r2o(0x87c950)+8].hex())
print('== 0x87c95c..0x87c968 ==',R[X.r2o(0x87c95c):X.r2o(0x87c968)].hex())
