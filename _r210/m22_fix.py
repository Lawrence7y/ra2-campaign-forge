# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
T=P.B['.text']
CAND=[0x429200,0x4e7ce0,0x4e7de0,0x753a3a,0x753aba,0x753a30,0x753ab0]
print('== 前置 8 字节 + 是否函数起点（前一条为 ret/cc 或 ret 后 nop 填充）==')
for a in CAND:
    pre=RAW[r2o(a)-8:r2o(a)]
    # find last non-nop, non-cc byte before a
    k=len(pre)-1
    while k>=0 and pre[k] in (0x90,0xcc): k-=1
    prev=pre[k] if k>=0 else None
    print('  0x%08x pre=%s  last-non-pad=0x%02x  is_fn_start=%s'%(a,pre.hex(),prev if prev is not None else 0,(prev==0xc3)))
print()
print('== 每个候选所属：table1 索引 / _onexit 注册站（push imm32 ; call 0x7c978a）==')
lo,hi=0x812004,0x815da4
ts=[dw(lo+4*k) for k in range((hi-lo)//4)]
def onexit_regs(target):
    # look for 68 <target> e8 <rel> with rel->0x7c978a
    pat=b'\x68'+struct.pack('<I',target)
    i=RAW.find(pat); out=[]
    while i>=0:
        nxt=RAW[i+5:i+10]
        if nxt[0]==0xe8:
            rel=struct.unpack_from('<i',nxt,1)[0]
            va=None
            for s in P.SECS:
                if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
            if va and va+5+5+rel==0x7c978a: out.append(va)
        i=RAW.find(pat,i+1)
    return out
for a in CAND:
    idx=[ (ts.index(a),hex(lo+4*ts.index(a))) for _ in [0] if a in ts ]
    oe=onexit_regs(a)
    print('  0x%08x table1_idx=%s  onexit_reg=%s'%(a,idx if idx else 'NOT-IN-TABLE',[hex(x) for x in oe]))
print()
print('== 0x7c978a 语义：体内是否转调 0x7c970c ==')
o=r2o(0x7c978a); print('   bytes:',RAW[o:o+0x14].hex())
print('== 0x4e7dc0 与 0x4e7dd0 上下文（VersionClass 静态对象构造 + 注册）==')
for a in (0x4e7dc0,0x4e7dd0,0x4e7dca):
    print('   0x%08x: %s'%(a,RAW[r2o(a):r2o(a)+16].hex()))
print('== 0x4291f0..0x429210 ==')
print('  ',RAW[r2o(0x4291f0):r2o(0x429212)].hex())
print('== 0x4e7cd0..0x4e7cf0 ==')
print('  ',RAW[r2o(0x4e7cd0):r2o(0x4e7cf2)].hex())
