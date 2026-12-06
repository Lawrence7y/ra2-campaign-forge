# -*- coding: utf-8 -*-
"""R209-s17 m180: IID 消费站点全镜像取证（0x7f7c80 / 0x7f7c70 / 0x7f7c90 / 0x7e9ae0）"""
import sys,struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
import pe185 as P
RAW=P.RAW; r2o=P.r2o
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
MD=Cs(CS_ARCH_X86,CS_MODE_32)
print('=== 段表 ===')
for s in P.SECS:
    print('  %-8s lo=%08x hi_file=%08x hi_virt=%08x rawptr=%08x'%(s['name'],s['lo'],s['hi_file'],s['hi_virt'],s['rawptr']))

def gd(va):
    o=r2o(va)
    if o is None or o+16>len(RAW): return None
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o)
    b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())

TARGETS={0x7f7c80:'IID_00000109',0x7f7c70:'IID_0000010C',0x7f7c90:'IID_IUnknown',0x7e9ae0:'IID_170DAC82'}
print('\n=== GUID 字节 ===')
for va in sorted(TARGETS):
    o=r2o(va)
    print('  %08x %-12s %s  hex=%s'%(va,TARGETS[va],gd(va),RAW[o:o+16].hex() if o else None))

print('\n=== 全镜像 raw dword 相等站点（按段）===')
for va in sorted(TARGETS):
    pat=struct.pack('<I',va)
    hits=[]
    for s in P.SECS:
        blk=RAW[s['rawptr']:s['rawptr']+s['rawsize']]
        i=0
        while True:
            j=blk.find(pat,i)
            if j<0: break
            hits.append((s['name'],s['lo']+j))
            i=j+1
    print('  %08x %-12s total=%d'%(va,TARGETS[va],len(hits)))
    for nm,a in hits[:40]:
        print('     %s %08x  (prev_dw=%08x next_dw=%08x)'%(nm,a,(P.dw(a-4) or 0),(P.dw(a+4) or 0)))

print('\n=== .text 内 imm32 引用（64KB 分块 disasm_lite）===')
tx=[s for s in P.SECS if s['name']=='.text'][0]
CH=0x10000
sites={v:[] for v in TARGETS}
a=tx['lo']
while a<tx['hi_file']:
    end=min(a+CH,tx['hi_file'])
    o=r2o(a)
    blk=RAW[o:r2o(end) if r2o(end) is not None else len(RAW)]
    for ins in MD.disasm_lite(blk,a):
        addr,size,mn,ops=ins
        for v in TARGETS:
            h='%08x'%v
            if h in ops:
                sites[v].append((addr,mn,ops))
    a=end
for v in sorted(TARGETS):
    print('  %08x %-12s sites=%d'%(v,TARGETS[v],len(sites[v])))
    for addr,mn,ops in sites[v]:
        print('     %08x  %s %s'%(addr,mn,ops))
print('\n=== 自检：已知站点 ===')
print('  0x4142b2 mov edi,0x7e9b40 在 0x7e9b40 站点数(应为1):',len(sites[0x7e9ae0]) if False else 'n/a')
