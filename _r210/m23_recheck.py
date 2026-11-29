# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32)
T=P.B['.text']
lo=0x812004; hi=0x815da4
ts=[dw(lo+4*k) for k in range((hi-lo)//4)]
print('== 审计 A-corr-1: 0x4e7dc0 在静态构造表 idx=1201? ==')
print('   idx1201 -> 0x%08x ; ts.index(0x4e7dc0)=%s'%(ts[1201], ts.index(0x4e7dc0) if 0x4e7dc0 in ts else 'NONE'))
print('== 审计 A-corr-2: 0x5bda40 内是否 mov [esi],0x7e1964 ==')
pat=b'\xc7\x06'+struct.pack('<I',0x7e1964)
o0=r2o(0x5bda40); o1=r2o(0x5bdfff)
print('   0x5bda40..0x5bdfff 内 c7 06 64 19 7e 00 命中:', RAW.find(pat,o0,o1)>=0)
i=RAW.find(pat,o0,o1)
while i>=0 and i<o1:
    va=None
    for s in P.SECS:
        if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
    print('      at VA 0x%x'%va); i=RAW.find(pat,i+1)
print('== 审计 A-corr-3: c7 05 xxxx c3 全 .text 计数（写 .rdata 的 5 个 / 写 0 的 / 其他）==')
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
i=n0; cnt=0; bycls={}
sites=[]
while i<n1-11:
    if RAW[i]==0xc7 and RAW[i+1]==0x05 and RAW[i+10]==0xc3:
        dst,val=struct.unpack_from('<II',RAW,i+2); va=TLO+(i-n0); cnt+=1
        if val==0: k='zero'
        elif P.B['.rdata']['lo']<=val<P.B['.rdata']['hi_file']: k='rdata'
        elif any(s['lo']<=val<s['hi_virt'] for s in P.SECS) and r2o(val) is None: k='bss'
        elif T['lo']<=val<T['hi_file']: k='text'
        elif P.B['.data']['lo']<=val<P.B['.data']['hi_file']: k='data'
        else: k='other'
        bycls[k]=bycls.get(k,0)+1
        if k=='rdata': sites.append((hex(va),hex(dst),hex(val)))
        i+=11
    else: i+=1
print('   total c7 05 ... c3 =',cnt,'by class =',bycls)
print('   rdata-value sites:',sites)
print('== 审计 A-corr-4: 0x4f4231 指令边界 ==')
for s in (0x4f4220,0x4f4231):
    ins=list(md.disasm(RAW[r2o(s):r2o(s)+8],s))[0]
    print('   start=0x%x -> %s %s (%dB)'%(s,ins.mnemonic,ins.op_str,ins.size))
print('   0x4f4231 是否指令起点（从 0x4f4220 线性解到它）:',
      any(k.address==0x4f4231 for k in md.disasm(RAW[r2o(0x4f4220):r2o(0x4f4220)+0x20],0x4f4220)))
print('== 审计 A-corr-5: 0x87f7e8 直接写计数（c7 05 / a3 / 89 05）==')
for op,name in ((b'\xc7\x05','c705'),(b'\xa3','a3'),(b'\x89\x05','8905')):
    pat=op+struct.pack('<I',0x87f7e8); i=RAW.find(pat); hits=[]
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        if va: hits.append(hex(va))
        i=RAW.find(pat,i+1)
    print('   %s -> %s'%(name,hits))
print('== 审计 A-corr-6: 直接立即数引用 0x87f7e8 的总数与其中 mov ecx 数 ==')
pat=struct.pack('<I',0x87f7e8)
o=RAW.find(b'\xb9'+pat); cnt=0
while o>=0: cnt+=1; o=RAW.find(b'\xb9'+pat,o+1)
print('   mov ecx,0x87f7e8 count =',cnt)
