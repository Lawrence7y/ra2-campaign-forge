# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
T=P.B['.text']
def iscode(v): return v is not None and T['lo']<=v<T['hi_file']
print("== .data region around 0x8132b8 (0x813200..0x813380) ==")
for a in range(0x813200,0x813380,4):
    v=dw(a)
    print('  0x%06x = 0x%08x %s %s'%(a,v or 0,sec(v) or '-','CODE' if iscode(v) else ''))
print("== contiguous run containing 0x8132b8 ==")
i=0x8132b8
while iscode(dw(i-4)) and i-4>=0x812000: i-=4
lo=i; n=0
while iscode(dw(lo+n*4)): n+=1
print('  run lo=0x%x count=%d hi_excl=0x%x terminator=0x%08x'%(lo,n,lo+n*4,dw(lo+n*4) or 0))
print('  first 6:',[hex(dw(lo+4*k)) for k in range(min(6,n))])
print('  last 4 :',[hex(dw(lo+4*(n-1-k))) for k in range(min(4,n))])
idx=(0x8132b8-lo)//4
print('  0x4e7ce0 at run index %d / %d'%(idx,n))
# other .data/.rdata pointer arrays?
print("== imm32 references to run lo/hi in .text ==")
n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
def sites(val):
    tgt=struct.pack('<I',val); out=[]; i=RAW.find(tgt)
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        out.append(va); i=RAW.find(tgt,i+1)
    return out
for val in (lo,lo+n*4,0x8132b8):
    s=[x for x in sites(val) if x and T['lo']<=x<T['hi_file']]
    print('  val=0x%x text-sites=%d %s'%(val,len(s),[hex(x) for x in s[:12]]))
print("== who writes 0x87f7e8 / 0x89a29c (BSS globals) ==")
for val in (0x87f7e8,0x89a29c):
    s=[x for x in sites(val) if x]
    print('  val=0x%x all-sites=%d %s'%(val,len(s),[hex(x) for x in s[:10]]))
