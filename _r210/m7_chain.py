# -*- coding: utf-8 -*-
import struct,sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185'); import pe185 as P
RAW=P.RAW; r2o=P.r2o; dw=P.dw; sec=P.sec_of
def gd(va):
    o=r2o(va)
    if o is None: return '(unmapped 0x%x)'%va
    d1,d2,d3=struct.unpack_from('<IHH',RAW,o); b=RAW[o+8:o+16]
    return '{%08X-%04X-%04X-%s-%s}'%(d1,d2,d3,b[:2].hex().upper(),b[2:].hex().upper())
def allsite(val):
    tgt=struct.pack('<I',val); i=RAW.find(tgt); out=[]
    while i>=0:
        va=None
        for s in P.SECS:
            if s['rawptr']<=i<s['rawptr']+s['rawsize']: va=s['lo']+(i-s['rawptr']); break
        out.append((i,va)); i=RAW.find(tgt,i+1)
    return out
print("== GUIDs used by CreateInstance 0x429270 ==")
for a in (0x7e36c0,0x7f7c90,0x7ea6e8):
    print('  0x%06x = %s  (bytes %s)'%(a,gd(a),RAW[r2o(a):r2o(a)+16].hex()))
print("== globals consumed ==")
for a in (0x89a29c,0x87f7e8):
    print('  0x%06x = 0x%08x  sec=%s r2o=%s'%(a,dw(a) or 0,sec(a),r2o(a)))
print("  0x87f7e8 dword sites:",[(hex(i),hex(v) if v else None) for i,v in allsite(0x87f7e8)])
print("  0x89a29c dword sites:",[(hex(i),hex(v) if v else None) for i,v in allsite(0x89a29c)])
print("  0x89a29c raw-occurrence count(zero-init check):",RAW.count(struct.pack('<I',0x89a29c)))
print("== xrefs to static installer 0x4e7ce0 ==")
T=P.B['.text']; n0=r2o(T['lo']); n1=r2o(T['hi_file']); TLO=T['lo']
e8=[];i=n0
while i<n1-4:
    if RAW[i] in (0xe8,0xe9):
        rel=struct.unpack_from('<i',RAW,i+1)[0]; va=TLO+(i-n0)
        if va+5+rel==0x4e7ce0: e8.append((hex(va),'E8' if RAW[i]==0xe8 else 'E9'))
    i+=1
print('  rel32 sites:',e8)
print('  full-mirror dword 0x4e7ce0 sites:',[(hex(i),hex(v) if v else None) for i,v in allsite(0x4e7ce0)])
print("== .CRT-like sections ==")
for s in P.SECS: print('   %-8s lo=0x%06x vsize=0x%-7x raw=0x%-6x rawsize=0x%x'%(s['name'],s['lo'],s['vsize'],s['rawptr'],s['rawsize']))
