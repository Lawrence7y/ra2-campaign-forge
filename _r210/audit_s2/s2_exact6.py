# -*- coding: utf-8 -*-
import sys, struct
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r185')
from pe185 import RAW, SECS, B, r2o, dw, sec_of
import capstone
md=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
P=print
T=B['.text']; TLO=T['lo']; THI=T['hi_file']
def byt(va,n):
    o=r2o(va); return None if o is None else RAW[o:o+n]
def cls(va):
    s=sec_of(va)
    if s: return s
    return 'BSS' if any(x['lo']<=va<x['hi_virt'] for x in SECS) else 'other'
def show(va,n,cap=40,label=''):
    o=r2o(va)
    if o is None: P("   <unmapped>"); return
    P("  --- %s %08x"%(label,va))
    for ins in md.disasm(RAW[o:o+n],va):
        P("   %08x  %-8s %s"%(ins.address,ins.mnemonic,ins.op_str)); cap-=1
        if cap<=0: break

P("### is 0x7cbed3 _initterm? (MSVC: while(pf<pfend){if(*pf)(*pf)();pf++;})")
show(0x7cbed3,0x40,22,'0x7cbed3')

P("\n### callers using ecx/push = 0x87f7e8 / 0x89a29c")
blob=RAW[T['rawptr']:T['rawptr']+T['rawsize']]
def scan_obj(obj):
    res={'mov_ecx':[], 'push':[]}
    for pat,tag in ((b'\xb9'+struct.pack('<I',obj),'mov_ecx'),(b'\x68'+struct.pack('<I',obj),'push')):
        i=blob.find(pat)
        while i>=0:
            va=TLO+i; nxt=va+len(pat)
            ob=r2o(nxt); tgt=None
            if ob is not None:
                b=RAW[ob:ob+12]
                for k in range(0,6):
                    if b[k]==0xe8:
                        rel=struct.unpack_from('<i',b,k+1)[0]; tgt=nxt+k+5+rel; break
                    if b[k]==0xe9:
                        rel=struct.unpack_from('<i',b,k+1)[0]; tgt=nxt+k+5+rel; break
            res[tag].append((va,tgt))
            i=blob.find(pat,i+1)
    return res
for obj,name in ((0x87f7e8,'0x87f7e8 (GScreen slot)'),(0x89a29c,'0x89a29c (ApplicationClass)')):
    r=scan_obj(obj)
    P(" %s: mov ecx n=%d ; push n=%d"%(name,len(r['mov_ecx']),len(r['push'])))
    hist={}
    for va,t in r['mov_ecx']+r['push']:
        hist[t]=hist.get(t,0)+1
    for t,c in sorted(hist.items(),key=lambda x:-x[1])[:14]:
        P("    call-target %s x%d"%(hex(t) if t else 'None(no rel call)',c))
    for va,t in r['mov_ecx']+r['push']:
        if t in (0x4f4220,0x5bda40,0x4f4c00,0x40d190,0x40d1b0):
            P("    !! %08x -> %08x"%(va,t))

P("\n### who calls GScreenClass ctor 0x4f4220 / 0x4f4c00 (relative calls)")
for tgt in (0x4f4220,0x4f4c00,0x5bda40):
    hits=[]
    i=blob.find(b'\xe8')
    while i>=0:
        if i+5<=len(blob):
            rel=struct.unpack_from('<i',blob,i+1)[0]
            if TLO+i+5+rel==tgt: hits.append(TLO+i)
        i=blob.find(b'\xe8',i+1)
    P("  call-rel to %08x: n=%d %s"%(tgt,len(hits),[hex(x) for x in hits][:12]))

P("\n### C6 table bounds check")
P("  .data table1: [0x812000,0x815da4) dwords=%d ; entry0=%08x entry1=%08x"%( (0x815da4-0x812000)//4, dw(0x812000), dw(0x812004)))
P("  .data table2: [0x815da8,0x815dbc) dwords=%d"%( (0x815dbc-0x815da8)//4))
for k in range((0x815dbc-0x815da8)//4):
    v=dw(0x815da8+4*k); P("    [%d] %08x %s"%(k,v,cls(v) if v else ''))
P("  bytes 0x815dbc..0x815dd0:",byt(0x815dbc,20).hex())
r=[]
i=RAW.find(struct.pack('<I',0x815dbc))
while i>=0: r.append(i); i=RAW.find(struct.pack('<I',0x815dbc),i+1)
P("  refs to end-marker 0x815dbc:",[hex(x) for x in r])
