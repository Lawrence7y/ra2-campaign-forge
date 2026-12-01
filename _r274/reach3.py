import pefile,struct
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tvsz=txt.Misc_VirtualSize
edges={}
for i in range(len(seg)-5):
    a=tva+i; b=seg[i]
    if b==0xe8:
        d=a+5+struct.unpack_from('<i',seg,i+1)[0]
        if tva<=d<tva+tvsz: edges.setdefault(a,set()).add(d)
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+tvsz: edges.setdefault(a,set()).add(v)
def reach(roots):
    seen=set(roots); q=deque(roots)
    while q:
        a=q.popleft(); o=a-tva; end=o
        while end<o+0x8000 and end+1<len(seg):
            if seg[end]==0xcc and seg[end+1]==0xcc: break
            end+=1
        for off in range(o,end):
            for t in edges.get(tva+off,()):
                if t not in seen: seen.add(t); q.append(t)
    return seen
R=reach([0x1002aca5,0x1002acc8,0x10029060])
print('reachable',len(R))
for lab,v in [('manifest validator 0x100253f0',0x100253f0),('PE-in-memory scan 0x10025b30',0x10025b30),
              ('entry 0x10025c80',0x10025c80),('0x10025f70',0x10025f70),('0x10025fcf',0x10025fcf),
              ('VirtualProtect 0x10024c57 site',0x10024c57),('dump/Patch hdr 0x100249e0',0x100249e0),
              ('0x10025910',0x10025910)]:
    print('  %-34s %s'%(lab,'REACHED' if v in R else 'NOT REACHED'))
def callers(t):
    return [tva+i for i in range(len(seg)-5) if seg[i]==0xe8 and tva+i+5+struct.unpack_from('<i',seg,i+1)[0]==t]
def fstart(va):
    o=va-tva
    while o>1:
        if seg[o-1]==0xcc and seg[o-2]==0xcc: return tva+o
        o-=1
    return 0
print()
for v in (0x10025fcf,fstart(0x10025fcf),0x10025c80,fstart(0x10025c80)):
    if v: print('  callers of %#x: %s'%(v,[hex(x) for x in callers(v)]))
# chain upward
cur=[0x10025b30,0x10025c80,0x10025f70]
for _ in range(8):
    nxt=[]
    for c in cur:
        cs=callers(c)
        if cs: print('   %#x <- %s'%(c,[hex(x) for x in cs]))
        for x in cs: nxt.append(fstart(x))
    if not nxt: break
    cur=nxt
