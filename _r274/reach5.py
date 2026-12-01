import pefile,struct
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tvsz=txt.Misc_VirtualSize
edges={}
for i in range(len(seg)-5):
    a=tva+i; b=seg[i]
    if b==0xe8:
        d=a+5+struct.unpack_from('<i',seg,i+1)[0]
        if tva<=d<tva+tvsz: edges.setdefault(a,set()).add((d,'call'))
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+tvsz: edges.setdefault(a,set()).add((v,'push-addr'))
roots=[0x1002aca5,0x1002acc8,0x10029060]
prev={r:None for r in roots}
q=deque(roots)
while q:
    a=q.popleft(); o=a-tva; end=o
    while end<o+0x8000 and end+1<len(seg):
        if seg[end]==0xcc and seg[end+1]==0xcc: break
        end+=1
    for off in range(o,end):
        site=tva+off
        for t,k in edges.get(site,()):
            if t not in prev:
                prev[t]=(site,k); q.append(t)
def path(v):
    out=[]
    while v is not None and prev.get(v) is not None:
        s,k=prev[v]; out.append('%s@%#x->%#x'%(k,s,v)); v=s
    return ' <- '.join(out) if out else ('ROOT' if v in roots else 'unreached')
for t in (0x10025f70,0x10025fc0,0x10025b30,0x10025c80,0x100253f0):
    print('%-12s %s'%(hex(t),('REACHED via '+path(t)[:160]) if t in prev else 'NOT REACHED'))
print()
print('=== .rdata 0x1003f3c8 content and neighbours ===')
o=pe.get_offset_from_rva(0x3f3c8)
for k in range(-4,5):
    v=struct.unpack_from('<I',e,o+4*k)[0]
    print('  [%#x] %#010x'%(0x1003f3c8+4*k,v))
