import pefile,struct
from capstone import *
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False)
txt=pe.sections[0]; tva=0x10001000; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tvsz=txt.Misc_VirtualSize
sites=[0x1000168c,0x10001698,0x10001f01,0x1000ba40,0x1000ba49,0x1000baf4,0x1000bb15,0x1000bb30,0x1000bb4b,0x1000edf2,0x10025a80,0x10025cfa]
edges={}
for i in range(len(seg)-5):
    a=tva+i; b=seg[i]
    if b==0xe8:
        d=a+5+struct.unpack_from('<i',seg,i+1)[0]
        if tva<=d<tva+tvsz: edges.setdefault(a,[]).append(d)
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+tvsz: edges.setdefault(a,[]).append(v)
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
rel=set()
for b in pe.DIRECTORY_ENTRY_BASERELOC:
    for en in b.entries: rel.add(en.rva)
print('=== 12 host-range operand sites: reachable from DllMain/TLS? in .reloc? ===')
for s in sites:
    rva=s-0x10000000
    print('  %#010x  reachable=%-5s  reloc_entry=%-5s'%(s, s in R, rva in rel))
