import pefile,struct
from capstone import *
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; seg=e[txt.PointerToRawData:txt.PointerToRawData+txt.SizeOfRawData]; tva=ib+txt.VirtualAddress
md=Cs(CS_ARCH_X86,CS_MODE_32)
def dis(va,n,lim=90):
    c=0
    for i in md.disasm(seg[va-tva:va-tva+n], va):
        print('   %#010x %-24s %s %s'%(i.address,i.bytes.hex(),i.mnemonic,i.op_str)); c+=1
        if c>=lim: break
print('=== 0x1000ba40 function (calls 0x10025fc0 at 0x1000bb99) ===')
dis(0x1000ba40,0x180)
print()
print('=== BFS path DllMain -> 0x10025fc0 (full step list) ===')
edges={}
for i in range(len(seg)-5):
    a=tva+i; b=seg[i]
    if b==0xe8:
        d=a+5+struct.unpack_from('<i',seg,i+1)[0]
        if tva<=d<tva+txt.Misc_VirtualSize: edges.setdefault(a,[]).append(d)
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+txt.Misc_VirtualSize: edges.setdefault(a,[]).append(v)
roots=[0x1002aca5]
prev={r:None for r in roots}; q=deque(roots)
while q:
    a=q.popleft(); o=a-tva; end=o
    while end<o+0x8000 and end+1<len(seg):
        if seg[end]==0xcc and seg[end+1]==0xcc: break
        end+=1
    for off in range(o,end):
        for t in edges.get(tva+off,[]):
            if t not in prev: prev[t]=(tva+off); q.append(t)
v=0x10025fc0; chain=[]
while v is not None and prev.get(v) is not None:
    chain.append((prev[v],v)); v=prev[v]
chain.reverse()
for s,d in chain: print('   %#x -> %#x'%(s,d))
