import pefile,struct
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=e[raw:raw+rsz]
tvsz=txt.Misc_VirtualSize
# collect call edges (e8 rel32) and push-imm32 of code addresses (function pointers)
call=dict(); pushptr=dict()
for i in range(len(seg)-5):
    b=seg[i]
    if b==0xe8:
        rel=struct.unpack_from('<i',seg,i+1)[0]; d=tva+i+5+rel
        if tva<=d<tva+tvsz: call.setdefault(tva+i,[]).append(d)
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+tvsz: pushptr.setdefault(tva+i,[]).append(v)
print('call edges',sum(len(v) for v in call.values()),'push-ptr edges',sum(len(v) for v in pushptr.values()))
# Build function-level adjacency: any e8 target = callee; also treat push of code addr as potential indirect target reachable via the enclosing function (conservative)
adj={}
for site,ts in call.items():
    for t in ts: adj.setdefault(site,set()).add(t)
for site,ts in pushptr.items():
    for t in ts: adj.setdefault(site,set()).add(t)
# address-level BFS from roots
roots=[0x1002aca5,0x1002acc8,0x10029060,0x10031b76]
def reach(root):
    seen=set([root]); q=deque([root]); 
    # approximate: at each address, scan forward until cc cc pad (function end), collect edges
    while q:
        a=q.popleft()
        o=a-tva
        # scan to next cc cc or max 0x2000 bytes
        end=o
        while end<o+0x4000 and end+1<len(seg):
            if seg[end]==0xcc and end+1<len(seg) and seg[end+1]==0xcc: break
            end+=1
        for site in range(o,end):
            if site in adj:
                for t in adj[site]:
                    if t not in seen: seen.add(t); q.append(t)
    return seen
R={}
for r in roots:
    R[r]=reach(r)
    print('root %#x reaches %d addresses'%(r,len(R[r])))
targets={'connect-routine 0x10001b40':0x10001b40,'xwis.net site 0x10001c94':0x10001c94,
         'initterm-wrapper fn 0x1002b6c8':0x1002b6c8,'WSAStartup fn 0x10007d20':0x10007d20,
         'getaddrinfo site 0x100027f9':0x100027f9,'export stub 0x100014d0':0x100014d0}
print()
print('%-34s %s'%('target','reached from any root'))
for lab,v in targets.items():
    hit=[hex(r) for r in roots if v in R[r]]
    print('  %-32s %s'%(lab,hit if hit else 'NO'))
