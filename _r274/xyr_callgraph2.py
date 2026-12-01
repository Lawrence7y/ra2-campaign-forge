import pefile,struct
from collections import deque
e=open('ra2bench/XYR.dll','rb').read(); pe=pefile.PE(data=e,fast_load=False); ib=pe.OPTIONAL_HEADER.ImageBase
txt=pe.sections[0]; tva=ib+txt.VirtualAddress; raw=txt.PointerToRawData; rsz=txt.SizeOfRawData
seg=e[raw:raw+rsz]; tvsz=txt.Misc_VirtualSize
edges={}
for i in range(len(seg)-5):
    b=seg[i]; a=tva+i
    if b==0xe8:
        d=a+5+struct.unpack_from('<i',seg,i+1)[0]
        if tva<=d<tva+tvsz: edges.setdefault(a,set()).add(d)
    elif b==0x68:
        v=struct.unpack_from('<I',seg,i+1)[0]
        if tva<=v<tva+tvsz: edges.setdefault(a,set()).add(v)
print('edge sites',len(edges),'total targets',sum(len(v) for v in edges.values()))
def reach(root):
    seen={root}; q=deque([root])
    while q:
        a=q.popleft(); o=a-tva
        end=o
        while end<o+0x8000 and end+1<len(seg):
            if seg[end]==0xcc and seg[end+1]==0xcc: break
            end+=1
        for off in range(o,end):
            for t in edges.get(tva+off,()):
                if t not in seen: seen.add(t); q.append(t)
    return seen
roots=[0x1002aca5,0x1002acc8,0x10029060]
for r in roots:
    R=reach(r)
    print('root %#x reaches %d addrs'%(r,len(R)))
Rall=set()
for r in roots: Rall|=reach(r)
targets={'net endpoint ctor fn 0x10001b40':0x10001b40,'xwis.net site 0x10001c94':0x10001c94,
 'initterm wrapper 0x1002b6c8':0x1002b6c8,'WSAStartup fn 0x10007d20':0x10007d20,
 'getaddrinfo site 0x100027f9':0x100027f9,'export stub 0x100014d0':0x100014d0,
 'TLS cb 0x10029060':0x10029060,'security_init_cookie 0x10031b76':0x10031b76,
 'connect IAT site 0x10004b85':0x10004b85,'WSASocketW site 0x10004c51':0x10004c51}
print()
for lab,v in targets.items():
    print('  %-36s %s'%(lab,'REACHED' if v in Rall else 'NOT REACHED'))
print()
print('reachable set size',len(Rall))
# what reaches 0x10001b40 (callers)
def callers(t):
    r=[]
    for i in range(len(seg)-5):
        if seg[i]==0xe8:
            a=tva+i; d=a+5+struct.unpack_from('<i',seg,i+1)[0]
            if d==t: r.append(a)
    return r
for lab,v in (('0x10001b40',0x10001b40),('0x1002b6c8',0x1002b6c8),('0x100014d0',0x100014d0),('0x10007d20',0x10007d20)):
    print('callers of %s: %s'%(lab,[hex(x) for x in callers(v)]))
