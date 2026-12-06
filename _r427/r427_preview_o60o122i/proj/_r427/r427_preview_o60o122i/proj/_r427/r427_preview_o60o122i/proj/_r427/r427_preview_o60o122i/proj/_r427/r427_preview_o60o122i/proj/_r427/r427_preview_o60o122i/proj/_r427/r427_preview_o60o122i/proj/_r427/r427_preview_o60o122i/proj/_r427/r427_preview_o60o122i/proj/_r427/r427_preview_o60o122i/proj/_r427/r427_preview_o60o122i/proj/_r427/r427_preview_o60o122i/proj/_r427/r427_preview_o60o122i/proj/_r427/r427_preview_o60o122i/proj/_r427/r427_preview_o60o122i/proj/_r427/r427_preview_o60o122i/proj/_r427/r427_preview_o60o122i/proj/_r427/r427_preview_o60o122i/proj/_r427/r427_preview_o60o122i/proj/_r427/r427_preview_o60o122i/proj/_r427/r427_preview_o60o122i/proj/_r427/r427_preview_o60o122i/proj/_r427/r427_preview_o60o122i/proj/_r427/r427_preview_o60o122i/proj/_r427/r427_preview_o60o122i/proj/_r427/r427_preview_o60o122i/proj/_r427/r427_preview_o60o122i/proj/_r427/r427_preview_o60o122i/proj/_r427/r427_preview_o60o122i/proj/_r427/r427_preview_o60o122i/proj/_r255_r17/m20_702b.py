import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def off(va):
    s=sec_of(va)
    if not s: return None
    d=va-s[1]; return s[3]+d if 0<=d<s[4] else None
def dw(va):
    o=off(va); return None if o is None else struct.unpack("<I",data[o:o+4])[0]
TV,TVSZ=0x401000,0x3df38d
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
cov=set()
for V in VT:
    for k in range(slots(V)): cov.add(V+4*k)
rd=[s for s in secs if s[0]==".rdata"][0]; RV,RVS=rd[1],rd[2]
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
runs=[]; cur=None
for va in range(RV,RV+RVS,4):
    w=dw(va)
    if w is not None and TV<=w<TV+TVSZ:
        cur=[va,va+4] if cur is None else [cur[0],va+4]
    else:
        if cur: runs.append(tuple(cur)); cur=None
if cur: runs.append(tuple(cur))
print("全部 run:",len(runs),"  dword 合计",sum((b-a)//4 for a,b in runs))
for thr in (1,3):
    rr=[r for r in runs if (r[1]-r[0])//4>=thr]
    dds=set()
    for a,b in rr: dds.update(range(a,b,4))
    unc=[x for x in dds if x not in cov]
    c=collections.Counter(); other=[]
    for va in unc:
        if IAT<=va<IAT+ISZ: c["IAT_block"]+=1
        elif DUP<=va<DUP+ISZ: c["IAT_dup"]+=1
        else:
            by=data[off(va):off(va)+4]
            if all(32<=x<127 for x in by): c["ASCII"]+=1
            else: c["OTHER"]+=1; other.append(va)
    print("thr>=%d: runs=%d dwords=%d 未覆盖=%d %s"%(thr,len(rr),len(dds),len(unc),dict(c)))
    if thr==3:
        print("   ASCII 明细:",[hex(x) for x in unc if x not in cov and not(IAT<=x<IAT+ISZ) and not(DUP<=x<DUP+ISZ) and all(32<=y<127 for y in data[off(x):off(x)+4])])
        segs=[]; cur2=None
        for va in sorted(other):
            if cur2 and va==cur2[1]+4: cur2[1]=va
            else:
                if cur2: segs.append(tuple(cur2))
                cur2=[va,va]
        if cur2: segs.append(tuple(cur2))
        print("   OTHER 连续段:",[(hex(a),hex(b),(b-a)//4+1) for a,b in segs])
        print("   OTHER 合计:",sum((b-a)//4+1 for a,b in segs))
