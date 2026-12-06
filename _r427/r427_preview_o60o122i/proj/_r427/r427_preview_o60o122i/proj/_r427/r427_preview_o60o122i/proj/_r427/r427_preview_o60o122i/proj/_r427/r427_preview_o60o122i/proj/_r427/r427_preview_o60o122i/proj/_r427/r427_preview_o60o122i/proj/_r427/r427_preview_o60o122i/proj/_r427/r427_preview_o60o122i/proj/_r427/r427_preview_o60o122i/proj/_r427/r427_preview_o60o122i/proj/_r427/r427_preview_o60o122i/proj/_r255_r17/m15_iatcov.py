import struct, pefile, json, collections
P="ra2bench/gamemd.exe"; data=open(P,"rb").read()
pe=pefile.PE(P); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\0").decode(errors="replace"), base+s.VirtualAddress, s.Misc_VirtualSize or s.SizeOfRawData, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def secname(va):
    s=sec_of(va); return s[0] if s else None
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
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
print("== 1. any RTTI vtable overlapping the IAT or the duplicate block? ==")
ov=[V for V in VT if (V<V+4*slots(V) and V+4*slots(V)>IAT and V<IAT+ISZ)]
print("  vtables overlapping declared IAT:",len(ov),[(hex(x),slots(x)) for x in ov])
ov2=[V for V in VT if (V<V+4*slots(V) and V+4*slots(V)>DUP and V<DUP+ISZ)]
print("  vtables overlapping duplicate block:",len(ov2),[(hex(x),slots(x)) for x in ov2])
print("== 2. R254 说法核对：'IAT 块内被表覆盖 0' ==")
cov=set()
for V in VT:
    for k in range(slots(V)): cov.add(V+4*k)
inside=[x for x in range(IAT,IAT+ISZ,4) if x in cov]
inside2=[x for x in range(DUP,DUP+ISZ,4) if x in cov]
print("  IAT dwords covered by some vtable:",len(inside))
print("  dup dwords covered by some vtable:",len(inside2))
print("== 3. IAT block dwords 值域分布（371 slot in block + slack）==")
vals=collections.Counter()
for x in range(IAT,IAT+ISZ,4):
    w=dw(x); vals[secname(w) if w is not None and secname(w) else "None/other"]+=1
print("  ",dict(vals))
tv=[x for x in range(IAT,IAT+ISZ,4) if dw(x) is not None and TV<=dw(x)<TV+TVSZ]
print("  dwords whose value points into .text:",len(tv),"of",ISZ//4)
print("  -> 这正是 R254 把它们当成 '函数指针表' 的来源：值是 .text 指针")
print("== 4. 副本块与 IAT 的方位关系 ==")
print("  IAT %#x..%#x ; dup %#x..%#x ; 相距 %d 字节 (0x%x)"%(IAT,IAT+ISZ,DUP,DUP+ISZ,DUP-IAT,DUP-IAT))
print("  两块的字节是否 100%% 相同:", data[off(IAT):off(IAT)+ISZ]==data[off(DUP):off(DUP)+ISZ])
print("== 5. .rdata 头部：IAT 位于 .rdata 起点 ==")
rd=[s for s in secs if s[0]==".rdata"][0]
print("  .rdata VA %#x ; IAT 起点 %#x ; 偏移 %d"%(rd[1],IAT,IAT-rd[1]))
print("== 6. 副本是否在 .rdata 的 VirtualSize 之内 ==")
print("  .rdata end %#x ; dup end %#x ; inside=%s"%(rd[1]+rd[2],DUP+ISZ,DUP+ISZ<=rd[1]+rd[2]))
print("== 7. 是否被 PE 头任何目录覆盖 ==")
for i,e in enumerate(pe.OPTIONAL_HEADER.DATA_DIRECTORY):
    va=base+e.VirtualAddress
    if e.VirtualAddress and va<=DUP<va+e.Size: print("  covered by dir idx",i,hex(va),e.Size)
print("  (空 = 不被任何数据目录覆盖)")
print("== 8. 结论性对照：副本块前 16 字节在两处的内容 ==")
print("  IAT :",data[off(IAT):off(IAT)+16].hex(' '))
print("  DUP :",data[off(DUP):off(DUP)+16].hex(' '))
print("== 9. R254 '330 个指针' 与副本的关系：11 段的起止是否全在 dup+0..dup+1544 ==")
segs=[(0x80f220,9),(0x80f250,5),(0x80f278,22),(0x80f2d4,6),(0x80f2f0,162),(0x80f5b4,96),(0x80f738,3),(0x80f748,5),(0x80f7b0,13),(0x80f7e8,15)]
tot=0
for a,n in segs:
    end=a+4*n; tot+=n
    print("  seg %#x len %3d end %#x inside dup=%s"%(a,n,end,DUP<=a and end<=DUP+ISZ))
print("  total pointers:",tot," (R254 报 330)")
missing=[x for x in range(DUP,DUP+ISZ,4) if all(not(a<=x<a+4*n) for a,n in segs)]
print("  dup dwords NOT in any of the 11 segments:",len(missing))
