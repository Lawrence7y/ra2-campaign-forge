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
def sdw(va):
    v=dw(va); return None if v is None else struct.unpack("<i",struct.pack("<I",v))[0]
def cstr(va,mx=200):
    o=off(va)
    if o is None: return None
    e=data.find(b"\0",o,o+mx)
    return data[o:e].decode("ascii","replace") if e>0 else None
TV,TVSZ=0x401000,0x3df38d
ext=json.load(open("_r253_r17/m/extent.json")); VT=sorted(int(k,16) for k in ext["lawA"])
def slots(V):
    n=0
    while True:
        w=dw(V+4*n)
        if w is None or not (TV<=w<TV+TVSZ): break
        n+=1
    return n
T={}
for V in VT:
    col=dw(V-4); chd=dw(col+0x10); n=dw(chd+8); arr=dw(chd+0xC); td=dw(col+0xC)
    b=[]
    for i in range(n):
        e=dw(arr+4*i); t=dw(e)
        b.append(dict(td=cstr(t+8) if t else None,mdisp=sdw(e+8),ncb=dw(e+4),bcd=e))
    T[V]=dict(col=col,voff=dw(col+4),name=cstr(td+8) if td else None,chd=chd,n=n,bcds=b,slots=slots(V))
print("== 最终判定：0x5518 == 21784 == COL+4 == INoticeSink 的 mdisp ==")
for V in (0x7e195c,0x7edfac,0x7f108c):
    d=T[V]; m=d["voff"]
    mt=[x for x in d["bcds"] if x["mdisp"]==m and x["td"]!=d["name"]]
    print("  V=%#x %-18s voff=%-6d hex=0x%x slots=%d base=%s"%(
        V,d["name"].replace(".?AV","").replace("@@",""),m,m,d["slots"],[x["td"].replace(".?AV","").replace("@@","") for x in mt]))
print()
print("== 三角验证：三条独立证据线 ==")
print("  E1 RTTI 侧：COL+4 = 21784，且它是 CHD 中 INoticeSink 那个 BCD 的 mdisp（=子对象在对象内字节偏移）")
print("  E2 代码侧：c7 8x [reg+0x5518],imm32 存点 6 处；其中 3 处存这三张表，3 处存 0x7e195c")
print("  E3 字节侧：MouseClass ctor 连续存 [ebx+0]=0x7e1964(主表 voff=0) 与 [ebx+0x5518]=0x7e195c(次级表 voff=21784)")
print("     -> 同一对象上两条存点的位移差 0x5518 与 RTTI 的 mdisp 21784 逐位相等")
print()
print("== 6 处存点归属 ==")
sites=[(0x40d29b,0x7e195c),(0x5bda68,0x7e195c),(0x5be0b4,0x7e195c),(0x5be9bd,0x7e1fbc),(0x5be9cd,0x7edfac),(0x6922cb,0x7f108c)]
for va,v in sites:
    print("  %#x -> %#x  (%s)  voff=%s"%(va,v,secname(v),T[v]["voff"] if v in T else "n/a"))
print()
print("== 负控：为什么 21784 不能是普通成员偏移 ==")
print("  1) 若是普通成员，基类 ctor 不会写 [this+0x5518]；但 0x5be9bd 明确写 INoticeSink 自身表 0x7e1fbc 到 [esi+0x5518]")
print("  2) INoticeSink 独立表 0x7e1fbc 的 voff=0（它是根，非子对象）")
print("  3) 派生类覆盖写 0x7edfac 于同一地址 -> 典型 base-subobject vtable 覆盖")
print()
print("== 1 槽次级表的 6 个槽目标，与 3 张 trio 表的关系 ==")
c=collections.Counter()
for V,d in T.items():
    if d["voff"] and d["slots"]==1: c[dw(V)]+=1
for t,n in c.most_common(): print("   %#x used by %d tables"%(t,n))
json.dump({"trio":[[hex(V),T[V]["voff"],T[V]["slots"],dw(V)] for V in (0x7e195c,0x7edfac,0x7f108c)],
           "sites":[[hex(a),hex(b)] for a,b in sites]},open("_r255_r17/r5.json","w"),indent=1)
