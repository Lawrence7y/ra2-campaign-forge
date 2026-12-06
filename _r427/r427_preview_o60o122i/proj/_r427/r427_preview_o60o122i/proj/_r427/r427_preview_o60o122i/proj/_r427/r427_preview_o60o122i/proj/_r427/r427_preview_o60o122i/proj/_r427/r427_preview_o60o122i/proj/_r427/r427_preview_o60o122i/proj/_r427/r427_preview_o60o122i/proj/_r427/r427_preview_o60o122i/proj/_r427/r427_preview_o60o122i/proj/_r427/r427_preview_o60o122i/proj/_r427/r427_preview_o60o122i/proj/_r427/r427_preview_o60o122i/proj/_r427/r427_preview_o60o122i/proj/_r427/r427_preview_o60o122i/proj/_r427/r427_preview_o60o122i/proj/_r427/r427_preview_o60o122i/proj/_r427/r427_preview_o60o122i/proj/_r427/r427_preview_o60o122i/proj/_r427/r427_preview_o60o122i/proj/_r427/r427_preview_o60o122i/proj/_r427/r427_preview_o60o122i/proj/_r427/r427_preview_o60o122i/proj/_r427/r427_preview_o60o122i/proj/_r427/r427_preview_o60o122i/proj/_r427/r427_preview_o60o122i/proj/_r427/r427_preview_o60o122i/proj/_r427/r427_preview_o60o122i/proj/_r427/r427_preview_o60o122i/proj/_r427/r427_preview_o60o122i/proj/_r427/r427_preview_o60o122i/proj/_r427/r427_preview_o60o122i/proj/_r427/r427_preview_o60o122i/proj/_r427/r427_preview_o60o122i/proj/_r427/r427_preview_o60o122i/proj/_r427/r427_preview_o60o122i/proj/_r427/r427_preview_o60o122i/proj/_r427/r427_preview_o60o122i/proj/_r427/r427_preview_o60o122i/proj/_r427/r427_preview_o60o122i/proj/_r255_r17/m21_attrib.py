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
rr=[r for r in runs if (r[1]-r[0])//4>=3]
dd=set()
for a,b in rr: dd.update(range(a,b,4))
unc=sorted(x for x in dd if x not in cov)
print("== 702 归因重做 ==")
print(" run>=3 覆盖 dword:",len(dd)," 未覆盖:",len(unc))
c=collections.Counter(); other=[]
for va in unc:
    if IAT<=va<IAT+ISZ: c["IAT_block"]+=1
    elif DUP<=va<DUP+ISZ: c["IAT_dup"]+=1
    else: c["OTHER"]+=1; other.append(va)
print(" ",dict(c)," total",sum(c.values()))
print()
print("== OTHER 30 逐条 ==")
for va in other:
    w=dw(va); b=data[off(va):off(va)+4]
    print("  %#x  value=%#010x  bytes=%s  ascii=%r"%(va,w,b.hex(' '),b.decode('ascii','replace')))
print()
print("== 判定：OTHER 是否全部是 ASCII 字符串被误读 ==")
print("  全部 4 字节可打印 ASCII:", all(all(32<=x<127 for x in data[off(va):off(va)+4]) for va in other))
print("  数量:",len(other)," (R254 记 ASCII 36)")
print()
print("== 三段对照表（最终）==")
print("  A. 声明 IAT 块内 .text 指针 dword : %d"%c["IAT_block"])
print("  B. IAT 副本块内 .text 指针 dword : %d"%c["IAT_dup"])
print("  C. OTHER(ASCII 误判)             : %d"%c["OTHER"])
print("  合计: %d (= R254 的 702)"%sum(c.values()))
print()
print("== 与 R254 原文逐项对照 ==")
print("  R254: IAT slot 336 + ASCII 误判 36 + 11 个非 RTTI 函数表 330 = 702")
print("  本次: IAT 块 336 + IAT 副本 336 + ASCII 30 = 702")
print("  差异1: '11 个非 RTTI 函数表 330' 实际是 IAT 副本的 336 个 .text 指针（10 段不是 11 段，336 不是 330）")
print("  差异2: ASCII 36 -> 30（差 6）")
print("  结论: R254 的求和 702 正确，但分项归因两处错，且 '11 个非 RTTI 函数表' 是自造的独立数据结构，实为 IAT 副本")
json.dump({"IAT_block":c["IAT_block"],"IAT_dup":c["IAT_dup"],"ASCII":c["OTHER"],"total":sum(c.values())},
          open("_r255_r17/m21.json","w"),indent=1)
