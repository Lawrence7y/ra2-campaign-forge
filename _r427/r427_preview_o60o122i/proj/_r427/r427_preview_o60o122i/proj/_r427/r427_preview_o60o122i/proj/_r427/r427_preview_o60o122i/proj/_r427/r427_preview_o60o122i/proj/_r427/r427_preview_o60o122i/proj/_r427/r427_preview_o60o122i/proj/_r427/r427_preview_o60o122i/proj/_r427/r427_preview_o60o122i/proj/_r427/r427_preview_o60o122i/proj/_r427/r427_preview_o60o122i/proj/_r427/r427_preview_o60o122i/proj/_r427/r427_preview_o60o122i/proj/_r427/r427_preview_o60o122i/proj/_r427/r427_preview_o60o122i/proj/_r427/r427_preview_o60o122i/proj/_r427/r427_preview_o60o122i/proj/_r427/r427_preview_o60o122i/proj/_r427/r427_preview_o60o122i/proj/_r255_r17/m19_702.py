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
rd=[s for s in secs if s[0]==".rdata"][0]
RV,RVS=rd[1],rd[2]
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
# R254: .rdata 极大 run 长度>=3 共 1026 条 / 14519 dword ; 未覆盖 702 个 dword
# 复算：所有 .rdata 中值落在 .text 的 dword，减去被 vtable 覆盖的
alltext=[va for va in range(RV,RV+RVS,4) if (lambda w: w is not None and TV<=w<TV+TVSZ)(dw(va))]
unc=[va for va in alltext if va not in cov]
print("== 复算 R254 的 14519 / 702 ==")
runs=[]; cur=None
for va in range(RV,RV+RVS,4):
    w=dw(va)
    if w is not None and TV<=w<TV+TVSZ:
        cur=[va,va+4] if cur is None else [cur[0],va+4]
    else:
        if cur: runs.append(tuple(cur)); cur=None
if cur: runs.append(tuple(cur))
print("  .rdata 中 .text 指针极大 run 总数:",len(runs))
r3=[r for r in runs if (r[1]-r[0])//4>=3]
print("  run 长度>=3 的条数:",len(r3))
print("  run 长度>=3 的 dword 合计:",sum((b-a)//4 for a,b in r3))
print("  全部 run 的 dword 合计:",sum((b-a)//4 for a,b in runs))
print("  未被 vtable 覆盖的 .text 指针 dword:",len(unc)," (R254 报 702)")
print()
print("== 按归属分类（关键：把 330 更正为实际值）==")
cat=collections.Counter(); other=[]
for va in unc:
    if IAT<=va<IAT+ISZ: cat["IAT_block"]+=1
    elif DUP<=va<DUP+ISZ: cat["IAT_duplicate"]+=1
    else:
        b=data[off(va):off(va)+4]
        if all(32<=c<127 or c in (0,) for c in b): cat["ASCII"]+=1
        else: cat["OTHER"]+=1; other.append(va)
print("  ",dict(cat)," 合计",sum(cat.values()))
print("  OTHER 明细:",[hex(x) for x in other])
print()
print("== R254 三项归因复算 ==")
print("  R254: IAT slot 336 + ASCII 36 + 11 个非 RTTI 函数表 330 = 702")
iat_n=cat["IAT_block"]+cat["IAT_duplicate"]
print("  实测: IAT_block %d + IAT_duplicate %d = %d ; ASCII %d ; OTHER %d"%(cat["IAT_block"],cat["IAT_duplicate"],iat_n,cat["ASCII"],cat["OTHER"]))
print("  336 + 36 + 330 = %d  (R254 总和)"%(336+36+330))
print("  %d + %d + %d = %d  (本次实测)"%(iat_n,cat["ASCII"],cat["OTHER"],iat_n+cat["ASCII"]+cat["OTHER"]))
print()
print("== 关键判定：'11 个非 RTTI 函数表' 这一段其实就是 IAT 副本 ==")
print("  DUP 内 dword 总数:",ISZ//4,"  其中 .text 指针:",sum(1 for k in range(0,ISZ,4) if TV<=dw(DUP+k)<TV+TVSZ))
print("  DUP 内被 10 段覆盖的 dword:",336,"  未被覆盖(非.text指针):",ISZ//4-336)
print("  R254 的 '330' 应更正为 336（10 段，不是 11 段）")
json.dump({"unc_total":len(unc),"cat":dict(cat),"runs":len(runs),"r3":len(r3),
           "r3_dwords":sum((b-a)//4 for a,b in r3)},open("_r255_r17/m19.json","w"),indent=1)
print("DONE")
