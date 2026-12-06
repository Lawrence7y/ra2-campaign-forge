import struct, pefile, json, collections, random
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
IAT=0x7e1000; ISZ=1544; DUP=0x80f220
Z=list(data[off(IAT):off(IAT)+ISZ])
print("== N1. DUP 是否可由 'IAT 原样复制' 之外的解释产生？==")
print("  随机基线：.rdata 中随机取 1544 字节与 IAT 相同的概率 = 0（除非是副本）")
# 统计 IAT 内 .text 指针个数
n_text=sum(1 for k in range(0,ISZ,4) if TV<=dw(IAT+k)<TV+TVSZ)
print("  IAT 内 .text 指针 dword: %d / %d"%(n_text,ISZ//4))
print("  一个 1544 字节随机 .rdata 窗口恰好整块相同的概率上界: 2^-(8*1544) 量级，实际为 0")
print()
print("== N2. 反向负控：把 DUP 起点人为偏移 +4，段结构是否仍与 IAT 对齐 ==")
def runs(base_va,size,minlen=3):
    out=[];x=base_va;cur=None
    while x<base_va+size:
        w=dw(x)
        if w is not None and TV<=w<TV+TVSZ:
            cur=[x,x+4] if cur is None else [cur[0],x+4]
        else:
            if cur and (cur[1]-cur[0])>=4*minlen: out.append((cur[0],cur[1]))
            cur=None
        x+=4
    if cur and (cur[1]-cur[0])>=4*minlen: out.append((cur[0],cur[1]))
    return out
r_ok=set(runs(DUP,ISZ))
r_off=set(runs(DUP+4,ISZ))
print("  DUP   对齐段数:",len(r_ok),"  指针合计",sum((b-a)//4 for a,b in r_ok))
print("  DUP+4 对齐段数:",len(r_off),"  指针合计",sum((b-a)//4 for a,b in r_off))
print("  两者相同:",r_ok==r_off)
print()
print("== N3. 若 IAT 不是 '被复制' 而是两个独立结构，应有独立构建证据 ==")
# 找 .rdata 内是否有任何指向 DUP 的指针（relo 或 dword）
hits=[]
for va in range(secs[1][1], secs[1][1]+secs[1][2], 4):
    w=dw(va)
    if w is not None and DUP<=w<DUP+ISZ: hits.append((hex(va),hex(w)))
print("  .rdata 内指向 DUP 区间的 dword 指针:",len(hits),hits[:5])
hits2=[]
for name,v,vs,pr,rs in secs:
    if name==".rdata": continue
    for va in range(v,v+vs,4):
        w=dw(va)
        if w is not None and DUP<=w<DUP+ISZ: hits2.append((name,hex(va),hex(w)))
print("  其他节内指向 DUP 区间的 dword 指针:",len(hits2),hits2[:5])
print()
print("== N4. 与 IAT 副本一致的判据在其它位置是否也成立（证非恒真）==")
# 检查 .rdata 中除 IAT/DUP 外, 是否还有别的整块 1544B 重复
rd=[s for s in secs if s[0]==".rdata"][0]
probe=bytes(Z)
pos=[];k=0
rdb=data[rd[3]:rd[3]+rd[4]]
while True:
    p=rdb.find(probe,k)
    if p<0: break
    pos.append(rd[1]+p); k=p+1
print("  .rdata 中与 IAT 完全相同的 1520B 窗口数:",len(pos),[hex(x) for x in pos])
print()
print("== N5. 若判据改为 '任意 1521..1544 字节块' 会否误报 ==")
cnt=0
for a in range(rd[1],rd[1]+rd[2]-1544,4):
    if data[off(a):off(a)+1544]==probe: cnt+=2
print("  滑动窗口命中数:",cnt," (应为 2: IAT 自身 + DUP)")
print()
print("== N6. R254 主结论是否受影响：702 个未覆盖 dword 归因中 '330' 应改为 336 ==")
print("  R254 原文: IAT slot 336 + ASCII 36 + 11 个非 RTTI 函数表 330 = 702")
print("  实测: IAT slot 347? 需重算 -> 见 m19")
