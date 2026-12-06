import sys, struct, re; sys.path.insert(0,"_r286")
import lib
P_=F_=0; R=[]
def ck(n,c,d=""):
    global P_,F_
    if c: P_+=1; R.append("PASS "+n+" "+str(d))
    else: F_+=1; R.append("FAIL "+n+" "+str(d))
def ins(va):
    l=lib.dis(va,16); return l[0] if l else None
# D 卡声称的真实 count 写入点是这些；我卡上给的 4 个是错位
bad=[0x5331ce,0x533242,0x5332b6,0x53332a]
good=[0x533197,0x53320b,0x53327f,0x5332f3,0x533367]
for a in bad:
    i=ins(a); ck("D1 卡上地址 %08x 不是 count 写入"%a, i and not (i[2]=="mov" and "0x87f668" in i[3]), i)
for a in good:
    i=ins(a); ck("D2 真实地址 %08x 是 count 写入"%a, i and i[2]=="mov" and "0x87f668" in i[3], i)
# 42 块 vtable -> 槽1 函数 -> 键串 复算 3 个抽样
for vt,fn,key in [(0x7ebe14,0x537a50,"MultiplayerDebug"),(0x7eb84c,0x535c20,None),(0x7eb874,0x535ea0,"InfantryTab")]:
    o=lib.r2o(vt+4); p=struct.unpack("<I",lib.DATA[o:o+4])[0]
    ck("D3 %08x 槽1=%08x"%(vt,fn), p==fn, "%08x"%p)
    if key:
        l=lib.dis(fn,8)[0]
        ck("D4 0x%08x 槽1 返回静态串"%fn, l[2]=="mov" and l[3].startswith("eax, 0x"), l)
        addr=int(l[3].split(", ")[1],16); s=lib.rd(addr,24).split(b"\x00")[0].decode(errors="replace")
        ck("D5 串内容=%s"%key, s==key, s)
# 38 个不同 vtable
o=lib.r2o(0x7ebe14); print("\n vtable 区 0x7eb840..0x7ebe40 = %d 个 slot 区段"%((0x7ebe40-0x7eb840)//0x28))
for l in R: print(l)
print("SUMMARY PASS=%d FAIL=%d"%(P_,F_))
