import sys, struct; sys.path.insert(0,"/r286".replace("/r286","_r286"))
import lib
IB=0x400000; TPR=0x1000; TVA=0x401000; TSZ=0x3df38d
def e8calls(tgt):
    out=[]
    for k in range(TPR,TPR+TSZ-5):
        if lib.DATA[k]==0xE8:
            rel=struct.unpack("<i",lib.DATA[k+1:k+5])[0]
            va=TVA+(k-TPR)
            if va+5+rel==tgt: out.append(va)
    return out
for t,name in ((0x4741f0,"0x4741f0"),(0x473ce0,"0x473ce0"),(0x4739f0,"0x4739f0")):
    c=e8calls(t); print("%s E8 callers=%d"%(name,len(c)))
    print("   ",["%08x"%x for x in c][:40])
# 复算：紧随 0x4741f0 调用点之后 4 条指令内是否出现 cmp/sub/test 与立即数 2
def nxt(va,n=4):
    o=lib.r2o(va); out=[]
    for a,sz,mn,op in lib.dis(va,24):
        out.append((a,mn,op))
        if len(out)>=n: break
    return out
print("\n=== 0x4741f0 调用点后续 4 条 ===")
dist=0
for c in e8calls(0x4741f0):
    n=nxt(c,4)
    flag=any(("2"==o.split(",")[-1].strip() and m in("cmp","sub","test")) for a,m,o in n)
    if flag: dist+=1; print("  DISTINGUISH %08x"%c, n)
print("区分 2 的调用点数 =",dist)
print("\n=== 0x533d57 后续 ===")
for a,m,o in nxt(0x533d57,4): print("  %08x %s %s"%(a,m,o))
