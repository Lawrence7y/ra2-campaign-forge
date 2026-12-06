import sys, struct; sys.path.insert(0,"_r286")
import lib
# 0x532000..0x533400 区间扫 0x87f65c / 0x87f668 立即数上下文，识别重复块
import re
A=0x532180; B=0x533380
hits=[]
for va in range(A,B,1):
    l=lib.dis(va,16)
    if not l: continue
    a,sz,mn,op=l[0]
    if a!=va: continue
    if "0x87f65c" in op or "0x87f668" in op:
        hits.append((va,mn,op))
print("hits=%d"%len(hits))
for h in hits[:70]:
    print("  %08x %-8s %s"%h)
