import sys; sys.path.insert(0,"_r286")
import lib, struct
lib.show(0x533dd0,0x80,"0x533d20 尾部插入 loop")
# 0x526960 / 0x5276d0 refs
for t in (0x526960,0x5276d0,0x538b80,0x5275c0):
    p=struct.pack("<I",t); i=0; hits=[]
    while True:
        k=lib.DATA.find(p,i)
        if k<0: break
        hits.append(k); i=k+1
    print("%08x imm-dword count=%d"%(t,len(hits)))
