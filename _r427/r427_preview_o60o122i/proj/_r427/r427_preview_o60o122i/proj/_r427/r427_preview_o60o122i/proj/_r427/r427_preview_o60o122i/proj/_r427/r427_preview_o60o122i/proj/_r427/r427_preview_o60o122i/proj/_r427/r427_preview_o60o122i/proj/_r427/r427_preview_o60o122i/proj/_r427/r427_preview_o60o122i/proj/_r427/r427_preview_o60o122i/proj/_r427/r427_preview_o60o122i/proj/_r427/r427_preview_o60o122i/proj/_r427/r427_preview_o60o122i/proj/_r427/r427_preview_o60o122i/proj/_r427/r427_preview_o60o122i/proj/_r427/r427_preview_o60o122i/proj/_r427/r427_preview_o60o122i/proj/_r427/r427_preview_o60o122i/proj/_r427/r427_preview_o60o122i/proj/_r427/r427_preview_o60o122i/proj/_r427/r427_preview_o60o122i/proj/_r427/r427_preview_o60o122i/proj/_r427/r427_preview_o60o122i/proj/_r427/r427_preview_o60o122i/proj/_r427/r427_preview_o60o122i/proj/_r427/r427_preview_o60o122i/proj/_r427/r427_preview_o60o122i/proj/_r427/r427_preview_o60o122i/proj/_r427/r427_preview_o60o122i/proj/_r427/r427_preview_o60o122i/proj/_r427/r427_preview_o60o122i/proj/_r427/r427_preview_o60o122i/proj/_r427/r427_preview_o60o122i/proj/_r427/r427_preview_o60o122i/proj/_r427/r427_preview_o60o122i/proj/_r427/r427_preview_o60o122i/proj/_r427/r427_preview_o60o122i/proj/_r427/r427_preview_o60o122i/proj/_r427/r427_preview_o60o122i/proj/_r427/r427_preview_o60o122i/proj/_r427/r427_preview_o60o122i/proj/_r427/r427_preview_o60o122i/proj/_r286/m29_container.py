import sys, struct; sys.path.insert(0,"_r286")
import lib
print("[1] 0x87f658 容器 this 的 vtable 写入点 0x7e182c / 0x7e184c 引用普查")
for t in (0x7e182c,0x7e184c):
    p=struct.pack("<I",t); i=0; hits=[]
    while True:
        k=lib.DATA.find(p,i)
        if k<0: break
        rva=k
        va=None
        for n,v,sz,pr in lib.SECS:
            if pr<=k<pr+sz: va=lib.IB+(v+(k-pr))
        hits.append(va); i=k+1
    print("  %08x refs=%d %s"%(t,len(hits),["%08x"%x for x in hits if x][:10]))
print("\n[2] 容器类 vtable 0x7ebdec / 0x7ebdf4 附近内容")
print("[3] 0x87f658 读写点数量")
p=struct.pack("<I",0x87f658); i=0; n=0
while True:
    k=lib.DATA.find(p,i)
    if k<0: break
    n+=1; i=k+1
print("  0x87f658 dword-imm total=%d"%n)
print("\n[4] 0x532180 块起点前一条（找函数头）")
lib.show(0x532130,0x60,"before block")
