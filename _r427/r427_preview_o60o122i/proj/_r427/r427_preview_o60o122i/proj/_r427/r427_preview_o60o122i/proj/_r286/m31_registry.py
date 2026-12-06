import sys, struct, re; sys.path.insert(0,"_r286")
import lib
P_=F_=0; R=[]
def ck(n,c,d=""):
    global P_,F_
    if c: P_+=1; R.append("PASS "+n+" "+str(d))
    else: F_+=1; R.append("FAIL "+n+" "+str(d))
def ins(va):
    l=lib.dis(va,16); return l[0] if l else None
blob=lib.rd(0x532000,0x2000)
ins_list=list(lib.MD.disasm_lite(blob,0x532000))
# 1) 插入点：mov [0x87f668],ecx 且前一条 inc ecx
ins_map={a:(sz,mn,op) for a,sz,mn,op in ins_list}
wr=[a for a,sz,mn,op in ins_list if mn=="mov" and op=="dword ptr [0x87f668], ecx"]
ck("R1 count 写入点数量=42", len(wr)==42, len(wr))
d=sorted(set(wr[i+1]-wr[i] for i in range(len(wr)-1)))
ck("R2 写入点步长仅 108/109/116/117", d==[108,109,116,117], "step=%s"%d)
# 2) 每个写入点前 6 条内必有 mov [reg+eax*4], esi（元素写）
ok=0
for a in wr:
    keys=sorted(ins_map); seq=[(x,ins_map[x]) for x in keys if a<x][:4]
    if any(mn=="mov" and re.search(r"\[e\w+ \+ eax\*4\], (esi|edx)$",op) for x,(sz,mn,op) in seq): ok+=1
ck("R3 每个 count++ 后 4 条内有元素写入 eax*4", ok==len(wr), "%d/%d"%(ok,len(wr)))
# 3) 容器 this = 0x87f658, 扩容经 call [reg+8]
ck("R4 0x5321ab push ecx / 0x5321ac mov ecx,0x87f658", ins(0x5321ac) and ins(0x5321ac)[3]=="ecx, 0x87f658", ins(0x5321ac))
ck("R5 0x5321b1 call [eax+8] 扩容", ins(0x5321b1) and ins(0x5321b1)[3]=="dword ptr [eax + 8]", ins(0x5321b1))
ck("R6 0x532199 读默认步长 0x87f66c", ins(0x532199) and "0x87f66c" in ins(0x532199)[3], ins(0x532199))
ck("R7 0x5321a5 读容器 vtable 槽 0x87f658", ins(0x5321a5) and "0x87f658" in ins(0x5321a5)[3], ins(0x5321a5))
# 4) ctor 值
ck("R8 ctor 0x40bdf7 默认步长 0xa", ins(0x40bdf7) and ins(0x40bdf7)[3]=="dword ptr [0x87f66c], 0xa", ins(0x40bdf7))
ck("R9 ctor 0x40bded 写 vtable 0x7e182c", ins(0x40bded) and "0x7e182c" in ins(0x40bded)[3], ins(0x40bded))
ck("R10 dtor 0x40be18 改 vtable 0x7e184c", ins(0x40be18) and "0x7e184c" in ins(0x40be18)[3], ins(0x40be18))
# 5) 块起点：0x532150
h=ins(0x532150)
ck("R11 块首 0x532150 读 0xa8b8b4 开关", h and "0xa8b8b4" in h[3], h)
ck("R12 块内 call [edx+8] 扩容第二形态", ins(0x53221e) and ins(0x53221e)[3]=="dword ptr [edx + 8]", ins(0x53221e))
# 6) 每块新建对象经 0x7c8e17(4 字节) + 写 vtable 0x7ebdec
ck("R13 0x5321d2 call 0x7c8e17 分配 4 字节", ins(0x5321d2) and ins(0x5321d2)[3]=="0x7c8e17", ins(0x5321d2))
ck("R14 0x5321de 写 vtable 0x7ebdec", ins(0x5321de) and "0x7ebdec" in ins(0x5321de)[3], ins(0x5321de))
# 7) 反控：0x55f6e0 二分查找按 8 字节步长（热键表记录，与命令数组不同）
ck("R15 热键表记录步长 8", ins(0x55f72b) and "eax*8" in ins(0x55f72b)[3], ins(0x55f72b))
ck("R16 命令数组元素步长 4", ins(0x5321cd) and "eax*4" in ins(0x5321cd)[3], ins(0x5321cd))
for l in R: print(l)
print("SUMMARY PASS=%d FAIL=%d"%(P_,F_))
