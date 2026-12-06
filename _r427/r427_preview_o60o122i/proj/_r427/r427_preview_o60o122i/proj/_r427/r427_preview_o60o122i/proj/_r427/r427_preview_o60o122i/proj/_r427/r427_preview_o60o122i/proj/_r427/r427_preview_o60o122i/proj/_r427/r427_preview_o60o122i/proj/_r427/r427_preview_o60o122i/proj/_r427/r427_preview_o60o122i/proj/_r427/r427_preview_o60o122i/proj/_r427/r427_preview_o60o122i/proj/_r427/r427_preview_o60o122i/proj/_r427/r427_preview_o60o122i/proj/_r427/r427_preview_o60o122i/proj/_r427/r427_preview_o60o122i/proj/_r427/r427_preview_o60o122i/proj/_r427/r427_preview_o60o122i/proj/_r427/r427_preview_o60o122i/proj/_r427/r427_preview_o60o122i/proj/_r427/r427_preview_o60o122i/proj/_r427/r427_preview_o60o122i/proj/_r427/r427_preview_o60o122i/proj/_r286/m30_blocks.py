import sys, struct, re; sys.path.insert(0,"_r286")
import lib
# 找所有 "inc; mov [0x87f668]" 写入模式 -> 即数组插入点
pat=struct.pack("<I",0x87f668)
res=[]
# 线性 disasm 0x532000..0x534000 一次性
blob=lib.rd(0x532000,0x2000)
ins=list(lib.MD.disasm_lite(blob,0x532000))
print("insns in 0x532000..0x534000: %d"%len(ins))
writes=[(a,op) for a,sz,mn,op in ins if mn=="mov" and op.startswith("dword ptr [0x87f668],")]
print("\n对 0x87f668 的 mov 写入点: %d"%len(writes))
for a,op in writes: print("  %08x %s"%(a,op))
elem=[(a,op) for a,sz,mn,op in ins if mn=="mov" and re.match(r"dword ptr \[e\w+ \+ e\w+\*4\], esi$",op)]
print("\n数组元素写入点 (mov [reg+reg*4], esi): %d"%len(elem))
for a,op in elem: print("  %08x %s"%(a,op))
print("\n各插入点所属函数头（向前找 ret+nop 填充后的第一条指令）:")
def func_head(va):
    a=va
    while a>0x532000-0x1000:
        a-=1
        # heuristic: 找连续的 cc/90 填充之后
        o=lib.r2o(a)
        if lib.DATA[o]==0x90 and lib.DATA[o+1]==0x90 and lib.DATA[o-1]==0xc3:
            return a+1
    return None
for a,op in sorted(set([w[0] for w in elem]+[w[0] for w in writes])):
    h=func_head(a)
    print("  %08x -> head %s"%(a,("%08x"%h) if h else "?"))
