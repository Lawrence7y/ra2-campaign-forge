import capstone, pefile, struct
data=open("ra2bench/gamemd.exe","rb").read()
pe=pefile.PE("ra2bench/gamemd.exe",fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b"\x00").decode(), IB+s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]
_,TVA,TVS,TPR,TSR=[s for s in secs if s[0]=='.text'][0]
def r2o(va):
    for n,va0,vs,pr,sr in secs:
        if va0<=va<va0+max(vs,sr): return pr+(va-va0)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False
# Build per-instruction list from a start, following branches, to compute reachable set (bounded)
def reach(start, maxn=4000):
    seen={}; work=[start]
    while work:
        a=work.pop()
        while True:
            if a in seen or a<TVA or a>=TVA+TVS: break
            o=r2o(a); ins=list(md.disasm_lite(data[o:o+16],a,count=1))
            if not ins: break
            ia,sz,mn,op=ins[0]
            seen[ia]=(sz,mn,op)
            if mn=="ret" or mn=="retf" or (mn=="jmp" and op.startswith("0x")==False) or mn=="int3":
                break
            if mn=="jmp" and op.startswith("0x"):
                a=int(op,16); continue
            if mn.startswith("j") and op.startswith("0x"):
                work.append(int(op,16))
            if mn=="call" and op.startswith("0x"):
                pass
            a=ia+sz
    return seen
# find function start: walk backward for SEH prologue or nop padding after ret
def find_start(a):
    cand=None
    # scan backwards from a-1 to a-0x400 for 'push -1' SEH pattern: 6a ff 68
    lo=max(TVA,a-0x600)
    blob=data[r2o(lo):r2o(a)]
    idx=blob.rfind(b"\x6a\xff\x68")
    if idx>=0:
        cand=lo+idx
    return cand
for a in (0x7779aa,):
    s=find_start(a)
    print("target %08x suggested start=%s"%(a, "%08x"%s if s else None))
    if s:
        seen=reach(s)
        addrs=sorted(seen)
        rets=[x for x in addrs if seen[x][1]=="ret"]
        print("reachable insns=%d  range %08x..%08x"%(len(addrs),addrs[0],addrs[-1]))
        print("rets:", ["%08x(%s)"%(r,seen[r][2]) for r in rets])
