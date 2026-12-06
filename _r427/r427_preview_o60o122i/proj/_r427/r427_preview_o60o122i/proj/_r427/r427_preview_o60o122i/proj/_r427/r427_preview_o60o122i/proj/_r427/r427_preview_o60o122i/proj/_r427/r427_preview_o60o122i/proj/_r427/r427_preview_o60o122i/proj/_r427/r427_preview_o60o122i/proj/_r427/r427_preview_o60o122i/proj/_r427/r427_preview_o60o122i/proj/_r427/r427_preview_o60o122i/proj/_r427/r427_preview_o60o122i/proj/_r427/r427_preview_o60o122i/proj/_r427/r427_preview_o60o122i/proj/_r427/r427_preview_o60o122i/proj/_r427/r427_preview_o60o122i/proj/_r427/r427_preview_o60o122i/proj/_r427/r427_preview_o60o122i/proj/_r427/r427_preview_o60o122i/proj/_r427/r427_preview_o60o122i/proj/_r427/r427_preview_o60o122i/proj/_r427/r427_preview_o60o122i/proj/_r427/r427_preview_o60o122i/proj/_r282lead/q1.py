import struct
rows=[]
with open('_r281/insn2.tsv') as f:
    for ln in f:
        a,b,m,o=ln.rstrip('\n').split('\t'); rows.append((int(a,16),m,o))
idx={r[0]:i for i,r in enumerate(rows)}
pe=open('ra2bench/gamemd.exe','rb').read()
# section map
import pefile
p=pefile.PE(data=pe,fast_load=True)
secs=[(s.Name.rstrip(b'\0').decode(),s.VirtualAddress,s.Misc_VirtualSize,s.SizeOfRawData,s.PointerToRawData) for s in p.sections]
IB=p.OPTIONAL_HEADER.ImageBase
def rd(va,n):
    rva=va-IB
    for name,vr,vs,rs,pr in secs:
        if vr<=rva<vr+max(vs,rs):
            off=pr+(rva-vr); return pe[off:off+n]
    return None
def fwd(va,limit=400):
    i=idx[va]; out=[]
    for k in range(i,len(rows)):
        out.append(rows[k])
        if len(out)>=limit: break
        if rows[k][1] in ('ret','jmp','iretd'): break
    return out
print("imagebase %x secs %s"%(IB,secs[:6]))
targets=[0x406d40]
for t in targets:
    print("\n===== function 0x%x ====="%t)
    for a,m,o in fwd(t):
        print(" %x %s %s"%(a,m,o))
callees=[0x403730,0x404e70,0x4081a0,0x752340,0x752b40,0x403fa0,0x407780,0x401580,0x4033c0,0x402990]
for c in callees:
    try:
        b=fwd(c,60)
        n=len(b)
        rets=[("%x"%a) for a,m,o in b if m=='ret']
        print("\n-- callee 0x%x  insns<=%d  first: %s %s | ends: %x %s %s"%(c,n,b[0][1],b[0][2],b[-1][0],b[-1][1],b[-1][2]))
        print("   rets:",rets[:3])
        print("   calls:",[("%x"%a,o) for a,m,o in b if m in('call','jmp')][:12])
        print("   globals:",[("%x"%a,m,o) for a,m,o in b if '0x8' in o and 'ptr [' in o][:10])
        print("   bytes:",rd(c,16).hex() if rd(c,16) else None)
    except KeyError:
        print("\n-- callee 0x%x NOT IN .text corpus (data?) bytes=%s"%(c,rd(c,16).hex() if rd(c,16) else None))
