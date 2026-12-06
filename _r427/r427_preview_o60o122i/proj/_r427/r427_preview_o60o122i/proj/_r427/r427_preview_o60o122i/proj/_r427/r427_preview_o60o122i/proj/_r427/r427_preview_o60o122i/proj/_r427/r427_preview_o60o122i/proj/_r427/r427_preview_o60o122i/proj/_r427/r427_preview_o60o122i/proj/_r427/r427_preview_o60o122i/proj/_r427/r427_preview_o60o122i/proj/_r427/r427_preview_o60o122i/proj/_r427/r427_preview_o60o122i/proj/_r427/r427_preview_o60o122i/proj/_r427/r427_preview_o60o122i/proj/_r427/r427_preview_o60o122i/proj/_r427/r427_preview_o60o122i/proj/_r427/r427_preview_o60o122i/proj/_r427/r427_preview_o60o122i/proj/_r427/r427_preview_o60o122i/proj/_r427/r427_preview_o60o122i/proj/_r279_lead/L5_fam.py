# R279 lead: cross-class comparison of view0 slots 23..26 across the 13-member ATC family.
import sys, collections
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r279')
from n_util import *
from n_util import _data
def cstr(va,n=140):
    nm,va0,vs,raw,rawsz=sec_of(va)
    if nm is None: return None
    off=raw+(va-va0)
    if off<raw or off>=raw+rawsz: return None
    e=_data.find(b'\0',off)
    if e<0 or e-off>n: return None
    try: return _data[off:e].decode('ascii')
    except: return None
def intext(v): return v is not None and 0x401000<=v<0x7e038d
def tdname(td):
    if td is None or td%4: return None
    if u32(td)!=0x7f9594: return None
    s=cstr(td+8,140); return s if (s and s.startswith('.?A')) else None
def chd_ok(p):
    if p is None or p%4: return False
    n=u32(p+8); pb=u32(p+0xc)
    if n is None or pb is None or not (1<=n<=80): return False
    b0=u32(pb); return b0 is not None and tdname(u32(b0)) is not None
def col_ok(c):
    return c is not None and c%4==0 and tdname(u32(c+0xc)) is not None and chd_ok(u32(c+0x10))
COLS={}
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-0x14,4):
        if col_ok(va): COLS[va]=tdname(u32(va+0xc))
fam=collections.defaultdict(dict)
for nm,va0,vs,raw,rawsz in SECS:
    for va in range(va0,va0+vs-4,4):
        v=u32(va)
        if v in COLS:
            T=va+4; n=0
            while n<500 and intext(u32(T+4*n)): n+=1
            fam[COLS[v]][u32(v+4)]=(T,n)
fam27=[c for c,v in fam.items() if v.get(0,(0,0))[1]==27 and v.get(4,(0,0))[1]==6 and v.get(8,(0,0))[1]==1 and v.get(12,(0,0))[1]==1]
print("family27 exact:",len(fam27))
M=capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32); M.detail=True
def sz(f):
    return len(rd(f,4).hex()) if rd(f,4) else -1
def body(f,maxn=0x120):
    out=[]
    for i in M.disasm(rd(f,maxn),f):
        out.append((i.address,i.mnemonic,i.op_str)); 
        if i.mnemonic.startswith('ret'): break
    return out
for cls in sorted(fam27):
    T,n=fam[cls][0]
    print(f"\n=== {cls} T={T:#x} n={n}")
    for k in [23,24,25,26]:
        f=u32(T+4*k)
        print(f"   slot{k} +{4*k:#04x} = {f:#x}")
