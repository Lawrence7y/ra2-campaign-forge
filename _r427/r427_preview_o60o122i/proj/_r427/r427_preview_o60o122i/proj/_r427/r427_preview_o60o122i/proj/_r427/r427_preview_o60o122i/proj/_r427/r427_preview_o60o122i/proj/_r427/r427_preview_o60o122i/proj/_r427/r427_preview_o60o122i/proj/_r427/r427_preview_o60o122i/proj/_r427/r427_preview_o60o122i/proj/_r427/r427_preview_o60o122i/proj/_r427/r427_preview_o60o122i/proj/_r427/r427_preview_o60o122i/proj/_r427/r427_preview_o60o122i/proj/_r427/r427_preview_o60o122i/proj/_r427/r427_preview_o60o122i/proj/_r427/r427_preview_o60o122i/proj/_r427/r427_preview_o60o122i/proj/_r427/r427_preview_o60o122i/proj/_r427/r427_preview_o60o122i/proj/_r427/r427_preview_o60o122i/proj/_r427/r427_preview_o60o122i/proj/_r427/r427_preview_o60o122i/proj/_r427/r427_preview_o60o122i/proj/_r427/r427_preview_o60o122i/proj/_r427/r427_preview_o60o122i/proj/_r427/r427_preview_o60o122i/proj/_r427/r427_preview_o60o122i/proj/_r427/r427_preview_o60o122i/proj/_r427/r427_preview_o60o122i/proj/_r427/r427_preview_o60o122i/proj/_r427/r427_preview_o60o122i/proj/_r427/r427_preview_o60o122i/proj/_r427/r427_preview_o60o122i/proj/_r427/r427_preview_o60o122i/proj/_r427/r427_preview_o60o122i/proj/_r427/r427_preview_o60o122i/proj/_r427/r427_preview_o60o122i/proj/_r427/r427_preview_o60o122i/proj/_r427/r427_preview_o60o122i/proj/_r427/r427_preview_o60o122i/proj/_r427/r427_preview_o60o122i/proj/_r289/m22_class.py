import sys,struct,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
TSV='_r281_lead/insn.tsv'
INS={};TGT=set()
for line in open(TSV):
    f=line.rstrip('\n').split('\t')
    a=int(f[0],16); mn=f[2]; op=f[3]
    INS[a]=(mn,op)
    if mn in ('call','jmp') and op.strip().startswith('0x'):
        try: t=int(op.strip(),16)
        except: continue
        if 0x401000<=t<0x7e1000: TGT.add(t)
addrs=sorted(INS)
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def typename(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,300)
    return s.split(b'\x00')[0].decode('latin1') if s else None
def fstart(a):
    j=bisect.bisect_right(addrs,a)-1
    while j>=0:
        x=addrs[j]
        if x in TGT: return x
        if a-x>0x1800: break
        j-=1
    return None
def first_vptr(fs,limit=80):
    out=[];n=0
    thisreg=None
    for a in addrs:
        if a<fs: continue
        mn,op=INS[a]
        if n>limit: break
        n+=1
        if mn=='mov' and ',' not in op and op.startswith(('esi,','edi,','ebx,')) and op.endswith('ecx'): thisreg=op.split(',')[0]
        if mn=='mov' and op.startswith('dword ptr [') and ', 0x' in op:
            d,s=op.split(',',1); s=s.strip()
            try: v=int(s,16)
            except: continue
            if 0x7d0000<=v<0x800000:
                out.append((a,d.strip(),v,typename(v)))
        if mn=='ret': break
    return out,thisreg
sites=[0x595aa5,0x665958,0x669a54,0x69712e,0x6f2d1b,0x6f4610,0x701735,0x7018c4,0x707a8e,0x75f1d3]
print("=== enclosing fn start and its vptr writes (with RTTI) ===")
for s in sites:
    fs=fstart(s)
    if fs is None:
        print("%08x  fn start NOT FOUND (no call/xref target within 0x1800)"%s); continue
    vs,tr=first_vptr(fs)
    print("%08x  fn=%08x thisreg=%s"%(s,fs,tr))
    for a,d,v,nm in vs[:6]:
        print("     %08x %-22s %08x %s"%(a,d,v,nm))
print()
print("=== is 0xa83d4c a HouseClass-ish singleton? writers' enclosing fns ===")
for a in (0x52d9de,0x685231,0x688109,0x68ace9):
    fs=fstart(a)
    vs,tr=first_vptr(fs) if fs else ([],None)
    print("%08x fn=%s this=%s vptr=%s"%(a,("%08x"%fs) if fs else None,tr,[("%08x"%v,nm) for _,_,v,nm in vs[:3]]))
print()
print("=== 0x7514d0 success return ===")
for a,sz,mn,op in dis(0x7514f0,0x40):
    print("%08x %-20s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
