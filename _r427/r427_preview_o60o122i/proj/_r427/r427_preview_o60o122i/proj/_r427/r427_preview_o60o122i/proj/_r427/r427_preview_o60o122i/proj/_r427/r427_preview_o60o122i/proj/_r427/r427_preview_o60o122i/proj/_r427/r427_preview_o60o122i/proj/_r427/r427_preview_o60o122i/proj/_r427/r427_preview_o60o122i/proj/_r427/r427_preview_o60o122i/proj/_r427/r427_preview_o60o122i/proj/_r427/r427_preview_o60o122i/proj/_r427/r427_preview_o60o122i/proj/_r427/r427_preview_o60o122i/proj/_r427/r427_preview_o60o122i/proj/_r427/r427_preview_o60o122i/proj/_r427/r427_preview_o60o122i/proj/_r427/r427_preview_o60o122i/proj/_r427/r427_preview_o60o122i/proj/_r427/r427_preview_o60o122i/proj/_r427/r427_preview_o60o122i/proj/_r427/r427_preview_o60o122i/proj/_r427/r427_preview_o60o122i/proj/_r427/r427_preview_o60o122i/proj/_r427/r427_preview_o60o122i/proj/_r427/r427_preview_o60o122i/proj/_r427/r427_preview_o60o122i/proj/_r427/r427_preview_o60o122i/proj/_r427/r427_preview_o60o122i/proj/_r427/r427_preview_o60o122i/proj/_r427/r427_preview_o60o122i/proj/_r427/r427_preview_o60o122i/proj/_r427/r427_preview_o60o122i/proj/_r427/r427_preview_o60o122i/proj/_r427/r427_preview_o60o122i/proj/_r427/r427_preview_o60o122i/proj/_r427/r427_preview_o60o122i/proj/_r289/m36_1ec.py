import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
print("=== A. 0x4f54a0 ctor: are 0x4f56e5/0x4f56eb inside it and base=ebp=this? ===")
for a,sz,mn,op in dis(0x4f54a0,0x20):
    print("  %08x %-22s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
for a,sz,mn,op in dis(0x4f56d0,0x30):
    mark=" <<<" if a in (0x4f56e5,0x4f56eb) else ""
    print("  %08x %-22s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
print("=== B. 0x688060..0x6880b8 : branch that sets +0x1ec=1 ===")
for a,sz,mn,op in dis(0x688060,0x60):
    mark=" <<<" if a==0x6880ad else ""
    print("  %08x %-22s %s %s%s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op,mark))
print("=== C. which strings/INI keys near 0x688092 fn? scan for 0x82xxxx/0x83xxxx pushes in 0x687f00..0x688160 ===")
seen=[]
for a,sz,mn,op in dis(0x687f00,0x280):
    m=re.search(r'0x(8[2-7][0-9a-f]{4})',op)
    if m and mn=='push':
        v=int(m.group(1),16); b=rd(v,40); s=b.split(b'\x00')[0]
        try: t=s.decode('latin1')
        except: t=''
        if t.isprintable() and len(t)>2: seen.append((a,v,t))
for a,v,t in seen[:20]: print("   %08x push %08x %r"%(a,v,t))
