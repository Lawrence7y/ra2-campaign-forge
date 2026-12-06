import sys,struct,re
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,300); return s.split(b'\x00')[0].decode('latin1') if s else None
def cstr(v,n=80):
    b=rd(v,n); return b.split(b'\x00')[0].decode('latin1') if b else ''
print("=== 1 strings 0x83a8c0..0x83aaa0 ===")
base=0x83a8c0
for i in range(0,0x1e0,0x10):
    v=base+i; print("%08x %-46s %r"%(v,rd(v,16).hex(),cstr(v,16)))
print("=== 2 find function start before 0x66931d (scan back for prologue after cc/90 padding) ===")
for a in range(0x66931d-0x40, 0x66931d):
    b=rd(a,8)
    print("%08x %s"%(a,b.hex()))
print("=== 3 TechnoClass ctor 0x6f4500 first 80 insns: field writes ===")
n=0; fields=[]
for a,sz,mn,op in dis(0x6f4500,0x400):
    print("%08x %-24s %s %s"%(a," ".join("%02x"%b for b in rd(a,sz)),mn,op))
    m=re.search(r'\[(esi|edi|ebx|eax|ecx|edx) \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov' and op.startswith(('dword ptr','byte ptr','word ptr')): fields.append((a,op))
    n+=1
    if mn=='ret' or n>79: break
print("--- field writes: +0x21c/+0x1ec/+0x1ed present? ---")
for a,op in fields:
    if any(k in op for k in ('0x21c','0x1ec','0x1ed','0x214','0x218')): print("   %08x %s"%(a,op))
