import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
TSV='_r281_lead/insn.tsv'
INS={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); INS[int(f[0],16)]=(f[2],f[3])
addrs=sorted(INS)
def step(a,k):
    i=bisect.bisect_right(addrs,a); out=[]
    while i<len(addrs) and len(out)<k:
        out.append((addrs[i],INS[addrs[i]])); i+=1
    return out
R=('eax','ebx','ecx','edx','esi','edi','ebp')
DIR=[]
for a,(mn,op) in sorted(INS.items()):
    if mn!='mov' or ', ' not in op: continue
    d,s=op.split(', ',1); d=d.strip()
    if d not in R or '+ 0x21c]' not in s: continue
    if 'esp' in s: continue
    for na,(nm,no) in step(a,8):
        if nm in ('call','ret'): break
        nz=no.replace(' ','')
        if ('['+d+']') in nz or ('['+d+'+') in nz or ('['+d+'-') in nz or ('['+d+'*') in nz:
            DIR.append((a,d,na,nm,no)); break
        if nm in ('mov','lea','xor','pop','add','sub','and','or') and no.startswith(d+','): break
print("direct-deref sites: %d"%len(DIR))
from collections import Counter
offs=Counter()
for a,d,na,nm,no in DIR:
    m=re.search(r'\['+d+r' \+ (0x[0-9a-f]+)\]',no.replace(' ',' '))
    m2=re.search(re.escape(d)+r'\+0x([0-9a-f]+)',no.replace(' ',''))
    if m2: offs[int(m2.group(1),16)]+=1
print("deref target offsets histogram (top 15):",[(hex(k),v) for k,v in offs.most_common(15)])
print("max deref target offset: %s"%hex(max(offs)))
print("=== does HouseClass ctor 0x4f54a0 write those offsets? ===")
w={}
for a,sz,mn,op in dis(0x4f54a0,0x1200):
    m=re.search(r'\[ebp \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov': w[int(m.group(1),16)]=a
    if mn=='ret' and a>0x4f54a0+0x100: break
for off in (0x34,0x1fc,0x5778,0x5779,0x6c,0x78,0x1e0,0x56f8):
    print("   HouseClass +0x%-5x written by ctor: %s"%(off, ("%08x"%w[off]) if off in w else "not in first-body window"))
print("=== TechnoClass ctor 0x6f4500: does it write any of those offsets? ===")
w2=set()
for a,sz,mn,op in dis(0x6f4500,0x600):
    m=re.search(r'\[esi \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov': w2.add(int(m.group(1),16))
print("   Techno ctor offsets covering 0x5778: %s ; 0x34: %s ; 0x1fc: %s"%(0x5778 in w2,0x34 in w2,0x1fc in w2))
