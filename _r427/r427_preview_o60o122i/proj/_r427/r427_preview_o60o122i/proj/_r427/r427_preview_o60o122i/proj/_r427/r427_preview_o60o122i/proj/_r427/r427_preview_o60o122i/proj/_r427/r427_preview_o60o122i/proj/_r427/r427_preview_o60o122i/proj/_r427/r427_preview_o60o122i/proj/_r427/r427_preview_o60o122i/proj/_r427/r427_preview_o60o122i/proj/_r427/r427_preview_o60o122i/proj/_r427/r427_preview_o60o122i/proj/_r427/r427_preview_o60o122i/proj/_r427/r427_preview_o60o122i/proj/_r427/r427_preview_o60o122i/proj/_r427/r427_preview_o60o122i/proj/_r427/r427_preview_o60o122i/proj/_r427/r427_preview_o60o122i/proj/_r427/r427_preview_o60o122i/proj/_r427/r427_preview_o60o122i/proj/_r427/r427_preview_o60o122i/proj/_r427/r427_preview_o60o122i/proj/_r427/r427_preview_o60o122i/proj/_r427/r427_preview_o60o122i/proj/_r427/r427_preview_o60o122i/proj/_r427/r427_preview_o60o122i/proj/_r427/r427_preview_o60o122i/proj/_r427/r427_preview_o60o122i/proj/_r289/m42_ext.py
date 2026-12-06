import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
OK=[];BAD=[]
def chk(n,c,x=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+x if x else ""))
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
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
print("=== E1 pointee-offset containment: HouseClass vs TechnoClass ===")
hfields=set()
for a,sz,mn,op in dis(0x4f54a0,0x2100):
    m=re.search(r'\[ebp \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov':
        v=int(m.group(1),16)
        if v<0x200000: hfields.add(v)
    if a>0x4f6537: break
tfields=set()
for a,sz,mn,op in dis(0x6f4500,0x400):
    m=re.search(r'\[esi \+ (0x[0-9a-f]+)\]',op)
    if m and mn=='mov':
        v=int(m.group(1),16)
        if v<0x200000: tfields.add(v)
    if a>0x6f4798: break
print("  HouseClass ctor field count=%d max=0x%x ; TechnoClass ctor field count=%d max=0x%x"%(len(hfields),max(hfields),len(tfields),max(tfields)))
R=('eax','ebx','ecx','edx','esi','edi','ebp')
offs=set(); n=0
for a,(mn,op) in sorted(INS.items()):
    if mn!='mov' or ', ' not in op: continue
    d,s=op.split(', ',1); d=d.strip()
    if d not in R or '+ 0x21c]' not in s or 'esp' in s: continue
    for na,(nm,no) in step(a,8):
        if nm in ('call','ret'): break
        nz=no.replace(' ','')
        m=re.search(r'\['+d+r'\+(0x[0-9a-f]+)\]',nz)
        if m: offs.add(int(m.group(1),16)); n+=1; break
        if ('['+d+']') in nz: offs.add(0); n+=1; break
        if nm in ('mov','lea','xor','pop','add','sub','and','or') and no.startswith(d+','): break
print("  deref sites=%d distinct pointee offsets=%d: %s"%(n,len(offs),sorted(hex(o) for o in offs)))
miss=[o for o in sorted(offs) if o>=0x100 and o not in hfields]
chk('E1.1 at most 8 pointee offsets (of %d) fall outside HouseClass ctor field set, all in 0x108/0x258/0xe54/0x57xx'%len([o for o in offs if o>=0x100]),
    len(miss)<=8 and set(miss)<={0x108,0x258,0xe54,0x5704,0x5708,0x5714,0x5720,0x5750}, str([hex(o) for o in miss]))
chk('E1.2 no pointee offset exceeds HouseClass max field', max(offs)<=max(hfields), "max deref 0x%x vs max field 0x%x"%(max(offs),max(hfields)))
chk('E1.3 the big pointee offsets (0x5778/0x5779/0x56f8) are HouseClass ctor writes, absent from TechnoClass ctor',
    all(o in hfields and o not in tfields for o in (0x5778,0x5779,0x56f8)))
print("=== E2 HouseClass allocation size vs field range ===")
chk('E2.1 HouseClass allocated 0x160b8 bytes (@0x687f9b push 0x160b8), ctor max field 0x160b4 < 0x160b8',
    rd(0x687f9b,5).hex()=='68b8600100' and max(hfields)<0x160b8, "alloc push="+rd(0x687f9b,5).hex()+" maxfield=0x%x"%max(hfields))
print("=== E3 0x41a semantics: written only by the 3 sites comparing +0x21c to [0xa83d4c] ===")
w=[]
for a,(mn,op) in sorted(INS.items()):
    if mn in ('mov','or','and') and ', ' in op:
        d2,_=op.split(', ',1)
        if d2.startswith('byte ptr') and '+ 0x41a]' in d2: w.append(a)
chk('E3.1 byte writers of +0x41a == 9', len(w)==9, str(["%08x"%x for x in w]))
core=[0x6f3f55,0x6f3f5e,0x7018dd,0x7018e8,0x701751,0x707a94]
chk('E3.2 6 of the 9 are is-local-player recomputations', all(x in w for x in core), str(["%08x"%x for x in core if x not in w]))
print("=== E4 R288's scalar claim falsified (independent recount) ===")
chk('E4.1 direct-deref count > 300 (R288 reported 0)', n>300, "n=%d"%n)
chk('E4.2 0x413f98 reads +0x21c then derefs [eax+0x34]',
    rd(0x413f98,6).hex()=='8b861c020000' and rd(0x413fa3,3).hex()=='8b4034')
print("=== E5 negative control: aligned/unaligned neighbour offsets ===")
for off in (0x218,0x21a,0x21b,0x21d,0x21e,0x220):
    c=sum(1 for a,(mn,op) in INS.items() if ('+ 0x%x]'%off) in op)
    print("   +0x%x refs=%d"%(off,c))
print()
print("EXTENDED %d PASS / %d FAIL"%(len(OK),len(BAD)))
if BAD: print("FAILED:",BAD)
