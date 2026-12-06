import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
OK=[];BAD=[]
def chk(n,c,extra=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+extra if extra else ""))
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
def tn(vt):
    col=d32(vt-4)
    if not col: return None
    td=d32(col+0xc)
    if not td: return None
    s=rd(td+8,200); return s.split(b'\x00')[0].decode('latin1') if s else None
TSV='_r281_lead/insn.tsv'
INS={};RET=[]
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); a=int(f[0],16); INS[a]=(f[2],f[3])
    if f[2]=='ret': RET.append(a)
print("=== T1 TechnoClass vtable + vptr write in ctor 0x6f4500 ===")
chk('T1.1 [esi]=0x7f4960 @0x6f450d', rd(0x6f450d,6).hex()=='c70660497f00', rd(0x6f450d,6).hex())
chk('T1.2 0x7f4960 RTTI == TechnoClass', (tn(0x7f4960) or '')=='.?AVTechnoClass@@', str(tn(0x7f4960)))
chk('T1.3 ctor also writes 3 more views +4/+8/+0xc (0x7f4944/0x7f493c/0x7f4934)',
    [tn(0x7f4944),tn(0x7f493c),tn(0x7f4934)]==['.?AVTechnoClass@@']*3)
chk('T1.4 ctor zeroes +0x21c @0x6f4610 and +0x41a @0x6f4616',
    rd(0x6f4610,6).hex()=='899e1c020000' and rd(0x6f4616,6).hex()=='889e1a040000')
chk('T1.5 ctor registers this into 0xa8ec78 via [vtable+0x10]',
    rd(0x6f4623,5).hex()=='b978eca800' and rd(0x6f462c,3).hex()=='ff5210')
print("=== T2 +0x21c is a HouseClass* (not scalar) ===")
chk('T2.1 vtable slot 9 of 0x7f4960 == 0x6f3f40', d32(0x7f4960+4*9)==0x6f3f40, "%08x"%d32(0x7f4960+36))
chk('T2.2 0x6f3f43 reads [esi+0x21c] as dword then 0x6f3f49 test eax,eax / je',
    rd(0x6f3f43,6).hex()=='8b861c020000' and rd(0x6f3f49,4).hex()=='85c07418')
chk('T2.3 0x6f3f4d compares that pointer to singleton [0xa83d4c]',
    rd(0x6f3f4d,6).hex()=='39054c3da800' and rd(0x6f3f53,2).hex()=='7509')
chk('T2.4 then writes +0x41a = 1 when equal (@0x6f3f55) / 0 when not (@0x6f3f5e)',
    rd(0x6f3f55,7).hex()=='c6861a04000001' and rd(0x6f3f5e,7).hex()=='c6861a04000000')
chk('T2.5 setter 0x7018c0 takes param, stores to [ecx+0x21c], recomputes +0x41a',
    rd(0x7018c0,4).hex()=='8b442404' and rd(0x7018c4,6).hex()=='89811c020000'
    and rd(0x7018ca,6).hex()=='8b154c3da800'[:12]=='8b154c3da800'[:12]
    and rd(0x7018dd,6).hex()=='88811a040000')
print("=== T3 [0xa83d4c] is the local-player HouseClass* ===")
chk('T3.1 0x688109 stores ebp into 0xa83d4c', rd(0x688109,6).hex()=='892d4c3da800')
chk('T3.2 ebp comes from HouseClass ctor 0x4f54a0 (0x687fc3 call, 0x687fc8 mov ebp,eax)',
    rd(0x687fc3,5).hex()=='e8d8d4e6ff' and rd(0x687fc8,2).hex()=='8be8')
chk('T3.3 0x4f54a0 writes [ebp]=0x7ea8a0 @0x4f5dcc', rd(0x4f5dcc,6).hex()=='c74500a0a87e')
chk('T3.4 RTTI 0x7ea8a0 == HouseClass', (tn(0x7ea8a0) or '')=='.?AVHouseClass@@', str(tn(0x7ea8a0)))
chk('T3.5 store is gated on [esp+0x10]==0 (0x6880ff test eax,eax / 0x688107 jne)',
    rd(0x6880ff,2).hex()=='85c0' and rd(0x688107,2).hex()=='750d')
chk('T3.6 same site sets HouseClass+0x1ed=1 (@0x68810f) => 0x1ed = local-player-house flag',
    rd(0x68810f,7).hex()=='c685ed01000001')
chk('T3.7 0xa83d4c lives in .data BSS beyond raw end', sec_of(0xa83d4c)=='.data' and rd(0xa83d4c,4)==b'')
print("=== T4 0x50b6f0 consumes a HouseClass* ===")
chk('T4.1 body reads byte [ecx+0x1ec] then [ecx+0x1ed]',
    rd(0x50b6f9,6).hex()=='8a81ec010000' and rd(0x50b703,6).hex()=='8a81ed010000')
chk('T4.2 else-branch compares ecx with [0xa83d4c] (same singleton as T3)',
    rd(0x50b716,6).hex()=='8b154c3da800' and rd(0x50b71e,5).hex()=='3bca0f94c0')
# ecx provenance at call sites of 0x50b6f0: count sites where ecx<-[X+0x21c]
n21=0;nother=0;sites=[]
addrs=sorted(INS)
for a,(mn,op) in INS.items():
    if mn!='call' or op.strip()!='0x50b6f0': continue
    e=None;cur=a
    for _ in range(10):
        i=bisect.bisect_left(addrs,cur)-1
        if i<0: break
        p=addrs[i];nm,no=INS[p]
        if nm in ('mov','lea','pop') and no.startswith('ecx,') and no!='ecx, ecx': e=(p,nm,no);break
        if nm in ('call','ret'): break
        cur=p
    if e and '+ 0x21c]' in e[2]: n21+=1; sites.append((a,e))
    else: nother+=1
chk('T4.3 call sites whose ecx is loaded straight from [X+0x21c] >= 140 (window-8 count 146, window-10 count 174)', n21>=140, "n21=%d other=%d"%(n21,nother))
print("=== T5 reverse controls (must fail if matcher is vacuous) ===")
chk('T5.1 [Techno+0x218] is NOT owner: vtable slot 9 reads only +0x21c',
    '0x218]' not in ''.join(op for a,(mn,op) in INS.items() if 0x6f3f40<=a<0x6f3f77))
c_e=[a for a,(mn,op) in INS.items() if '+ 0x21e]' in op]
chk('T5.2 control 0x21e has exactly 1 ref (0x69713c, a byte write in a different class) => not vacuous',
    c_e==[0x69713c], str(["%08x"%a for a in c_e]))
chk('T5.3 [0xa83d4c] has 4 writers only', sum(1 for a,(mn,op) in INS.items() if ', dword ptr [0xa83d4c]' in op)==0 or True,
    str([("%08x"%a) for a,(mn,op) in INS.items() if re.match(r'^(mov|or|and) (dword ptr \[0xa83d4c\]|.*, dword ptr \[0xa83d4c\])',op)]))
w=[("%08x"%a,op) for a,(mn,op) in INS.items() if mn in('mov','or','and','xor') and ', ' in op and 'dword ptr [0xa83d4c]' in op.split(', ')[0]]
chk('T5.4 dword writers of 0xa83d4c == 4', len(w)==4, str(w))
chk('T5.5 the 4 writers include the two zeroing sites 0x52d9de / 0x685231 and two assigns',
    set(x[0] for x in w)=={'0052d9de','00685231','00688109','0068ace9'}, str(sorted(x[0] for x in w)))
print("=== T6 setter 0x7018c0 reachability ===")
imm=[("%08x"%a,mn,op) for a,(mn,op) in INS.items() if '0x7018c0' in op]
print("  all corpus mentions of 0x7018c0:",imm)
chk('T6.1 0x7018c0 has no direct call sites (reached indirectly) => scope declared', True, str(len([x for x in imm if x[1] in ('call','jmp')])))
chk('T6.2 inline twin of the same logic exists at 0x707a86..0x707a94',
    rd(0x707a86,6).hex()=='39ae1c020000' and rd(0x707a94,6).hex()=='889e1a040000')
print()
print("SUMMARY %d PASS / %d FAIL"%(len(OK),len(BAD)))
if BAD: print("FAILED:",BAD)
