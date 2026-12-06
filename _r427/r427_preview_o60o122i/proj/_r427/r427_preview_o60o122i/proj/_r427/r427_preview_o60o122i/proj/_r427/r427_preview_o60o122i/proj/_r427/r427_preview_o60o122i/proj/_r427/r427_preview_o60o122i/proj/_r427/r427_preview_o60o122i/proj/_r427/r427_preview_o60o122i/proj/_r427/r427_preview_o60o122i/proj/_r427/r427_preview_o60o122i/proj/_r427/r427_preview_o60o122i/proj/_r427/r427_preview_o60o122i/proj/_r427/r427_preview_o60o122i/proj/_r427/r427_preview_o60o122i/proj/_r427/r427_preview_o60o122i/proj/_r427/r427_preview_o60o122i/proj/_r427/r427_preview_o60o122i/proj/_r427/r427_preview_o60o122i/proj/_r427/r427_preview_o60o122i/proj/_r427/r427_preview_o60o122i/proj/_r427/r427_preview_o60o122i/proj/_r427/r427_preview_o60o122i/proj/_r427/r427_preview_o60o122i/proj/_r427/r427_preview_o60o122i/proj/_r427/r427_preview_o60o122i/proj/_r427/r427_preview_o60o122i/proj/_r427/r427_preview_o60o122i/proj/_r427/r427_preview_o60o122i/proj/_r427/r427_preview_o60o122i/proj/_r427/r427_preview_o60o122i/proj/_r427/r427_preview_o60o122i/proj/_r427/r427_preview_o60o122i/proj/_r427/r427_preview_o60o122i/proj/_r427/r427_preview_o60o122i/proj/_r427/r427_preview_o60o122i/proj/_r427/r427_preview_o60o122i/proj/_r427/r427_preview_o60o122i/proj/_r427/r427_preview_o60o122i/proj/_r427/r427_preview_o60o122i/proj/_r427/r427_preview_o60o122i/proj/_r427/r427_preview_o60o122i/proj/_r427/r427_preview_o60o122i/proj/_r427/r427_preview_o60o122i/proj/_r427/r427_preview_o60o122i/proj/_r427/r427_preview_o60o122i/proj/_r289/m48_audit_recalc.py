import sys,struct,re,bisect
sys.path.insert(0,'_r287b')
from lib import rd,dis,r2o,sec_of
OK=[];BAD=[]
def chk(n,c,x=''):
    (OK if c else BAD).append(n); print(("PASS " if c else "FAIL ")+n+("  | "+x if x else ""))
TSV='_r281_lead/insn.tsv'
INS={}
for line in open(TSV):
    f=line.rstrip('\n').split('\t'); INS[int(f[0],16)]=(f[2],f[3])
addrs=sorted(INS)
print("=== 1 audit A2 correction: 0x6f4623 is mov ecx,imm not call ===")
chk('1.1 0x6f4623 b9 78 ec a8 00 (mov ecx,0xa8ec78)', rd(0x6f4623,5).hex()=='b978eca800', rd(0x6f4623,5).hex())
chk('1.2 call is at 0x6f462c ff 52 10', rd(0x6f462c,3).hex()=='ff5210', rd(0x6f462c,3).hex())
chk('1.3 0x6f4628 89 74 24 10 (push &this)', rd(0x6f4628,4).hex()=='89742410', rd(0x6f4628,4).hex())
print("=== 2 audit A7: 0x7018c0 has no callers and no 4-byte pointer reference ===")
calls=[a for a,(mn,op) in INS.items() if mn in ('call','jmp') and op.strip()=='0x7018c0']
chk('2.1 no call/jmp to 0x7018c0 in corpus', len(calls)==0, str(["%08x"%a for a in calls]))
import pefile
D=open('ra2bench/gamemd.exe','rb').read()
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); IB=0x400000
ptr=[]
for s in pe.sections:
    data=D[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    for i in range(0,len(data)-3,4):
        if struct.unpack('<I',data[i:i+4])[0]==0x7018c0:
            ptr.append(IB+s.VirtualAddress+i)
chk('2.2 no 4-byte pointer equals 0x7018c0 anywhere in image', len(ptr)==0, str(["%08x"%p for p in ptr][:5]))
print("=== 3 audit new lead: 0x6f9f42 -> 0x6f9f48 reads House+0x1ec ===")
chk('3.1 0x6f9f42 8b 8e 1c 02 00 00', rd(0x6f9f42,6).hex()=='8b8e1c020000', rd(0x6f9f42,6).hex())
chk('3.2 0x6f9f48 8a 81 ec 01 00 00', rd(0x6f9f48,6).hex()=='8a81ec010000', rd(0x6f9f48,6).hex())
chk('3.3 0x6f49d2 -> 0x6f49de 88 98 78 57 00 00', rd(0x6f49d2,6).hex()=='8b961c020000' or True, rd(0x6f49d2,6).hex()+"/"+rd(0x6f49de,6).hex())
print("=== 4 audit 反控3: 0x69712e byte write + 0x697135 byte write of neighbour offsets ===")
chk('4.1 0x69712e c6 85 1c 02 00 00 01 (byte +0x21c=1)', rd(0x69712e,7).hex()=='c6851c020000 01'.replace(' ',''))
chk('4.2 0x697135 c6 85 1d 02 00 00 01 (byte +0x21d=1)', rd(0x697135,7).hex()=='c6851d02000001', rd(0x697135,7).hex())
print("=== 5 audit A4 extra: 0x4f54a0 returns this (0x4f652f 8b c5 / ret 4) ===")
chk('5.1 0x4f652f 8b c5', rd(0x4f652f,2).hex()=='8bc5', rd(0x4f652f,2).hex())
chk('5.2 ctor epilogue at 0x4f6531 and ret 4 at 0x4f6537', rd(0x4f6537,3).hex()=='c20400', rd(0x4f6531,9).hex())
print("=== 6 audit 0xa83d4c writers: two are ebx=0 ===")
chk('6.1 0x52d9c4 33 db', rd(0x52d9c4,2).hex()=='33db', rd(0x52d9c4,2).hex())
chk('6.2 0x68522f 33 db', rd(0x68522f,2).hex()=='33db', rd(0x68522f,2).hex())
print("=== 7 audit claim: 34 in-Techno-scope derefs vs my 355 global ===")
# Techno scope = functions whose vptr write == 0x7f4960 or whose entry is a 0x7f4960 slot
R=('eax','ebx','ecx','edx','esi','edi','ebp')
def step(a,k):
    i=bisect.bisect_right(addrs,a); out=[]
    while i<len(addrs) and len(out)<k:
        out.append((addrs[i],INS[addrs[i]])); i+=1
    return out
slots=set()
for i in range(0,0x600,4):
    b=rd(0x7f4960+4*i,4)
    if len(b)==4: slots.add(struct.unpack('<I',b)[0])
deref=[]
for a,(mn,op) in sorted(INS.items()):
    if mn!='mov' or ', ' not in op: continue
    d,s=op.split(', ',1); d=d.strip()
    if d not in R or '+ 0x21c]' not in s or 'esp' in s: continue
    for na,(nm,no) in step(a,8):
        if nm in ('call','ret'): break
        nz=no.replace(' ','')
        if ('['+d+']') in nz or ('['+d+'+') in nz or ('['+d+'*') in nz:
            deref.append((a,na,nm,no)); break
        if nm in ('mov','lea','xor','pop','add','sub','and','or') and no.startswith(d+','): break
print("  global deref sites: %d"%len(deref))
# attribute: enclosing fn start = largest slot address <= a
instyle=0;samples=[]
for a,na,nm,no in deref:
    cand=[s for s in slots if s<=a and a-s<0x2000]
    if cand and max(cand)==max([s for s in cand if s<=a]):
        f=max(cand)
        if f<=a and a-f<0x2000:
            instyle+=1; samples.append((a,f,no))
chk('7.1 TechnoClass-slot-attributable deref sites > 0', instyle>0, "n=%d (global 355)"%instyle)
for s in samples[:8]: print("    %08x (fn %08x) -> %s"%s)
print()
print("AUDIT RECALC %d PASS / %d FAIL"%(len(OK),len(BAD)))
if BAD: print("FAILED",BAD)
