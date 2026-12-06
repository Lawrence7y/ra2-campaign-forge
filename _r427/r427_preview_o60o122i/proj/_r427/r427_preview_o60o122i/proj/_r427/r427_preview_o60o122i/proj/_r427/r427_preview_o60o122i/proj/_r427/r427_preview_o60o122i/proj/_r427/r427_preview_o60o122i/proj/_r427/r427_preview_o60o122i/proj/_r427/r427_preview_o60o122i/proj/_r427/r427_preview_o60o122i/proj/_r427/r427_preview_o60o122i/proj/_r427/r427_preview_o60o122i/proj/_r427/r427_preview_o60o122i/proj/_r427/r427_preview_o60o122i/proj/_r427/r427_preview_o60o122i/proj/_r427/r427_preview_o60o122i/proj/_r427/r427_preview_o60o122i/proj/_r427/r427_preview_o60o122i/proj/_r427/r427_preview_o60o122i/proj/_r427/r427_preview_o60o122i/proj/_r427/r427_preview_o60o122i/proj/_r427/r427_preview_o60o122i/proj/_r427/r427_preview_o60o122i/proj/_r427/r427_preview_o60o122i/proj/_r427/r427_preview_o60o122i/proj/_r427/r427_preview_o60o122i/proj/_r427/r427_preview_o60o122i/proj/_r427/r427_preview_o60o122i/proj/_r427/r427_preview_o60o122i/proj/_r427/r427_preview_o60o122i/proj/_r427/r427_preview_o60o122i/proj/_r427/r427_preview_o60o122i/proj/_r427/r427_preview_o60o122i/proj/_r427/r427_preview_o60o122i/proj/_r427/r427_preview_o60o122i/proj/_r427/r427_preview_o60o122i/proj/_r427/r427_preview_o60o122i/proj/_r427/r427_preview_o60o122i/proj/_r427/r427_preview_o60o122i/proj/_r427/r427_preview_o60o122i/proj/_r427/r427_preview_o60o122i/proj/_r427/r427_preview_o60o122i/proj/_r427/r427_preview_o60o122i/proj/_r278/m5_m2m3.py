# R278 M2 (slot read/write census, R272 m15 shape) and M3 (IAT consumption, R272 m18 shape),
# both re-run under the SAME loop form history used, plus under full skipdata coverage.
import struct,collections,bisect
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
S='ra2bench/gamemd.exe'; IB=0x400000
pe=pefile.PE(S,fast_load=True); D=open(S,'rb').read()
secs=[(x.Name.decode('latin1').rstrip('\x00'), x.VirtualAddress+IB, x.Misc_VirtualSize, x.SizeOfRawData, x.PointerToRawData) for x in pe.sections]
ts=[x for x in secs if x[0]=='.text'][0]
TVA,TRAW,TRS=ts[1],ts[4],ts[3]
def rd(va,n):
    for nm,v,vs,rs,pr in secs:
        if v<=va<v+rs:
            o=pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if len(b)==4 else None
# ---- M2: slots from R271 m2_units.tsv ----
SLOT={}
nu=0
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    nu+=1
    for i,s in enumerate(p[3].split(',')): SLOT[int(s,16)]=(int(p[0]),i)
print('units=%d slots=%d'%(nu,len(SLOT)))
# ---- M3: IAT from DataDirectory[12] ----
dd=pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]
IAT_LO=IB+dd.VirtualAddress; IAT_LEN=dd.Size
CELLS=set(range(IAT_LO,IAT_LO+IAT_LEN,4))
print('IAT from DD[12]: RVA=%#x size=%#x -> VA %#x cells=%d'%(dd.VirtualAddress,dd.Size,IAT_LO,len(CELLS)))
# ---- ctor bodies for the "outside body" filter (R272 m15) ----
md=Cs(CS_ARCH_X86,CS_MODE_32); md.detail=True
entries=list(struct.unpack('<3944I', rd(0x812004,3944*4)))
bodies=[]
for e in entries:
    end=e
    for ins in md.disasm(rd(e,0x400),e):
        end=ins.address+ins.size
        if ins.mnemonic=='ret': break
    bodies.append((e,end))
bodies.sort(); blo=[b[0] for b in bodies]
def in_body(a):
    k=bisect.bisect_right(blo,a)-1
    return k>=0 and bodies[k][0]<=a<bodies[k][1]
print('ctor bodies=%d'%len(bodies))
# ---- single pass, m15/m18 combined, faithful loop form ----
R=[]; W=0; U=0; n=0; pos=TVA; resync=0
direct=0; pairs=[]; prev=[]
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA:TRAW+pos-TVA+0x10000]
    got=False; last=None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size; n+=1
        for idx,op in enumerate(ins.operands):
            if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
            a=op.mem.disp & 0xffffffff
            if a not in SLOT: continue
            ac=op.access
            if ac is None: U+=1; continue
            if ac & 2 and not (ac&1) and idx==0: W+=1
            elif ac & 1: R.append((ins.address,a))
            else: U+=1
        # M3 direct
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==3 \
           and ins.operands[0].mem.base==0 and ins.operands[0].mem.index==0:
            if (ins.operands[0].mem.disp & 0xffffffff) in CELLS: direct+=1
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==1:
            r=ins.reg_name(ins.operands[0].reg)
            for p in reversed(prev[-2:]):
                if p.mnemonic=='mov' and len(p.operands)==2 and p.operands[0].type==1 \
                   and p.reg_name(p.operands[0].reg)==r and p.operands[1].type==3 \
                   and p.operands[1].mem.base==0 and p.operands[1].mem.index==0:
                    if (p.operands[1].mem.disp & 0xffffffff) in CELLS:
                        pairs.append((ins.address,p.address,r))
                    break
        if ins.mnemonic in ('ret','jmp') or (ins.mnemonic.startswith('j') and ins.mnemonic!='jmp'): prev=[]
        else: prev.append(ins)
    if not got: pos+=1; resync+=1
    else: pos=last
print('--- loop form: insns=%d resync=%d (R272 m15 recorded 1394444) ---'%(n,resync))
print('--- M2 slot census (history: READ 6491 / WRITE 2521 / outside 2201 sites / 327 slots / 83 units) ---')
out=[r for r in R if not in_body(r[0])]
print('  READ=%d WRITE=%d UNKNOWN=%d'%(len(R),W,U))
print('  outside-body reads=%d slots=%d units=%d of %d'%(len(out),len({a for _,a in out}),len({SLOT[a][0] for _,a in out}),nu))
# by-unit read distribution (history: 634 reader functions, each reads exactly 1 unit)
print('--- M3 IAT consumption (history: direct 3838 / pairs 79) ---')
print('  direct call/jmp [IAT cell]=%d  two-insn mov+call reg=%d'%(direct,len(pairs)))
print('  pair samples:',[(hex(a),hex(b),r) for a,b,r in pairs[:3]])
# negative control: non-IAT cells block
NC=set(range(0x7e1610,0x7e162c,4))
d2=0
pos=TVA
while pos<TVA+TRS:
    blob=D[TRAW+pos-TVA:TRAW+pos-TVA+0x10000]
    got=False; last=None
    for ins in md.disasm(blob,pos):
        got=True; last=ins.address+ins.size
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==3 \
           and ins.operands[0].mem.base==0 and ins.operands[0].mem.index==0:
            if (ins.operands[0].mem.disp & 0xffffffff) in NC: d2+=1
    if not got: pos+=1
    else: pos=last
print('  NEGATIVE CONTROL non-IAT 0x7e1610..0x7e162c direct hits=%d'%d2)
