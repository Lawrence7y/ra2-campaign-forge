# R278: detail pass ONLY with 64KB chunks (no one-shot full-text detail: OOM red line).
# Verifies M2/M3 are invariant under chunked detail scanning, and cross-checks with
# the faithful m15 loop form.
import re,collections
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True); D=open('ra2bench/gamemd.exe','rb').read()
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=D[TRAW:TRAW+TRS]
SLOT={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    for i,x in enumerate(p[3].split(',')): SLOT[int(x,16)]=(int(p[0]),i)
dd=pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]; IAT_LO=0x400000+dd.VirtualAddress
CELLS=set(range(IAT_LO,IAT_LO+dd.Size,4))
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True; md.detail=True
R=0; W=0; U=0; direct=0; pairs=0; n=0; prev=[]
for off in range(0,len(code),64*1024):
    blk=code[off:off+64*1024]; base=TVA+off
    for ins in md.disasm(blk,base):
        n+=1
        for idx,op in enumerate(ins.operands):
            if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
            a=op.mem.disp & 0xffffffff
            if a not in SLOT: continue
            ac=op.access
            if ac is None: U+=1; continue
            if ac&2 and not(ac&1) and idx==0: W+=1
            elif ac&1: R+=1
            else: U+=1
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==3 \
           and ins.operands[0].mem.base==0 and ins.operands[0].mem.index==0:
            if (ins.operands[0].mem.disp&0xffffffff) in CELLS: direct+=1
        if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==1:
            r=ins.reg_name(ins.operands[0].reg)
            for p in reversed(prev[-2:]):
                if p.mnemonic=='mov' and len(p.operands)==2 and p.operands[0].type==1 \
                   and p.reg_name(p.operands[0].reg)==r and p.operands[1].type==3 \
                   and p.operands[1].mem.base==0 and p.operands[1].mem.index==0:
                    if (p.operands[1].mem.disp&0xffffffff) in CELLS: pairs+=1
                    break
        if ins.mnemonic in ('ret','jmp') or (ins.mnemonic.startswith('j') and ins.mnemonic!='jmp'): prev=[]
        else: prev.append(ins)
print('DETAIL 64KB skipdata: insns=%d READ=%d WRITE=%d UNKNOWN=%d IAT_direct=%d IAT_pairs=%d'%(n,R,W,U,direct,pairs))
print('history: READ 6491 / WRITE 2521 / direct 3838 / pairs 79  -> %s'%(
    'ALL EQUAL' if (R,W,direct,pairs)==(6491,2521,3838,79) else 'DIFF'))
