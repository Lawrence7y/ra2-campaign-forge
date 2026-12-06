# R278: are the three counter families invariant to chunk size (the 1392706 vs 1392592 delta)?
# If counts move with chunking, the historical numbers are convention-dependent and must be pinned.
import json,re,struct,collections
import pefile
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
sys_path='_r275'
import sys; sys.path.insert(0,sys_path)
from common import B,sec_of,dw,raw_span,TIVFT
pe=pefile.PE('ra2bench/gamemd.exe',fast_load=True)
s=[x for x in pe.sections if x.Name.decode('latin1').rstrip('\x00')=='.text'][0]
TVA=0x400000+s.VirtualAddress; TRAW=s.PointerToRawData; TRS=s.Misc_VirtualSize
code=B[TRAW:TRAW+TRS]
COLS={}; nr=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if int.from_bytes(B[o:o+4],'little')!=TIVFT or not nr.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        n=tdname(dw(c+0xc))
        if n: COLS[c]=n
VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        if dw(va-4) in COLS: VTS[va]=dw(va-4)
SLOT={}
for line in open('_r271/m2_units.tsv'):
    p=line.rstrip('\n').split('\t')
    if len(p)<4: continue
    for i,x in enumerate(p[3].split(',')): SLOT[int(x,16)]=(int(p[0]),i)
dd=pe.OPTIONAL_HEADER.DATA_DIRECTORY[12]; IAT_LO=0x400000+dd.VirtualAddress
CELLS=set(range(IAT_LO,IAT_LO+dd.Size,4))
imms={'0x%x'%v:v for v in VTS}
PAT=re.compile(r'^dword ptr \[(\w+)(?: ([+-]) (\w+))?\]$')
def run(chunk, detail):
    md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True; md.detail=detail
    stores=0; esp=0; R=0; W=0; direct=0; n=0; prev=[]
    def feed(ins):
        nonlocal stores,esp,R,W,direct,n,prev
        n+=1
        if detail:
            for idx,op in enumerate(ins.operands):
                if op.type!=3 or op.mem.base!=0 or op.mem.index!=0: continue
                a=op.mem.disp & 0xffffffff
                if a not in SLOT: continue
                ac=op.access
                if ac is None: continue
                if ac&2 and not(ac&1) and idx==0: W+=1
                elif ac&1: R+=1
            if ins.mnemonic in ('call','jmp') and ins.operands and ins.operands[0].type==3 \
               and ins.operands[0].mem.base==0 and ins.operands[0].mem.index==0:
                if (ins.operands[0].mem.disp&0xffffffff) in CELLS: direct+=1
            mn=ins.mnemonic; op=ins.op_str
            if mn in ('ret','jmp') or (mn.startswith('j') and mn!='jmp'): prev=[]
            else: prev.append(ins)
        else:
            a,sz,mn,op=ins
            if mn=='mov' and ', ' in op:
                pp=op.split(', ')
                if len(pp)==2 and imms.get(pp[1]) is not None:
                    m=PAT.match(pp[0])
                    if m:
                        stores+=1
                        if m.group(1)=='esp': esp+=1
    if chunk==0:
        it=(md.disasm(code,TVA) if detail else md.disasm_lite(code,TVA))
        for x in it: feed(x)
    else:
        for off in range(0,len(code),chunk):
            blk=code[off:off+chunk]; base=TVA+off
            it=(md.disasm(blk,base) if detail else md.disasm_lite(blk,base))
            for x in it: feed(x)
    return n,stores,esp,R,W,direct
for chunk in (0,64*1024,4096):
    n,stores,esp,R,W,direct=run(chunk,False)
    print('LITE chunk=%-7s insns=%d stores=%d esp=%d'%(chunk if chunk else 'single',n,stores,esp))
print('--- detail passes (M2/M3) ---')
for chunk in (0,64*1024):
    n,stores,esp,R,W,direct=run(chunk,True)
    print('DETAIL chunk=%-7s insns=%d READ=%d WRITE=%d IAT_direct=%d'%(chunk if chunk else 'single',n,R,W,direct))
