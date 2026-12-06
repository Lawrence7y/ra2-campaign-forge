# R275: are the 76 law-violations explained by a pre-biased base register? (add/sub reg,imm before store)
import json,struct,re,collections,sys
sys.path.insert(0,'_r275')
from common import B,sec_of,dw,raw_span,TIVFT
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
cols={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: cols[c]=dict(name=core(n),off=dw(c+4))
vt={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        p=dw(va-4)
        if p in cols: vt[va]=p
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
code=B[0x1000:0x1000+0x3df38d]
imms={'0x%x'%v:v for v in vt}
# build a flat instruction list with index for backward scanning
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],0x401000+off):
        ins.append(t)
print('insns',len(ins))
addr2i={t[0]:i for i,t in enumerate(ins)}
pat=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
pat2=re.compile(r'^dword ptr \[(\w+)\], (\w+)$')
viol=[]
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=pat.match(pp[0])
    if not m: continue
    reg=m.group(1); disp=int(m.group(2),16) if m.group(2) else 0
    off_field=cols[vt[v]]['off']
    if disp==off_field: continue
    # look back up to 12 insns for 'add reg,imm' / 'sub reg,imm' / 'lea reg,[reg+imm]' and record
    bias=None
    for k in range(1,13):
        if i-k<0: break
        pa,psz,pmn,pop=ins[i-k]
        if pmn in ('add','sub','lea') and pop.startswith(reg+','):
            arg=pop.split(', ')[1]
            try: imm=int(arg,16) if arg.startswith('0x') else int(arg)
            except: continue
            bias=(pmn,imm,pa,pop); break
        if pmn in ('mov',) and pop.startswith(reg+',') and 'ptr' not in pop: break
    viol.append((a,v,cols[vt[v]]['name'],off_field,disp,bias))
print('violations',len(viol))
expl=sum(1 for x in viol if x[5] is not None)
print('with a reg-bias insn in prior 12 insns:',expl,'/',len(viol))
print('\nfirst 20:')
for x in viol[:20]:
    print('  %08x vt=0x%06x %-28s offfield=%-4d disp=%-4d bias=%s'%(x[0],x[1],x[2],x[3],x[4],x[5]))
bym=collections.Counter(x[5][0] if x[5] else 'none' for x in viol)
print('\nbias kinds:',dict(bym))
# does bias+disp==offfield?
okc=0
for x in viol:
    if not x[5]: continue
    sign=1 if x[5][0]=='add' else (-1 if x[5][0]=='sub' else 1)
    if x[5][1]*sign + x[4] == x[3]: okc+=1
print('bias_value+disp == COL offset field:',okc,'of',expl)
