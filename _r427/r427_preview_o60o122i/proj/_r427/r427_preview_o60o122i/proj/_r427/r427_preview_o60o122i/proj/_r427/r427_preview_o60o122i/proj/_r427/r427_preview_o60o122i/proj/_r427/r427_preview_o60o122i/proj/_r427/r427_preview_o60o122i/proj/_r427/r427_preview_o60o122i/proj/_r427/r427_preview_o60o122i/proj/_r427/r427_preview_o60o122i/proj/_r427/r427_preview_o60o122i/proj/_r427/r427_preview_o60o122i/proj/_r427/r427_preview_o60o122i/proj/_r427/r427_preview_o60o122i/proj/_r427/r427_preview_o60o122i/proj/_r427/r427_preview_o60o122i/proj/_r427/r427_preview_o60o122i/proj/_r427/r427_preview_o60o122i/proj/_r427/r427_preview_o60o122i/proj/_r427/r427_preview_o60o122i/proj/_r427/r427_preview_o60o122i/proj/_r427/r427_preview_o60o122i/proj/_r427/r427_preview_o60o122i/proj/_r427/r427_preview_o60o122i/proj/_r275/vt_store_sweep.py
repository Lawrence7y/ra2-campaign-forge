# R275: rigorous linear sweep with capstone disasm_lite (NO detail) over .text,
# find every instruction that writes a vtable address (from symbols.json) somewhere.
import json,struct,collections,re,sys
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

IMG='ra2bench/gamemd.exe'
b=open(IMG,'rb').read()
TEXT_VA=0x401000; TEXT_RAW=0x1000; TEXT_LEN=0x3df38d
code=b[TEXT_RAW:TEXT_RAW+TEXT_LEN]
d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
vt2cls={int(c['vtable_va'],16):k for k,c in cl.items() if c.get('vtable_va')}

md=Cs(CS_ARCH_X86, CS_MODE_32)
md.skipdata=True          # emphatically lite: no detail, no per-insn object retention
imms={}
for v in vt2cls: imms['0x%x'%v]=v

CHUNK=64*1024
cat=collections.Counter(); sites=[]   # sites: (va, vt, cls, kind, opstr)
ninsn=0; nskip=0
for off in range(0,len(code),CHUNK):
    blk=code[off:off+CHUNK]
    base=TEXT_VA+off
    for (addr,size,mn,op) in md.disasm_lite(blk, base):
        ninsn+=1
        if mn=='(invalid)': nskip+=1; continue
        # fast filter: op_str must contain a target literal
        toks=op.split(', ')
        if not toks: continue
        last=toks[-1]
        v=imms.get(last)
        if v is None: continue
        dst=toks[0] if len(toks)>1 else ''
        if not dst: continue
        if mn in ('mov','movd','push','cmp','lea','and','or','test','xor','add','sub'):
            kind=mn
            if mn=='mov':
                if dst.startswith('dword ptr ['): kind='mov_mem'
                elif dst.startswith('byte ptr') or dst.startswith('word ptr'): kind='mov_%s'%dst.split()[0]
                else: kind='mov_reg'
            cat[(kind,dst.split('[')[0]+('[' if '[' in dst else ''))]+=1
            sites.append((addr,v,vt2cls[v],kind,dst,op))
    del blk
print('instructions',ninsn,'skipped_bytes_insns',nskip)
print('--- by kind ---')
kc=collections.Counter(s[3] for s in sites)
print(dict(kc))
mem=[s for s in sites if s[3]=='mov_mem']
print('--- mov_mem (write into memory) count',len(mem))
dc=collections.Counter(s[4] for s in mem)
for k,n in dc.most_common(20): print('   dst %-28s %d'%(k,n))
es=[s for s in mem if s[4]=='dword ptr [esi]']
print('--- dword ptr [esi] sites:',len(es),'distinct classes',len(set(s[2] for s in es)))
print('--- first 8:',[(hex(s[0]),hex(s[1]),s[2],s[5]) for s in es[:8]])
print('--- 4 samples in body:',[(hex(s[0]),hex(s[1]),s[2],s[5]) for s in es[200:204]])
# dump full evidence
with open('_r275/vt_store_sites.txt','w') as f:
    for s in sorted(sites,key=lambda x:x[0]):
        f.write('%08x\t%08x\t%s\t%s\t%s\n'%(s[0],s[1],s[2],s[3],s[5]))
print('wrote _r275/vt_store_sites.txt lines',len(sites))
