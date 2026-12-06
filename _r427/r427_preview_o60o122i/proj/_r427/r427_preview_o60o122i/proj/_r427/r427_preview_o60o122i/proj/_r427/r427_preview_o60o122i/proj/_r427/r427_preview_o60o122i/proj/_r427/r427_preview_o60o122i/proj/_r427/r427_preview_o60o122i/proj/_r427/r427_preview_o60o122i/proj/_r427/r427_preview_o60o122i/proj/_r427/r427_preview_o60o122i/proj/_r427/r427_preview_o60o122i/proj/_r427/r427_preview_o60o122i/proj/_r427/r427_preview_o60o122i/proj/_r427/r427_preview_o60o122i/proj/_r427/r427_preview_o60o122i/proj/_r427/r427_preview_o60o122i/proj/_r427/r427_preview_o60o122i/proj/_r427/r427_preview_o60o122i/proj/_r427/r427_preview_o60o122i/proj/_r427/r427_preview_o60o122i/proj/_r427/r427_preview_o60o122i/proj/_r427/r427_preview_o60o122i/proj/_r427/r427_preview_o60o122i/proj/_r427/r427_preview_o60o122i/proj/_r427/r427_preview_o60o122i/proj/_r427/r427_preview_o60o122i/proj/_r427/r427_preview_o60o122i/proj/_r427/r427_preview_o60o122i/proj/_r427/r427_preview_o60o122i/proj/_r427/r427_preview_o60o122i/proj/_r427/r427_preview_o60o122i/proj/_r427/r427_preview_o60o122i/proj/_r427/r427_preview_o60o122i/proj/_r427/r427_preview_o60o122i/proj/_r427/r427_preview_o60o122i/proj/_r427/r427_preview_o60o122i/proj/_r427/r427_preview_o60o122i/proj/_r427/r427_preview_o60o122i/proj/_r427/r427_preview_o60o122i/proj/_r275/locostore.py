import struct,sys,json,re,collections
sys.path.insert(0,'_r275')
from common import B,sec_of,dw
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
targets={0x7e7e8c:'Drive off24',0x7e7eb0:'Drive off4',0x7e7f7c:'Drive off0',
         0x7eadf4:'Loco off4',0x7eaec0:'Loco off0'}
imms={'0x%x'%v:v for v in targets}
code=B[0x1000:0x1000+0x3df38d]
ins=[]
CH=64*1024
for off in range(0,len(code),CH):
    for t in md.disasm_lite(code[off:off+CH],0x401000+off): ins.append(t)
for i,(a,sz,mn,op) in enumerate(ins):
    if mn!='mov' or ', ' not in op: continue
    v=imms.get(op.split(', ')[-1])
    if v is None: continue
    if not op.split(', ')[0].startswith('dword ptr ['): continue
    print('== %08x %s %s   (%s)'%(a,mn,op,targets[v]))
    for k in range(max(0,i-8),min(len(ins),i+7)):
        aa,ss,mm,oo=ins[k]
        print('    %s%08x %-20s %s %s'%('>>' if k==i else '  ',aa,B[0x1000+aa-0x401000:0x1000+aa-0x401000+ss].hex(' '),mm,oo))
    print()
