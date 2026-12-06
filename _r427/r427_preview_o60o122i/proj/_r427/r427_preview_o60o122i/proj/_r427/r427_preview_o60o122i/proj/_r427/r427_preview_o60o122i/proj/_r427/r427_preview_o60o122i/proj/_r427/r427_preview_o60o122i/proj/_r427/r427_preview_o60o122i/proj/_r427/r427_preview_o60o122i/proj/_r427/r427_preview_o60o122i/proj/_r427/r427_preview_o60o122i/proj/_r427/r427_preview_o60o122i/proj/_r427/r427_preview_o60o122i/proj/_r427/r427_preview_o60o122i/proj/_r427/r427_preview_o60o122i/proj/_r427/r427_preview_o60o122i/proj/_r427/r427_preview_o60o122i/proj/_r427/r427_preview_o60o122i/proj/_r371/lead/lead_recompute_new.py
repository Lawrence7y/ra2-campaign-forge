import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

root=Path('/home/t628/projects/ra2-campaign-forge')
pe=root.joinpath('ra2bench/gamemd.exe').read_bytes()
sym=root.joinpath('out/reverse/symbols.json').read_bytes()
sha=lambda b: hashlib.sha256(b).hexdigest()
P=[]
def chk(name,cond,detail=''):
    P.append((name,bool(cond),detail))
chk('PE sha',sha(pe)=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha(pe))
chk('sym sha',sha(sym)=='4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',sha(sym))
p=pefile.PE(data=pe,fast_load=True)
IB=p.OPTIONAL_HEADER.ImageBase
chk('imagebase',IB==0x400000,hex(IB))
def rva2off(rva):
    for s in p.sections:
        if s.VirtualAddress<=rva<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+rva-s.VirtualAddress
    return None
def u32(rva): 
    o=rva2off(rva); return struct.unpack_from('<I',pe,o)[0]
md=Cs(CS_ARCH_X86,CS_MODE_32)
# --- function at 0x7c970c: decode until first ret or 256 bytes
start=0x3c970c
o=rva2off(start)
ins_list=list(md.disasm(pe[o:o+512],IB+start))
# trim to first ret
func=[]
for ins in ins_list:
    func.append(ins)
    if ins.mnemonic.startswith('ret'): break
chk('7c970c decodes',len(func)>0,'n=%d'%len(func))
chk('7c970c ends ret',func[-1].mnemonic=='ret',func[-1].mnemonic)
print('FUNC 0x7c970c first 20:')
for ins in func[:20]: print(hex(ins.address),ins.bytes.hex(),ins.mnemonic,ins.op_str)
print('func_len',len(func),'first',func[0].mnemonic,func[0].op_str,'last',hex(func[-1].address))
# independent reading: the caller argument reaches [esp+8] after helper's push, not [esp+4]
arg_reads=[ins for ins in func if '[esp + 8]' in ins.op_str]
chk('7c970c reads esp+8',len(arg_reads)==1 and arg_reads[0].mnemonic=='mov', '; '.join(hex(i.address)+':'+i.op_str for i in arg_reads))
# verify it is stored to [ecx] then counter incremented
txt=' | '.join(i.mnemonic+' '+i.op_str for i in func)
chk('7c970c stores to ecx', 'mov dword ptr [ecx], eax' in txt)
chk('7c970c bumps array end', 'add dword ptr [0xb78bbc], 4' in txt)
chk('7c970c no arg deref', not any(('[' in i.op_str and 'esp + 8' not in i.op_str and any(r in i.op_str for r in ['eax','esi','ecx','edx'])) for i in func if i.mnemonic.startswith('mov') and ('[esp' in i.op_str or 'eax, dword ptr [esp' in i.op_str)))
# fake offset [esp+0xc] should have zero reads
chk('fake esp+c zero', not any('[esp + 0xc]' in i.op_str for i in func))
# confirm resource byte-content split: exact pushed RVA windows
content={}
for target in (0x77b8c0,0x77c9c0,0x77ced0):
    off=rva2off(target); w=pe[off:off+16]
    txt16=w.decode('utf-16le',errors='ignore')
    content[target]=txt16
chk('77b8c0 utf16 ename', content[0x77b8c0].startswith('ename'), repr(content[0x77b8c0]))
chk('77c9c0 binary', not content[0x77c9c0].isprintable() or not content[0x77c9c0][:4].isalnum(), repr(content[0x77c9c0]))
chk('77ced0 binary', not content[0x77ced0][:4].isalnum(), repr(content[0x77ced0]))

# look for argument deref: instruction reading [esp+4] or [ebp+8] then memory base use
argregs=set(); deref=[]
for ins in func:
    ops=ins.op_str
    if ins.mnemonic=='mov' and '[esp + 4]' in ops and ops.startswith('eax'):
        argregs.add('eax')
    if ins.mnemonic=='mov' and '[ebp + 8]' in ops:
        argregs.add(ops.split(',')[0].strip())
    if ins.mnemonic in ('mov','movzx','movsx','cmp','test','add','sub') and any('['+r in ops or '['+r+'+' in ops for r in argregs):
        if any(m in ins.mnemonic for m in ('mov','cmp','test')):
            deref.append((hex(ins.address),ins.mnemonic,ops))
print('argregs',argregs,'deref_candidates',deref[:10])
# helper 0x7c978a first ins and call target
o2=rva2off(0x3c978a)
h=list(md.disasm(pe[o2:o2+16],IB+0x3c978a))
chk('helper push esp+4',h[0].mnemonic=='push' and '[esp + 4]' in h[0].op_str,h[0].op_str)
chk('helper call 7c970c',h[1].mnemonic=='call' and int(h[1].op_str,16)==IB+0x3c970c,h[1].op_str)
# three push+call windows
for rva,pushval,callrva in [(0x37b8a8,0x77b8c0,0x3c978a),(0x37c9a2,0x77c9c0,0x3c970c+0x80),(0x37ceb2,0x77ced0,0x3c970c+0x80)]:
    o=rva2off(rva); b=pe[o:o+16]
    chk('push imm at %x'%rva,struct.unpack_from('<I',b,1)[0]==pushval,b.hex())
    print('SITE',hex(rva),b.hex())
# resource leaves: parse via pefile DIRECTORY_ENTRY_RESOURCE
pe2=pefile.PE(data=pe)
leaves=[]
def walk(d,path=()):
    for e in d.entries:
        name=e.name if e.name is not None else e.id
        np=path+(name,)
        if hasattr(e,'directory') and e.directory: walk(e.directory,np)
        elif hasattr(e,'data') and e.data is not None:
            de=e.data
            leaves.append((np,de.struct.OffsetToData,de.struct.Size))
if hasattr(pe2,'DIRECTORY_ENTRY_RESOURCE'):
    walk(pe2.DIRECTORY_ENTRY_RESOURCE)
chk('resource leaves count',len(leaves)>10,'n=%d'%len(leaves))
for target in (0x77b8c0,0x77c9c0,0x77ced0):
    hits=[(t,r,s) for t,r,s in leaves if r<=target<r+s]
    chk('unique leaf %x'%target,len(hits)==1,str(hits))
    if hits:
        t,r,s=hits[0]; off=rva2off(target)
        w=pe[off:off+64]
        print('LEAF',hex(target),'tuple',t,'entry',hex(r),hex(s),'off_in_leaf',hex(target-r),'win',w.hex())
        # utf16 decode attempt
        try: txt=w.decode('utf-16le',errors='ignore')[:24]
        except Exception: txt=''
        print('  utf16',repr(txt))
chk('fake rva no leaf',not any(r<=0x779999<r+s for _,r,s in leaves))
# symbols crosscheck
sd=json.loads(sym)
def symhits(s):
    out=[]
    def rec(o,path=''):
        if isinstance(o,dict):
            for k,v in o.items(): rec(v,path+'/'+str(k))
        elif isinstance(o,list):
            for v in o: rec(v,path)
        elif isinstance(o,str) and s.lower() in o.lower(): out.append(path)
    rec(sd); return out
for va in ('7c970c','77b8c0','77c9c0','77ced0'):
    hits=symhits(va)
    print('SYM',va,'hits',len(hits),hits[:4])
chk('fake symbol zero',len(symhits('NO_SUCH_SYMBOL_ZZZ371'))==0)
# control: fake function start should not decode push esp+4
fake=rva2off(0x3c970d)
fi=list(md.disasm(pe[fake:fake+16],IB+0x3c970d))
chk('fake start differs',not (fi[0].mnemonic=='push' and '[esp + 4]' in fi[0].op_str),fi[0].mnemonic+' '+fi[0].op_str if fi else 'none')
npass=sum(1 for _,ok,_ in P if ok)
print('CHECKS',len(P),'PASS',npass)
for n,ok,d in P: print(('PASS' if ok else 'FAIL'),n,d)
with open(root/'_r371/lead/lead_recompute.txt','w',encoding='utf-8',newline='\n') as f:
    f.write('R371 lead independent recompute\n')
    for n,ok,d in P: f.write(('PASS' if ok else 'FAIL')+' '+n+' '+d+'\n')
    f.write('TOTAL %d PASS %d\n'%(len(P),npass))
