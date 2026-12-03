import pathlib, hashlib, pefile, struct, re, sys
from collections import Counter
base=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
exe=base/'ra2bench/gamemd.exe'; data=exe.read_bytes(); pe=pefile.PE(str(exe)); ib=pe.OPTIONAL_HEADER.ImageBase
tsv=base/'_r281_lead/insn.tsv'
rows=[]
for ln in tsv.open('r',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)>=4: rows.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:(b,m,o) for a,b,m,o in rows}
assert hashlib.sha256(exe.read_bytes()).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
assert hashlib.sha256(tsv.read_bytes()).hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
def va2off(va):
    r=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
    return None
def rd(va,n):
    o=va2off(va); assert o is not None, hex(va); return data[o:o+n]
def window(start,limit=400):
    out=[]
    for a in sorted(x for x in idx if x>=start)[:limit]:
        b,m,o=idx[a]; out.append((a,b,m,o))
        if m in ('ret','retf','iret','int3','hlt') and len(out)>1: break
    return out
def is_mem(s): return '[' in s
def disp_off(s):
    m=re.match(r'\[(?:ecx|esi|edi|ebx)(?:\+([0-9a-f]+))?\]',s)
    return int(m.group(1) or '0',16) if m else None
passes=[]; fails=[]
def chk(name,ok,detail=''):
    (passes if ok else fails).append(name); print(('PASS' if ok else 'FAIL'),name,detail)
# helper body
hs=window(0x7c8e17,400)
chk('H1_helper_start', hs[0][0]==0x7c8e17 and hs[0][1]=='6a01ff742408', hs[0][1])
body=[r for r in hs if r[0]<=(max(x[0] for x in hs))]
writes=[]; reads=[]; indirect=[]; vptr=[]
for a,b,m,o in hs:
    if is_mem(o):
        off=disp_off(o)
        if off is not None:
            if m.startswith('mov') and o.split(',')[0].startswith('['): writes.append((a,off,b))
            reads.append((a,off,b,m,o))
        if re.search(r'\[\s*ecx\s*\]|\[\s*esi\s*\]',o) and m in ('mov','cmp'): vptr.append((a,b,m,o))
    if m in ('call','jmp') and (o.startswith('[') or (o.startswith('e') and ',' in o)): indirect.append((a,b,m,o))
wo=sorted(set(x[1] for x in writes))
chk('H2_write_offsets', all(x in (0,4,8,0xc,0xd,0x10) for x in wo) and 4 in wo, str([hex(x) for x in wo]))
chk('H3_no_vptr_read', len(vptr)==0, str(vptr[:4]))
chk('H4_no_indirect', len(indirect)==0, str(indirect[:4]))
print('HELPER_INSNS',len(hs),'WRITES',[(hex(a),hex(o),b) for a,o,b in writes],'INDIRECT',indirect,'VPTR',vptr)
# setters call 0x7c8e17
for sa in (0x5d8730,0x5d8590):
    sw=window(sa,300)
    calls=[(a,b,m,o) for a,b,m,o in sw if m=='call' and re.search(r'0x7c8e17$',o)]
    print('SETTER',hex(sa),'INSNS',len(sw),'CALLS_7c8e17',calls[:3])
    chk('H5_setter_call_%x'%sa, len(calls)>=1)
# global store window 0x5d86d0
gw=window(0x5d86d0,300)
st=[(a,b,m,o) for a,b,m,o in gw if m=='mov' and '0x7eed20' in o or m=='mov' and '0x7eed40' in o]
print('GLOBAL_STORES',[(hex(a),b,m,o) for a,b,m,o in st])
chk('H6_two_vptr_stores', any('0x7eed20' in r[3] for r in st) and any('0x7eed40' in r[3] for r in st))
branches=[(a,b,m,o) for a,b,m,o in gw if m.startswith('j') and m!='jmp']
print('BRANCHES',[(hex(a),m,o) for a,b,m,o in branches])
chk('H7_no_branch_between_stores', len(branches)==0, str(len(branches)))
# table slots
for va in (0x7eed20,0x7eed40):
    print('VTABLE',hex(va),[hex(x) for x in struct.unpack('<7I',rd(va,28))])
chk('H8_vtables_differ',rd(0x7eed20,28)[8:12]!=rd(0x7eed40,28)[8:12])
# controls
chk('H9_pos_store_bytes',rd(0x5d86eb,6).hex()=='c70640ed7e00' and rd(0x5d8713,6).hex()=='c70620ed7e00')
chk('H10_neg_fake',not any('0xabfdfc' in r[3] for r in gw))
# earlier round19 control bytes
chk('H11_round19_ebp_bytes',rd(0x5cf987,6).hex()=='c7450014eb7e00' and rd(0x76c3c1,6).hex()=='c7450054ea7e00')
chk('H12_string_lf',rd(0x81c320,24).endswith(b'\n') and rd(0x840bdc,11).endswith(b'\n'))
print('LEAD_RESULT',len(passes),'PASS',len(fails),'FAIL',fails)
sys.exit(1 if fails else 0)
