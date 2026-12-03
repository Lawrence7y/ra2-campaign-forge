import pathlib, hashlib, pefile, struct, re, sys
base=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
exe=base/'ra2bench/gamemd.exe'; data=exe.read_bytes(); pe=pefile.PE(str(exe)); ib=pe.OPTIONAL_HEADER.ImageBase
rows=[]
for ln in (base/'_r281_lead/insn.tsv').open('r',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)>=4: rows.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:(b,m,o) for a,b,m,o in rows}
def win(start,end):
    return [(a,)+idx[a] for a in sorted(x for x in idx if start<=x<=end)]
def va2off(va):
    r=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData):
            return s.PointerToRawData+r-s.VirtualAddress
    return None
def rd(va,n):
    o=va2off(va); assert o is not None, hex(va); return data[o:o+n]
P=[];F=[]
def chk(name,ok,detail=''):
    (P if ok else F).append(name); print(('PASS' if ok else 'FAIL'),name,detail)
chk('C0_binary_sha',hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('C1_tsv_sha',hashlib.sha256((base/'_r281_lead/insn.tsv').read_bytes()).hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e')
# thunk and real allocator
th=win(0x7c8e17,0x7c8e24)
chk('C2_thunk_6insn',len(th)==6 and th[-1][2]=='ret',str([(hex(a),b,m,o) for a,b,m,o in th]))
chk('C3_thunk_no_vptr_no_indirect',not any(re.search(r'\[(?:ecx|esi|edi|ebx)\]',o) for a,b,m,o in th) and all(not (m in ('call','jmp') and o.startswith('dword ptr [')) for a,b,m,o in th),str([(hex(a),m,o) for a,b,m,o in th]))
bd=win(0x7c8e25,0x7c8eaf)
chk('C4_body_bounds',bd[0][0]==0x7c8e25 and any(a==0x7c8e92 and m=='ret' for a,b,m,o in bd) and bd[-1][0]==0x7c8eaf)
ind=[(hex(a),m,o) for a,b,m,o in bd if m=='call' and o.startswith('dword ptr [')]
chk('C5_callback_indirect_2',len(ind)==2,str(ind))
vptr=[(hex(a),b,m,o) for a,b,m,o in bd if re.search(r'\[(?:ecx|esi|edi|ebx)\]',o)]
chk('C6_no_object_vptr_read',len(vptr)==0,str(vptr))
frame_w=[]
for a,b,m,o in bd:
    mm=re.match(r'(mov\w*)\s+dword ptr \[ebp ([+-]) (0x[0-9a-f]+)\],',o)
    if mm: frame_w.append((hex(a),hex(int(mm.group(3),16)),b))
print('BODY_FRAME_WRITES',frame_w)
chk('C7_frame_only_writes',all(o in ('0xc','0x10','0x14') for a,o,b in frame_w),str(frame_w))
# setter calls
calls={}
for sa in (0x5d8730,0x5d8590):
    sw=win(sa,sa+0x80)
    calls[hex(sa)]=[(hex(a),o) for a,b,m,o in sw if m=='call' and o=='0x7c8e17']
chk('C8_both_setters_call_thunk',bool(calls['0x5d8730']) and bool(calls['0x5d8590']),str(calls))
# store window and branches
gw=win(0x5d86d0,0x5d872a)
st=[(hex(a),b,o) for a,b,m,o in gw if m=='mov' and ('0x7eed20' in o or '0x7eed40' in o)]
chk('C9_two_stores',len(st)==2,str(st))
br=[(hex(a),m,o) for a,b,m,o in gw if m.startswith('j')]
chk('C10_branches_converge',any(a=='0x5d86f1' and o=='0x5d8713' for a,m,o in br) and any(a=='0x5d86f9' and o=='0x5d8700' for a,m,o in br),str(br))
chk('C11_derived_store_unconditional_confluence',all(x[0] not in ('0x5d86f1','0x5d86f9') for x in st) and st[1][0]=='0x5d8713')
chk('C12_stores_bytes',rd(0x5d86eb,6).hex()=='c70640ed7e00' and rd(0x5d8713,6).hex()=='c70620ed7e00')
# tables
s20=struct.unpack('<7I',rd(0x7eed20,28)); s40=struct.unpack('<7I',rd(0x7eed40,28))
chk('C13_slot2_distinct',s20[2]==0x5d8730 and s40[2]==0x5d8590,str((hex(s20[2]),hex(s40[2]))))
# controls
chk('C14_round19_bytes',rd(0x5cf987,7).hex()=='c7450014eb7e00' and rd(0x76c3c1,7).hex()=='c7450054ea7e00')
chk('C15_strings_lf',rd(0x81c320,19).endswith(b'\n\x00') and rd(0x840bdc,11).endswith(b'\n\x00'))
chk('C16_negative_fake',va2off(0xdeadbeef) is None)
print('LEAD_V2_RESULT',len(P),'PASS',len(F),'FAIL',F)
print('VERDICT_HELPER','COMMON_PROTOCOL_CALLBACK_DEPENDENT')
print('VERDICT_VPTR','FIXED_OVERRIDE_WITH_ZERO_CAPACITY_BRANCH')
sys.exit(1 if F else 0)
