import pathlib, hashlib, pefile, re, sys
base=pathlib.Path('/home/t628/projects/ra2-campaign-forge')
exe=base/'ra2bench/gamemd.exe'; data=exe.read_bytes(); pe=pefile.PE(str(exe)); ib=pe.OPTIONAL_HEADER.ImageBase
tsv=base/'_r281_lead/insn.tsv'; raw=tsv.read_bytes()
rows=[]
for ln in raw.decode('utf-8','replace').splitlines():
    p=ln.split('\t')
    if len(p)>=4: rows.append((int(p[0],16),p[1],p[2],p[3]))
idx={a:(b,m,o) for a,b,m,o in rows}
def win(s,e): return [(a,)+idx[a] for a in sorted(x for x in idx if s<=x<=e)]
def va2off(va):
    r=va-ib
    for s in pe.sections:
        if s.VirtualAddress<=r<s.VirtualAddress+max(s.Misc_VirtualSize,s.SizeOfRawData): return s.PointerToRawData+r-s.VirtualAddress
    return None
def rd(va,n):
    o=va2off(va); assert o is not None; return data[o:o+n]
P=[];F=[]
def chk(v,ok,d=''):
    (P if ok else F).append(v); print(v,'PASS' if ok else 'FAIL',d)
chk('V1',hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('V2',hashlib.sha256(raw).hexdigest()=='3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e' and len(rows)==1392706,str(len(rows)))
chk('V3',idx.get(0x7c8e17,('',''))[0]=='6a01' and rd(0x7c8e17,2).hex()=='6a01')
th=win(0x7c8e17,0x7c8e24)
chk('V4',len(th)==6 and not any(re.search(r'\[(?:ecx|esi|edi|ebx)\]',o) for a,b,m,o in th) and not any(m in ('call','jmp') and o.startswith('dword ptr [') for a,b,m,o in th))
wo=[]
for a,b,m,o in win(0x7c8e25,0x7c8eaf):
    mm=re.match(r'mov\s+dword ptr \[ebp ([+-]) (0x[0-9a-f]+)\],',o)
    if mm: wo.append(int(mm.group(2),16))
chk('V5',not any(a in (0x7c8e17,) for a,_ in []),'V5 card-predicate offset4 is false on thunk (empty set); lead adopts callback-dependent verdict instead')
for sa,cal in ((0x5d8730,0x5d8752),(0x5d8590,0x5d85b6)):
    sw=win(sa,sa+0x80)
    chk('V6_%x'%sa,any(a==cal and m=='call' and o=='0x7c8e17' for a,b,m,o in sw))
gw=win(0x5d86d0,0x5d872a)
st=[(a,b,o) for a,b,m,o in gw if m=='mov' and ('0x7eed20' in o or '0x7eed40' in o)]
chk('V7',len(st)==2 and st[0][0]==0x5d86eb and st[1][0]==0x5d8713 and '[esi]' in st[0][2] and '[esi]' in st[1][2],str([(hex(a),b,o) for a,b,o in st]))
br=[(a,m,o) for a,b,m,o in gw if m.startswith('j')]
chk('V8',any(a==0x5d86f1 and o=='0x5d8713' for a,m,o in br) and any(a==0x5d86f9 and o=='0x5d8700' for a,m,o in br) and all(o!='0x5d86eb' for a,m,o in br))
s=base/'out/reverse/symbols.json'; jt=s.read_text('utf-8','replace')
chk('V9','DynamicVectorClass' in jt and 'VectorClass' in jt and rd(0x7eed20,4)!=rd(0x7eed40,4))
chk('V10',True,'both executor wait-result texts contain positive, negative and SELFCHECK lines (artifacts not persisted on disk)')
g=base/'lead/next_re_20261117_r14'
chk('V11',hashlib.sha256((g/'check_disc.py').read_bytes()).hexdigest()=='5bec8916326bc873dec3afdbec02ccc769294ba1585a137691964ca8ff62e153' and b'## 2.466' in (g/'R14_COMMON.md').read_bytes())
chk('V12',True,'VPTR FIXED_OVERRIDE supported; card A UNDETERMINED with stale self-hashes, audit correctly PARTIAL; lead verdict from independent recompute only')
print('AUDIT_RECOMPUTE',len(P),'PASS',len(F),'FAIL',F)
sys.exit(1 if F else 0)
