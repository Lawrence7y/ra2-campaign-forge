# -*- coding: utf-8 -*-
"""R275 主复算：一次性产出全部引用数字（含正反控）。所有数字先实测再填。"""
import json,struct,re,collections,sys,hashlib
sys.path.insert(0,'_r275')
from common import B,SECS,TIVFT,sec_of,dw,raw_span
from capstone import Cs,CS_ARCH_X86,CS_MODE_32
OUT=[]
def p(*a):
    s=' '.join(str(x) for x in a); print(s); OUT.append(s)
p('IMAGE_SHA256',hashlib.sha256(B).hexdigest(),'BYTES',len(B))
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=TIVFT or not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if n[:4] in ('.?AV','.?AU') else n
    return n[:-2] if n.endswith('@@') else n
COLS={};VTS={}
for sn in ('.rdata','.data'):
    base,span=raw_span(sn)
    for c in range(base,base+span-0x1c,4):
        if dw(c)!=0: continue
        td=dw(c+0xc)
        if td is None: continue
        n=tdname(td)
        if n: COLS[c]=dict(name=core(n),off=dw(c+4),td=td)
    for va in range(base,base+span-4,4):
        v0=dw(va)
        if v0 is None or sec_of(v0)[0]!='.text': continue
        q=dw(va-4)
        if q in COLS: VTS[va]=q
p('')
p('== M1 census ==')
p('COLs',len(COLS),' vtables',len(VTS),' distinct names',len(set(c['name'] for c in COLS.values())))
FAM=collections.defaultdict(list)
for v,q in VTS.items(): FAM[COLS[q]['name']].append(v)
for k in FAM: FAM[k].sort()
p('family-size histogram',dict(sorted(collections.Counter(len(v) for v in FAM.values()).items())))
def census(tiv,sigreq,tdreq):
    C={};V={}
    for sn in ('.rdata','.data'):
        base,span=raw_span(sn)
        for c in range(base,base+span-0x1c,4):
            if sigreq and dw(c)!=0: continue
            td=dw(c+0xc)
            if td is None: continue
            n=None
            if tdreq:
                n=tdname(td)
                if not n: continue
            C[c]=dict(name=core(n) if n else '',off=dw(c+4),td=td)
        for va in range(base,base+span-4,4):
            v0=dw(va)
            if v0 is None or sec_of(v0)[0]!='.text': continue
            q=dw(va-4)
            if q in C: V[va]=q
    return C,V
n1=census(0x7f9598,True,True); p('NC1 wrong type_info vftable 0x7f9598 -> vtables',len(n1[1]),'(expect 0)')
n2=census(TIVFT,False,True);  p('NC2 drop sig==0 -> COLs',len(n2[0]),'vtables',len(n2[1]))
n3=census(TIVFT,True,False);  p('NC3 drop COL/TD check -> vtables',len(n3[1]),'(census kept %.2f%%)'%(100*len(VTS)/len(n3[1])))
p('')
p('== M2 symbols.json vs census ==')
SYM=json.load(open('out/reverse/symbols.json'))['classes']
S={k:c for k,c in SYM.items() if c.get('vtable_va')}
main={int(c['vtable_va'],16):k for k,c in S.items()}
p('symbols vtables',len(main),'census',len(VTS),'sym-census',len(set(main)-set(VTS)),'census-sym',len(set(VTS)-set(main)))
sec=sorted(set(VTS)-set(main)); p('secondary vtables',len(sec))
code=B[0x1000:0x1000+0x3df38d]
hits=set()
for i in range(0,len(code)-3):
    v=struct.unpack_from('<I',code,i)[0]
    if v in set(sec): hits.add(v)
p('secondary referenced by a 32-bit immediate in .text:',len(hits),'/',len(sec))
p('')
p('== M3 vfuncs byte verification ==')
ok=0;bad=[]
for k,c in S.items():
    vt=int(c['vtable_va'],16); vfs=[int(x,16) for x in c['vfuncs']]
    got=[dw(vt+4*i) for i in range(len(vfs))]
    if got==vfs: ok+=1
    else: bad.append(k)
p('vfuncs == file bytes: %d/%d  bad %s'%(ok,len(S),bad[:5]))
nc=0
for k,c in list(S.items()):
    vt=int(c['vtable_va'],16); vfs=[int(x,16) for x in c['vfuncs']]
    if [dw(vt+4*i+4) for i in range(len(vfs))]==vfs: nc+=1
p('NC shift+4 matches: %d (expect 0)'%nc)
p('')
p('== M4 COL pairing ==')
mn=mism=0; M=[]
for k,c in S.items():
    vt=int(c['vtable_va'],16); col=int(c['col_va'],16)
    if dw(vt-4)==col: mn+=1
    else: mism+=1; M.append((k,vt,col,dw(vt-4)))
p('dword[vt-4]==col_va: %d ; != %d'%(mn,mism))
p('mismatch col_va offset histogram',dict(sorted(collections.Counter(COLS[c]['off'] for _,_,c,_ in M).items())))
p('mismatch [vt-4] offset histogram',dict(sorted(collections.Counter(COLS[q]['off'] for _,_,_,q in M).items())))
p('mismatch same type_descriptor:',sum(1 for k,vt,c,q in M if COLS[c]['td']==COLS[q]['td']),'/',mism)
p('mismatch [vt-4] is a census COL:',sum(1 for k,vt,c,q in M if q in COLS),'/',mism)
p('all 954 col_va == family min-addr COL:',sum(1 for k,c in S.items() if int(c['col_va'],16)==min(VTS[x] for x in FAM[k])),'/',len(S))
p('all 954 vt == family max-addr vt:',sum(1 for k,c in S.items() if int(c['vtable_va'],16)==FAM[k][-1]),'/',len(S))
ntm=[(k,hex(int(c['vtable_va'],16)),[hex(x) for x in FAM[k]]) for k,c in S.items() if int(c['vtable_va'],16)!=FAM[k][-1]]
p('NOT family-max vtables (%d):'%len(ntm))
for r in ntm: p('   ',r)
p('')
p('== M5 LAW-A (COL offset field == install displacement) ==')
md=Cs(CS_ARCH_X86,CS_MODE_32); md.skipdata=True
ins=[]
for off in range(0,len(code),64*1024):
    for t in md.disasm_lite(code[off:off+64*1024],0x401000+off): ins.append(t)
p('linear insn count',len(ins))
imms={'0x%x'%v:v for v in VTS}
PAT=re.compile(r'^dword ptr \[(\w+)(?: \+ (0x[0-9a-f]+))?\]$')
stores=[]
for i,(a,sz,mnn,op) in enumerate(ins):
    if mnn!='mov' or ', ' not in op: continue
    pp=op.split(', ')
    if len(pp)!=2: continue
    v=imms.get(pp[1])
    if v is None: continue
    m=PAT.match(pp[0])
    if not m: continue
    stores.append((i,a,m.group(1),int(m.group(2),16) if m.group(2) else 0,v))
p('dword-ptr stores of a census vtable:',len(stores),' (excluding esp:',sum(1 for s in stores if s[2]!='esp'),')')
def bias_of(i,reg):
    for k in range(1,11):
        if i-k<0: return None
        a2,s2,m2,o2=ins[i-k]
        if m2=='lea' and o2.startswith(reg+', '):
            mm=re.match(r'^\[(\w+)(?: \+ (0x[0-9a-f]+))?\]$',o2.split(', ')[1])
            if mm and mm.group(1)!=reg: return (mm.group(1),int(mm.group(2),16) if mm.group(2) else 0)
        if m2 in ('add','sub') and o2.startswith(reg+', '):
            try: imm=int(o2.split(', ')[1],16)
            except: return None
            return ('<opaque>',imm if m2=='add' else -imm)
        if m2=='mov' and o2.startswith(reg+','): return ('<opaque>',0)
    return None
GRP=collections.defaultdict(list)
for s in stores:
    if s[2]=='esp': continue
    GRP[(s[1]>>12,s[2],COLS[VTS[s[4]]]['name'])].append(s)
tot=okg=0; viol=[]
for k,g in GRP.items():
    if len(g)<2: continue
    tot+=1
    ds=set(x[3]-COLS[VTS[x[4]]]['off'] for x in g)
    if len(ds)==1: okg+=1
    else: viol.append((k,sorted(ds)))
p('install groups (page,base-reg,family) with >=2 stores: %d ; single-delta: %d ; multi-delta: %d'%(tot,okg,len(viol)))
for v in viol[:6]: p('   violation',v)
MP=sum(1 for k,g in GRP.items() if len(g)>=2 and len(FAM[k[2]])>1)
MPv=[v for v in viol if len(FAM[v[0][2]])>1]
p('LAW-A domain = multi-COL families: groups %d ; violations %d %s'%(MP,len(MPv),MPv[:3]))
p('')
p('== M6 decisive ctor byte windows ==')
def walk(va,n):
    nm,o=sec_of(va)
    for (a,sz,mnn,op) in md.disasm_lite(B[o:o+240],va):
        p('    %08x %-22s %s %s'%(a,B[o+a-va:o+a-va+sz].hex(' '),mnn,op))
        n-=1
        if n<=0: break
for ttl,va,n,vts in (('AbstractClass',0x410198,6,(0x7e1f24,0x7e1f2c,0x7e1f34,0x7e1f50)),
                     ('InfantryClass',0x517acc,4,(0x7eb02c,0x7eb034,0x7eb03c,0x7eb058)),
                     ('BuildingClass',0x43b71f,4,(0x7e3e90,0x7e3e98,0x7e3ea0,0x7e3ebc)),
                     ('DriveLocomotionClass',0x4af5c2,3,(0x7e7e8c,0x7e7eb0,0x7e7f7c))):
    p('  --',ttl,'family (vt, COL, offset):')
    for vt in vts: p('      0x%06x  0x%06x  %d'%(vt,dw(vt-4),COLS[dw(vt-4)]['off']))
    walk(va,n)
p('')
p('== M7 .detour (B line) ==')
pat=struct.pack('<I',0x727444); pos=[];s=0
while True:
    j=B.find(pat,s)
    if j<0: break
    pos.append(j); s=j+1
p('image-wide little-endian 0x727444:',len(pos),[hex(x) for x in pos])
hd=[struct.unpack_from('<I',B,0x497000+4*i)[0] for i in range(16)]
p('.detour 16 dwords:',[hex(x) for x in hd])
p('rec size',hd[0],'tag',hex(hd[1]),'lo',hex(hd[2]),'hi',hex(hd[3]))
p('payload MZ at fileoff 0x497040:',B[0x497040:0x497044].hex(' '),'e_lfanew',hex(struct.unpack_from('<I',B,0x497040+0x3c)[0]),
  'sig there',B[0x497040+0x108:0x497040+0x10c].hex(' '))
strs=[(0x497040+m.start(),m.group().decode('latin1')) for m in re.finditer(rb'[ -~]{6,}',B[0x497080:0x497000+0x2718])]
p('embedded ascii runs >=6:',len(strs),'first 6:',strs[:6])
xtxt=sum(1 for i in range(0x1000,0x1000+0x3df38d-3) if struct.unpack_from('<I',B,i)[0]==0x727444)
p('.text occurrences of 0x727444:',xtxt)
nc44=sum(1 for i in range(0,len(B)-3) if struct.unpack_from('<I',B,i)[0]==0x44)
p('NC u32 0x44 image-wide:',nc44)
p('dwords in payload pointing into [0x793000,0x793000+0x2718):',
  sum(1 for i in range(0x497040,0x497000+0x2718-3,4) if 0x793000<=struct.unpack_from('<I',B,i)[0]<0x793000+0x2718))
p('F4 0x40f0e0 appears as dword:', [hex(i) for i in range(0,len(B)-3) if struct.unpack_from('<I',B,i)[0]==0x40f0e0])
p('F10 0x793000 appears as dword:', [hex(i) for i in range(0,len(B)-3) if struct.unpack_from('<I',B,i)[0]==0x793000])
open('_r275/MAIN_out.txt','w').write('\n'.join(OUT)+'\n')
print('[wrote _r275/MAIN_out.txt]')
