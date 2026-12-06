import json,struct,collections,re,hashlib,sys
sys.path.insert(0,'_r275')
from common import B,SECS,TIVFT,sec_of,dw,raw_span
print('IMAGE_SHA256',hashlib.sha256(B).hexdigest()); print('IMAGE_BYTES',len(B))
name_re=re.compile(rb'^\.\?A[VU][A-Za-z0-9_@?$<>,\-]*\x00')
def tdname(td,tiv=TIVFT):
    nm,o=sec_of(td)
    if o is None or o+0xd0>len(B): return None
    if struct.unpack_from('<I',B,o)[0]!=tiv: return None
    if not name_re.match(B[o+8:o+8+200]): return None
    return B[o+8:B.find(b'\0',o+8)].decode('ascii')
def core(n):
    n=n[4:] if (n.startswith('.?AV') or n.startswith('.?AU')) else n
    return n[:-2] if n.endswith('@@') else n
def census(tiv=TIVFT, require_sig=True, require_td=True):
    vts={};cols={}
    for sname in ('.rdata','.data'):
        base,span=raw_span(sname)
        for c in range(base,base+span-0x1c,4):
            if require_sig and dw(c)!=0: continue
            td=dw(c+0xc)
            if td is None: continue
            n=tdname(td,tiv) if require_td else None
            if require_td and not n: continue
            cols[c]=(td,n)
        for va in range(base,base+span-4,4):
            v0=dw(va)
            if v0 is None or sec_of(v0)[0]!='.text': continue
            if require_td:
                p=dw(va-4)
                if p in cols: vts[va]=(p,cols[p][1])
            else:
                vts[va]=(dw(va-4),'')
    return vts,cols

vts,cols=census()
print('\n=== CENSUS ===')
print('COLs',len(cols),' vtable_candidates',len(vts),' distinct_names',len(set(n for _,n in vts.values())))
print('per-name vtable histogram',dict(sorted(collections.Counter(collections.Counter(n for _,n in vts.values()).values()).items())))

print('\n=== NEGATIVE CONTROLS ===')
v2,_=census(tiv=0x7f9598); print('NC1 wrong type_info vftable 0x7f9598 -> vtables',len(v2),'(expect 0)')
v3,c3=census(require_sig=False); print('NC2 drop sig==0 -> COLs',len(c3),'vtables',len(v3))
v4,c4=census(require_td=False); print('NC3 drop COL/TD check (every .text-pointing dword) -> vtables',len(v4),'(census kept %d = %.1f%%)'%(len(vts),100*len(vts)/len(v4)))

d=json.load(open('out/reverse/symbols.json')); cl=d['classes']
sym={int(c['vtable_va'],16):k for k,c in cl.items() if c.get('vtable_va')}
print('\n=== symbols.json vs census ===')
print('sym',len(sym),'census',len(vts),'sym-census',len(set(sym)-set(vts)),'census-sym',len(set(vts)-set(sym)))
extra=set(vts)-set(sym)
code=B[0x1000:0x1000+0x3df38d]
hits=set()
for i in range(0,len(code)-3):
    v=struct.unpack_from('<I',code,i)[0]
    if v in extra: hits.add(v)
print('secondary vtables',len(extra),'referenced by .text imm32:',len(hits),'/',len(extra))

print('\n=== COL back-pointer vs symbols.json col_va ===')
ok=0;mis=[]
for k,c in cl.items():
    if not c.get('vtable_va'): continue
    vt=int(c['vtable_va'],16);col=int(c['col_va'],16)
    if dw(vt-4)==col: ok+=1
    else: mis.append((k,vt,col,dw(vt-4)))
print('match',ok,'mismatch',len(mis))
print('mismatch col_va offset-field:',dict(collections.Counter(dw(c+4) for _,_,c,_ in mis)))
print('mismatch [vt-4] offset-field:',dict(collections.Counter(dw(dw(v-4)+4) for _,v,_,_ in mis)))
print('mismatch same pTD:',sum(1 for k,vt,col,p in mis if dw(col+0xc)==dw(p+0xc)),'/',len(mis),
      'same pCHD:',sum(1 for k,vt,col,p in mis if dw(col+0x10)==dw(p+0x10)),'/',len(mis))
print('mismatch [vt-4] IS a census COL:',sum(1 for k,vt,col,p in mis if p in cols),'/',len(mis))
print('mismatch col_va IS a census COL:',sum(1 for k,vt,col,p in mis if col in cols),'/',len(mis))
fam=collections.defaultdict(list)
for v,(p,n) in vts.items(): fam[core(n)].append(v)
print('mismatch family-size histogram',dict(sorted(collections.Counter(len(fam[k]) for k,*_ in mis).items())))
print('match    family-size histogram',dict(sorted(collections.Counter(len(fam[k]) for k,c in cl.items() if c.get('vtable_va') and dw(int(c['vtable_va'],16)-4)==int(c['col_va'],16)).items())))

print('\n=== B line recompute ===')
pat=struct.pack('<I',0x727444); pos=[];s=0
while True:
    j=B.find(pat,s)
    if j<0: break
    pos.append(j); s=j+1
print('u32 0x727444 occurrences',len(pos),[hex(x) for x in pos])
print('.detour raw header 16B',B[0x497000:0x497010].hex(' '))
r=[struct.unpack_from('<I',B,0x497000+4*i)[0] for i in range(4)]
print('rec dwords',[hex(x) for x in r])
print('embedded sig @fileoff 0x497040:',B[0x497040:0x497044].hex(' '))
e=struct.unpack_from('<I',B,0x497040+0x3c)[0]
print('e_lfanew',hex(e),'sig there',B[0x497040+e:0x497040+e+4].hex(' '))
print('nonzero bytes in .detour [0x40,0x2718):',sum(1 for x in B[0x497040:0x497000+0x2718] if x),'of',0x2718-0x40)
print('nonzero bytes in .detour [0x10,0x40):',B[0x497010:0x497040].hex(' '))
print('.text u32 0x727444 count:',sum(1 for i in range(0x1000,0x1000+0x3df38d-3) if struct.unpack_from('<I',B,i)[0]==0x727444))
print('NC: u32 0x44 count in whole image:',len([1 for i in range(0,len(B)-3) if struct.unpack_from('<I',B,i)[0]==0x44]))
