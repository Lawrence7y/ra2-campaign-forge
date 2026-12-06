#!/usr/bin/env python3
# R256-A1 independent recompute. Read-only. Run: python3 _r256_r17/a1/verify_all.py (cwd=repo root)
import json,struct,re,collections,random,time
import pefile,capstone
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
S={s.Name.rstrip(b'\x00').decode():(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData) for s in pe.sections}
tva,tvsz,traw=S['.text']; tx=data[traw:traw+tvsz]
rva,rvsz,rraw=S['.rdata']; dva,dvsz,draw=S['.data']
def off(va):
    for v0,vs,pr in S.values():
        if v0<=va<v0+vs: return pr+va-v0
def d32(va):
    o=off(va)
    return struct.unpack_from('<I',data,o)[0] if o is not None and o+4<=len(data) else 0
intext=lambda x: tva<=x<tva+tvsz
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
m7=json.load(open('_r255_r17/m7.json')); m8=json.load(open('_r256_r17/m8_sites.json'))
m2=json.load(open('_r256_r17/m2_stores.json')); m5=json.load(open('_r256_r17/m5_viol.json'))
m9=json.load(open('_r256_r17/m9_composite.json'))
vo={e['V']:e['voff'] for e in m7}
nz=[e for e in m7 if e['voff']!=0]; z=[e for e in m7 if e['voff']==0]
print('### C12 vtable recensus')
cand=[]; va=rva
while va+8<rva+rvsz:
    n=0; p=va
    while intext(d32(p) or 0): n+=1; p+=4
    if n>=1:
        col=d32(va-4)
        if col is not None and (dva<=col<dva+dvsz or rva<=col<rva+rvsz) and d32(col)==0:
            t=d32(col+0xC) or 0
            if t and (intext(t)==False) and (dva<=t<dva+dvsz or rva<=t<rva+rvsz): cand.append((va,n))
        va=p
    else: va+=4
sm={c[0] for c in cand}; s7={e['V'] for e in m7}
print(f'  mine={len(cand)} m7={len(m7)} sym_diff={len(sm^s7)} voff0={len(z)} voffnz={len(nz)}')
print('  slots==runlen mismatches',sum(1 for e in m7 if dict(cand).get(e['V'])!=e['slots']),' voff==dword[COL+4]:',sum(1 for e in m7 if d32(e['col']+4)==e['voff']),'/',len(m7))
print('### C1/C2 own linear scan (64KB blocks, restart at straddler)')
pat=re.compile(r'^dword ptr \[([a-z]{2,3})(?: ([+-]) (0x[0-9a-f]+|\d+))?\], (0x[0-9a-f]+)$')
CH=0x10000; pos=0; ninstr=0; st=[]; last=None; t0=time.time()
while pos<len(tx):
    base=tva+pos; buf=tx[pos:pos+CH]; last=None
    for a,sz,m,o in md.disasm_lite(buf,base):
        ninstr+=1; last=a+sz
        if m=='mov':
            g=pat.match(o)
            if g and int(g.group(4),16) in vo:
                d=0 if g.group(2) is None else (int(g.group(3),16) if g.group(2)=='+' else -int(g.group(3),16))
                st.append((a,g.group(1),d,int(g.group(4),16)))
    if last is None: pos+=1
    else: pos += (last-base) if last<base+len(buf) else CH
print(f'  ninstr={ninstr} (m1={json.load(open("_r256_r17/m1_sweep.json"))["ninstr"]}) stores_imm={len(st)} esp={sum(1 for s in st if s[1]=="esp")} nonesp={sum(1 for s in st if s[1]!="esp")} t={time.time()-t0:.1f}s')
print(f'  m8 total={len(m8)} esp={sum(1 for r in m8 if r["reg"]=="esp")} nonesp={sum(1 for r in m8 if r["reg"]!="esp")} imm-src={sum(1 for r in m8 if r["src"].startswith("imm:"))} reg-src={sum(1 for r in m8 if r["src"].startswith("reg:"))}')
print('### C3 capstone render threshold')
for v in (9,10,0x5518):
    for i in md.disasm(bytes.fromhex('c7 86'+struct.pack('<i',v).hex()+'00000000'),0x400000): print('  disp',v,'->',i.op_str)
p2=re.compile(r'([+-])\s*(0x[0-9a-fA-F]+|\d+)\s*$')
d2=sum(1 for a,s,i in m2 if (lambda m: m and not m.group(2).startswith('0x'))(p2.search(s)))
h2=sum(1 for a,s,i in m2 if (lambda m: m and m.group(2).startswith('0x'))(p2.search(s)))
dec_disp=sum(1 for r in st if r[2] not in (0,) and r[2]<10)
print(f'  m2 decimal-token={d2} hex-token={h2} ; my-scan records with 1<=disp<10: {dec_disp}')
print('  tables failing under 0x-only parser:',sum(1 for e in nz if not any(d>=10 and d==e['voff'] for d in [s[2] for s in st if s[3]==e['V']])))
print('### C4 / C6 / C11 decomposition')
per=collections.defaultdict(list); nesp=collections.defaultdict(list)
for r in m8:
    per[r['imm']].append(r['disp'])
    if r['reg']!='esp': nesp[r['imm']].append(r['disp'])
hn=[e for e in nz if e['voff'] in per.get(e['V'],[])]
print(f'  C4 nz={len(nz)} hit={len(hn)} {100*len(hn)/len(nz):.2f}% miss={[hex(e["V"]) for e in nz if e["voff"] not in per.get(e["V"],[])]}')
hz=[e for e in z if 0 in per.get(e['V'],[])]
print(f'  C6 z={len(z)} hit0={len(hz)} {100*len(hz)/len(z):.2f}%')
nos=[e for e in z if not per.get(e['V'])]
esponly=[e for e in z if per.get(e['V']) and all(d=='esp' for d in [r['reg'] for r in m8 if r['imm']==e['V']])]
zn=[e for e in z if nesp.get(e['V'])]; zn_h=sum(1 for e in zn if 0 in nesp[e['V']])
print(f'  z split: no-site={len(nos)} esp-only={len(esponly)} with-non-esp={len(zn)} -> disp0 {zn_h}/{len(zn)} = {100*zn_h/len(zn):.2f}%')
print(f'  nz with non-esp sites {sum(1 for e in nz if nesp.get(e["V"]))}/{len(nz)} ; nz hit(non-esp only) {sum(1 for e in nz if e["voff"] in nesp.get(e["V"],[]))}')
print('### C7/C8 permutation controls')
vn=[e['voff'] for e in nz]
random.seed(20261117); r7=[round(100*sum(1 for e,v in zip(nz,random.sample(vn,len(vn))) if v in per.get(e['V'],[]))/len(nz),2) for _ in range(10)]
print('  nz shuffle10',r7,'mean %.2f'%(sum(r7)/10))
def cov(d): return sum(1 for e in nz if e['voff']+d in per.get(e['V'],[]))
print(f'  offsets +1={cov(1)} +2={cov(2)} +4={cov(4)} +8={cov(8)} -4={cov(-4)} ({100*cov(-4)/len(nz):.2f}%) -8={cov(-8)}')
print('  m5 viol=={voff in (4,8) and has disp0}:',{e['V'] for e in nz if e['voff'] in (4,8) and 0 in per.get(e['V'],[])}=={int(x,16) for x in m5['viol']})
print('### C5 lea backtrack for the 4 misses')
for V in (0x7e2288,0x7eb03c,0x7f5200,0x7f5c54):
    rs=sorted([r for r in m9['recs'] if r['imm']==V and r.get('cls')=='bias'],key=lambda r:r['a'])
    r=rs[0]; reg=r['reg']; salo=max(tva,r['a']-0x200); lea=None
    for i in md.disasm(tx[salo-tva:r['a']-tva],salo):
        if i.mnemonic=='lea' and i.op_str.startswith(reg+','): lea=i
    print(f'  V={V:#x} voff={vo[V]} store@{r["a"]:#x} {r["raw"]} | lea@{lea.address:#x} {lea.bytes.hex(" ")} "{lea.op_str}" bias={r["bias"]}')
print('### C9 0x5518 refs')
hits=[]; i=tx.find(b'\x18\x55\x00\x00')
while i>=0: hits.append(tva+i); i=tx.find(b'\x18\x55\x00\x00',i+1)
out=[]
for h in hits:
    for back in range(10,-1,-1):
        s=h-back
        if s<tva: continue
        g=None
        for ins in md.disasm(tx[s-tva:s-tva+16],s):
            if ins.address==s: g=ins
            break
        if g and s+g.size>h and g.size<=10 and g.mnemonic in ('mov','lea'): out.append((h,g)); break
print('  .text count',len(hits),[(hex(h),hex(g.address),g.mnemonic+' '+g.op_str) for h,g in out])
ri=data.find(b'\x18\x55\x00\x00',rraw); rc=[]
while ri>=0:
    v=rva+ri-rraw
    if v<rva+rvsz: rc.append(v)
    ri=data.find(b'\x18\x55\x00\x00',ri+1)
print('  .rdata count',len(rc),[hex(x) for x in rc])
print('### C10 slots')
for t in (0x7e195c,0x7edfac,0x7f108c,0x7e1fbc):
    e=[x for x in m7 if x['V']==t][0]
    print(f'  V={t:#x} voff={e["voff"]} slots={e["slots"]} COL={e["col"]:#x} COL+4={d32(e["col"]+4)} slot0={d32(t):#x} bytes0={data[off(d32(t)):off(d32(t))+8].hex(" ")}')
print('  refs to 0x6d1770 as imm32 in .text:',tx.count(struct.pack('<I',0x6d1770)))
print('### m2 vs m8 discrepancy')
s2={a:(s,i) for a,s,i in m2}; s8={r['a'] for r in m8}
odd=[a for a in s2 if a not in s8]
print('  m2-only',len(odd),'absolute-addr form',sum(1 for a in odd if re.fullmatch(r'0x[0-9a-f]+',s2[a][0])),
      'negative-disp',sum(1 for a in odd if re.search(r'- \d+$',s2[a][0])),
      'other',[s2[a][0] for a in odd if not re.fullmatch(r'0x[0-9a-f]+',s2[a][0]) and not re.search(r'- \d+$',s2[a][0])])
print('  m8-only',len(s8-{a for a,_,_ in m2}),'all reg-src:',all(r['src'].startswith('reg:') for r in m8 if r['a'] not in s2))
print('  m9 miss list',m9['miss'],'-> that table voff',vo.get(0x7ea7f4),'disps',sorted(set(per[0x7ea7f4])))
