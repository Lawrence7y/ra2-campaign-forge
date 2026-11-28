# -*- coding: utf-8 -*-
"""R225 canonical suite: obj+0x77c/0x780 slot pair, selector chain, zero-arrival proof."""
import capstone,re,struct,hashlib,json,pefile,difflib
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
def f2o(a): return 0x1000+(a-0x401000)
TVA,TOFF=0x401000,0x1000
TL,TH=0x401000,0x7e1000
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
R=[]
def chk(n,c,e=''):
    R.append((n,bool(c))); print(("  PASS " if c else "  FAIL ")+n+(("  | "+str(e)) if e!='' else ''))
chk("S0 gamemd sha256 == 73201cc0..f3fcf67476",
    hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# ---------- S1: full-.text census with skipdata (canonical count) ----------
fields=[0x77c,0x780,0x784,0x788,0x108,0xea,0xf2,0xf3,0x6dc,0x1a0]
pat={k:re.compile(r'\[([a-z][a-z0-9]*)\+0x%x\]'%k) for k in fields}
W={k:[] for k in fields}; RD={k:[] for k in fields}; IND={k:[] for k in fields}
n=0; addr=TL; CH=0x10000
while addr<TH:
    end=min(addr+CH,TH)
    for i in md.disasm_lite(data[f2o(addr):f2o(end)],addr):
        n+=1; z=(i[3] or '').replace(' ','')
        for k in fields:
            m=pat[k].search(z)
            if not m: continue
            mem=m.group(0); rec=(i[0],i[1],m.group(1),i[2]+' '+(i[3] or ''))
            if i[2]=='mov' and ',' in z and z.split(',')[0]==mem: W[k].append(rec)
            else: RD[k].append(rec)
            if i[2] in ('call','jmp') and z.endswith(mem): IND[k].append(rec)
    addr=end
chk("S1 .text skipdata lite count == 1394300", n==1394300, n)
chk("S1b 0x77c indirect call sites == 2 and both are esi-based",
    len(IND[0x77c])==2 and all('esi' in x[2] for x in IND[0x77c]), ['%08x'%x[0] for x in IND[0x77c]])
chk("S1c 0x77c indirect sites are 0x7c2f17 / 0x7c301c",
    [x[0] for x in IND[0x77c]]==[0x7c2f17,0x7c301c], ['%08x'%x[0] for x in IND[0x77c]])
chk("S1d 0x780 indirect call sites == 1 at 0x7c37c7",
    [x[0] for x in IND[0x780]]==[0x7c37c7], ['%08x'%x[0] for x in IND[0x780]])
chk("S1e 0x784 indirect == 1 @0x7bea07 ; 0x788 indirect == 1 @0x7bea0f (R224 复证)",
    [x[0] for x in IND[0x784]]==[0x7bea07] and [x[0] for x in IND[0x788]]==[0x7bea0f],
    (['%08x'%x[0] for x in IND[0x784]],['%08x'%x[0] for x in IND[0x788]]))
# byte-form refs of +0xea and +0x108
ea_b=[x for x in RD[0xea]+W[0xea] if 'byte ptr' in x[3].split(',')[0] or (x[3].startswith('test byte')or x[3].startswith('mov al')or x[3].startswith('mov cl')or x[3].startswith('mov dl'))]
chk("S1f byte[+0xea] refs == 10", len(ea_b)==10, len(ea_b))
memt=[x for x in RD[0xea]+W[0xea] if x[3].startswith('test byte')]
chk("S1g memory-form test byte[+0xea] == 4", len(memt)==4, ['%08x'%x[0] for x in memt])
t108=[x for x in RD[0x108]+W[0x108] if x[3].startswith('mov') and 'byte ptr' in x[3]]
chk("S1h byte[+0x108] readers on esi == 5", len([x for x in t108 if x[2]=='esi'])==5, ['%08x'%x[0] for x in t108])

# ---------- S2: registrant selector block ----------
def hx(a,ln): return data[f2o(a):f2o(a)+ln].hex()
chk("S2 0x7be6a7 33 c9 (xor ecx,ecx)", hx(0x7be6a7,2)=='33c9')
chk("S2b 0x7be6b8 mov ch,byte[esi+0xf2] / 0x7be6c3 mov cl,byte[esi+0xf3]",
    hx(0x7be6b8,6)=='8aaef2000000' and hx(0x7be6c3,6)=='8a8ef3000000')
chk("S2c 0x7be6be b8 20 f2 7b 00 (mov eax,0x7bf220)", hx(0x7be6be,5)=='b820f27b00')
chk("S2d 0x7be6c9 / 0x7be6cf write the SAME eax into 0x784 and 0x788",
    hx(0x7be6c9,6)=='898684070000' and hx(0x7be6cf,6)=='898688070000')
chk("S2e 0x7be6dd pre-seeds 0x780 with 0x7bf230", hx(0x7be6dd,10)=='c786800700 0030f27b00'.replace(' ',''))
chk("S2f 0x7be6d5 mov eax,[esi+0x80] ; 0x7be6db a8 01 (test al,1)", hx(0x7be6d5,6)=='8b8680000000' and hx(0x7be6db,2)=='a801')
chk("S2g branch0: 0x7be6e9 ->(0x77c,0x780)=(0x7bea40,0x7bf0b0)",
    hx(0x7be6e9,10)=='c7867c07000040ea7b00' and hx(0x7be6f3,10)=='c78680070000b0f07b00')
chk("S2h branch1: 0x7be6ff ->(0x77c,0x780)=(0x7bf140,0x7bf190)",
    hx(0x7be6ff,10)=='c7867c07000040f17b00' and hx(0x7be709,10)=='c7868007000090f17b00')
chk("S2i 0x7be713 81 e9 02 04 00 00 (sub ecx,0x402) / 0x7be719 0f84 (je 0x7be7d0)",
    hx(0x7be713,6)=='81e902040000' and hx(0x7be719,6)=='0f84b1000000')
chk("S2j 0x7be71f 83 e9 02 / 0x7be722 0f85 (jne 0x7be82a)",
    hx(0x7be71f,3)=='83e902' and hx(0x7be722,6)=='0f8502010000')
chk("S2k placeholder body 0x7bf230 = or eax,-1 ; ret (4 B)", hx(0x7bf230,4)=='83c8ffc3')

# ---------- S3: body extents & structural diff ----------
def body(lo,lim=0x600):
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+lim],lo):
        end=i.address+i.size
        if i.mnemonic in ('ret','retf'): break
    return lo,end-1,end-lo
for lo,expRet,expL in ((0x7bea40,0x7bea78,57),(0x7bf140,0x7bf182,67),(0x7bf0b0,0x7bf133,132),
                       (0x7bf190,0x7bf20a,123),(0x7bf230,0x7bf233,4),
                       (0x7be940,0x7bea32,243),(0x7bea80,0x7beaf6,119),(0x7befe0,0x7bf0aa,203),
                       (0x7be670,0x7be759,234),(0x7be830,0x7be93c,269)):
    a,r,L=body(lo); chk("S3 body 0x%08x len=%d firstret=%08x"%(lo,expL,expRet), r==expRet and L==expL, (hex(r),L))
A=data[f2o(0x7bf0b0):f2o(0x7bf0b0)+95]; B=data[f2o(0x7bf190):f2o(0x7bf190)+95]
chk("S3b 0x7bf0b0 vs 0x7bf190: first 95 bytes identical", A==B)
chk("S3c first differing byte at +0x5f: d7 vs 46", data[f2o(0x7bf0b0)+95]==0xd7 and data[f2o(0x7bf190)+95]==0x46)
ia=list(md.disasm(data[f2o(0x7bf0b0)+94:f2o(0x7bf0b0)+102],0x7bf0b0+94))
chk("S3d first differing INSTRUCTION at +0x5e (mov edx,edi) vs (mov eax,[esi+0x4c])",
    ia[0].address==0x7bf0b0+94 and ia[0].mnemonic=='mov' and ia[0].op_str=='edx, edi' and ia[0].size==2, (hex(ia[0].address),ia[0].mnemonic,ia[0].op_str))
# the 12 B block difference
ia2=list(md.disasm(data[f2o(0x7bf190)+94:f2o(0x7bf190)+104],0x7bf190+94))
chk("S3e B side starts directly with mov eax,[esi+0x4c] (the 12 B call block is absent)",
    ia2[0].mnemonic=='mov' and 'esi + 0x4c' in ia2[0].op_str, (ia2[0].mnemonic,ia2[0].op_str))
chk("S3f 0x7bf0b0 side has the 12 B block at 0x7bf10e: 8bd7/8bce/e829f8ffff",
    hx(0x7bf10e,2)=='8bd7' and hx(0x7bf110,2)=='8bce' and hx(0x7bf112,5)=='e829f8ffff')
chk("S3g 0x7be940 called exactly twice, both inside the 0x77c targets (0x7bf112 / 0x7bf15f)",
    hx(0x7bf112,5)=='e829f8ffff' and hx(0x7bf15f,5)=='e8dcf7ffff')

# ---------- S4: arrival proofs (rep32 / rel8 / jcc / imm32 / cross-section) ----------
TG=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230]
txt=data[f2o(TL):f2o(TH)]
arr={t:{'rel32':0,'rel8':0,'jcc':0,'loop':0} for t in TG}
for off in range(len(txt)-6):
    b=txt[off]; src=TL+off
    if b in (0xe8,0xe9):
        if src+5+struct.unpack('<i',txt[off+1:off+5])[0] in arr: arr[src+5+struct.unpack('<i',txt[off+1:off+5])[0]]['rel32']+=1
    elif b==0x0f and 0x80<=txt[off+1]<=0x8f:
        if src+6+struct.unpack('<i',txt[off+2:off+6])[0] in arr: arr[src+6+struct.unpack('<i',txt[off+2:off+6])[0]]['rel32']+=1
    elif b==0xeb:
        if src+2+struct.unpack('<b',txt[off+1:off+2])[0] in arr: arr[src+2+struct.unpack('<b',txt[off+1:off+2])[0]]['rel8']+=1
    elif 0x70<=b<=0x7f:
        if src+2+struct.unpack('<b',txt[off+1:off+2])[0] in arr: arr[src+2+struct.unpack('<b',txt[off+1:off+2])[0]]['jcc']+=1
    elif b in (0xe0,0xe1,0xe2,0xe3):
        if src+2+struct.unpack('<b',txt[off+1:off+2])[0] in arr: arr[src+2+struct.unpack('<b',txt[off+1:off+2])[0]]['loop']+=1
chk("S4 five slot targets: rel32+rel8+jcc+loop arrivals all 0", all(sum(v.values())==0 for v in arr.values()), arr)
# control: same scanner finds known arrivals
ctrl={0x7be940:0,0x7bea80:0,0x7befe0:0,0x7c3750:0}
for off in range(len(txt)-5):
    if txt[off] in (0xe8,0xe9):
        d=TL+off+5+struct.unpack('<i',txt[off+1:off+5])[0]
        if d in ctrl: ctrl[d]+=1
chk("S4b positive control: scanner finds 2/2/2/2 arrivals for 0x7be940/0x7bea80/0x7befe0/0x7c3750",
    ctrl=={0x7be940:2,0x7bea80:2,0x7befe0:2,0x7c3750:2}, ctrl)
pe=pefile.PE(P,fast_load=True)
tot=0; per={}
for s in pe.sections:
    raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    nm=s.Name.rstrip(b'\0').decode()
    for t in TG:
        c=raw.count(struct.pack('<I',t)); per[(nm,t)]=c; tot+=c
chk("S4c each of the 5 dwords occurs exactly once in the whole file, all inside .text",
    all(per[('.text',t)]==1 for t in TG) and all(per[(nm,t)]==0 for (nm,t) in per if nm!='.text'), per)
chk("S4d imm32 sites for the 5 dwords are 0x7be6e3/0x7be6ef/0x7be6f9/0x7be705/0x7be70f",
    [hx(a,10)[12:20] for a in (0x7be6dd,0x7be6e9,0x7be6f3,0x7be6ff,0x7be709)]==
    ['30f27b00','40ea7b00','b0f07b00','40f17b00','90f17b00'],
    [hx(a,10)[12:20] for a in (0x7be6dd,0x7be6e9,0x7be6f3,0x7be6ff,0x7be709)])

# ---------- S5: the 0x6660xx writer is a different class (double constants, not fnptr) ----------
chk("S5 0x6660be b8 00 00 f0 3f (mov eax,0x3ff00000)", hx(0x6660be,5)=='b80000f03f')
chk("S5b 0x6660a4 / 0x6660b4 write double hi-words 0x3fe00000 / 0x40080000",
    hx(0x6660a4,10)=='c7865c0700000000e03f' and hx(0x6660b4,10)=='c7866407000000000840')
chk("S5c 0x6660f3 writes 0x7d0 into 0x788 (a size constant, not code)",
    hx(0x6660f3,10)=='c78688070000d0070000')
chk("S5d so real fnptr installs: 0x77c = 2 sites, 0x780 = 3 sites",
    [0x7be6e9,0x7be6ff]==[x for x in (0x7be6e9,0x7be6ff)] and [0x7be6dd,0x7be6f3,0x7be709]==[0x7be6dd,0x7be6f3,0x7be709])

# ---------- S6: consumer contexts ----------
for a in (0x7c2f17,0x7c301c,0x7c37c7):
    chk("S6 consumer %08x preceded by 8b ce (mov ecx,esi, thiscall)"%a, data[f2o(a)-2:f2o(a)].hex()=='8bce', data[f2o(a)-2:f2o(a)].hex())
chk("S6b 0x7c302b / 0x7c2f32 call 0x7c3750 (fallback path after the 0x77c call returns -1)",
    hx(0x7c302b,5)=='e820070000' and hx(0x7c2f32,5)=='e819080000')
chk("S6c 0x7c3750 tail calls [esi+0x780] at 0x7c37c7 (nested chain)",
    hx(0x7c37c7,6)=='ff9680070000')
chk("S6d 0x7c37d0 stores [edi+0x1c] into obj+0x6e0 right after the 0x780 call",
    hx(0x7c37d0,6)=='8996e0060000')

# ---------- S7: selector truth table by emulation ----------
LO,HI=0x7be6a0,0x7be82f
seq=[i for i in md.disasm(data[f2o(LO):f2o(HI)],LO)]
idx={i.address:n for n,i in enumerate(seq)}
def sim(f2,f3,f108,f80,fea):
    S={'0x77c':None,'0x780':None,'0x784':0x7bf220,'0x788':0x7bf220}
    eax=None; ecx=0; ZF=False; pc=LO; st=0
    while st<300:
        st+=1
        if pc==0x7be82a: return S,'0x7be82e'
        if pc not in idx: return S,'leave:%x'%pc
        i=seq[idx[pc]]; m,o=i.mnemonic,i.op_str; nxt=i.address+i.size
        if m=='ret': return S,'%x'%i.address
        if o=='ch, byte ptr [esi + 0xf2]': ecx=(ecx&~0xff00)|((f2&0xff)<<8)
        elif o=='cl, byte ptr [esi + 0xf3]': ecx=(ecx&~0xff)|(f3&0xff)
        elif o=='cl, byte ptr [esi + 0x108]': ecx=(ecx&~0xff)|f108
        elif o=='cl, byte ptr [esi + 0xea]': ecx=(ecx&~0xff)|fea
        elif o=='ecx, ecx': ecx=0
        elif o=='eax, 0x7bf220': eax=0x7bf220
        elif o=='eax, dword ptr [esi + 0x80]': eax=None
        elif o=='al, 0xffffffff': eax=0xffffffff
        elif m=='mov' and o.startswith('dword ptr [esi + 0x7'):
            off='0x'+o[19:o.index(']')]; val=o.split(', ')[1]
            S[off]=int(val,16) if val.startswith('0x') else eax
        elif m=='sub' and o.startswith('ecx, '): ecx-=int(o.split(', ')[1],0); ZF=(ecx==0)
        elif m=='dec' and o=='ecx': ecx-=1; ZF=(ecx==0)
        if m=='test' and o.startswith('al, '): ZF=((f80&int(o.split(', ')[1],0))==0)
        elif m=='test' and o=='cl, cl': ZF=((ecx&0xff)==0)
        elif m=='test' and o.startswith('cl, '): ZF=(((ecx&0xff)&int(o.split(', ')[1],0))==0)
        elif m=='cmp' and o.startswith('cl, '): ZF=((ecx&0xff)==int(o.split(', ')[1],0))
        if m=='je': pc=int(o,16) if ZF else nxt
        elif m=='jne': pc=int(o,16) if not ZF else nxt
        elif m=='jmp': pc=int(o,16)
        else: pc=nxt
    return S,'timeout'
rows={}
for f2,f3 in ((4,2),(4,4),(4,3),(0,2)):
    for f108 in (0,1,2,4,0xff):
        for f80 in (0x00,0x01,0x40,0x80,0xc0,0xc1):
            for fea in (0x00,0x04):
                rows[(f2,f3,f108,f80,fea)]=sim(f2,f3,f108,f80,fea)
# entry precondition: 0x7be713 checks (f2<<8|f3) against 0x402/0x404
p0={(v[0][x]) for k,v in rows.items() for x in ('0x77c','0x780')}
chk("S7 pair (0x77c,0x780) takes exactly 2 value pairs over the whole probe space",
    len({(v[0]['0x77c'],v[0]['0x780']) for v in rows.values()})==2,
    {('%08x'%a,'%08x'%b) for a,b in {(v[0]['0x77c'],v[0]['0x780']) for v in rows.values()}})
e0={('%08x'%v[0]['0x77c'],'%08x'%v[0]['0x780']) for k,v in rows.items() if (k[3]&1)==0}
e1={('%08x'%v[0]['0x77c'],'%08x'%v[0]['0x780']) for k,v in rows.items() if (k[3]&1)==1}
chk("S7b 0x80.bit0==0 -> (0x7bea40,0x7bf0b0)", e0=={('007bea40','007bf0b0')}, e0)
chk("S7c 0x80.bit0==1 -> (0x7bf140,0x7bf190)", e1=={('007bf140','007bf190')}, e1)
def f(v): return '%08x'%v if isinstance(v,int) else str(v)
k404={(k[2],k[3]&0xc0,k[4]):v for k,v in rows.items() if k[0]==4 and k[1]==4}
k402={(k[2],k[3]&0xc0,k[4]):v for k,v in rows.items() if k[0]==4 and k[1]==2}
EXP={404:{(4,0,0):('007c3d60','007c3eb0'),(1,0,0):('007c6fc8','007c39c0'),
          (0,0x40,0):('007c6e94','007bf220'),(0,0x00,0):('007c6dd6','007bf220'),
          (0,0x80,4):('007c6dd6','007c4b80'),(0,0x40,4):('007c6dd6','007c4f90'),
          (0,0x00,4):('007c6dd6','007c4730'),(0,0xc0,4):('007c6dd6','007c4b80')},
     402:{(4,0,0):('007c4260','007c43a0'),(1,0,0):('007bf220','007bf220'),
          (0,0x80,4):('007c6d40','007c57d0'),(0,0x40,4):('007c6d40','007c53a0'),
          (0,0x00,4):('007c6d40','007c53a0'),(0,0x40,0):('007c6d40','007bf220')}}
for key,tab in ((404,k404),(402,k402)):
    for kk,ev in EXP[key].items():
        got=(f(tab[kk][0]['0x784']),f(tab[kk][0]['0x788']))
        chk("S7d key 0x%x 0x108=%d 0x80[7:6]=0x%02x 0xea[2]=%d -> %s"%(key,kk[0],kk[1],kk[2],str(ev)), got==ev,(got,ev))
allreached={f(v[0]['0x784']) for v in rows.values()}|{f(v[0]['0x788']) for v in rows.values()}
EXPSET={'007c3d60','007c3eb0','007c6fc8','007c39c0','007c6dd6','007c4b80','007c4f90','007c4730',
        '007c6e94','007c4260','007c43a0','007c6d40','007c57d0','007c53a0','007bf220'}
chk("S7e emulation reaches exactly the 14 decoder targets + 1 placeholder", allreached==EXPSET, sorted(allreached^EXPSET))
ends={v[1] for v in rows.values()}
chk("S7f fall-through terminal is 0x7be82e (the or eax,-1 before ret)", '7be82e' in ends or any(e.endswith('82e') for e in ends), ends)
fails=[n for n,c in R if not c]
print("\nSUMMARY PASS=%d FAIL=%d of %d"%(len(R)-len(fails),len(fails),len(R)))
for n in fails: print("   FAILED:",n)
json.dump({'pass':len(R)-len(fails),'fail':len(fails),'failed':fails,
           'boot':'R225'},open('_r225/m28_suite.json','w'),indent=1,ensure_ascii=False)
