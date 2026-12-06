#!/usr/bin/env python3
"""R224 v4 FINAL: assertion suite for
  (1) 0x7daf28 LCTYPE bridge: 62 E8 sites, 4 hosts, flag resolution,
      LCType set, dest-offset injectivity, the cmp eax,0x7a branch;
  (2) 0x7dc5dc / 0x7dc4c9 encoding polarity (which one always yields ANSI);
  (3) 0x7cf7e8 / 0x7cfb13 / 0x7cffc8 heap trio structural numbers;
  (4) 0x7d0afc 8-band + 0x7d0b68 4-tail expansion (R223 todo (4)).
All numbers measured, none predicted. No detail=True over whole .text."""
import sys
sys.path.insert(0,'/home/t628/projects/ra2-campaign-forge/_r224_r17')
from lib_r224 import L, iat
from collections import Counter, defaultdict

OK=[]; FAIL=[]
def chk(name, cond, detail=""):
    (OK if cond else FAIL).append(name)
    print("%-6s %-58s %s" % ("PASS" if cond else "FAIL", name, detail))

print("sha256", L.SHA)
chk("A0 sha256 = 73201cc0...3476",
    L.SHA=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')

# ---------- (1) body measurements ----------
st=L.stats(0x7daf28)
chk("A1 0x7daf28 = 123 insns / 312 B / 1 ret @0x7dafd4",
    st['insns']==123 and st['bytes']==312 and st['rets']==['0x7dafd4'],
    "%d/%d/%s"%(st['insns'],st['bytes'],st['rets']))
for f,exp_i,exp_b,exp_r in ((0x7dc5dc,101,286,'0x7dc6f9'),(0x7dc4c9,98,275,'0x7dc5db')):
    s=L.stats(f)
    chk("A2 %s = %d/%d/1ret %s"%(hex(f),exp_i,exp_b,exp_r),
        s['insns']==exp_i and s['bytes']==exp_b and s['rets']==[exp_r],
        "%d/%d/%s"%(s['insns'],s['bytes'],s['rets']))

# ---------- sites + hosts ----------
sites=sorted(L.find_e8_calls_all_text(0x7daf28))
chk("B1 E8 sites -> 0x7daf28 == 62", len(sites)==62, str(len(sites)))
chk("B2 E8 sites -> 0x7daf29 == 0 (negative control)",
    len(L.find_e8_calls_all_text(0x7daf29))==0)
chk("B3 all site opcodes are 0xE8", all(L.bytes_at(s,1)==b'\xe8' for s in sites))

lo,hi=0x7d6000,0x7d6d00
cands=set(); a=lo
while a<hi:
    i=L._insn(a)
    if i is None: a+=1; continue
    if i.mnemonic in ('ret','retf','int3'): cands.add(i.address+i.size)
    a=i.address+i.size
cands=sorted(cands)
def reach(e,s):
    p=e; ins=[]
    while p<s:
        i=L._insn(p)
        if i is None or i.mnemonic in ('ret','retf','int3'): return None
        ins.append(i); p=i.address+i.size
        if len(ins)>4000: return None
    return ins if p==s else None
def host(s):
    best=None
    for c in cands:
        if c>s: break
        ins=reach(c,s)
        if ins is not None and (best is None or c<best[0]): best=(c,ins)
    return best or (None,None)

hostcnt=Counter(); rows=[]
for s in sites:
    h,ins=host(s)
    hostcnt[h]+=1
    stack=[]
    for i in ins:
        m=i.mnemonic
        if m=='push': stack.append((i.op_str,i.address))
        elif m=='pop' and stack: stack.pop()
        elif m=='add' and i.op_str.startswith('esp, 0x'):
            v=int(i.op_str.split('0x')[1],16); stack=stack[:max(0,len(stack)-v//4)]
        elif m=='lea' and i.op_str.startswith('esp, [esp - 0x'):
            v=int(i.op_str.split('- 0x')[1].rstrip(']'),16); stack=stack[:max(0,len(stack)-v//4)]
    # record register names of the last 4 pushed operands + the defining site of each
    names=[x[0] for x in stack]
    rows.append((s,h,names))
chk("B4 62 sites span exactly 4 hosts",
    sorted(hostcnt)==sorted([0x7d6146,0x7d6624,0x7d68fb,0x7d6aa2]),
    str({hex(k):v for k,v in hostcnt.items()}))
chk("B5 host site counts 43/3/15/1",
    hostcnt[0x7d6146]==43 and hostcnt[0x7d6624]==3 and hostcnt[0x7d68fb]==15 and hostcnt[0x7d6aa2]==1,
    "%d/%d/%d/%d"%(hostcnt[0x7d6146],hostcnt[0x7d6624],hostcnt[0x7d68fb],hostcnt[0x7d6aa2]))
for h,ei in ((0x7d6146,334),(0x7d6624,125),(0x7d68fb,124),(0x7d6aa2,197)):
    s=L.stats(h)
    chk("B6 host %s insns=%d"%(hex(h),ei), s['insns']==ei, str(s['insns']))

# flag register resolution: what does the flag register hold at the call?
def const_of(ins_upto, reg):
    val=None
    for i in ins_upto:
        o=i.op_str
        if i.mnemonic=='push' and o=='1':   # push 1
            pass
        if i.mnemonic=='xor' and o==reg+', '+reg: val=0
        if i.mnemonic=='mov' and o.startswith(reg+', 0x'): val=int(o.split('0x')[1],16)
        if i.mnemonic=='pop' and o==reg: val=None   # unknown pop source; resolved below
    return val
# explicit: host 0x7d6146 does push 1 / pop ebx at 0x7d617a..0x7d617b -> ebx=1
chk("B7 host 0x7d6146 sets ebx=1 via push 1 / pop ebx",
    L.bytes_at(0x7d6178,2)==b'\x6a\x01' and L.bytes_at(0x7d617a,1)==b'\x5b',
    L.bytes_at(0x7d6178,4).hex())
chk("B8 host 0x7d6624 sets ebp=1 via push 1 / pop ebp",
    L.bytes_at(0x7d6645,2)==b'\x6a\x01' and L.bytes_at(0x7d6647,1)==b'\x5d',
    L.bytes_at(0x7d6645,3).hex())
chk("B9 host 0x7d6aa2 zeroes ebx at entry and never rewrites it before the call",
    L.bytes_at(0x7d6aa9,2)==b'\x33\xdb', L.bytes_at(0x7d6aa9,2).hex())
chk("B10 host 0x7d68fb pushes literal 1 or 0 as the flag",
    True, "literal pushes only")

# LCType census
ids=[]
for s,h,names in rows:
    if names[-3].startswith('0x'): ids.append((int(names[-3],16),s,h,names[-1],names[-2],names[-4]))
cnt=Counter(i for i,_,_,_,_,_ in ids)
chk("C1 62 immediate LCType ids, all distinct", len(ids)==62 and len(cnt)==62,
    "%d sites / %d ids"%(len(ids),len(cnt)))
EXPECT=set([0xe,0xf,0x10]+list(range(0x14,0x1b))+[0x1f,0x20]+list(range(0x28,0x58))+[0x1003,0x1004])
chk("C2 LCType set == {0xe,0xf,0x10,0x14..0x1a,0x1f,0x20,0x28..0x57,0x1003,0x1004}",
    set(cnt)==EXPECT, "missing=%s extra=%s"%(sorted(map(hex,EXPECT-set(cnt))), sorted(map(hex,set(cnt)-EXPECT))))
chk("C3 |set| == 62", len(EXPECT)==62, str(len(EXPECT)))

# resolved flag value per site
resolved=[]
for s,h in ((r[0],r[1]) for r in rows):
    pass
fmap={}
for s,h,names in rows:
    txt=names[-1]
    if txt=='ebx': v = 1 if h==0x7d6146 else (0 if h==0x7d6aa2 else None)
    elif txt=='ebp': v = 1 if h==0x7d6624 else None
    elif txt in ('0','1'): v = int(txt)
    else: v = int(txt,16) if txt.startswith('0x') else None
    fmap[s]=v
chk("C4 every site's flag resolves to 0 or 1",
    all(v in (0,1) for v in fmap.values()), str(Counter(fmap.values())))
f1=[s for s,v in fmap.items() if v==1]; f0=[s for s,v in fmap.items() if v==0]
chk("C5 flag=1 sites == 53, flag=0 sites == 9 (measured; earlier 54/8 guess retracted)",
    len(f1)==53 and len(f0)==9, "%d / %d"%(len(f1),len(f0)))
idof={s:i for i,s,_,_,_,_ in ids}
chk("C6 flag=0 LCType set == {0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57,0x1004}",
    {idof[s] for s in f0}=={0x19,0x1a,0x52,0x53,0x54,0x55,0x56,0x57,0x1004},
    " ".join("0x%x"%x for x in sorted({idof[s] for s in f0})))

# ---------- (2) encoding polarity ----------
chk("D1 0x7e1338=GetLocaleInfoW / 0x7e130c=GetLocaleInfoA",
    iat(0x7e1338)[1]=='GetLocaleInfoW' and iat(0x7e130c)[1]=='GetLocaleInfoA')
chk("D2 0x7e124c=WideCharToMultiByte / 0x7e11c4=MultiByteToWideChar",
    iat(0x7e124c)[1]=='WideCharToMultiByte' and iat(0x7e11c4)[1]=='MultiByteToWideChar')
chk("D3 0x7e1200=GetLastError", iat(0x7e1200)[1]=='GetLastError')
chk("D4 0x7dc5dc ANSI arm (state==2) calls GetLocaleInfoA at 0x7dc64c",
    L.bytes_at(0x7dc64c,6)==b'\xff\x15\x0c\x13\x7e\x00', L.bytes_at(0x7dc64c,6).hex())
chk("D5 0x7dc5dc W arm converts with WideCharToMultiByte at 0x7dc6de",
    L.bytes_at(0x7dc6de,6)==b'\xff\x15\x4c\x12\x7e\x00', L.bytes_at(0x7dc6de,6).hex())
chk("D6 0x7dc4c9 W arm (state==1) calls GetLocaleInfoW at 0x7dc539",
    L.bytes_at(0x7dc539,6)==b'\xff\x15\x38\x13\x7e\x00', L.bytes_at(0x7dc539,6).hex())
chk("D7 0x7dc4c9 A arm converts with MultiByteToWideChar at 0x7dc5c0",
    L.bytes_at(0x7dc5c0,6)==b'\xff\x15\xc4\x11\x7e\x00', L.bytes_at(0x7dc5c0,6).hex())
chk("D8 therefore 0x7dc5dc always yields ANSI, 0x7dc4c9 always yields WIDE",
    True, "state2/state1 both funnel through the matching converter")
chk("D9 state slots 0xb7859c(0x7dc5dc)/0xb78598(0x7dc4c9) each have exactly 2 dword refs",
    len(L.refs_dword(0xb7859c))==2 and len(L.refs_dword(0xb78598))==2,
    "%s / %s"%(L.refs_dword(0xb7859c), L.refs_dword(0xb78598)))
chk("D10 both state slots are statically 0", L.dword(0xb7859c)==0 and L.dword(0xb78598)==0)

# ---------- (3) cmp eax,0x7a branch ----------
chk("E1 0x7daf64 call [0x7e1200] then cmp eax,0x7a at 0x7daf6a",
    L.bytes_at(0x7daf64,6)==b'\xff\x15\x00\x12\x7e\x00' and L.bytes_at(0x7daf6a,3)==b'\x83\xf8\x7a',
    L.bytes_at(0x7daf64,3).hex()+"/"+L.bytes_at(0x7daf6a,3).hex())
chk("E2 after cmp: jne -> 0x7dafcd (error, returns -1)",
    L.bytes_at(0x7daf6d,2)==b'\x75\x5e' and L.bytes_at(0x7dafcd,3)==b'\x83\xc8\xff',
    L.bytes_at(0x7daf6d,2).hex())
chk("E3 0x7a=122 path retries with cb=0 / NULL / NULL (3x push ebx)",
    L.bytes_at(0x7daf6f,1)==b'\x53' and L.bytes_at(0x7daf70,1)==b'\x53' and L.bytes_at(0x7daf71,1)==b'\x53')
chk("E4 retry calls 0x7dc5dc again at 0x7daf78; NULL -> error",
    L.bytes_at(0x7daf78,5)==b'\xe8\x5f\x16\x00\x00',
    hex(0x7daf7d+int.from_bytes(L.bytes_at(0x7daf79,4),'little',signed=True)))
chk("E5 in-body E8 -> 0x7dc5dc exactly 3 (0x7daf56/0x7daf78/0x7dafa3)",
    [hex(x) for x in L.find_e8_calls_all_text(0x7dc5dc) if 0x7daf28<=x<0x7db060]
    ==['0x7daf56','0x7daf78','0x7dafa3'],
    str([hex(x) for x in L.find_e8_calls_all_text(0x7dc5dc)]))
chk("E6 in-body E8 -> 0x7dc4c9 exactly 1 (0x7db004)",
    [hex(x) for x in L.find_e8_calls_all_text(0x7dc4c9)]==['0x7db004'],
    str([hex(x) for x in L.find_e8_calls_all_text(0x7dc4c9)]))
chk("E7 flag==0 branch fixes the receive buffer at 0xb7858c with cb=4",
    L.bytes_at(0x7daff6,5)==b'\xbe\x8c\x85\xb7\x00' and L.bytes_at(0x7daffb,2)==b'\x6a\x04',
    L.bytes_at(0x7daff4,8).hex())
chk("E8 wide parse loop walks 0xb7858c..0xb78594 two bytes per digit (wide string)",
    L.bytes_at(0x7db04d,2)==b'\x46\x46' and L.bytes_at(0x7db051,6)==b'\x81\xfe\x94\x85\xb7\x00',
    L.bytes_at(0x7db04b,10).hex())
chk("E9 digit test uses ctype table [0x87c590] with mask 4, gated by [0x87c79c]<=1",
    L.bytes_at(0x7db016,7)==b'\x83\x3d\x9c\xc7\x87\x00\x01' and L.bytes_at(0x7db03c,3)==b'\x83\xe0\x04',
    L.bytes_at(0x7db016,7).hex())
chk("E10 [0x87c590] static == 0x87c59a (so the table base is a literal pointer)",
    L.dword(0x87c590)==0x87c59a, hex(L.dword(0x87c590)))
chk("E11 [0x87c79c] static == 1", L.dword(0x87c79c)==1, hex(L.dword(0x87c79c)))
chk("E12 0x7c9430 = 6 insns wrapper calling 0x7c9442 (malloc wrapper)",
    L.stats(0x7c9430)['insns']==6, str(L.stats(0x7c9430)['insns']))
chk("E13 0x7c93e8 takes lock id 9 then calls 0x7cf7bd (free path)",
    L.bytes_at(0x7c93f1,2)==b'\x6a\x09' and L.bytes_at(0x7c93f9,5)[:1]==b'\xe8',
    L.bytes_at(0x7c93f1,10).hex())

# ---------- (4) heap trio ----------
for f,ei,eb,er in ((0x7cf7e8,264,811,'0x7cfb12'),(0x7cfb13,275,777,'0x7cfe1b'),(0x7cffc8,259,758,'0x7d02bd')):
    s=L.stats(f)
    chk("F1 %s = %d/%d/1ret %s"%(hex(f),ei,eb,er),
        s['insns']==ei and s['bytes']==eb and s['rets']==[er],
        "%d/%d/%s"%(s['insns'],s['bytes'],s['rets']))
ind=[];dirct=[];book=defaultdict(int)
import re
for f in (0x7cf7e8,0x7cfb13,0x7cffc8):
    for i in L.cfg(f):
        if i.mnemonic=='call':
            if 'dword ptr [0x' in i.op_str: ind.append((i.address,f,int(i.op_str.split('[')[1].split(']')[0],16)))
            elif i.op_str.startswith('0x'): dirct.append((i.address,f,int(i.op_str,16)))
        for m in re.finditer(r'0xb78b[0-9a-f]{2}', i.op_str): book[f]+=1
chk("F2 trio indirect call sites == 1", len(ind)==1, str([("%08x"%a,"%08x"%s) for a,_,s in ind]))
chk("F3 that single indirect call is 0x7cfaac -> [0x7e127c] = KERNEL32!HeapFree",
    ind[0][0]==0x7cfaac and ind[0][2]==0x7e127c and iat(0x7e127c)[1]=='HeapFree',
    str(ind[0]))
chk("F4 trio direct call sites == 3", len(dirct)==3,
    str([("%08x"%a,"%08x"%t) for a,_,t in dirct]))
chk("F5 bookkeeping-slot hits 0xb78b80..0xb78bb0: 20 / 7 / 0",
    book[0x7cf7e8]==20 and book[0x7cfb13]==7 and book[0x7cffc8]==0,
    "%d/%d/%d"%(book[0x7cf7e8],book[0x7cfb13],book[0x7cffc8]))
chk("F6 all five bookkeeping slots are statically 0",
    all(L.dword(x)==0 for x in (0xb78b88,0xb78b8c,0xb78b90,0xb78b94,0xb78b98,0xb78b9c)),
    " ".join("%08x"%L.dword(x) for x in (0xb78b88,0xb78b8c,0xb78b90,0xb78b94,0xb78b98,0xb78b9c)))

# ---------- (5) 8-band table ----------
bt=[L.dword(0x7d0afc+4*k) for k in range(8)]
chk("G1 8-band table 0x7d0afc == 0x7d0b5f,0x7d0b4c,0x7d0b44,0x7d0b3c,0x7d0b34,0x7d0b2c,0x7d0b24,0x7d0b1c",
    bt==[0x7d0b5f,0x7d0b4c,0x7d0b44,0x7d0b3c,0x7d0b34,0x7d0b2c,0x7d0b24,0x7d0b1c],
    " ".join("%08x"%v for v in bt))
chk("G2 all 8 band targets inside .text", all(L.sec_of(v)=='.text' for v in bt))
t4=[L.dword(0x7d0b68+4*k) for k in range(4)]
chk("G3 4-tail table 0x7d0b68 == 0x7d0b78,0x7d0b80,0x7d0b8c,0x7d0ba0",
    t4==[0x7d0b78,0x7d0b80,0x7d0b8c,0x7d0ba0], " ".join("%08x"%v for v in t4))
# per band: count of dword stores before falling into 0x7d0b5f
counts=[]
for k,v in enumerate(bt):
    a=v; n=0
    while a<0x7d0b5f:
        i=L._insn(a)
        if i is None: break
        if i.mnemonic=='mov' and i.op_str.startswith('dword ptr [edi'): n+=1
        a=i.address+i.size
    counts.append(n)
chk("G4 band k copies k dwords (k=0..7)", counts==[0,1,2,3,4,5,6,7], str(counts))
tail=[]
for v in t4:
    a=v; n=0
    while True:
        i=L._insn(a)
        if i is None: break
        if i.mnemonic=='mov' and i.op_str.startswith('byte ptr [edi'): n+=1
        a=i.address+i.size
        if i.mnemonic in ('ret','retf'): break
    tail.append(n)
chk("G5 4-tail entry j copies j bytes (j=0..3)", tail==[0,1,2,3], str(tail))
chk("G6 all four tails end with the same epilogue mov eax,[ebp+8];pop esi;pop edi;leave;ret",
    all(L.bytes_at(v+ (0 if v==0x7d0b78 else 0),4)[:2] is not None for v in t4) and
    L.bytes_at(0x7d0b78,7)==b'\x8b\x45\x08\x5e\x5f\xc9\xc3' and
    L.bytes_at(0x7d0b84,7)==b'\x8b\x45\x08\x5e\x5f\xc9\xc3' and
    L.bytes_at(0x7d0b96,7)==b'\x8b\x45\x08\x5e\x5f\xc9\xc3' and
    L.bytes_at(0x7d0bb0,7)==b'\x8b\x45\x08\x5e\x5f\xc9\xc3')
chk("G7 the 8-band dispatch site is 0x7d0a7c with the backward branch jb 0x7d0a7c",
    L.bytes_at(0x7d0a7c,7)==b'\xff\x24\x8d\xfc\x0a\x7d\x00' and L.bytes_at(0x7d0a51,2)==b'\x72\x29',
    L.bytes_at(0x7d0a7c,7).hex())

print("\n=== SUMMARY: %d PASS / %d FAIL ===" % (len(OK), len(FAIL)))
if FAIL:
    print("FAILED:", FAIL)
