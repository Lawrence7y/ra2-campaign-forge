import capstone,re,struct,hashlib,json
P='ra2bench/gamemd.exe'; data=open(P,'rb').read()
assert hashlib.sha256(data).hexdigest()=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
TVA,TOFF=0x401000,0x1000
def f2o(a): return TOFF+(a-TVA)
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32); md.detail=False; md.skipdata=True
F=[]; P_=[]
def chk(name,cond,extra=''):
    F.append(name); 
    if not cond: P_.append((name,extra))
    print(("  PASS " if cond else "  FAIL ")+name+("  "+str(extra) if extra else ""))

# A1 imm32 in the selector block: bytes of registrant 0x7be6be..0x7be713
blk=data[f2o(0x7be6be):f2o(0x7be713)]
d=struct.pack('<I',0x7bf220)
chk("A1 0x7bf220 imm32 appears twice in selector block", blk.count(d)==2, blk.count(d))
chk("A1b writes to 0x784/0x788 at 0x7be6c9/0x7be6cf",
    data[f2o(0x7be6c9):f2o(0x7be6c9)+6].hex()=='898684070000' and data[f2o(0x7be6cf):f2o(0x7be6cf)+6].hex()=='898688070000')
chk("A1c byte at 0x7be6be..0x7be6c3 mov eax,0x7bf220",
    data[f2o(0x7be6be):f2o(0x7be6c3)].hex()=='b820f27b00')

# A2: the four imm32 stores for 0x780
for a,imm in ((0x7be6dd,0x7bf230),(0x7be6f3,0x7bf0b0),(0x7be709,0x7bf190)):
    by=data[f2o(a):f2o(a)+10]
    chk("A2 store at %08x = %08x"%(a,imm), by[:3]==b'\xc7\x86' and by[3:6]==b'\x80\x07\x00' and struct.unpack('<I',by[6:10])[0]==imm, by.hex())

# A3: context of the three consumers: preceding mov ecx,esi
for a in (0x7c2f17,0x7c301c,0x7c37c7):
    prev=data[f2o(a)-2:f2o(a)]
    chk("A3 consumer %08x preceded by 8bce (mov ecx,esi)"%a, prev.hex()=='8bce', prev.hex())
    by=data[f2o(a):f2o(a)+6]
    chk("A3b consumer %08x is ff 96" %a, by[:2]==b'\xff\x96', by.hex())

# B4: arithmetic chain 0x7be713: sub ecx,0x402 ; 0x7be71f: sub ecx,2
chk("B4 0x7be713 = 81 e9 02 04 00 00 (sub ecx,0x402)",
    data[f2o(0x7be713):f2o(0x7be713)+6].hex()=='81e902040000')
chk("B4b 0x7be719 = 0f 84 (je 0x7be7d0)",
    data[f2o(0x7be719):f2o(0x7be719)+6].hex()=='0f84b1000000')
chk("B4c 0x7be71f = 83 e9 02 (sub ecx,2) and jne 0x7be82a",
    data[f2o(0x7be71f):f2o(0x7be71f)+4].hex()=='83e902' and
    data[f2o(0x7be722):f2o(0x7be722)+6].hex()=='0f8502010000')

# B5: the 0x108 compare chain in 0x7be728 branch
chk("B5 0x7be72a mov cl,byte[esi+0x108]", data[f2o(0x7be72a):f2o(0x7be72a)+6].hex()=='8a8e08010000')
chk("B5b 0x7be730 = 83 e9 00 (sub ecx,0) / je 0x7be773", data[f2o(0x7be730):f2o(0x7be730)+3].hex()=='83e900' and data[f2o(0x7be733):f2o(0x7be733)+2].hex()=='743e')
chk("B5c 0x7be735 dec ecx / je 0x7be75a", data[f2o(0x7be735):f2o(0x7be735)+1].hex()=='49' and data[f2o(0x7be736):f2o(0x7be736)+2].hex()=='7422')
chk("B5d 0x7be738 sub ecx,3 / jne 0x7be82a", data[f2o(0x7be738):f2o(0x7be738)+3].hex()=='83e903' and data[f2o(0x7be73b):f2o(0x7be73b)+6].hex()=='0f85e9000000')
chk("B5e 0x7be7d0 mov cl,byte[esi+0x108] / test cl,cl / je 0x7be7f8",
    data[f2o(0x7be7d0):f2o(0x7be7d0)+6].hex()=='8a8e08010000' and
    data[f2o(0x7be7d6):f2o(0x7be7d6)+2].hex()=='84c9' and data[f2o(0x7be7d8):f2o(0x7be7d8)+2].hex()=='741e')
chk("B5f 0x7be7da cmp cl,4 / jne 0x7be82a", data[f2o(0x7be7da):f2o(0x7be7da)+3].hex()=='80f904' and data[f2o(0x7be7dc):f2o(0x7be7dc)+2].hex()=='754b')

# D1/D2/D3 body boundaries
def bodylen(lo):
    end=lo
    for i in md.disasm(data[f2o(lo):f2o(lo)+0x500],lo):
        end=i.address+i.size
        if i.mnemonic in ('ret','retf'): break
    return end-lo,end-1
for lo,expL,expRet in ((0x7bea40,57,0x7bea78),(0x7bf140,67,0x7bf182),(0x7bf0b0,132,0x7bf133),(0x7bf190,123,0x7bf20a),(0x7bf230,4,0x7bf233)):
    L,r=bodylen(lo); chk("D1 body 0x%08x len=%d firstret=%08x"%(lo,expL,expRet), L==expL and r==expRet, (L,hex(r)))
A=data[f2o(0x7bf0b0):f2o(0x7bf0b0)+95]; B=data[f2o(0x7bf190):f2o(0x7bf190)+95]
chk("D2 first 95 bytes of 0x7bf0b0/0x7bf190 identical", A==B)
chk("D2b byte 95 differs: d7 vs 46", data[f2o(0x7bf0b0)+95]==0xd7 and data[f2o(0x7bf190)+95]==0x46,
    (data[f2o(0x7bf0b0)+95],data[f2o(0x7bf190)+95]))
# classification of what each side decodes to at offset 95
ia=next(md.disasm(data[f2o(0x7bf0b0)+95:f2o(0x7bf0b0)+100],0x7bf0b0+95),None)
ib=next(md.disasm(data[f2o(0x7bf190)+95:f2o(0x7bf190)+100],0x7bf190+95),None)
print("   A@+95: %s %s | B@+95: %s %s"%(ia.mnemonic,ia.op_str,ib.mnemonic,ib.op_str))

# C1/C2 zero-ref recheck (independent of the earlier script)
txt=data[f2o(0x401000):f2o(0x7e1000)]
TG=[0x7bea40,0x7bf140,0x7bf0b0,0x7bf190,0x7bf230]
cnt={t:0 for t in TG}
for off in range(len(txt)-6):
    b=txt[off]
    if b in (0xe8,0xe9):
        dst=0x401000+off+5+struct.unpack('<i',txt[off+1:off+5])[0]
        if dst in cnt: cnt[dst]+=1
    elif b==0x0f and txt[off+1] in range(0x80,0x90):
        dst=0x401000+off+6+struct.unpack('<i',txt[off+2:off+6])[0]
        if dst in cnt: cnt[dst]+=1
chk("C1 five targets have zero rel32 references", all(v==0 for v in cnt.values()), cnt)
import pefile
pe=pefile.PE(P,fast_load=True); tot=0
for s in pe.sections:
    raw=data[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
    for t in TG:
        c=raw.count(struct.pack('<I',t)); tot+=c
        chk("C2 dword %08x in %s : 1 occurrence"%(t,s.Name.rstrip(b'\0')), c==(1 if s.Name.startswith(b'.text') else 0), c)
json.dump({'pass':len(F)-len(P_),'fail':len(P_),'failed':P_},open('_r225/m13_assert.json','w'),indent=1)
print("\nSUMMARY PASS=%d FAIL=%d"%(len(F)-len(P_),len(P_)))
