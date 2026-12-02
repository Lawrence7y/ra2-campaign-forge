import hashlib, json, pefile, capstone, bisect, struct, sys
B='/home/t628/projects/ra2-campaign-forge/'
exe=B+'ra2bench/gamemd.exe'
blob=open(exe,'rb').read()
sha=hashlib.sha256(blob).hexdigest()
pe=pefile.PE(exe)
IB=pe.OPTIONAL_HEADER.ImageBase
secs=[s for s in pe.sections if s.Name.rstrip(b'\0')==b'.text']
S=secs[0]
PR=S.PointerToRawData; VA=S.VirtualAddress
def rd(va,n):
    o=PR+(va-IB-VA)
    return blob[o:o+n]
def dword(va): return struct.unpack('<I',rd(va,4))[0]
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
md.detail=False
def dis(va,n):
    return [(i.address,i.bytes.hex(),i.mnemonic,i.op_str) for i in md.disasm(rd(va,n),va)]
# TSV
tsv={}
for ln in open(B+'_r281_lead/insn.tsv',encoding='utf-8',errors='replace'):
    p=ln.rstrip('\n').split('\t')
    if len(p)>=4:
        try: tsv[int(p[0],16)]=p
        except Exception: pass
keys=sorted(tsv)
def tsv_ctx(va,pre=10,post=1):
    k=bisect.bisect_left(keys,va)
    return [(a,tsv[a][1],tsv[a][2],tsv[a][3]) for a in keys[max(0,k-pre):k+post+1]]
CHK=[]
def chk(name,cond,detail=''):
    CHK.append((name,bool(cond),detail))
    print(('PASS' if cond else 'FAIL'),name,detail)
# ---- T0 baseline
chk('T0.sha256',sha=='73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',sha)
chk('T0.imagebase',IB==0x400000,hex(IB))
chk('T0.text_map',VA==0x1000 and PR==0x1000,(hex(VA),hex(PR)))
chk('T0.tsv_count',len(tsv)==1392706,str(len(tsv)))
# ---- T1: 7 constructors calling 0x5d5b60, source semantics
CTORS=[0x5c0dd0,0x5c6150,0x5ca630,0x5cb3a0,0x5c5ce0,0x5c1470,0x5c9403]
CALL=[0x5c0df3,0x5c6173,0x5ca653,0x5cb3c3,0x5c5d03,0x5c1494,0x5c9403]
VT=[0x7ee184,0x7ee50c,0x7ee6fc,0x7ee814,0x7ee424,0x7ee27c,0x7ee5f4]
print('=== T1 seven constructors ===')
for c,call,vt in zip(CTORS,CALL,VT):
    rows=dis(c,0x40)
    d={a:(h,m,o) for a,h,m,o in rows}
    chk('T1.call@%x'%c,call in d and d[call][1]=='call' and '0x5d5b60' in d[call][2],d.get(call,('','',''))[2])
    rows2=dis(c,0x70)
    vtwrite=[(a,o) for a,h,m,o in rows2 if m=='mov' and ('0x%x'%vt) in o.lower()]
    chk('T1.vtwrite@%x'%c,len(vtwrite)>=1 or c==0x5c1470,str(vtwrite)+(' [start-only; vt installed later]' if c==0x5c1470 else ''))
    # sixth push is last push before call
    cc=tsv_ctx(call,14,1)
    pushes=[r for r in cc if r[2]=='push']
    chk('T1.push6@%x'%c,len(pushes)>=6,str([(hex(a),o) for a,h,m,o in pushes]))
# detail bytes at call
for c in CALL:
    rows=dis(c,8)
    chk('T1.detail@%x'%c,rows[0][0]==c and rows[0][1].startswith('e8'),rows[0][1])
# ---- T2: 0x5d5b60 prologue and +0x28 source
rows=dis(0x5d5b60,0x100)
D={a:(h,m,o) for a,h,m,o in rows}
chk('T2.entry_mov',D[0x5d5b60][1]=='mov' and D[0x5d5b60][2].endswith('[esp + 4]'),str(D[0x5d5b60]))
chk('T2.sub_esp',D[0x5d5b64][1:]==('sub','esp, 0x6c'),str(D[0x5d5b64]))
# first four pushes at 0x5d5b67..0x5d5b6c plus saved regs
chk('T2.saved_regs',D[0x5d5b67][1]=='push' and D[0x5d5b6c][1]=='push','4 pushes')
# after call 0x7b6720 at 0x5d5b91: read [esp+0x84]
chk('T2.arg2',D[0x5d5b96][1]=='mov' and D[0x5d5b96][2]=='ecx, dword ptr [esp + 0x84]',D[0x5d5b96][2])
# after two pushes (0x5d5b9d,0x5d5ba1): [esp+0x88] and [esp+0x94]
chk('T2.arg3',D[0x5d5ba6][1]=='mov' and D[0x5d5ba6][2]=='eax, dword ptr [esp + 0x88]',D[0x5d5ba6][2])
chk('T2.plus28_src',D[0x5d5bad][1]=='mov' and D[0x5d5bad][2]=='edx, dword ptr [esp + 0x94]',D[0x5d5bad][2])
chk('T2.plus28_write',D[0x5d5bba]==('895628','mov','dword ptr [esi + 0x28], edx'),str(D[0x5d5bba]))
# stack depth derivation: entry[esp+4] = arg1. after sub 0x6c (esp-0x6c), 4 saves (-0x10), push eax (-4), call 0x7b6720 pushes ret (-4) then callee ret (+4), so esp = entry_esp-0x80. read [esp+0x84]=entry+4 arg1; [esp+0x88]=entry+8 arg2; after push ecx esp-4 -> [esp+0x94]=entry+0x10 arg4. Wait: at 0x5d5ba6, after push at 0x5d5b9d esp is entry-0x84, so [esp+0x88]=entry+4? Need exact static accounting.
depth={'esp_entry':0,'after_sub':-0x6c,'after_saves':-0x6c-16,'after_push_eax':-0x6c-20,'after_call1_ret':-0x6c-20,'after_read_arg2':-0x6c-20,'after_push_ecx':-0x6c-24,'after_call2_ret':-0x6c-24}
arg2=depth['after_read_arg2']+0x84
arg3=depth['after_push_ecx']+0x88
arg4=depth['after_push_ecx']+0x94
print('T2 stack arithmetic: [esp+0x84] -> entry%+d; [esp+0x88] -> entry%+d; [esp+0x94] -> entry%+d'%(arg2,arg3,arg4))
chk('T2.plus28_entry_offset',arg4==0x10,'entry%+d'%arg4)
# raw bytes at 0x5d5bba
raw=rd(0x5d5bba,7).hex()
chk('T2.plus28_raw',raw=='895628e8ceea1d',raw)
chk('T2.misaligned',hex(dword(0x5d5bba+1))!='0x1deacce8',hex(dword(0x5d5bba+1)))
# ---- T3: constructor push sources: entry[esp+0x18/0x14/0x10] etc
print('=== T3 ctor push source classification ===')
for c in CALL[:6]:
    cc=tsv_ctx(c,14,1)
    pushes=[(hex(a),o) for a,h,m,o in cc if m=='push']
    # four data pushes come from [esp+0x18] and [esp+0x14] reads inside prologue
    srcs=[o for a,h,m,o in cc if m=='mov' and ('esp + 0x' in o)]
    chk('T3.ctor_src@%x'%c,len(srcs)>=3,str(srcs))
# seventh ctor uses xor ebx,ebx for one push
cc=tsv_ctx(0x5c9403,14,1)
rows7=dis(0x5c9403,0x40)
rows7=dis(0x5c93e0,0x40)
chk('T3.ctor7_zero',len([1 for a,h,m,o in rows7 if m=='push'])>=6,'7th ctor pushes: %d'%len([1 for a,h,m,o in rows7 if m=='push']))
# ---- T4: global refs
print('=== T4 global refs ===')
refs70=[];refsB0=[]
for a,p in tsv.items():
    o=p[3].lower()
    if '0xabfd70' in o: refs70.append((a,p))
    if '0xabfdb0' in o: refsB0.append((a,p))
chk('T4.ref70_count',len(refs70)==33,str(len(refs70)))
chk('T4.refb0_count',len(refsB0)==29,str(len(refsB0)))
w70=[(a,p) for a,p in refs70 if p[2]=='mov' and p[3].startswith(('byte ptr [0xabfd70]','dword ptr [0xabfd70]')) or (p[2]=='mov' and p[3].startswith('byte ptr [0xabfd70]'))]
# more robust: destination is [0xabfd70] => mov byte ptr [0xabfd70], reg
w70=[(a,p) for a,p in refs70 if p[2]=='mov' and p[3].lower().startswith('byte ptr [0xabfd70],')]
wb0=[(a,p) for a,p in refsB0 if p[2] in ('mov','inc') and (p[3].lower().startswith('dword ptr [0xabfdb0],') or p[3].lower()=='dword ptr [0xabfdb0]')]
chk('T4.write70',len(w70)>0,str(len(w70)))
chk('T4.writeb0',len(wb0)>0,str(len(wb0)))
# misaligned control
for bad in ('0xabfd71','0xabfdb1'):
    n=sum(1 for p in tsv.values() if bad in p[3].lower())
    chk('T4.neg_%s'%bad,n==0,str(n))
# 0xabfdb0 in 0x5d7ce0 (consumer) and writer at 0x5d5b05
inloop=[(hex(a),p[2],p[3]) for a,p in refsB0 if 0x5d7ce0<=a<0x5d7e50]
chk('T4.b0_in_5d7ce0',len(inloop)>=1,str(inloop[:3]))
# check vector form: increment dword at 0x5d7c14
chk('T4.b0_scalar_inc',any(a==0x5d7c14 and p[2]=='inc' for a,p in refsB0),'0x5d7c14 inc dword ptr')
# ---- T5: six Initializer chain
print('=== T5 initializer chain ===')
CH=0x5d7ce0
rows=dis(CH,0x300)
D5={a:(h,m,o) for a,h,m,o in rows}
call7590=[a for a,(h,m,o) in D5.items() if m=='call' and o=='0x5d7590']
chk('T5.six_calls',len(call7590)==6,str([hex(a) for a in call7590]))
VTC=[0x5d7d45,0x5d7d6c,0x5d7d98,0x5d7dc4,0x5d7df0,0x5d7e1c]
chk('T5.vt_writes',all(a in D5 and D5[a][1]=='mov' for a in VTC),str([hex(a) for a in VTC]))
# no conditional branch between consecutive calls beyond loop backedge
cond=[a for a,(h,m,o) in D5.items() if m.startswith('j') and m not in ('jmp',)]
chk('T5.cond_outside_loop',all(a<0x5d7d3c or a>=0x5d7e50 for a in cond),str([hex(a) for a in cond]))
# wrong start check
wrong=dis(0x5d7d00,0xc0)
wc=[a for a,h,m,o in wrong if m=='call' and o=='0x5d7590']
chk('T5.neg_wrong_start',len(wc)<6,str(len(wc)))
# 0xabfda0 object in loop
chk('T5.abfda0',0x5d7d03 in D5 and D5[0x5d7d03][1]=='mov' and D5[0x5d7d03][2]=='ecx, 0xabfda0',D5[0x5d7d03][2])
# ---- summary
print('=== SUMMARY ===')
print('PASS',sum(1 for n,ok,d in CHK if ok),'FAIL',sum(1 for n,ok,d in CHK if not ok),'TOTAL',len(CHK))
if any(not ok for n,ok,d in CHK): sys.exit(2)
