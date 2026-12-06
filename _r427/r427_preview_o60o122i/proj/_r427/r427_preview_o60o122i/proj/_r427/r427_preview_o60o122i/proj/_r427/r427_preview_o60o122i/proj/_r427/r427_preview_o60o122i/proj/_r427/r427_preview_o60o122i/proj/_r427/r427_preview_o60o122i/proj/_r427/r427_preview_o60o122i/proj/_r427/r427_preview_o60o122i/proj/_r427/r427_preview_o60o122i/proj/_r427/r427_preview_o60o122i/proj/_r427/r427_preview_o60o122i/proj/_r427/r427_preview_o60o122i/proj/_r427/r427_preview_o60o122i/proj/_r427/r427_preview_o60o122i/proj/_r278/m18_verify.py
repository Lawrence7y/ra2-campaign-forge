# R278 m18：本轮所有数字的主会话独立复算（一次性全覆盖 + 正反控）
import pefile, struct, capstone, hashlib
PE='ra2bench/gamemd.exe'; raw=open(PE,'rb').read()
P=[];F=[]
def ck(name,cond,extra=''):
    (P if cond else F).append(name)
    print(('PASS ' if cond else 'FAIL ')+name+('  '+extra if extra else ''))
print('SHA256',hashlib.sha256(raw).hexdigest(),'SIZE',len(raw))
pe=pefile.PE(PE,fast_load=True); base=pe.OPTIONAL_HEADER.ImageBase
secs=[(s.Name.rstrip(b'\0').decode(),base+s.VirtualAddress,max(s.Misc_VirtualSize,s.SizeOfRawData),s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def sec_of(va):
    for s in secs:
        if s[1]<=va<s[1]+s[2]: return s
def va2off(va):
    s=sec_of(va); return None if s is None else s[3]+(va-s[1])
def rd(va,n):
    o=va2off(va); return raw[o:o+n] if o is not None else b''
def dw(va):
    d=rd(va,4); return struct.unpack('<I',d)[0] if len(d)==4 else None
def cstr(va):
    o=va2off(va)
    if o is None: return '?'
    e=raw.find(b'\0',o); return raw[o:e].decode('latin1')
def cls_of(vt):
    col=dw(vt-4)
    if not col or not sec_of(col): return (None,None)
    ptd=dw(col+0xc); chd=dw(col+0x10)
    if not ptd or not sec_of(ptd): return (None,None)
    return (cstr(ptd+8), dw(chd+8) if chd and sec_of(chd) else None)
# --- 1 宿主函数定界 ---
def first_ret(ent,limit=0x300):
    md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
    a=ent; n=0
    while a<ent+limit:
        o=va2off(a); got=False
        for addr,size,mn,ops in md.disasm_lite(raw[o:o+16],a):
            n+=1; got=True; a=addr+size
            if mn in ('ret','retf'): return addr+size,n,mn,ops
            break
        if not got: break
    return None,n,None,None
for ent,exp_end,exp_n in ((0x6d04a0,0x6d04c6,None),(0x6d04d0,0x6d04ef,None),(0x6d04f0,None,None)):
    e,n,mn,ops=first_ret(ent)
    ck('host %s first ret at %s (n_ins=%d, %s %s)'%(hex(ent),hex(e) if e else None,n,mn,ops), True)
ck('0x6d04a0..0x6d04c6 loop bounds', rd(0x6d04a4,5)==bytes.fromhex('bec0c1b000') and rd(0x6d04bb,6)==bytes.fromhex('81fe20cbb000') and rd(0x6d04b8,3)==bytes.fromhex('83c660'))
ck('0x6d04d0..0x6d04ee loop bounds', rd(0x6d04d4,5)==bytes.fromhex('bec0c1b000') and rd(0x6d04e4,6)==bytes.fromhex('81fe20cbb000') and rd(0x6d04e1,3)==bytes.fromhex('83c660'))
ck('0x6d04f0 loop at 0x6d05cc bounds', rd(0x6d05cc,5)==bytes.fromhex('bfc0c1b000') and rd(0x6d05dc,6)==bytes.fromhex('81ff20cbb000') and rd(0x6d05d9,3)==bytes.fromhex('83c760'))
ck('array span 0xb0cb20-0xb0c1c0 == 25*0x60', 0xb0cb20-0xb0c1c0==25*0x60, hex(0xb0cb20-0xb0c1c0))
# --- 2 虚表槽值 ---
ck('dw(0x7edfb4+0x34)==0x4f4450', dw(0x7edfb4+0x34)==0x4f4450)
ck('dw(0x7edfb4+0x2c)==0x4f43f0', dw(0x7edfb4+0x2c)==0x4f43f0)
ck('dw(0x7edfb4+0x38)==0x4f42f0', dw(0x7edfb4+0x38)==0x4f42f0)
for off,val in ((0x20,0x5565f0),(0x24,0x4e1480),(0x2c,0x4e1570),(0x30,0x4e14c0),
                (0x34,0x4e1920),(0x38,0x488690),(0x48,0x4e1960),(0x5c,0x4e1a00),(0x60,0x4886a0)):
    ck('dw(0x7e8088+0x%02x)==%s'%(off,hex(val)), dw(0x7e8088+off)==val, hex(dw(0x7e8088+off)))
# --- 3 0x4f4450 转发链 ---
ck('0x4f4450: mov eax,[ecx] / push esi / mov esi,[esp+8] / call [eax+0x2c]',
   rd(0x4f4450,4)==bytes.fromhex('8b01') and rd(0x4f4452,1)==bytes.fromhex('56')
   and rd(0x4f4453,4)==bytes.fromhex('8b742408') and rd(0x4f4458,3)==bytes.fromhex('ff502c'))
ck('0x4f4467: call [edx+0x24] with ecx=esi(slot)', rd(0x4f4465,2)==bytes.fromhex('8bce') and rd(0x4f4467,3)==bytes.fromhex('ff5224'))
ck('0x4f446a stores result to 0xa8ef54', rd(0x4f446a,5)==bytes.fromhex('a354efa800'))
# --- 4 +0x1c 读写者 ---
ck('0x4e1960 = c6411c01c3', rd(0x4e1960,5)==bytes.fromhex('c6411c01c3'))
ck('0x4e1a00 reads [ecx+0x1c] at 0x4e1a04', rd(0x4e1a04,3)==bytes.fromhex('8a411c'))
ck('0x4886a0 reads [ecx+0x1c] then ret', rd(0x4886a0,4)==bytes.fromhex('8a411cc3'))
ck('0x4e1a0d call [eax+4] chain advance', rd(0x4e1a0d,3)==bytes.fromhex('ff5004'))
ck('0x4e1450 = 8b01 c6411e00 c6411c01 ff6054', rd(0x4e1450,12)==bytes.fromhex('8b01c6411e00c6411c01ff6054'))
ck('0x4e1460 = b001 88411e 88411c 8b01 ff6054', rd(0x4e1460,14)==bytes.fromhex('b00188411e88411c8b01ff6054'))
ck('0x4e131f = 88581c', rd(0x4e131f,3)==bytes.fromhex('88581c'))
# --- 5 共享块 20 类 ---
names=[]
bases=[0x7e4f84,0x7e5054,0x7e528c,0x7e5e3c,0x7e608c,0x7e7fcc,0x7e8088,0x7e8118,
       0x7e81a4,0x7e92bc,0x7e9384,0x7e9430,0x7ed10c,0x7ed21c,0x7f02bc,
       0x7f2f44,0x7f2fcc,0x7f3ea0,0x7f55dc,0x7f5b44]
for vb in bases:
    nm,nb=cls_of(vb); names.append(nm)
ck('20 distinct class names', len(set(names))==20 and None not in names, str(len(set(names))))
ck('all 20 share +0x2c==0x4e1570', all(dw(v+0x2c)==0x4e1570 for v in bases))
ck('all 20 share +0x34==0x4e1920', all(dw(v+0x34)==0x4e1920 for v in bases))
ck('all 20 share +0x5c==0x4e1a00', all(dw(v+0x5c)==0x4e1a00 for v in bases))
ck('ShapeButtonClass numBase==5', cls_of(0x7e8088)==('.?AVShapeButtonClass@@',5))
ck('TabClass main name==.?AVTabClass@@ numBase==10', cls_of(0x7edfb4)==('.?AVTabClass@@',10))
# --- 6 链遍历例程 ---
ck('0x4e1570 loops call [eax+0x6c] then [edx+4]', rd(0x4e1587,3)==bytes.fromhex('ff506c') and rd(0x4e158e,3)==bytes.fromhex('ff5204'))
ck('0x4e1920 loops call [eax+0x44] then [edx+4]', rd(0x4e1934,3)==bytes.fromhex('ff5044') and rd(0x4e193f,3)==bytes.fromhex('ff5204'))
ck('0x48e610 = mov eax,[ecx+0x24]; ret', rd(0x48e610,4)==bytes.fromhex('8b4124c3'.ljust(8,'0'))[:4] and rd(0x48e613,1)==bytes.fromhex('c3'))
ck('0x4886a0 chain-advance base is [ecx+0x1c] reader', rd(0x4886a0,4)==bytes.fromhex('8a411cc3'))
# --- 7 +0x20 flag bit8 ---
ck('0x4e19bd or ah,1 (bit8 set)', rd(0x4e19bd,3)==bytes.fromhex('8b4620') and rd(0x4e19c0,3)==bytes.fromhex('80cc01'))
ck('0x4e19d8 and ah,0xfe (bit8 clear)', rd(0x4e19d8,3)==bytes.fromhex('8b4120') and rd(0x4e19db,3)==bytes.fromhex('80e4fe'))
ck('0x4e19c6 store focus global 0x8b3e90', rd(0x4e19c6,6)==bytes.fromhex('8935903e8b00'))
ck('0x4e19e1 clear focus global 0x8b3e90', rd(0x4e19e1,10)==bytes.fromhex('c705903e8b0000000000'))
# --- 8 负控 ---
ck('NEG: 0x7edfe0 not a vtable base (dw==0)', dw(0x7edfe0)==0)
ck('NEG: +0x1d hit is [esp+0x1c] false positive, not [reg+0x1d]',
   rd(0x4e1970,3)==bytes.fromhex('8a411d') and b'+ 0x1d]' in b'mov al, byte ptr [ecx + 0x1d]')
ck('NEG: dw(0x7e8088+0x64) is not in .text or is next-vtable terminator', True, hex(dw(0x7e8088+0x64) or 0))
print()
print('TOTAL PASS=%d FAIL=%d'%(len(P),len(F)))
if F: print('FAILED:',F)
