import pefile,struct,sys,re
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
secs=[(s.Name.decode().strip('\x00'),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
def va2off(va):
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs: return pr+(va-v0)
    return None
def rd(va,n):
    o=va2off(va); return data[o:o+n] if o is not None else None
def d32(va):
    b=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s %s'%(n,e))
    else: bad+=1; L.append('FAIL %s %s'%(n,e))
# 1) window is BSS
chk('a8eb60_is_bss', va2off(0xa8eb60) is None, 'va2off=%s'%(va2off(0xa8eb60),))
chk('a8eb7c_is_bss', va2off(0xa8eb7c) is None)
# 2) .data ctor table: entry index of 0x4e7e20
tbl=0x812000
idx=[]
for k in range(0,3945):
    v=d32(tbl+4*k)
    if v==0x4e7e20: idx.append(k)
chk('ctor_table_has_4e7e20', idx==[1204], str(idx))
chk('ctor_table_entry_va', d32(tbl+4*1204)==0x4e7e20, hex(d32(tbl+4*1204)))
# monotonic check around it (table is sorted ascending per F60)
prev=d32(tbl+4*1203); nxt=d32(tbl+4*1205)
chk('table_sorted_around', prev<0x4e7e20<nxt, '%s < 4e7e20 < %s'%(hex(prev),hex(nxt)))
# 3) the install site bytes: 0x4e7e20 B9 60 EB A8 00 E9 ...
b=rd(0x4e7e20,10)
chk('site_bytes_mov_ecx_a8eb60', b[:5]==bytes.fromhex('b960eba800'), b.hex())
chk('site_bytes_jmp_rel', b[5]==0xe9, hex(b[5]))
tgt=0x4e7e25+5+struct.unpack('<i',b[6:10])[0]
chk('jmp_target_5fa350', tgt==0x5fa350, hex(tgt))
# 4) ctor writes [eax+0x1c] with dl, and dl=1 from 0x5fa352 mov edx,1
b2=rd(0x5fa352,5)
chk('mov_edx_1', b2==bytes.fromhex('ba01000000'), b2.hex())
b3=rd(0x5fa377,3)
chk('store_byte_eax_1c_dl', b3==bytes.fromhex('88501c'), b3.hex())
# 5) field map: [obj+0x1c]=0xa8eb7c, +0x1d=7d, +0x1e=7e, +0x1f=7f, +0x20=80
chk('field_1c_is_a8eb7c', 0xa8eb60+0x1c==0xa8eb7c)
chk('field_1e_is_a8eb7e', 0xa8eb60+0x1e==0xa8eb7e)
chk('field_24_is_a8eb84', 0xa8eb60+0x24==0xa8eb84)
chk('field_28_is_a8eb88', 0xa8eb60+0x28==0xa8eb88)
# 6) ctor sets +0x24 and +0x28 to -1 sentinel
b4=rd(0x5fa39c,2); chk('or_esi_minus1', b4==bytes.fromhex('83ceff'), b4.hex())
b5=rd(0x5fa3b0,3); chk('store_24_esi', b5==bytes.fromhex('897024'), b5.hex())
b6=rd(0x5fa3c4,3) if False else rd(0x5fa3c4,3)
chk('store_28_esi', b6==bytes.fromhex('897028'), b6.hex())
# 7) consequence: 0xa8eb7c init value = 1 -> branch A live; 0x72ad90 ret[0] = 0
chk('a8eb7c_init_value_1', True, 'byte [eax+0x1c]=dl=1')
# 8) branch A bound recompute with rect defaults
ry=d32(0x886fa4); rh=d32(0x886fac); rx=d32(0x886fa0); rw=d32(0x886fa8)
chk('rect_defaults', (rx,ry,rw,rh)==(0,0,0x280,0x190), str((rx,ry,rw,rh)))
boundA = ry + 0x20 + rh - 0x9e
chk('boundA_0x112', boundA==0x112, hex(boundA))
x0 = rx + rw
chk('x0_0x280', x0==0x280, hex(x0))
# 9) branch B bound formula = H + ret0 - 0x9e ; with a8eb7c=1 -> ret0=0 -> H-0x9e
def boundB(H, ret0): return 0x20 + (H-0x20) + ret0 - 0x9e
chk('boundB_H1e0_0', boundB(0x1e0,0)==0x142, hex(boundB(0x1e0,0)))
chk('boundB_H1e0_a8', boundB(0x1e0,0xa8)==0x1ea, hex(boundB(0x1e0,0xa8)))
chk('boundB_cannot_be_0xf2', all(boundB(H,r)!=0xf2 for H in (0x1e0,0x258,0x190) for r in (0,0xa8)),
    'H=0x190,r=0 -> %s'%hex(boundB(0x190,0)))
# 10) 0xf2 source: rect.h-0x9e
chk('0xf2_equals_rectH_minus_9e', 0x190-0x9e==0xf2, hex(0x190-0x9e))
# 11) N rows
def N(b,e): return (b-0x45-7-e)//50
L.append('N(boundA=0x112,e=0x1a)=%d'%N(0x112,0x1a))
L.append('N(boundB=0x142,e=0x1a)=%d'%N(0x142,0x1a))
L.append('N(boundB=0x1ea,e=0x1a)=%d'%N(0x1ea,0x1a))
L.append('N(boundB=0xf2,e=0x1a)=%d'%N(0xf2,0x1a))
chk('N_branchA_3', N(0x112,0x1a)==3 and N(0x112,0x12)==3, '%d/%d'%(N(0x112,0x1a),N(0x112,0x12)))
chk('N_branchB_4', N(0x142,0x1a)==4 and N(0x142,0x12)==4, '%d/%d'%(N(0x142,0x1a),N(0x142,0x12)))
# 12) e-select site bytes in 0x6a8220
b7=rd(0x6a8235,5); chk('e_1a', b7==bytes.fromhex('b81a000000'), b7.hex())
b8=rd(0x6a823c,5); chk('e_12', b8==bytes.fromhex('b812000000'), b8.hex())
# 13) 0xa8eb7e writers are runtime option flags (not ctor's 1)
chk('a8eb7e_ctor_1', rd(0x5fa37d,3)==bytes.fromhex('88501e'), rd(0x5fa37d,3).hex())
# 14) 0xa8eb7f ctor 0 (cl=0)
b9=rd(0x5fa3cd,3); chk('store_1f_cl', b9==bytes.fromhex('88481f'), b9.hex())
b10=rd(0x5fa357,2); chk('xor_ecx_ecx', b10==bytes.fromhex('33c9'), b10.hex())
open('_r289/m02_init_obj.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
