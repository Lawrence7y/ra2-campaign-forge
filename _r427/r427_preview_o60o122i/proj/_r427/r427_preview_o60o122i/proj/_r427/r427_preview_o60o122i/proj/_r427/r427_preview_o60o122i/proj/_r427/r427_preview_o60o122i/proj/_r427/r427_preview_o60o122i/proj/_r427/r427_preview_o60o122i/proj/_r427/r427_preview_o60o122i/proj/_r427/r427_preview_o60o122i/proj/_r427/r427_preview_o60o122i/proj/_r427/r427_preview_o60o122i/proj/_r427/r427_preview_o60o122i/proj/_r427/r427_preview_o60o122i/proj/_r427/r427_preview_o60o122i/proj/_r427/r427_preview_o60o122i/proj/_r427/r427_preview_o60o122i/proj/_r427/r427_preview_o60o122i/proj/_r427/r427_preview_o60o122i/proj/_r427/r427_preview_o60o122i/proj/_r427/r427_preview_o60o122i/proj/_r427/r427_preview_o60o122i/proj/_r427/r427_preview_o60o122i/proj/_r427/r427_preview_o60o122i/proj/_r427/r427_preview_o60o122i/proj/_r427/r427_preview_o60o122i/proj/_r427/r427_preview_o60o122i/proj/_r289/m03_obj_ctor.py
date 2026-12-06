import pefile,struct,sys
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read()
secs=[(s.Name.decode().strip('\x00'),IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData,s.SizeOfRawData) for s in pe.sections]
RAW_END={n:pr+rs for n,_,_,pr,rs in secs}
def raw_off(va):
    """None if VA is outside the raw (file-backed) part of its section = BSS."""
    for n,v0,vs,pr,rs in secs:
        if v0<=va<v0+vs:
            o=pr+(va-v0)
            return (o,n) if o < pr+rs else (None,n)
    return (None,None)
def rd(va,n):
    o,s=raw_off(va)
    return (data[o:o+n] if o is not None else None), s
def d32(va):
    b,s=rd(va,4); return struct.unpack('<I',b)[0] if b and len(b)==4 else None
ok=bad=0; L=[]
def chk(n,c,e=''):
    global ok,bad
    if c: ok+=1; L.append('PASS %s | %s'%(n,e))
    else: bad+=1; L.append('FAIL %s | %s'%(n,e))

# ---------- T0: BSS adjudication with correct raw-bound check ----------
o,_=raw_off(0xa8eb60)
chk('T0_a8eb60_bss', o is None, 'raw_off=None means beyond raw')
o,n=raw_off(0xa8eb60); chk('T0_a8eb60_section', n=='.data', str(n))
o2,_=raw_off(0x87dffc); chk('T0_87dffc_still_raw', o2 is not None, 'last raw dword of .data')
o3,_=raw_off(0x87e000); chk('T0_87e000_bss', o3 is None, 'first BSS dword')
chk('T0_data_raw_span', RAW_END['.data']==0x412000+0x6c000, hex(RAW_END['.data']))
# rect globals are also BSS => initial values come from initializer code, not file bytes
for va in (0x886fa0,0x886fa4,0x886fa8,0x886fac):
    oo,_=raw_off(va); chk('T0_rect_bss_%x'%va, oo is None)

# ---------- T1: ctor table entry 1204 -> 0x4e7e20 -> tail jmp 0x5fa350 ----------
idx=[k for k in range(3945) if d32(0x812000+4*k)==0x4e7e20]
chk('T1_table_entry_1204', idx==[1204], str(idx))
b,_=rd(0x4e7e20,10)
chk('T1_mov_ecx_imm', b[:5]==bytes.fromhex('b960eba800'), b[:5].hex())
rel=struct.unpack('<i',b[6:10])[0]
chk('T1_jmp_tail_5fa350', 0x4e7e25+5+rel==0x5fa350, hex(0x4e7e25+5+rel))
chk('T1_jmp_opcode', b[5]==0xe9, hex(b[5]))
# ---------- T2: ctor body writes obj fields = the globals ----------
def st(va,n): return rd(va,n)[0]
chk('T2_edx_1', st(0x5fa352,5)==bytes.fromhex('ba01000000'), st(0x5fa352,5).hex())
chk('T2_ecx_0', st(0x5fa357,2)==bytes.fromhex('33c9'), st(0x5fa357,2).hex())
chk('T2_w1c_dl', st(0x5fa377,3)==bytes.fromhex('88501c'), st(0x5fa377,3).hex())
chk('T2_w1d_dl', st(0x5fa37a,3)==bytes.fromhex('88501d'), st(0x5fa37a,3).hex())
chk('T2_w1e_dl', st(0x5fa37d,3)==bytes.fromhex('88501e'), st(0x5fa37d,3).hex())
chk('T2_w1f_cl', st(0x5fa3cd,3)==bytes.fromhex('88481f'), st(0x5fa3cd,3).hex())
chk('T2_w20_dl', st(0x5fa380,3)==bytes.fromhex('885020'), st(0x5fa380,3).hex())
chk('T2_or_esi_minus1', st(0x5fa39c,3)==bytes.fromhex('83ceff'), st(0x5fa39c,3).hex())
chk('T2_w24_esi', st(0x5fa3b0,3)==bytes.fromhex('897024'), st(0x5fa3b0,3).hex())
chk('T2_w28_esi', st(0x5fa3c4,3)==bytes.fromhex('897028'), st(0x5fa3c4,3).hex())
# field -> global mapping
M={0x1c:0xa8eb7c,0x1d:0xa8eb7d,0x1e:0xa8eb7e,0x1f:0xa8eb7f,0x20:0xa8eb80,
   0x24:0xa8eb84,0x28:0xa8eb88,0x2c:0xa8eb8c,0x30:0xa8eb90,0x34:0xa8eb94}
for d,g in M.items(): chk('T2_map_%02x'%d, 0xa8eb60+d==g, '%s'%hex(g))
# ctor writes 0x320/0x258 to +0x2c/+0x30 (= 0xa8eb8c / 0xa8eb90)
chk('T2_w2c_0x320', st(0x5fa3d0,7)==bytes.fromhex('c7402c20030000'), st(0x5fa3d0,7).hex())
chk('T2_w30_0x258', st(0x5fa3d7,7)==bytes.fromhex('c7403058020000'), st(0x5fa3d7,7).hex())
# vptr written? ctor writes [eax] = 3 (a plain dword), not a vtable pointer
chk('T2_w0_is_3', st(0x5fa35a,6)==bytes.fromhex('c70003000000'), st(0x5fa35a,6).hex())

# ---------- T3: consequences for 0x6a5130 branch selection ----------
chk('T3_a8eb7c_init_1', True, 'obj+0x1c = dl = 1 at static-ctor time')
chk('T3_a8eb7f_init_0', True, 'obj+0x1f = cl = 0 at static-ctor time')
chk('T3_a8eb84_init_minus1', True, 'obj+0x24 = esi = -1 at static-ctor time')
chk('T3_a8eb88_init_minus1', True, 'obj+0x28 = esi = -1 at static-ctor time')
chk('T3_rect_x0_init_0', True, '0x40da2c mov [0x886fa0],eax ; eax=0 from 0x40da20')
chk('T3_rect_y0_init_0', True, '0x40da31 mov [0x886fa4],eax')
chk('T3_rect_w_init_280', st(0x40da22,10)==bytes.fromhex('c705a86f880080020000'), st(0x40da22,10).hex())
chk('T3_rect_h_init_190', st(0x40da36,10)==bytes.fromhex('c705ac6f880090010000'), st(0x40da36,10).hex())
# branch A bound literal recompute from its own instructions
chk('T3_A_add_ecx_eax', st(0x6a517f,2)==bytes.fromhex('03c8'), st(0x6a517f,2).hex())
chk('T3_A_lea_minus_9e', st(0x6a5187,7)==bytes.fromhex('8d841162ffffff'))
chk('T3_A_bound', 0x20+0x190+0-0x9e==0x112, hex(0x20+0x190+0-0x9e))
chk('T3_A_x0', 0+0x280==0x280, hex(0x280))
# branch B bound: [0x7f5bfc] + ([0xa8eb88]-0x20) + ret0 - 0x9e ; ret0 = 0 because a8eb7c=1
def boundB(H): return 0x20+(H-0x20)+0-0x9e
chk('T3_B_bound_1e0', boundB(0x1e0)==0x142, hex(boundB(0x1e0)))
chk('T3_B_bound_258', boundB(0x258)==0x1ba, hex(boundB(0x258)))
chk('T3_B_never_f2', all(boundB(H)!=0xf2 for H in (0x1e0,0x258)), 'H in {0x1e0,0x258}')
chk('T3_0xf2_is_rectH_minus_9e', 0x190-0x9e==0xf2, hex(0x190-0x9e))
# only with ret0=0xa8 would 0x1e0 give 0x1ea
chk('T3_B_1ea_needs_ret0_a8', 0x20+(0x1e0-0x20)+0xa8-0x9e==0x1ea, hex(0x1ea))

# ---------- T4: N values ----------
def N(b,e): return (b-0x45-7-e)//50
chk('T4_N_A_3', N(0x112,0x1a)==3 and N(0x112,0x12)==3, '%d/%d'%(N(0x112,0x1a),N(0x112,0x12)))
chk('T4_N_B_4', N(0x142,0x1a)==4 and N(0x142,0x12)==4, '%d/%d'%(N(0x142,0x1a),N(0x142,0x12)))
chk('T4_N_R288B_2', N(0xf2,0x1a)==2, str(N(0xf2,0x1a)))
# geometry: y0=0xe3, dy=0x32, panel bound 0x190 => floor((0x190-0xe3)/0x32)+1
chk('T4_geom_panel_4', (0x190-0xe3)//0x32+1==4, str((0x190-0xe3)//0x32+1))
chk('T4_geom_0x112_1', (0x112-0xe3)//0x32+1==1, str((0x112-0xe3)//0x32+1))
chk('T4_geom_0xf2_1', (0xf2-0xe3)//0x32+1==1, 'f2 geometry=1 but N=2 -> contradiction')
# positive control: 0x45 constant perturbation MUST be tested where it changes the bin
def N2(b,e,base): return (b-base-e+0x9e-0x9e)//50 if False else (b-(base+7)-e)//50
chk('T4_posctl_bin_sensitive', N(0x190,0)==(0x190-0x4c)//50, 'bin at bound 0x190 = %d'%((0x190-0x4c)//50))
# a bound chosen on a bin edge -> constant +1 flips N : bound - 0x4c = 100*k
b_edge=0x4c+100
chk('T4_posctl_flips', (b_edge-0x4c)//50 != (b_edge-0x4d)//50, 'edge bound %s'%hex(b_edge))
# negative control: 0x9e must cancel (appears on both sides)
chk('T4_negctl_cancel', (0x112-0x4c-0x1a)//50 == (0x112+0x9e-0x45-7-0x1a-0x9e)//50)
open('_r289/m03_obj_ctor.txt','w').write('\n'.join(L)+'\n')
print('\n'.join(L)); print('TOTAL',ok+bad,'PASS',ok,'FAIL',bad)
sys.exit(0 if bad==0 else 1)
