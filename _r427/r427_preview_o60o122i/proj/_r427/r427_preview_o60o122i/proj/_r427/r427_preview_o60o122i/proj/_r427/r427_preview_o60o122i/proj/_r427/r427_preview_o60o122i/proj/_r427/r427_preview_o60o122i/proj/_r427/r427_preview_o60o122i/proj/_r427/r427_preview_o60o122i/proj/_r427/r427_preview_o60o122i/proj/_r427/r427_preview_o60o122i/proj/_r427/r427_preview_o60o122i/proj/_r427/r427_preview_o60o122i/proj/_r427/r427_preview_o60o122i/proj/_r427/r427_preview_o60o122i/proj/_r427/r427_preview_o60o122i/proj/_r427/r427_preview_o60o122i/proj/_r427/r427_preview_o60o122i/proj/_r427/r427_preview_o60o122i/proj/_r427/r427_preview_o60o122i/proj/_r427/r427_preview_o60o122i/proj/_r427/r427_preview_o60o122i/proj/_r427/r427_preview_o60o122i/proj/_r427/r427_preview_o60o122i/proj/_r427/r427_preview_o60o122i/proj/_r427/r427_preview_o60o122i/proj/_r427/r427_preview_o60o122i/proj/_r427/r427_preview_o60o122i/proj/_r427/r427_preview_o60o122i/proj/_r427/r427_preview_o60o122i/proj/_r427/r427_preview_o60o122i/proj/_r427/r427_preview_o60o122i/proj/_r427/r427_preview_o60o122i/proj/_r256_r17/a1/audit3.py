import json,struct,re
import pefile,capstone
PE='ra2bench/gamemd.exe'
pe=pefile.PE(PE,fast_load=True); IB=pe.OPTIONAL_HEADER.ImageBase
data=open(PE,'rb').read(); secs={}
for s in pe.sections: secs[s.Name.rstrip(b'\x00').decode()]=(IB+s.VirtualAddress,s.Misc_VirtualSize,s.PointerToRawData)
tva,tvsz,traw=secs['.text']; tx=data[traw:traw+tvsz]; tend=tva+tvsz
def off(va):
    for nm,(v0,vs,pr) in secs.items():
        if v0<=va<v0+vs: return pr+va-v0
d32=lambda va: struct.unpack_from('<I',data,off(va))[0]
# --- C10: disasm 0x6d1770 region
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
print('== C10 disasm 0x6d1770 (40 bytes) ==')
for i in md.disasm(data[off(0x6d1770):off(0x6d1770)+40],0x6d1770):
    print(f'  {i.address:#x}: {i.bytes.hex(" "):<20} {i.mnemonic} {i.op_str}')
# --- C3: keyword trap
m2=json.load(open('_r256_r17/m2_stores.json'))  # [a, "reg + disp" string, imm]
pat=re.compile(r'\[?(\w+)\s*([+-])\s*(0x[0-9a-f]+|\d+)\]?')
dec_hex=[0,0]; bad=[]; samples={'dec':None,'hex':None}
for a,s,imm in m2:
    m=re.search(r'([+-])\s*(0x[0-9a-fA-F]+|\d+)',s)
    if not m: bad.append((hex(a),s)); continue
    tok=m.group(2)
    if tok.startswith('0x'): dec_hex[1]+=1
    else: dec_hex[0]+=1
    if samples['dec'] is None and not tok.startswith('0x'): samples['dec']=(hex(a),s)
    if samples['hex'] is None and tok.startswith('0x'): samples['hex']=(hex(a),s)
# naive parser (0x only) on op_str style strings
naive_ok=sum(1 for a,s,i in m2 if re.search(r'0x[0-9a-fA-F]+',s)); naive_bad=len(m2)-naive_ok
print('== C3 ==')
print(' m2_records',len(m2),'disp_decimal',dec_hex[0],'disp_hex',dec_hex[1],'unparsable_by_regex',len(bad))
print(' naive_0x_only: parsed',naive_ok,'rejected',naive_bad)
print(' sample_decimal',samples['dec'],' sample_hex',samples['hex'])
# show concrete capstone op_str example for both forms
for ins in md.disasm(bytes.fromhex('c70600000000'),0x1000): pass
ex=[('c7 06 04 00 00 00','[esi+4] dec?'),('c7 86 18 55 00 00 5c 19 7e 00','0x5518')]
for hx,label in ex:
    b=bytes.fromhex(hx)
    for i in md.disasm(b,0x400000): print(' demo',label,'->',i.mnemonic,i.op_str)
# --- C5: backtrack lea for the 4 miss tables
miss={0x7e2288:(0x413d8d,'ebp'),0x7eb03c:(0x517db1,'edi'),0x7f5200:(0x71b7d0,'edi'),0x7f5c54:(0x735440,'eax')}
print('== C5 backtrack lea ==')
for V,(sa,reg) in miss.items():
    lo=max(0,sa-0x200-tva); buf=tx[lo:sa-tva]
    hits=[]
    for i in md.disasm(buf,tva+lo):
        if i.mnemonic=='lea' and i.op_str.startswith(reg+','):
            hits.append(i)
    i=hits[-1] if hits else None
    ctx=[]
    if i:
        n0=i.address; seg=data[off(n0):off(n0)+i.size].hex(' ')
        ctx.append((hex(n0),seg,i.op_str))
    print(f'  V={V:#x} store@{sa:#x} reg={reg} last_lea={ctx}')
    # dump 32 bytes around store for context
    print('    store_bytes',data[off(sa):off(sa)+6].hex(' '),'lea_bytes', data[off(sa)-16:off(sa)].hex(' '))
