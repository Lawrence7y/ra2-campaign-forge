import json,struct,collections,re
import pefile,capstone
PE='ra2bench/gamemd.exe'
data=open(PE,'rb').read()
md=capstone.Cs(capstone.CS_ARCH_X86,capstone.CS_MODE_32)
print('== C3 boundary rule test (synthetic) ==')
cases=[('c7 06 00 00 00 00',0),('c7 06 08 00 00 00',8),('c7 06 09 00 00 00',9),
       ('c7 06 0a 00 00 00',10),('c7 06 0b 00 00 00',11),('c7 06 0f 00 00 00',15),
       ('c7 06 10 00 00 00',16),('c7 46 fc 00 00 00 00',-4),('c7 46 f8 00 00 00 00',-8),
       ('c7 06 64 00 00 00',100),('c7 86 18 55 00 00 00 00 00 00',0x5518)]
for hx,val in cases:
    for i in md.disasm(bytes.fromhex(hx),0x400000): print(f'   disp={val:<7} -> {i.op_str}')
m8=json.load(open('_r256_r17/m8_sites.json')); m2=json.load(open('_r256_r17/m2_stores.json'))
m7=json.load(open('_r255_r17/m7.json')); vo={e['V']:e['voff'] for e in m7}
neg=[r for r in m8 if r['disp']>=0x80000000]
print('== m8 negative disp records ==',len(neg),[ (hex(r['a']),r['reg'],hex(r['disp']),r['imm'] in vo) for r in neg[:6]])
# hunt for a definition giving exactly 773
pat=re.compile(r'((?:[+-])\s*(0x[0-9a-fA-F]+|\d+))\s*\]')
dec=[r for r in m8 if (lambda m: m and not m.group(2).startswith('0x'))(pat.search(next(iter(md.disasm(bytes.fromhex(r['raw']),r['a']))).op_str))]
print('== hunting the 773 figure ==','decimal-disp records',len(dec))
defs={
 'dec & disp>0':[r for r in dec if r['disp']>0],
 'dec & 1<=disp<10':[r for r in dec if 1<=r['disp']<10],
 'dec & imm in m7':[r for r in dec if r['imm'] in vo],
 'dec & non-esp':[r for r in dec if r['reg']!='esp'],
 'dec & non-esp & disp>0':[r for r in dec if r['reg']!='esp' and r['disp']>0],
 'dec & disp>0 & imm in vo':[r for r in dec if r['disp']>0 and r['imm'] in vo],
 'dec & disp==vo':[r for r in dec if r['disp']==vo.get(r['imm'],-1)],
}
for k,v in defs.items(): print(f'   {k:<28}{len(v)}')
print('   m2 n',len(m2),'m8 n',len(m8))
s2={(a) for a,s,i in m2}; s8={r['a'] for r in m8}
print('   m2-only addrs',len(s2-s8),'m8-only',len(s8-s2),'both',len(s2&s8))
print('   m2-only sample',[hex(x) for x in list(s2-s8)[:5]])
