import hashlib, json, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

root = Path('/home/t628/projects/ra2-campaign-forge')
b = (root/'ra2bench/gamemd.exe').read_bytes()
pe = pefile.PE(data=b)
IB = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    lo = IB + s.VirtualAddress
    hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
    secs.append((lo, hi, s.Name.rstrip(b'\0').decode(), s.PointerToRawData, s.SizeOfRawData, s.Characteristics))

def off(va):
    for lo, hi, n, p, sz, ch in secs:
        if lo <= va < hi:
            o = p + va - lo
            return (o, n) if o < len(b) else (None, None)
    return None, None

def u32(va):
    o, n = off(va)
    return struct.unpack('<I', b[o:o+4])[0] if o is not None else None

def raw(va, n):
    o, s = off(va)
    return b[o:o+n].hex() if o is not None else ''

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def dis1(va, n=32):
    o, s = off(va)
    x = next(md.disasm(b[o:o+n], va), None)
    return (x.mnemonic + ' ' + x.op_str, x.bytes.hex()) if x else (None, None)

checks = []
def C(name, cond, detail=''):
    checks.append({'name': name, 'pass': bool(cond), 'detail': str(detail)})

C('sha256', hashlib.sha256(b).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(b).hexdigest())
C('imagebase', IB == 0x400000, hex(IB))

A = [
    ('407bb3','e85f123c00','call 0x7c8e17'),
    ('407bc2','e8b94e2500','call 0x65ca80'),
    ('407bcd','89467c','mov dword ptr [esi + 0x7c], eax'),
    ('407bf5','e81d123c00','call 0x7c8e17'),
    ('407c04','e8e7bd0600','call 0x4739f0'),
    ('407c0d','89467c','mov dword ptr [esi + 0x7c], eax'),
    ('407c60','8b4e7c','mov ecx, dword ptr [esi + 0x7c]'),
    ('407c63','89969c000000','mov dword ptr [esi + 0x9c], edx'),
    ('407c6b','8b01','mov eax, dword ptr [ecx]'),
    ('407c6e','ff5028','call dword ptr [eax + 0x28]'),
]
for a, h, t in A:
    va = int(a, 16); got = raw(va, len(h)//2); ins, ih = dis1(va)
    C('A_'+a+'_hex', got == h, got)
    C('A_'+a+'_dis', ins is not None and t in ins, ins)

v1, v2 = 0x7f0904, 0x7e16b0
s1 = [u32(v1+4*i) for i in range(16)]
s2 = [u32(v2+4*i) for i in range(16)]
C('A_vt1_raw', raw(v1,16) == 'a0d3650040194000c0ca650050d16500', raw(v1,16))
C('A_vt2_raw', raw(v2,16) == 'a019400040194000c03f470050d16500', raw(v2,16))
C('A_vt_diff_slots', sum(x != y for x,y in zip(s1,s2)) == 13, sum(x != y for x,y in zip(s1,s2)))
C('A_vt_not_adjacent', abs(v1-v2) == 0xf254, hex(abs(v1-v2)))
C('A_vt1_plus28', s1[10] == 0x65cf00 and raw(0x65cf00,3) == '568bf1', (hex(s1[10]), raw(0x65cf00,3)))
C('A_vt2_plus28', s2[10] == 0x473ba0 and raw(0x473ba0,3) == '8b4158', (hex(s2[10]), raw(0x473ba0,3)))
C('A_vt_all_exec', all(x is not None and 0x401000 <= x < 0x7e1000 for x in s1+s2), '16+16 dword')
syms = (root/'out/reverse/symbols.json').read_text('utf-8','replace')
for tok in ['007F0904','007E16B0','RawFileClass','CCFileClass']:
    C('A_sym_'+tok, tok in syms, syms.count(tok))

B = [
    ('7208af','8d542418','lea edx, [esp + 0x18]'),
    ('7208b8','e8537dceff','call 0x408610'),
    ('7208c4','8b542410','mov edx, dword ptr [esp + 0x10]'),
    ('7208c8','8d4c2418','lea ecx, [esp + 0x18]'),
    ('7208ce','e88d7cceff','call 0x408560'),
    ('7208dc','e89f8a0a00','call 0x7c9380'),
    ('7208e1','8b5500','mov edx, dword ptr [ebp]'),
    ('7208e4','89442414','mov dword ptr [esp + 0x14], eax'),
    ('7208e8','db442414','fild dword ptr [esp + 0x14]'),
    ('7208ec','d99a84020000','fstp dword ptr [edx + 0x284]'),
    ('408561','8b7114','mov esi, dword ptr [ecx + 0x14]'),
    ('408575','e846093c00','call 0x7c8ec0'),
    ('408585','e8f60d3c00','call 0x7c9380'),
    ('40861f','8bda','mov ebx, edx'),
    ('408795','8b4608','mov eax, dword ptr [esi + 8]'),
    ('408798','894314','mov dword ptr [ebx + 0x14], eax'),
    ('4087b6','894314','mov dword ptr [ebx + 0x14], eax'),
    ('4087c3','894314','mov dword ptr [ebx + 0x14], eax'),
]
for a, h, t in B:
    va = int(a, 16); got = raw(va, len(h)//2); ins, ih = dis1(va)
    C('B_'+a+'_hex', got == h, got)
    C('B_'+a+'_dis', ins is not None and t in ins, ins)

lo, hi, p, sz = [(l,h,pp,ss) for l,h,n,pp,ss,ch in secs if n == '.text'][0]
tb = b[p:p+sz]
def e8_to(target):
    out = []
    for i in range(len(tb)-4):
        if tb[i] == 0xE8 and lo+i+5+struct.unpack('<i', tb[i+1:i+5])[0] == target:
            out.append(hex(lo+i))
    return out
for target, expect in [(0x408560, ['0x7208ce']), (0x7c9380, ['0x408585','0x7208dc','0x7ce869','0x7d277a','0x7d47ce','0x7ddacc'])]:
    got = e8_to(target)
    C('B_e8_'+hex(target), got == expect, got)
C('B_8b7114_count', tb.count(bytes.fromhex('8b7114')) == 11, tb.count(bytes.fromhex('8b7114')))
for a in [0x7208f8, 0x408599]:
    C('B_neg_'+hex(a), off(a)[1] is not None, 'mapped')

for rel in ['_r405/carda/evidence.json','_r405/carda/facts.md','_r405/carda/commands.log','_r405/carda/forensic_a.py','_r405/cardb/evidence.json','_r405/cardb/facts.md','_r405/cardb/commands.log','_r405/cardb/forensic_b.py']:
    fp = root/rel
    C('file_'+rel, fp.exists() and fp.stat().st_size > 0, fp.stat().st_size if fp.exists() else 'missing')
for rel in ['lead/next_re_20261117_r14/_cards/r405_cardA.md','lead/next_re_20261117_r14/_cards/r405_cardB.md']:
    cb = (root/rel).read_bytes()
    C('card_no_bt_'+rel.split('/')[-1], b'`' not in cb and b'\r' not in cb, (len(cb), cb.count(b'\r'), cb.count(b'`')))

out = {'checks': checks, 'pass': sum(c['pass'] for c in checks), 'fail': sum(not c['pass'] for c in checks)}
(root/'_r405/lead/lead_recompute.json').write_text(json.dumps(out, ensure_ascii=False, indent=2))
print('CHECKS', out['pass'], 'PASS', out['fail'], 'FAIL')
for c in checks:
    if not c['pass']:
        print('FAIL', c['name'], c['detail'])
