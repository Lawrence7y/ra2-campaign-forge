#!/usr/bin/env python3
"""R478 rule-D main-session recompute. Reproduces all card claims with controls."""
import hashlib, struct
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
data = EXE.read_bytes()
pe = pefile.PE(str(EXE)); ib = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
tlo = text.PointerToRawData; thi = tlo + text.SizeOfRawData
vlo = ib + text.VirtualAddress
def o2v(o): return vlo + o - tlo
def v2o(v): return tlo + v - vlo
k32 = next(d for d in pe.DIRECTORY_ENTRY_IMPORT if d.dll.lower() == b'kernel32.dll')
oft, ft = k32.struct.OriginalFirstThunk, k32.struct.FirstThunk
assert len(k32.imports) == 162
def rva2off(r):
    for s in pe.sections:
        if s.VirtualAddress <= r < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            return s.PointerToRawData + r - s.VirtualAddress
    raise ValueError(hex(r))
def ibname(i):
    e = k32.imports[i]; o = rva2off(oft + 4*i); r = struct.unpack('<I', data[o:o+4])[0]
    q = rva2off(r); h = struct.unpack('<H', data[q:q+2])[0]
    return e.name.decode(), h, data[q:q+2+len(e.name)+1].hex()
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True; mdl = Cs(CS_ARCH_X86, CS_MODE_32)
def cnt(needle):
    n = 0; p = tlo
    while True:
        p = data.find(needle, p, thi)
        if p < 0: return n
        n += 1; p += 1
passes = []
def ck(name, cond, detail=''):
    passes.append((name, bool(cond), detail)); assert cond, (name, detail)
ck('EXE sha256', hashlib.sha256(data).hexdigest() == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', hashlib.sha256(data).hexdigest())
ck('text range', (hex(vlo), hex(vlo+text.SizeOfRawData), hex(tlo), hex(thi)) == ('0x401000','0x7e1000','0x1000','0x3e1000'))
for nm, i, hint, iat in [('GetCurrentThreadId',64,0xFA,0x7E11D0),('WaitForMultipleObjects',27,0x2CC,0x7E113C)]:
    n, h, b = ibname(i)
    ck(nm+' import', (n,h,ib+ft+4*i) == (nm,hint,iat), f'{n}/{hex(h)}/{hex(ib+ft+4*i)}')
    ck(nm+' IBN bytes', bytes.fromhex(b) == struct.pack('<H',hint)+nm.encode()+b'\0', b)
ck('neg idx26', ibname(26)[0] == 'GetTickCount', ibname(26)[0])
ck('neg idx65', ibname(65)[0] == 'QueryPerformanceCounter', ibname(65)[0])
ck('pos HeapFree', ibname(107)[0] == 'HeapFree', ibname(107)[0])
for nm, iat, expect in [('WaitForMultipleObjects',0x7E113C,[0x664639,0x787E21,0x787F23]),('GetCurrentThreadId',0x7E11D0,[0x411B3B,0x4C90D0,0x6BB9D2,0x7D13C5,0x7D1450])]:
    anc = b'\xff\x15'+struct.pack('<I',iat); hits = []; p = tlo
    while True:
        p = data.find(anc,p,thi)
        if p < 0: break
        hits.append(o2v(p)); p += 1
    ck(nm+' raw call hits', hits == expect, ','.join(hex(x) for x in hits))
    for tag, mut in [('ctrl+1',b'\xff\x15'+struct.pack('<I',iat+1)),('ctrl+2',b'\xff\x15'+struct.pack('<I',iat+2)),('ctrl-last01',anc[:5]+b'\x01'),('ctrl-deadbeef',b'\xff\x15\xef\xbe\xad\xde')]:
        ck(nm+' '+tag, cnt(mut) == 0, cnt(mut))
    hf = ib+ft+4*107
    ck(nm+' HeapFree positive', cnt(b'\xff\x15'+struct.pack('<I',hf)) > 0, cnt(b'\xff\x15'+struct.pack('<I',hf)))
sites = {
 0x664639:(0x7E113C,[(0x66463F,'cmp eax, 0x102')]),
 0x787E21:(0x7E113C,[(0x787E27,'mov ebx, eax'),(0x787E29,'cmp ebx, 0x102')]),
 0x787F23:(0x7E113C,[(0x787F29,'mov ebx, eax'),(0x787F2B,'cmp ebx, 0x102')]),
 0x411B3B:(0x7E11D0,[(0x411B41,'push eax')]),
 0x4C90D0:(0x7E11D0,[(0x4C90D6,'cmp eax, dword ptr [0xb730e8]')]),
 0x6BB9D2:(0x7E11D0,[(0x6BB9D8,'mov dword ptr [0xb730e8], eax')]),
 0x7D13C5:(0x7E11D0,[(0x7D13D1,'mov dword ptr [esi], eax')]),
 0x7D1450:(0x7E11D0,[(0x7D145A,'mov dword ptr [esi], eax')]),
}
for va, (iat, want) in sites.items():
    ins = list(md.disasm(data[v2o(va):v2o(va)+6], va))
    ck(f'{hex(va)} detail call', len(ins) == 1 and ins[0].bytes == b'\xff\x15'+struct.pack('<I',iat), ins[0].bytes.hex() if ins else '')
    for a, s in want:
        ii = list(md.disasm(data[v2o(a):v2o(a)+16], a))
        ck(f'{hex(va)}->{hex(a)} insn', bool(ii) and (ii[0].mnemonic+' '+ii[0].op_str) == s, ii[0].mnemonic+' '+ii[0].op_str if ii else '')
for va in (0x664639, 0x787E21, 0x787F23):
    blob = ' | '.join(i.mnemonic+' '+i.op_str for i in mdl.disasm(data[v2o(va):v2o(va)+80],va))
    ck(hex(va)+' WAIT_TIMEOUT', '0x102' in blob, blob)
globlit = struct.pack('<I',0xB730E8)
g = [o2v(p) for p in range(tlo,thi) if data[p:p+4] == globlit]
ck('0xB730E8 literal xrefs 2', sorted(g) == [0x4C90D8,0x6BB9D9], ','.join(hex(x) for x in g))
target = 0x664610; rel = target - (0x55CFA0+5)
ck('0x664610 E8 sample', struct.pack('<I',rel & 0xffffffff) == data[v2o(0x55CFA0)+1:v2o(0x55CFA0)+5], data[v2o(0x55CFA0):v2o(0x55CFA0)+5].hex())
print('R478 MAIN RECOMPUTE (rule D)')
print('checks %d/%d PASS' % (sum(1 for x in passes if x[1]), len(passes)))
for n, ok, d in passes: print(('PASS' if ok else 'FAIL'), n, d)
print('RESULT:', 'ALL_PASS' if all(x[1] for x in passes) else 'FAIL')
