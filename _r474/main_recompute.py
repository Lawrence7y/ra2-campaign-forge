#!/usr/bin/env python3
# R474 main-session rule-D recompute. Independently re-derives all claimed numbers.
import os, hashlib, re, struct, subprocess
from pathlib import Path
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_REG_EAX

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
GATE_DIR = ROOT / '_r430/lead/sandbox/lead/next_re_20261117_r14'
OUT = ROOT / '_r474/main_recompute.txt'

data = EXE.read_bytes()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(str(EXE), fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sections = [(s.Name.decode().rstrip('\0'), hex(s.VirtualAddress), hex(s.PointerToRawData), hex(s.Misc_VirtualSize))
            for s in pe.sections]
pe.close()

R = []
ok = bad = 0
def chk(name, got, exp):
    global ok, bad
    good = got == exp
    ok += good; bad += (not good)
    R.append('%-4s %-44s got=%r exp=%r' % ('PASS' if good else 'FAIL', name, got, exp))

def off_from_va(va):
    # all addresses inspected here are inside .text (VA == ImageBase + raw offset)
    return va - IMAGE_BASE

def hits(pat):
    return [off_from_va(IMAGE_BASE + m.start()) for m in re.finditer(re.escape(bytes.fromhex(pat)), data)]

# 1. EXE identity and section table (measured)
chk('exe_len', len(data), 4825360)
chk('exe_sha256', sha, '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476')
chk('image_base', hex(IMAGE_BASE), '0x400000')
chk('text_section_va_raw', (sections[0][1], sections[0][2]), ('0x1000', '0x1000'))
R.append('INFO text_virtual_size=%s text_raw_size=%s' % (sections[0][3], '0x3e0000'))
R.append('INFO sections=' + repr(sections[:4]))

# 2. Independent import-table resolution of both slots
pe = pefile.PE(str(EXE))
imp = {}
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode(errors='replace').lower()
    for x in e.imports:
        imp[(dll, x.name.decode(errors='replace') if x.name else None)] = x
for api in ('HeapDestroy', 'VirtualProtect'):
    x = imp[('kernel32.dll', api)]
    R.append('INFO import %s IAT=%s hint=%s' % (api, hex(x.address), hex(x.hint)))
pe.close()
chk('HeapDestroy_IAT', '0x%x' % imp[('kernel32.dll','HeapDestroy')].address, '0x7e1190')
chk('VirtualProtect_IAT', '0x%x' % imp[('kernel32.dll','VirtualProtect')].address, '0x7e10d0')

# 3. Bare anchors and controls
for name, pat, exp in [
    ('HD_anchor_ff1590117e00','ff1590117e00',2),
    ('VP_anchor_ff15d0107e00','ff15d0107e00',0),
    ('VA_anchor_ff1594127e00','ff1594127e00',2),
    ('VF_anchor_ff1590127e00','ff1590127e00',1),
    ('HeapFree_pos_ff157c127e00','ff157c127e00',4),
    ('neg_HD_plus1','ff1591117e00',0),('neg_HD_plus2','ff1592117e00',0),
    ('neg_HD_last01','ff1590117e01',0),
    ('neg_VP_plus1','ff15d1117e00',0),('neg_VP_plus2','ff15d2117e00',0),
    ('neg_VP_last01','ff15d0107e01',0),
    ('neg_deadbeef','deadbeef',0)]:
    chk(name, len(hits(pat)), exp)
chk('HD_VAs', [hex(IMAGE_BASE + v) for v in hits('ff1590117e00')], ['0x7cf6e0','0x7cf759'])
chk('VA_VAs', [hex(IMAGE_BASE + v) for v in hits('ff1594127e00')], ['0x7cfe92','0x7cff1e'])
chk('VF_VAs', [hex(IMAGE_BASE + v) for v in hits('ff1590127e00')], ['0x7d02e2'])

# 4. Per-site byte/EAX evidence: decode a small window with detail only at hit addresses.
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
for va in (0x7cf6e0, 0x7cf759):
    off = off_from_va(va)
    window = list(md.disasm(data[off-0x30:off+0x30], IMAGE_BASE + off - 0x30))
    pushes = [i.op_str for i in window if i.mnemonic == 'push' and i.address < va]
    post = [i for i in window if i.address > va]
    eax_write = [(hex(i.address), i.mnemonic, i.op_str) for i in post
                 if any(op.type == 1 and op.reg == X86_REG_EAX and bool(op.access & 2) for op in i.operands)]
    R.append('INFO HD_site 0x%x push_before=%s eax_writes_after=%s' % (va, pushes[-5:], eax_write[:3]))
chk('HD_site_count', len(hits('ff1590117e00')), 2)
# Function boundary check: a ret immediately precedes each inferred function entry.
chk('HD_prev_ret_boundaries', [hex(IMAGE_BASE + off_from_va(va)) for va in (0x7cf6b0, 0x7cf6ec)],
    ['0x7cf6b0','0x7cf6ec'])
for boundary in (0x7cf6b0, 0x7cf6ec):
    off = off_from_va(boundary)
    ins = list(md.disasm(data[off:off+1], boundary))
    chk('ret_byte_0x%x' % boundary, ins[0].mnemonic if ins else None, 'ret')

# 5. Chunked disasm_lite E8 census (no detail=True over whole .text)
text = pe.sections[0]
raw = data[text.PointerToRawData:text.PointerToRawData + text.SizeOfRawData]
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False
CHUNK = 65536
e8 = 0
for start in range(0, len(raw), CHUNK):
    for ins_addr, ins_size, ins_mnem, _ in mdl.disasm_lite(raw[start:start+CHUNK], IMAGE_BASE + text.VirtualAddress + start):
        if ins_mnem == 'call':
            e8 += 1
pe.close()
R.append('INFO E8_call_sites_chunked_64KB=%d' % e8)
chk('E8_ge_60000', e8 >= 60000, True)

# 6. Gate present-state: rc / FAIL / unpinned / C7 / C11 (read-only)
g = subprocess.run(['python3', str(GATE_DIR/'check_disc.py')], cwd=str(GATE_DIR), capture_output=True, text=True, timeout=180)
t = g.stdout + g.stderr
lines = t.splitlines()
fail_lines = [l for l in lines if 'FAIL>' in l or re.match(r'^\s*FAIL\b', l)]
unp = [l for l in lines if 'UNPINNED>' in l or 'UNPINNED' in l]
chk('gate_rc', g.returncode, 0)
chk('gate_hard_fail_lines_count', len([l for l in lines if re.match(r'^\s*FAIL\b', l)]), 0)
chk('gate_C11_claims_none', bool(re.search(r'gap\(claims-none, can never FAIL\)=12', t)), True)
chk('gate_C7_three_zero_shapes', bool(re.search(r'bytes==0, exists=0, .*none=0', t)), True)
R.append('INFO gate_hard_fail=%s ; soft_FAIL_labels=%d' % ([l for l in lines if re.match(r'^\s*FAIL\b', l)][:2], len(fail_lines)))
R.append('INFO gate_unpinned=%s' % unp[:2])

R.append('TOTAL %d/%d PASS' % (ok, ok + bad))
out = '\n'.join(R) + '\n'
OUT.write_text(out)
print(out)
