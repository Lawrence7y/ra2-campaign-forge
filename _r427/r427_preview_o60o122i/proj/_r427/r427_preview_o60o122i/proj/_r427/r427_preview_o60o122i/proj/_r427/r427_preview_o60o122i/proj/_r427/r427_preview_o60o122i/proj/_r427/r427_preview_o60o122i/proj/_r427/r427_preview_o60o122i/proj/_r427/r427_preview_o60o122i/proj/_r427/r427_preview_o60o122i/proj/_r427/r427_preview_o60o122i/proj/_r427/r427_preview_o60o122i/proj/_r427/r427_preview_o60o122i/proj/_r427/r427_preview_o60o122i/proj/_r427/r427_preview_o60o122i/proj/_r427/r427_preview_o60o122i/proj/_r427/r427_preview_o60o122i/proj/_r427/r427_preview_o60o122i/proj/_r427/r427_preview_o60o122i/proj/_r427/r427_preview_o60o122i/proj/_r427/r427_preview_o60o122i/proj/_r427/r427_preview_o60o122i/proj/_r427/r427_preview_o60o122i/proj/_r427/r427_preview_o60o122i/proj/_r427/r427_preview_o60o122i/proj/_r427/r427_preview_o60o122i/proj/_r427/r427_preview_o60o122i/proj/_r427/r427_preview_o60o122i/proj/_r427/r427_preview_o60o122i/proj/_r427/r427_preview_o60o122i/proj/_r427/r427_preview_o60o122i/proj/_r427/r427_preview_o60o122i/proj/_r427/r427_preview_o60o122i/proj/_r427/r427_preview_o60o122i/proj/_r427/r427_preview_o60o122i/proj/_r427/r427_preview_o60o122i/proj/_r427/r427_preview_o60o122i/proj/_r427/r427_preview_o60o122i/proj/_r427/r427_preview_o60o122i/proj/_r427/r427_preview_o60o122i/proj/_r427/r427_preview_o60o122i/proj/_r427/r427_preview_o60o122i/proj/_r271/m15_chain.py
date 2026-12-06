#!/usr/bin/env python3
# R271 m15: complete the call chain startup -> __cinit -> _initterm(0x812000,0x815da4) -> 3944 ctors.
# C1 find the enclosing function of 0x7cbdce (prologue search) and who calls it
# C2 who calls that caller (2 levels), and does the chain reach the PE entry point?
# C3 list all 4 call sites of 0x7cbed3 with their argument pairs
# C4 the dtor ranges: enumerate consecutive {0-terminated} pointer arrays after 0x815da4
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

BASE = '/home/t628/projects/ra2-campaign-forge'
SAMPLE = BASE + '/ra2bench/gamemd.exe'
IB, TEXT_VA = 0x400000, 0x401000
pe = pefile.PE(SAMPLE)
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
data = open(SAMPLE, 'rb').read()
D = {n: (v, rs, pr) for n, v, vs, rs, pr in secs}
ts = D['.text']
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return data[o:o+n]
    return b''
def u32(va): return struct.unpack('<I', rd(va, 4))[0]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TEND = ts[0]+ts[1]
CALLS = collections.defaultdict(list)   # target -> [from]
INSNS = {}
def scan():
    pos = TEXT_VA
    while pos < TEND:
        blob = data[ts[2]+(pos-ts[0]): ts[2]+(pos-ts[0])+0x10000]
        got, last = False, None
        for ins in md.disasm(blob, pos):
            got = True; last = ins.address+ins.size
            yield ins
        pos = last if got else pos+1

for ins in scan():
    if ins.mnemonic in ('call',) and ins.operands and ins.operands[0].type == 2:
        CALLS[ins.operands[0].imm & 0xffffffff].append(ins.address)

def prologue(va):
    seg = data[ts[2]:ts[2]+ts[1]]
    k = 0x40000
    lo = max(0, (va-IB-ts[0])-0x4000)
    seg2 = seg[lo: va-IB-ts[0]]
    k = seg2.rfind(b'\x55\x8b\xec')
    return (lo+k+IB+ts[0]) if k >= 0 else None

f0 = prologue(0x7cbdce)
print('C1 enclosing func of 0x7cbdce:', hex(f0) if f0 else None)
print('   callers of that func:', [hex(x) for x in CALLS.get(f0, [])])
for c in CALLS.get(f0, [])[:4]:
    f1 = prologue(c)
    print('     caller %x encl %s -> its callers %s' % (c, hex(f1) if f1 else None,
          [hex(x) for x in CALLS.get(f1, [])][:6]))
f1 = prologue(CALLS[f0][0]) if CALLS.get(f0) else None
if f1:
    for c2 in CALLS.get(f1, [])[:4]:
        f2 = prologue(c2)
        print('       lvl2 %x encl %s -> %s' % (c2, hex(f2) if f2 else None,
              [hex(x) for x in CALLS.get(f2, [])][:6]))
print('C1 entrypoint =', hex(pe.OPTIONAL_HEADER.AddressOfEntryPoint + IB))

print('C3 four call sites of _initterm 0x7cbed3:')
for site in sorted(CALLS.get(0x7cbed3, [])):
    code = data[ts[2]+(site-0x18-IB-ts[0]): ts[2]+(site-IB-ts[0])]
    back = []
    for i in md.disasm(code, site-0x18):
        back.append('%x %s %s' % (i.address, i.mnemonic, i.op_str))
    print('   site %x preceded by: %s' % (site, ' | '.join(back)))

print('C4 static-dtor arrays after 0x815da4:')
va = 0x815da4
runs = []
while va < 0x815f00:
    if u32(va) == 0:
        va += 4
        continue
    start = va; vals = []
    while va < 0x816400 and u32(va) != 0:
        vals.append(u32(va)); va += 4
    runs.append((start, vals))
for s, vals in runs:
    ok = all(TEXT_VA <= v < TEND for v in vals)
    print('   range %08x..%08x n=%d all_code=%s %s' % (s, s+4*len(vals), len(vals), ok,
          [hex(v) for v in vals][:6]))
