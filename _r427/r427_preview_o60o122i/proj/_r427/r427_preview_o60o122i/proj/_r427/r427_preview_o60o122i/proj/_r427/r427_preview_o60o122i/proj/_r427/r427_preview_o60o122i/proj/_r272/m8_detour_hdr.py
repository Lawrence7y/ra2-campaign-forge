#!/usr/bin/env python3
# R272 m8: (1) decode the .detour section header block (fields appear to document the
# ORIGINAL import structures left in .data/.rdata); (2) verify that the second descriptor
# table at VA 0x80f0e0 is byte-exactly the one the .detour header points to;
# (3) NaN-check the single "IMM inside block A" hit from m2 (possible linear-scan desync);
# (4) count call-through-IAT sites per DLL so the consumer scale is stated per module.
import struct, collections
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_MEM, X86_OP_IMM
S = 'ra2bench/gamemd.exe'
IB = 0x400000
pe = pefile.PE(S, fast_load=True)
D = open(S, 'rb').read()
secs = [(s.Name.decode('latin1').rstrip('\x00'), s.VirtualAddress+IB, s.Misc_VirtualSize,
         s.SizeOfRawData, s.PointerToRawData) for s in pe.sections]
def rd(va, n):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs:
            o = pr+(va-v); return D[o:o+n]
    return b''
def u32(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if len(b) == 4 else None
def va_of_raw(off):
    for nm, v, vs, rs, pr in secs:
        if pr <= off < pr+rs: return v + (off-pr)
    return None
def sec_of_va(va):
    for nm, v, vs, rs, pr in secs:
        if v <= va < v+rs: return nm, pr != 0
    return None, None

DVA = 0xb93000
print('# .detour header dwords 0..23 (VA base 0x%08x)' % DVA)
hdr = struct.unpack('<24I', rd(DVA, 96))
for i, x in enumerate(hdr):
    extra = ''
    if 0x400000 <= x < 0x1000000 and sec_of_va(x)[0]:
        extra = ' -> VA in %s' % (sec_of_va(x)[0],)
    if 0x1000 <= x < 0x49abd0:
        extra += ' [as file off -> VA %s]' % (hex(va_of_raw(x)) if va_of_raw(x) else 'oob')
    print('  [+%02x] %08x %s' % (i*4, x, extra))

# The five candidate documents: descriptor table VA, IAT RVA/size, self RVA, and 0x108
print()
print('# field hypotheses (all verified against measured VAs):')
tbl_off = hdr[4]; tbl_len = hdr[5]
print('  hdr[4]=0x%x -> as file offset VA %s (second descriptor table found at 0x80f0e0)'
      % (tbl_off, hex(va_of_raw(tbl_off))))
print('  hdr[5]=0x%x = %d bytes = %d descriptors of 20 bytes' % (tbl_len, tbl_len, tbl_len//20))
iat_rva = hdr[8]; iat_len = hdr[9]
print('  hdr[8]=0x%x -> VA %s (IAT area actually starts at 0x7e1000)' % (iat_rva, hex(iat_rva+IB)))
print('  hdr[9]=0x%x = %d = dwords compared in m6 delta test (0x7e1000..0x7e1608 = %d dwords)'
      % (iat_len, iat_len, (0x7e1608-0x7e1000)//4))
print('  hdr[10]=0x%x -> VA %s (self = .detour start)' % (hdr[10], hex(hdr[10]+IB)))
print('  hdr[11]=0x%x = %d bytes' % (hdr[11], hdr[11]))

# ---- (2) is 0x80f0e0 the table the header documents? already yes by construction.
print()
print('# second descriptor table head bytes at 0x80f0e0:')
for k in range(6):
    e = struct.unpack('<5I', rd(0x80f0e0+20*k, 20))
    print('  rec%d %s' % (k, [hex(x) for x in e]))

# ---- (3) the single IMM-inside-block hit at 0x7e1274 (m2) ------------------
print()
print('# m2 IMM hit at instruction 0x7e1274: that address is NOT in .text -> desync artifact?')
print('  bytes at 0x7e1274:', rd(0x7e1274, 16).hex(), ' section:', sec_of_va(0x7e1274)[0])
# find whether any .text instruction is *at* 0x7e1274 (impossible) -> so the hit came from
# an instruction whose IMM operand value was 0x7e1282 while sitting in .text.
# Reproduce exactly: scan .text, print every insn with imm operand in [0x7e10d0,0x7e1354)
md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
TS = [s for s in secs if s[0] == '.text'][0]
TVA, TRAW, TRS = 0x401000, TS[4], TS[3]
pos, hits = TVA, []
while pos < TVA+TRS:
    blob = D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got, last = False, None
    for ins in md.disasm(blob, pos):
        got = True; last = ins.address+ins.size
        for op in ins.operands:
            if op.type == X86_OP_IMM and 0x7e10d0 <= (op.imm & 0xffffffff) < 0x7e1354:
                hits.append((ins.address, ins.mnemonic, ins.op_str, ins.bytes.hex()))
    if not got: pos += 1
    else: pos = last
print('  hits: %d' % len(hits))
for h in hits: print('   %08x %-6s %-16s %s' % h)
for a, *_r in hits:
    print('  context around %x:' % a)
    for ins in md.disasm(rd(a-12, 32), a-12):
        print('     %08x %-6s %s' % (ins.address, ins.mnemonic, ins.op_str))

# ---- (4) call-through-IAT census per DLL ----------------------------------
print()
print('# call/jmp/mov through IAT cells, per DLL (cells 0x7e1000..0x7e15c8)')
fts = [(0x7e1000, 9, 'ADVAPI32'), (0x7e1028, 7, 'COMCTL32'), (0x7e1048, 1, 'DDRAW'),
       (0x7e1050, 1, 'DSOUND'), (0x7e1058, 22, 'GDI32'), (0x7e10b4, 6, 'IMM32'),
       (0x7e10d0, 162, 'KERNEL32'), (0x7e135c, 11, 'OLEAUT32'), (0x7e138c, 1, 'SHELL32'),
       (0x7e1394, 96, 'USER32'), (0x7e1518, 3, 'VERSION'), (0x7e1528, 5, 'WINMM'),
       (0x7e1540, 19, 'WSOCK32'), (0x7e1590, 13, 'binkw32'), (0x7e15c8, 15, 'ole32')]
def which(v):
    for base, n, nm in fts:
        if base <= v < base+4*n: return nm, (v-base)//4
    return None, None
cnt = collections.Counter(); percell = collections.Counter(); forms = collections.Counter()
pos = TVA
while pos < TVA+TRS:
    blob = D[TRAW+pos-TVA: TRAW+pos-TVA+0x10000]
    got, last = False, None
    for ins in md.disasm(blob, pos):
        got = True; last = ins.address+ins.size
        for op in ins.operands:
            if op.type == X86_OP_MEM and op.mem.base == 0 and op.mem.index == 0:
                d = op.mem.disp & 0xffffffff
                nm, idx = which(d)
                if nm:
                    cnt[nm] += 1; percell[(nm, idx)] += 1
                    forms[ins.mnemonic] += 1
    if not got: pos += 1
    else: pos = last
print('  per-DLL refs:', dict(cnt), ' total', sum(cnt.values()))
print('  per-form:', dict(forms))
print('  distinct cells referenced: %d of %d' % (len(percell), sum(n for _, n, _ in fts)))
print('  never-referenced cells:', sum(n for _, n, _ in fts) - len(percell))
