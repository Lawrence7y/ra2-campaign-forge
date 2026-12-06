#!/usr/bin/env python3
# R224-AUDIT phase5: C argument/loop/state-block analysis for 0x7c7371, read-only.
import re
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
import capstone.x86 as X
import pefile

raw = open('ra2bench/gamemd.exe', 'rb').read()
pe = pefile.PE('ra2bench/gamemd.exe', fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
S = {s.Name.rstrip(b'\0').decode(): (IB + s.VirtualAddress, s.PointerToRawData,
                                     s.SizeOfRawData, s.Misc_VirtualSize) for s in pe.sections}
TVA, TOFF, TSZ, TVSZ = S['.text']
TEND = TVA + min(TSZ, TVSZ)
md = Cs(CS_ARCH_X86, CS_MODE_32)
mdd = Cs(CS_ARCH_X86, CS_MODE_32); mdd.detail = True

def va2off(va):
    for v, o, rs, vs in S.values():
        if v <= va < v + rs:
            return o + (va - v)
    return None

def sweep(a0, a1):
    va = a0
    while va < a1:
        o = va2off(va); n = min(0x10000, a1 - va); last = None
        for a, sz, mn, op in md.disasm_lite(raw[o:o + n], va):
            last = a + sz
            yield (a, sz, mn, op)
        va = (last if (last is not None and last >= va + n - 16) else (va if last is None else last) + 1)

INS = {}
for a, sz, mn, op in sweep(TVA, TEND):
    INS[a] = (sz, mn, op)
print('[sweep] ins=%d' % len(INS))

CALLS = [(a, mn, int(op, 16)) for a, (sz, mn, op) in INS.items()
         if mn in ('call', 'jmp') and re.fullmatch(r'0x[0-9a-f]+', op)]

print('\n=== C1: call sites to 0x7c7371 and pushes ===')
for a, mn, t in CALLS:
    if t == 0x7c7371:
        print('  call at 0x%x' % a)
        pushes = [(b, INS[b][2]) for b in range(a - 30, a) if b in INS and INS[b][1] == 'push']
        print('    push sites in preceding 30 bytes: %d -> %s' % (len(pushes), [(hex(b), o) for b, o in pushes]))
        for b in sorted(x for x in INS if a - 26 <= x <= a + 10):
            print('      0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))
print('  total call/jmp refs to 0x7c7371: %d' % len([1 for a, mn, t in CALLS if t == 0x7c7371]))

print('\n=== C1: pushed argument order (2nd site) ===')
for b in sorted(x for x in INS if 0x7c253b <= x <= 0x7c2568):
    print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))

print('\n=== C2/C3: entry dispatcher + frame reads ===')
for b in sorted(x for x in INS if 0x7c7371 <= x < 0x7c73d6):
    ins = INS[b]
    if re.search(r'ebp \+ 0x', ins[2]) or ins[1].startswith('j') or ins[1] in ('cmp', 'movzx', 'movzbw'):
        print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + ins[0]].hex(), ins[1], ins[2]))

print('\n=== C3: all [ebp+..] reads AFTER 0x7c73d3 (ebp reloaded with arg3) ===')
n = 0
for b in sorted(x for x in INS if 0x7c73d3 <= b < 0x7c8100):
    if b - 0x7c73d3 > 0x1000:
        break
    if re.search(r'\[ebp\b', INS[b][2]):
        print('   0x%06x %-6s %s' % (b, INS[b][1], INS[b][2]))
        n += 1
print('   count(first 0x1000 bytes after reload)=%d' % n)

print('\n=== C3: dispatcher CFG from 0x7c7371, stopping at 0x7c73d3 ===')
seen, work = set(), [0x7c7371]
STOP = 0x7c73d3
while work:
    a = work.pop()
    if a in seen or a not in INS or not (0x7c7371 <= a < STOP):
        continue
    seen.add(a)
    sz, mn, op = INS[a]
    if mn == 'jmp' and re.fullmatch(r'0x[0-9a-f]+', op):
        t = int(op, 16)
        print('   jmp 0x%x -> 0x%x' % (a, t))
        continue
    if mn.startswith('j') and re.fullmatch(r'0x[0-9a-f]+', op):
        t = int(op, 16)
        print('   %s 0x%x -> 0x%x (fallthrough 0x%x)' % (mn, a, t, a + sz))
        work.append(t)
    work.append(a + sz)
print('   blocks visited: %s' % [hex(x) for x in sorted(seen)])

print('\n=== C3: epilogue at 0x7c75cc and predecessor jumps ===')
for b in sorted(x for x in INS if 0x7c75a0 <= x < 0x7c75e0):
    print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))
epi = 0x7c75cc
preds = [(a, INS[a][1], INS[a][2]) for a in INS
         if INS[a][1].startswith('j') and re.fullmatch(r'0x[0-9a-f]+', INS[a][2])
         and int(INS[a][2], 16) == epi]
print('   jumps to 0x%x: %d -> %s' % (epi, len(preds), [(hex(a), m) for a, m, o in preds]))
print('   eax value at each such predecessor (last eax write before it):')
for a, m, o in sorted(preds):
    last = None
    for b in sorted(x for x in INS if a - 40 <= x < a):
        if re.search(r'\beax\b', INS[b][2]) and not INS[b][1].startswith('j'):
            last = (b, INS[b][1], INS[b][2])
    print('      0x%x (%s %s) <- eax from %s' % (a, m, o, (hex(last[0]), last[1], last[2]) if last else None))

print('\n=== C3: is epilogue reached with eax set? epilogue body ===')
for b in sorted(x for x in INS if 0x7c75c0 <= x < 0x7c75d4):
    print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))

print('\n=== C2: main loop tail 0x7c7570..0x7c75b0 ===')
for b in sorted(x for x in INS if 0x7c7570 <= x < 0x7c75b0):
    print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))

print('\n=== C2: loop head 0x7c75a1..0x7c75cc (first iteration body) ===')
for b in sorted(x for x in INS if 0x7c75a1 <= b < 0x7c75cc):
    if INS[b][1].startswith('j') or re.search(r'\b(esi|edi)\b', INS[b][2]):
        print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))

print('\n=== C2: second-pass handoff at 0x7c7b40..0x7c7b90 ===')
for b in sorted(x for x in INS if 0x7c7b40 <= x < 0x7c7b90):
    print('   0x%06x %-20s %-6s %s' % (b, raw[va2off(b):va2off(b) + INS[b][0]].hex(), INS[b][1], INS[b][2]))

print('\n=== C4: ebx-relative operands (state block), with pass tag ===')
for a in sorted(x for x in INS if 0x7c7371 <= x < 0x7c8100):
    o = va2off(a)
    ins = None
    for i in mdd.disasm(raw[o:o + 16], a):
        ins = i; break
    if ins is None: continue
    for opnd in ins.operands:
        if opnd.type == X.X86_OP_MEM and opnd.mem.base == X.X86_REG_EBX and opnd.mem.index == 0:
            print('   0x%06x %-6s %-36s disp=0x%-3x %s' %
                  (a, ins.mnemonic, ins.op_str, opnd.mem.disp,
                   'PASS1(<0x7c7b4e)' if a < 0x7c7b4e else 'PASS2(>=0x7c7b4e)'))

print('\n=== C4: 12-byte block base = [ebp+0x1c] (ebx). check writes to ebx+4/+6 ===')
for a in sorted(x for x in INS if 0x7c7371 <= x < 0x7c8100):
    if re.search(r'\[ebx \+ (0x4|0x6|0x8|0xa|0xc)\]|\[ebx\]', INS[a][2]):
        print('   0x%06x %-6s %-36s' % (a, INS[a][1], INS[a][2]))
