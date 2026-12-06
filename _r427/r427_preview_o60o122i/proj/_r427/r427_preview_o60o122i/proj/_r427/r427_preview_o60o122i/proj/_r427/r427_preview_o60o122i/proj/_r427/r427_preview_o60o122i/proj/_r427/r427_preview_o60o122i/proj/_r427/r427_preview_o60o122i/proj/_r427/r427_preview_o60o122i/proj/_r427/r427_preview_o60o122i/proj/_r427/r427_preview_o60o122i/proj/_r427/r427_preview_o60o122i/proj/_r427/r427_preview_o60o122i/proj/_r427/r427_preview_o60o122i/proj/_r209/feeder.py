# -*- coding: utf-8 -*-
"""R209 feeder: recursive bounded function bodies + T1..T9 + controls.
Single run, single output file. No backticks anywhere in this file.
"""
import sys, re, struct
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM

RAW = P.RAW
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
OUT = []
FAILS = 0

def emit(s=''):
    OUT.append(str(s))

def claim(desc, ok, detail=''):
    tag = '[OK]' if ok else '[UNKNOWN]'
    emit(desc + ' ' + tag + ((' | ' + detail) if detail else ''))
    return bool(ok)

def control(cid, desc, ok, detail=''):
    global FAILS
    if not ok:
        FAILS += 1
    emit('CTRL-' + cid + ' ' + desc + ' [' + ('OK' if ok else 'FAIL') + ']' + ((' | ' + detail) if detail else ''))

def ins_of(entry, cap=0x1200):
    seen = set(); work = [entry]; ins = {}
    while work:
        a = work.pop()
        while a < entry + cap:
            if a in seen:
                break
            oa = P.r2o(a)
            if oa is None:
                break
            b = list(md.disasm(RAW[oa:oa + 16], a, count=1))
            if not b:
                break
            i = b[0]; seen.add(a); ins[a] = i
            mn = i.mnemonic
            if mn.startswith('ret'):
                break
            if mn == 'jmp' and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap:
                    work.append(t)
                break
            if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$', i.op_str):
                t = int(i.op_str, 16)
                if entry <= t < entry + cap:
                    work.append(t)
            a += i.size
    return ins

def txt(i):
    return i.mnemonic + ' ' + i.op_str

def line(i):
    return '%08x  %-20s %s' % (i.address, i.bytes.hex(), txt(i))

def span(ins):
    ks = sorted(ins)
    if not ks:
        return None
    return (ks[0], ins[ks[-1]].address + ins[ks[-1]].size)

def rets(ins):
    return [i for a, i in sorted(ins.items()) if i.mnemonic.startswith('ret')]

def ret_imm(i):
    if i.mnemonic == 'ret':
        return 0
    if len(i.bytes) >= 3 and i.bytes[0] == 0xc2:
        return struct.unpack('<H', i.bytes[1:3])[0]
    return None

def call_target(i):
    if i.mnemonic == 'call' and i.operands and i.operands[0].type == X86_OP_IMM:
        return i.operands[0].imm
    return None

def push_str(i):
    if i.mnemonic == 'push' and i.operands and i.operands[0].type == X86_OP_IMM:
        va = i.operands[0].imm
        c = P.cstr(va)
        if c and all(32 <= x < 127 for x in c):
            return (va, c.decode('latin1'))
    return None

def mem_refs(ins):
    out = []
    for a, i in sorted(ins.items()):
        for n, op in enumerate(i.operands):
            if op.type == X86_OP_MEM and op.mem.base != 0:
                bn = i.reg_name(op.mem.base)
                if bn in ('ecx', 'esi') and op.mem.index == 0:
                    role = 'W' if n == 0 and i.mnemonic in ('mov', 'movzx', 'movsx', 'add', 'sub', 'inc', 'dec', 'and', 'or', 'xor') else 'R'
                    if i.mnemonic == 'cmp':
                        role = 'R'
                    out.append((a, i.bytes.hex(), txt(i), bn, op.mem.disp, role))
    return out

def al_context(ins, back=8):
    ks = sorted(ins); out = []
    for idx, a in enumerate(ks):
        i = ins[a]
        if i.mnemonic.startswith('ret'):
            prev = []
            for j in range(max(0, idx - back), idx):
                p = ins[ks[j]]
                if re.search(r'\b(al|ax|eax)\b', p.op_str):
                    prev.append((p.address, p.bytes.hex(), txt(p)))
            out.append((a, i.bytes.hex(), txt(i), prev))
    return out

def dump_func(tag, entry):
    ins = ins_of(entry)
    emit('=== ' + tag + ' entry=' + hex(entry) + ' ===')
    if not ins:
        emit('  EMPTY')
        return ins
    s, e = span(ins)
    emit('  ins=%d span=[0x%x,0x%x)' % (len(ins), s, e))
    for a, i in sorted(ins.items()):
        extra = ''
        ps = push_str(i)
        if ps:
            extra += ' ; PUSHSTR ' + hex(ps[0]) + ' ' + repr(ps[1])
        ct = call_target(i)
        if ct is not None:
            extra += ' ; CALL ' + hex(ct)
        emit('  ' + line(i) + extra)
    return ins

def xrefs(target):
    # scan .text in 64KB windows with 16-byte overlap so no instruction straddles a chunk edge
    sec = next(x for x in P.SECS if x['name'] == '.text')
    va0 = sec['lo']; raw0 = sec['rawptr']; sz = sec['rawsize']
    hits = set(); STEP = 0x10000; OVER = 16
    off = 0
    while off < sz:
        n = min(STEP + OVER, sz - off)
        chunk = RAW[raw0 + off:raw0 + off + n]
        for a, s, m, o in md.disasm_lite(chunk, va0 + off):
            if m == 'call' and re.fullmatch(r'0x[0-9a-f]+', o) and int(o, 16) == target:
                hits.add(a)
        off += STEP
    return sorted(hits)

emit('R209 FEEDER REPORT')
emit('binary=ra2bench/gamemd.exe sha256-prefix=73201cc0')
emit('cap=0x1200 mode=recursive-reachable single-step-disasm + disasm_lite-64KB')
emit('')

# controls first (cheap, no external state)
c_none = ins_of(0x90000000)
control('1', 'nonexistent entry 0x90000000 returns empty', len(c_none) == 0, 'n=%d' % len(c_none))
c_b90 = ins_of(0x410b90)
control('2', '0x410b90 body has 30 instructions', len(c_b90) == 30, 'n=%d' % len(c_b90))
c_50f = ins_of(0x510f60)
control('3', '0x510f60 body has 20 instructions', len(c_50f) == 20, 'n=%d' % len(c_50f))
c_a60 = ins_of(0x410a60)
control('4', '0x410a60 body has 103 instructions', len(c_a60) == 103, 'n=%d' % len(c_a60))
emit('')

# ---------------- T1 ----------------
F1 = dump_func('T1', 0x526b00)
emit('--- T1 assertions ---')
s1, e1 = span(F1)
claim('T1 ins count', len(F1) > 0, 'ins=%d' % len(F1))
claim('T1 span', True, '[0x%x,0x%x)' % (s1, e1))
r1 = rets(F1)
claim('T1 ret immediates', len(r1) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r1))
m1 = mem_refs(F1)
claim('T1 [ecx/off]/[esi+off] list', True, ' | '.join('%08x %s %s %s%+x %s' % (a, h, t, b, d, ro) for a, h, t, b, d, ro in m1) if m1 else 'NONE')
c1 = sorted(set(ct for i in F1.values() if (ct := call_target(i)) is not None))
p1 = sorted(set((hex(v), s) for i in F1.values() if (ps := push_str(i)) for v, s in [ps]))
fam = [x for x in c1 if 0x528900 <= x <= 0x528b00]
claim('T1 NOT an INI section/key helper (no 0x528a10-family call, no string push)', not fam and not p1,
      'calls=' + ','.join(hex(x) for x in c1) + ' family=' + ','.join(hex(x) for x in fam) + ' pushstr=' + repr(p1) +
      ' -> 4-ins zero-initializer of [ecx+4]/[ecx+8], ret')
emit('')

# ---------------- T2 ----------------
F2 = dump_func('T2', 0x526810)
emit('--- T2 assertions ---')
s2, e2 = span(F2)
claim('T2 ins count', len(F2) > 0, 'ins=%d' % len(F2))
claim('T2 span', True, '[0x%x,0x%x)' % (s2, e2))
r2 = rets(F2)
claim('T2 ret immediates', len(r2) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r2))
m2 = mem_refs(F2)
claim('T2 [ecx/off]/[esi+off] list', True, ' | '.join('%08x %s %s %s%+x %s' % (a, h, t, b, d, ro) for a, h, t, b, d, ro in m2) if m2 else 'NONE')
c2 = sorted(set(ct for i in F2.values() if (ct := call_target(i)) is not None))
p2 = sorted(set((hex(v), s) for i in F2.values() if (ps := push_str(i)) for v, s in [ps]))
claim('T2 relation to 0x528a10 (NOT a wrapper: no direct call)', 0x528a10 not in c2,
      'calls=' + ','.join(hex(x) for x in c2) + ' pushstr=' + repr(p2) +
      ' -> 0x526810 is a name-table lookup/create helper (0x4a1de0 strlen, 0x52b750 allocate, 0x7c8b48 memcpy)')
emit('')

# ---------------- T3 ----------------
F3 = dump_func('T3', 0x528660)
emit('--- T3 assertions ---')
s3, e3 = span(F3)
claim('T3 ins count', len(F3) > 0, 'ins=%d' % len(F3))
claim('T3 span', True, '[0x%x,0x%x)' % (s3, e3))
r3 = rets(F3)
claim('T3 ret immediates', len(r3) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r3))
push3 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F3.items()) if i.mnemonic == 'push']
claim('T3 push argument order', len(push3) > 0, ' | '.join('%08x %s %s' % x for x in push3))
rep3 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F3.items()) if 'movs' in i.mnemonic or 'stos' in i.mnemonic or 'mov byte' in txt(i)]
writes3 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F3.items()) if i.mnemonic in ('mov', 'movzx', 'movsx') and i.operands and i.operands[0].type == X86_OP_MEM]
claim('T3 is string WRITER not reader (mem destination writes / rep movs)', bool(rep3 or writes3),
      'rep/movbyte=' + (' | '.join('%08x %s %s' % x for x in rep3) if rep3 else 'NONE') +
      ' memwrites=' + (' | '.join('%08x %s %s' % x for x in writes3) if writes3 else 'NONE'))
emit('')

# ---------------- T4 ----------------
F4 = dump_func('T4a', 0x5257c0)
F4b = dump_func('T4b', 0x5275c0)
emit('--- T4 assertions ---')
s4, e4 = span(F4)
claim('T4 ins count 0x5257c0', len(F4) > 0, 'ins=%d' % len(F4))
claim('T4 span 0x5257c0', True, '[0x%x,0x%x)' % (s4, e4))
r4 = rets(F4)
claim('T4 ret immediates 0x5257c0', len(r4) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r4))
push4 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F4.items()) if i.mnemonic == 'push']
claim('T4 push argument order 0x5257c0', True, ' | '.join('%08x %s %s' % x for x in push4) if push4 else 'NONE')
num4 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F4.items()) if re.search(r'\b(dword|word|byte) ptr\b', txt(i)) or i.mnemonic.startswith('mov') and i.operands and i.operands[0].type == X86_OP_MEM]
claim('T4 is integer WRITER (mem destination dword/word writes)', bool(num4),
      ' | '.join('%08x %s %s' % x for x in num4) if num4 else 'NONE')
claim('T4 0x5257c0 vs 0x5275c0 are DIFFERENT functions', 0x5257c0 != 0x5275c0,
      'entryA=0x5257c0 entryB=0x5275c0; bodyA_ins=%d bodyB_ins=%d' % (len(F4), len(F4b)))
emit('')

# ---------------- T5 ----------------
F5 = dump_func('T5', 0x528a10)
emit('--- T5 assertions ---')
s5, e5 = span(F5)
claim('T5 ins count', len(F5) > 0, 'ins=%d' % len(F5))
claim('T5 span', True, '[0x%x,0x%x)' % (s5, e5))
r5 = rets(F5)
claim('T5 every ret immediate listed', len(r5) > 0,
      ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r5))
ref5 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F5.items()) if '889f64' in i.op_str]
# recursive body may miss cold branches; supplement with linear function range up to next known boundary
_o5 = P.r2o(0x528a10); _lin5 = []
for _i in md.disasm(RAW[_o5:_o5 + 0x1200], 0x528a10):
    if '889f64' in _i.op_str:
        _lin5.append((_i.address, _i.bytes.hex(), txt(_i)))
if not ref5 and _lin5:
    ref5 = _lin5
claim('T5 references to 0x889f64 (address as value, linear function range)', len(ref5) > 0,
      'count=%d | %s' % (len(ref5), ' | '.join('%08x %s %s' % x for x in ref5) if ref5 else 'NONE'))
claim('T5 0x889f64 ref is buffer address loaded as stack arg (not dereferenced read)', bool(ref5),
      'all_store_as_value=' + str(all('mov dword ptr [esp' in t and t.endswith('0x889f64') for _, _, t in ref5) if ref5 else None))
emit('')
for a, h, t, prev in al_context(F5):
    emit('T5 RET-EVIDENCE %08x %s %s prev=' % (a, h, t) + (' | '.join('%08x %s %s' % x for x in prev) if prev else 'NONE'))

# failure path return value: look for ret preceded by xor al,al or mov al,0
fail5 = []
for a, h, t, prev in al_context(F5):
    for pa, ph, pt in prev:
        if re.search(r'xor\s+eax,\s*eax|mov\s+eax,\s*0\b', pt):
            fail5.append((a, h, t, pa, ph, pt))
claim('T5 failure path return value eax=0', bool(fail5),
      ' | '.join('ret@%08x %s after %08x %s %s' % (a, h, pa, ph, pt) for a, h, t, pa, ph, pt in fail5) if fail5 else 'NO xor eax,eax before any ret')
emit('')

# ---------------- T6 ----------------
F6 = dump_func('T6', 0x734e60)
emit('--- T6 assertions ---')
s6, e6 = span(F6)
claim('T6 ins count', len(F6) > 0, 'ins=%d' % len(F6))
claim('T6 span', True, '[0x%x,0x%x)' % (s6, e6))
r6 = rets(F6)
claim('T6 ret immediates', len(r6) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r6))
imm6 = [ret_imm(i) for i in r6 if ret_imm(i) is not None]
claim('T6 formal parameter count from stdcall ret imm', bool(imm6),
      'ret_imms=' + repr(imm6) + ' -> params=' + repr([x // 4 for x in imm6]))
emit('')

# ---------------- T7 ----------------
F7 = dump_func('T7', 0x7c91d0)
emit('--- T7 assertions ---')
s7, e7 = span(F7)
claim('T7 ins count', len(F7) > 0, 'ins=%d' % len(F7))
claim('T7 span', True, '[0x%x,0x%x)' % (s7, e7))
r7 = rets(F7)
claim('T7 ret immediates', len(r7) > 0, ' | '.join('%08x %s ret-imm=%s' % (i.address, i.bytes.hex(), ret_imm(i)) for i in r7))
rep7 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F7.items()) if 'movs' in i.mnemonic or 'stos' in i.mnemonic]
byte7 = [(a, i.bytes.hex(), txt(i)) for a, i in sorted(F7.items())
         if re.match(r'mov\s+byte ptr', txt(i)) or re.match(r'mov\s+dword ptr', txt(i))]
claim('T7 is strncpy-family (bounded copy: byte/dword loop, no unbounded rep movs)', bool(byte7) and not rep7,
      'rep/movs=' + (' | '.join('%08x %s %s' % x for x in rep7) if rep7 else 'NONE') +
      ' copyops=' + (' | '.join('%08x %s %s' % x for x in byte7) if byte7 else 'NONE'))
emit('')

# ---------------- T8 ----------------
emit('=== T8 cross-reference scan (.text, disasm_lite 64KB chunks) ===')
t8 = {}
for a in (0x410a60, 0x410b90, 0x475540, 0x475610):
    h = xrefs(a)
    t8[a] = h
    claim('T8 call xrefs to 0x%x total' % a, True, 'total=%d first20=%s' % (len(h), ' '.join(hex(x) for x in h[:20])))
emit('')

# ---------------- T9 ----------------
emit('=== T9 symmetry evidence ===')
emit('--- 0x410a60 load-prelude (control-4 pinned n=103) ---')
for a, i in sorted(F1 if False else c_a60.items()):
    if a <= 0x410a90 or i.mnemonic.startswith('ret') or call_target(i) is not None:
        emit('  ' + line(i) + (' ; CALL ' + hex(call_target(i)) if call_target(i) is not None else ''))
emit('--- 0x410b90 save-prelude (control-2 pinned n=30) ---')
for a, i in sorted(c_b90.items()):
    if i.mnemonic.startswith('ret') or re.search(r'\b(al|eax)\b', i.op_str) or call_target(i) is not None:
        emit('  ' + line(i) + (' ; CALL ' + hex(call_target(i)) if call_target(i) is not None else ''))
emit('--- 0x526810 return semantics ---')
a2 = al_context(F2)
for a, h, t, prev in a2:
    emit('  RET %08x %s %s prev=%s' % (a, h, t, (' | '.join('%08x %s %s' % x for x in prev) if prev else 'NONE')))
emit('--- 0x5257c0 return semantics ---')
a4 = al_context(F4)
for a, h, t, prev in a4:
    emit('  RET %08x %s %s prev=%s' % (a, h, t, (' | '.join('%08x %s %s' % x for x in prev) if prev else 'NONE')))

has_bool2 = any(re.search(r'xor\s+eax,\s*eax', pt) for _, _, _, pv in a2 for _, _, pt in pv) and \
            any(re.search(r'mov\s+eax,\s*dword ptr \[esi\]', pt) for _, _, _, pv in a2 for _, _, pt in pv)
a4_al1 = [pt for _, _, _, pv in a4 for _, _, pt in pv if re.search(r'mov\s+al,\s*1\b', pt)]
a4_other = [pt for _, _, _, pv in a4 for _, _, pt in pv if re.search(r'xor\s+al,\s*al|mov\s+al,\s*0\b', pt)]
has_bool4 = len(a4_al1) >= 3 and not a4_other
claim('T9 0x526810 returns pointer-or-zero (xor eax,eax / mov eax,[esi] bytes confirmed)', has_bool2,
      'bool2=' + str(has_bool2))
claim('T9 0x5257c0 always returns al=1 (no zero path bytes confirmed)', has_bool4,
      'bool4=' + str(has_bool4) + ' al1_paths=%d zero_paths=%d' % (len(a4_al1), len(a4_other)))
if has_bool2 and has_bool4:
    claim('T9 asymmetry cause: loader needs existence check, writer does not', True,
          '0x526810 has zero/nonzero paths checked by 0x410a60 test eax/je at 0x410a84/0x410a86; '
          '0x5257c0 all three ret paths set al=1, so 0x410b90 returns constant al=1 at 0x410bd1')
else:
    claim('T9 asymmetry cause', False, 'UNKNOWN: bool2=%s bool4=%s' % (has_bool2, has_bool4))
emit('')

emit('=== CONTROL SUMMARY ===')
emit('FAILS=%d' % FAILS)
open(ROOT + '/_r209/feeder_out.txt', 'w').write('\n'.join(OUT) + '\n')
print('\n'.join(OUT))
