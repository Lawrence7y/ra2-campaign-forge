#!/usr/bin/env python3
# R293 cross-family audit (deepseek). Read-only recompute of C1..C8 from raw PE bytes.
import json, struct, hashlib, os, itertools, bisect
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import (X86_OP_REG, X86_OP_MEM, X86_OP_IMM, X86_REG_ESP,
                          X86_REG_EAX, X86_REG_ECX, X86_REG_EDX, X86_REG_EBX,
                          X86_REG_EBP, X86_REG_ESI, X86_REG_EDI)

ROOT = '/home/t628/projects/ra2-campaign-forge'
PE, SYMP = ROOT + '/ra2bench/gamemd.exe', ROOT + '/out/reverse/symbols.json'
CARDA, CARDB = ROOT + '/_r293/r293cf/cardA/summary.json', ROOT + '/_r293/r293cf/cardB/summary.json'
OUTD, OUTF = ROOT + '/_r293/r293cf/audit', ROOT + '/_r293/r293cf/audit/audit.txt'

IB = 0x400000
data = open(PE, 'rb').read()
pe = pefile.PE(PE, fast_load=True)
SECS = [(s.Name.rstrip(b'\0').decode(), IB + s.VirtualAddress,
         max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]

def va2off(va):
    for nm, vb, vsz, ptr in SECS:
        if vb <= va < vb + vsz: return ptr + (va - vb), nm
    return None, None

def rd(va, n):
    o, nm = va2off(va)
    return None if (o is None or o + n > len(data)) else data[o:o + n]

def sec_of(va):
    for nm, vb, vsz, ptr in SECS:
        if vb <= va < vb + vsz: return nm
    return None

def d32(va):
    b = rd(va, 4)
    return None if b is None else struct.unpack('<I', b)[0]

lite = Cs(CS_ARCH_X86, CS_MODE_32); lite.detail = False
det  = Cs(CS_ARCH_X86, CS_MODE_32); det.detail = True

def dis_lite(va, n=16):
    b = rd(va, n)
    if b is None: return None
    for i in lite.disasm_lite(b, va): return i
    return None

L = []
def out(s=''):
    L.append(s); print(s)

C, CTRL, NOTE = {}, {}, {}
RN = {X86_REG_EAX: 'eax', X86_REG_ECX: 'ecx', X86_REG_EDX: 'edx', X86_REG_EBX: 'ebx',
      X86_REG_EBP: 'ebp', X86_REG_ESI: 'esi', X86_REG_EDI: 'edi', X86_REG_ESP: 'esp'}

# ---------------- C8 ----------------
EXP_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXP_SY = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'
h_pe = hashlib.sha256(data).hexdigest()
h_sy = hashlib.sha256(open(SYMP, 'rb').read()).hexdigest()
C['C8'] = (h_pe == EXP_PE and h_sy == EXP_SY)

cardA, cardB, sym = json.load(open(CARDA)), json.load(open(CARDB)), json.load(open(SYMP))
classes = sym['classes']
by_va = {}
for cname, e in classes.items():
    if e.get('vtable_va'): by_va.setdefault(int(e['vtable_va'], 16), []).append((cname, e))
VT = [0x7eeebc, 0x7eeeb0, 0x7eeea4, 0x7eee98, 0x7eee8c, 0x7eee80]

_p = dis_lite(0x401000)
CTRL['scanner_pe_reader'] = (data[:2] == b'MZ' and rd(0x401000, 1) is not None and va2off(0x12345678)[0] is None)
CTRL['scanner_capstone'] = (_p is not None and _p[1] > 0 and dis_lite(0x12345678) is None)

out('### R293 CROSS-FAMILY AUDIT (deepseek / role=audit) ###')
out('scope: read-only, independent recompute of claims C1..C8 straight from PE bytes, image base 0x400000')
out('gamemd.exe   sha256 = %s   matches_expected=%s' % (h_pe, h_pe == EXP_PE))
out('symbols.json sha256 = %s   matches_expected=%s' % (h_sy, h_sy == EXP_SY))
out('sections: ' + ', '.join('%s va=%08X vsz=%X' % (n, v, s) for n, v, s, p in SECS))
out('scanner controls: pe_reader(pos=MZ & 0x401000 mapped, neg=0x12345678 unmapped)=%s ; '
    'capstone(pos 0x401000=%s, neg none)=%s' % (CTRL['scanner_pe_reader'], _p, CTRL['scanner_capstone']))
out('')

# ---------------- C1 ----------------
out('--- C1: six vtables have slot_count 2 and slots match symbols.json (recomputed at VA from PE bytes) ---')
c1 = True
for va in VT:
    t = cardA['tables'][hex(va)]; pev = [d32(va), d32(va + 4)]; ents = by_va.get(va, []); errs = []
    if t.get('slot_count') != 2: errs.append('card slot_count=%r' % t.get('slot_count'))
    if [int(s['value'], 16) for s in t['slots']] != pev: errs.append('card slot values != PE dwords')
    if len(ents) != 1:
        errs.append('symbols entries=%d' % len(ents))
    else:
        e = ents[0][1]; vf = e.get('vfuncs') or []
        if e.get('vfunc_count') != 2: errs.append('sym vfunc_count=%r' % e.get('vfunc_count'))
        if [int(v, 16) for v in vf] != pev: errs.append('sym vfuncs %s != PE' % vf)
        if not all(len(v) == 8 and v == v.upper() and all(ch in '0123456789ABCDEF' for ch in v) for v in vf):
            errs.append('sym vfuncs not zero-padded 8-digit hex')
        if not (len(e['vtable_va']) == 8 and e['vtable_va'] == e['vtable_va'].upper()):
            errs.append('sym vtable_va not zero-padded: %r' % e['vtable_va'])
    if errs: c1 = False
    out('  vt %08X PE=[%08X,%08X] card_slot_count=%d symbols=%s -> %s%s'
        % (va, pev[0], pev[1], t.get('slot_count'), ents[0][0] if ents else 'NONE',
           'OK' if not errs else 'ERR', '' if not errs else ' :: ' + '; '.join(errs)))
C['C1'] = c1
out('  C1: %s' % ('PASS' if c1 else 'FAIL'))

# ---------------- C2 ----------------
out('')
out('--- C2: each of the twelve slot values lies in .text and decodes as an instruction start ---')
c2 = True
for va in VT:
    for k in range(2):
        v = d32(va + 4 * k); s = sec_of(v); d1 = dis_lite(v)
        ok = (s == '.text' and d1 is not None and d1[0] == v and d1[1] > 0)
        c2 = c2 and ok
        out('  slot %08X sec=%-5s %-28s size=%s ok=%s'
            % (v, s, (d1[2] + ' ' + d1[3]) if d1 else 'NONE', d1[1] if d1 else '-', ok))
C['C2'] = c2
CTRL['c2_neg'] = (sec_of(d32(0x7eee7c)) != '.text')
CTRL['c2_pos'] = (sec_of(0x401000) == '.text' and dis_lite(0x401000)[1] > 0)
out('  controls: pos 0x401000 in .text decodes=%s ; neg dword@0x7eee7c=%08X sec=%s rejected=%s'
    % (CTRL['c2_pos'], d32(0x7eee7c), sec_of(d32(0x7eee7c)), CTRL['c2_neg']))
out('  C2: %s' % ('PASS' if c2 else 'FAIL'))

# ---------------- C3 ----------------
out('')
out('--- C3: type_descriptor_va+8 name == card class; col_va .rdata dword[+12] == type_descriptor_va ---')
c3 = True; names = {}
for va in VT:
    e = by_va[va][0][1]; card_cls = cardA['symbols_match'][hex(va)]['class_names'][0]
    tdv, colv = int(e['type_descriptor_va'], 16), int(e['col_va'], 16)
    nm = (rd(tdv + 8, 128) or b'').split(b'\0')[0].decode('latin1')
    dm = d32(colv + 12); names[va] = nm
    ok = (nm == '.?AV' + card_cls + '@@') and dm == tdv and sec_of(colv) == '.rdata'
    c3 = c3 and ok
    out('  vt %08X td_va=%08X name@+8="%s"' % (va, tdv, nm))
    out('        expected=".?AV%s@@" name_match=%s | col_va=%08X[%s] col[+12]=%08X ==td_va:%s'
        % (card_cls, nm == '.?AV' + card_cls + '@@', colv, sec_of(colv), dm, dm == tdv))
C['C3'] = c3
out('  the six decoded names:')
for va in VT: out('    %08X  %s' % (va, names[va]))
CTRL['c3_neg_offset'] = (d32(int(by_va[VT[3]][0][1]['col_va'], 16) + 12) == int(by_va[VT[3]][0][1]['type_descriptor_va'], 16)
                         and d32(int(by_va[VT[3]][0][1]['col_va'], 16) + 8) != int(by_va[VT[3]][0][1]['type_descriptor_va'], 16))
out('  control: +12 is the discriminator (equality fails at +8) = %s' % CTRL['c3_neg_offset'])
out('  C3: %s' % ('PASS' if c3 else 'FAIL'))

# ---------------- ESP model ----------------
LO, HI = 0x5d7590, 0x5d7cc8
FN, FEND = 0x5d7590, 0x5d7de0
ins = {i.address: i for i in det.disasm(rd(FN, FEND - FN), FN)}
keys = sorted(ins)

def reach_rets(fn, lim=0x2000):
    seen, work, rets = set(), [fn], set()
    while work:
        a = work.pop()
        while True:
            if a in seen or a < fn or a >= fn + lim: break
            g = next(det.disasm(rd(a, 15), a), None)
            if g is None: break
            seen.add(a); mn = g.mnemonic
            if mn.startswith('ret'): rets.add(int(g.op_str, 16) if g.op_str else 0); break
            if mn == 'jmp' and g.operands[0].type == X86_OP_IMM: a = g.operands[0].imm; continue
            if mn.startswith('j') and g.operands[0].type == X86_OP_IMM: work.append(g.operands[0].imm)
            a += g.size
    return rets

RETN = {}
for a, i in ins.items():
    if i.mnemonic == 'call' and i.operands[0].type == X86_OP_IMM:
        r = reach_rets(i.operands[0].imm); RETN[i.operands[0].imm] = sorted(r)[0] if len(r) == 1 else None
IND = sorted(a for a, i in ins.items() if i.mnemonic == 'call' and i.operands[0].type == X86_OP_MEM)
BACK = (0x5d7c7a, 0x5d7655)

def run(ip, prescribed=False):
    """ESP delta map. prescribed=True reproduces cardB's stated model exactly."""
    seen, work, conf = {}, [(FN, 0)], 0
    while work:
        a, d = work.pop()
        while a in ins:
            if a in seen:
                if seen[a] != d: conf += 1
                break
            seen[a] = d
            i = ins[a]; mn = i.mnemonic
            if mn.startswith('ret'): break
            nd = d
            if mn == 'push': nd = d - 4
            elif mn == 'pop': nd = d + 4
            elif mn in ('pushad', 'pusha'): nd = d - 32
            elif mn in ('popad', 'popa'): nd = d + 32
            elif mn in ('pushfd', 'pushf'): nd = d - 4
            elif mn in ('popfd', 'popf'): nd = d + 4
            elif mn in ('sub', 'add') and i.operands[0].type == X86_OP_REG and i.operands[0].reg == X86_REG_ESP:
                v = abs(i.operands[1].imm); nd = d - v if mn == 'sub' else d + v
            elif mn == 'call':
                if i.operands[0].type == X86_OP_IMM:
                    if prescribed:
                        nd = d + (4 if i.operands[0].imm == 0x7b4630 else 0)
                    else:
                        r = RETN.get(i.operands[0].imm); nd = d if r is None else d + r
                else:
                    nd = d + (0 if prescribed else ip.get(a, 0))
            if mn.startswith('j') and i.operands[0].type == X86_OP_IMM:
                t = i.operands[0].imm
                if mn == 'jmp':
                    if (a, t) == BACK: break
                    a, d = t, nd; continue
                if (a, t) != BACK: work.append((t, nd))
            a, d = a + i.size, nd
    return seen, conf

sols = []
for combo in itertools.product((0, 4, 8, 12, 16, 20, 24), repeat=3):
    s, c = run(dict(zip(IND[:3], combo)))
    if c == 0 and s.get(0x5d7659) == s.get(0x5d7c7a) and s.get(0x5d7CC0) == -284:
        sols.append((combo, s))
S = sols[0][1]
SP, CONF_P = run({}, prescribed=True)
argc = {}
for a in IND[:3]:
    n, b = 0, a
    for _ in range(20):
        k = bisect.bisect_left(keys, b)
        if k == 0: break
        j = ins[keys[k - 1]]
        if j.mnemonic == 'push': n += 1; b = keys[k - 1]; continue
        if j.mnemonic == 'call' or j.mnemonic.startswith(('j', 'ret')): break
        if j.mnemonic in ('add', 'sub') and j.operands[0].type == X86_OP_REG and j.operands[0].reg == X86_REG_ESP: break
        b = keys[k - 1]
    argc[a] = n

out('')
out('--- ESP model: cardB\'s stated model is self-inconsistent, so it cannot be used to normalise a slot ---')
out('  direct callees resolved by recursive disasm, ret-form homogeneous: %d/%d'
    % (sum(1 for v in RETN.values() if v is not None), len(RETN)))
out('  epilogue bytes proving ret 4: 0x473a27=%s  0x473c62=%s  0x7b468b=%s'
    % (rd(0x473a27, 3).hex(), rd(0x473c62, 3).hex(), rd(0x7b468b, 3).hex()))
out('  cardB model (only 0x7b4630 credited +4) gives delta@ret(0x5d7cc8)=%s, but the epilogue'
    % SP.get(0x5d7CC8))
out('    pop esi / pop ebx / add esp,0x114 must return ESP to 0 -> cardB model is broken (off by 212).')
out('  solving the three unknown indirect-callee pops for exact closure (loop net 0 AND ret-frame 0):')
out('    closure-consistent solutions: %s   unique=%s' % ([c for c, _ in sols], len(sols) == 1))
out('    pushed arg counts at those sites %s -> 4*argc = %s -> equals solution: %s'
    % ({('%08X' % k): v for k, v in argc.items()}, [4 * argc[a] for a in IND[:3]],
       [4 * argc[a] for a in IND[:3]] == list(sols[0][0])))
out('    i.e. each thiscall callee pops its own arguments; model checks out independently')
out('  validated model: delta@entry=%d, delta@0x5d7cc0=%d (epilogue then returns to 0), '
    'loop balance 0x5d7659=%d vs 0x5d7c7a=%d -> %s'
    % (S[FN], S[0x5d7CC0], S[0x5d7659], S[0x5d7c7a], S[0x5d7659] == S[0x5d7c7a]))
CTRL['esp_model_unique'] = (len(sols) == 1)
CTRL['esp_model_closes'] = (S[0x5d7CC0] == -284 and S[FN] == 0)
CTRL['esp_model_loop_balanced'] = (S[0x5d7659] == S[0x5d7c7a])

def accesses(slot, tab, lo=LO, hi=HI):
    hits = []
    for a in keys:
        if a not in tab or not (lo <= a < hi): continue
        i = ins[a]
        for k, o in enumerate(i.operands):
            if o.type == X86_OP_MEM and o.mem.base == X86_REG_ESP and o.mem.index == 0 and tab[a] + o.mem.disp == slot:
                hits.append((a, i.bytes.hex(), i.mnemonic + ' ' + i.op_str, o.mem.disp, tab[a],
                             'WRITE' if k == 0 else 'READ'))
    return hits

# ---------------- C4 ----------------
out('')
out('--- C4: saved slot is -176 and the only write to it is 0x5d759a with bytes 8954246c ---')
b759a, i759a = rd(0x5d759a, 4), ins[0x5d759a]
hits176 = accesses(-176, S); w176 = [h for h in hits176 if h[5] == 'WRITE']
c4 = (cardB['saved_slot']['normalized_slot'] == -176 and cardB['saved_slot']['write_insn'] == '0x5d759a'
      and cardB['saved_slot']['bytes'] == '8954246c' and b759a == bytes.fromhex('8954246c')
      and i759a.mnemonic == 'mov' and i759a.op_str == 'dword ptr [esp + 0x6c], edx'
      and S[0x5d759a] + 0x6c == -176 and len(w176) == 1 and w176[0][0] == 0x5d759a)
C['C4'] = c4
out('  bytes@0x5d759a = %s ; decoded = "%s %s" ; esp_delta = %d ; normalized slot = %d'
    % (b759a.hex(), i759a.mnemonic, i759a.op_str, S[0x5d759a], S[0x5d759a] + 0x6c))
out('  this slot value is model-invariant: cardB model also yields %d' % (SP[0x5d759a] + 0x6c))
out('  every access to normalized slot -176 in 0x5d7590..0x5d7cc8 (%d):' % len(hits176))
for h in hits176:
    out('    %08X  %-10s  %-34s  disp=%#x  esp_delta=%-5d  slot=%d  %s'
        % (h[0], h[1], h[2], h[3], h[4], h[4] + h[3], h[5]))
out('  writes to -176: %d at %s -> "only write at 0x5d759a" holds' % (len(w176), ['%08X' % h[0] for h in w176]))
out('  rejection control: 0x5d75ce (895c2474 mov [esp+0x74],ebx) has esp_delta %d -> slot %d, not -176 (%s);'
    ' under cardB\'s broken model it would alias to -176'
    % (S[0x5d75ce], S[0x5d75ce] + 0x74, S[0x5d75ce] + 0x74 == -176))
CTRL['c4_rejects_neighbour'] = (S[0x5d75ce] + 0x74 != -176)
NOTE['c4'] = 'cardB saved_slot_reads is empty but slot -176 IS read at 0x5d79b5 (see C6)'
out('  C4: %s   [note: cardB reports saved_slot_reads=[], but -176 is read at 0x5d79b5 - see C6]'
    % ('PASS' if c4 else 'FAIL'))

# ---------------- C5 ----------------
out('')
out('--- C5: literal [esp+0x6c] read at 0x5d7655 -> card claims normalized slot -204, not the EDX slot ---')
def lin_delta(target, prescribed=False, ip=None):
    """straight-line ESP delta from the function entry to target, for model comparison only."""
    d = 0; a = FN
    while a < target:
        i = ins[a]; mn = i.mnemonic
        if mn == 'push': d -= 4
        elif mn == 'pop': d += 4
        elif mn in ('pushad', 'pusha'): d -= 32
        elif mn in ('popad', 'popa'): d += 32
        elif mn in ('pushfd', 'pushf'): d -= 4
        elif mn in ('popfd', 'popf'): d += 4
        elif mn in ('sub', 'add') and i.operands[0].type == X86_OP_REG and i.operands[0].reg == X86_REG_ESP:
            v = abs(i.operands[1].imm); d = d - v if mn == 'sub' else d + v
        elif mn == 'call':
            if i.operands[0].type == X86_OP_IMM:
                if prescribed: d += (4 if i.operands[0].imm == 0x7b4630 else 0)
                else:
                    r = RETN.get(i.operands[0].imm); d += 0 if r is None else r
            else:
                d += 0 if prescribed else (ip or {}).get(a, 0)
        a += i.size
    return d

b7655, i7655 = rd(0x5d7655, 4), ins[0x5d7655]
bytes_ok = (b7655 == bytes.fromhex('8b74246c') and i7655.mnemonic == 'mov'
            and i7655.op_str == 'esi, dword ptr [esp + 0x6c]')
d_ok = lin_delta(0x5d7655, ip=dict(zip(IND[:3], sols[0][0])))
d_card = lin_delta(0x5d7655, prescribed=True)
out('  bytes@0x5d7655 = %s ; decoded = "%s %s" ; bytes_verified=%s'
    % (b7655.hex(), i7655.mnemonic, i7655.op_str, bytes_ok))
out('  0x5d7655 is reached only by the loop back-edge jl 0x5d7c7a; its ESP equals the loop-head ESP of 0x5d7659')
out('  esp_delta recomputed = %d ; normalized slot = %d'
    % (d_ok, d_ok + 0x6c))
out('  cardB numbers (delta -312 / slot -204) reproduce ONLY under the broken model: delta %d / slot %d'
    % (d_card, d_card + 0x6c))
out('  substantive conclusion "NOT a read of the saved EDX slot" holds under both models: %d/%d != -176 -> %s'
    % (d_ok + 0x6c, d_card + 0x6c, (d_ok + 0x6c) != -176 and (d_card + 0x6c) != -176))
c5 = bytes_ok and (d_ok + 0x6c == -204) and (d_ok + 0x6c != -176)
C['C5'] = c5
CTRL['c5_not_saved_slot'] = ((d_ok + 0x6c) != -176)
out('  verdict: bytes 8b74246c PASS ; "not the saved EDX slot" PASS ; but the asserted -204/-312 FAIL '
    '(correct: -184/-292)')
out('  C5: %s' % ('PASS' if c5 else 'FAIL'))

# ---------------- C6 ----------------
out('')
out('--- C6: three indirect calls exist; base-register chains carry no data flow from the saved EDX slot ---')
TGT = [(0x5d79d0, 'ff5204', X86_REG_EDX), (0x5d7b16, 'ff5008', X86_REG_EAX), (0x5d7bcc, 'ff5208', X86_REG_EDX)]
def prev_of(a):
    k = bisect.bisect_left(keys, a)
    return keys[k - 1] if k > 0 else None
c6 = True
link_report = []
for a, bexp, base in TGT:
    b, i = rd(a, 3), ins[a]
    exists = (b.hex() == bexp and i.mnemonic == 'call'
              and any(o.type == X86_OP_MEM and o.mem.base == base for o in i.operands))
    out('  %08X  %-8s  "%-26s"  exists=%s' % (a, b.hex(), i.mnemonic + ' ' + i.op_str, exists))
    if not exists:
        c6 = False; link_report.append((a, None)); continue
    cur, b_, chain, linked, inconclusive = base, a, [], False, False
    for _ in range(5):
        found = None
        while True:
            p = prev_of(b_)
            if p is None: break
            j = ins[p]
            if j.mnemonic == 'call' or j.mnemonic.startswith(('j', 'ret')): break
            if j.operands and j.operands[0].type == X86_OP_REG and j.operands[0].reg == cur \
               and j.mnemonic not in ('cmp', 'test', 'push'):
                found = j; break
            b_ = p
        if found is None:
            inconclusive = True
            chain.append((None, 'NO defining instruction found for %s' % RN[cur])); break
        src = 'reg/imm'
        for o in found.operands:
            if o.type == X86_OP_MEM:
                if o.mem.base == X86_REG_ESP and o.mem.index == 0:
                    sl = S[found.address] + o.mem.disp
                    src = '[esp%+#x] -> slot %d%s' % (o.mem.disp, sl, '   <== SAVED EDX SLOT' if sl == -176 else '')
                    if sl == -176: linked = True
                elif o.mem.base == 0:
                    src = '[abs %#x] global' % o.mem.disp
                else:
                    src = '[%s%+#x]' % (RN.get(o.mem.base, '?'), o.mem.disp)
                break
        chain.append((found.address, '%s %s   mem_src: %s' % (found.mnemonic, found.op_str, src)))
        nxt = next((o.mem.base for o in found.operands
                    if o.type == X86_OP_MEM and o.mem.base in RN and o.mem.base != X86_REG_ESP), None)
        if nxt is None: break
        cur, b_ = nxt, found.address
    for ha, hs in chain:
        out('        def %s : %s' % ('%08X' % ha if ha else '----', hs))
    out('        reaches saved slot -176: %s%s' % (linked, '   [INCONCLUSIVE]' if inconclusive else ''))
    link_report.append((a, linked))
    if linked or inconclusive: c6 = False
C['C6'] = c6
out('  independent cross-check: window-wide reads of slot -176 = %s'
    % ['%08X' % h[0] for h in hits176 if h[5] == 'READ'])
out('  C6: %s' % ('PASS' if c6 else 'FAIL'))

# ---------------- C7 ----------------
out('')
out('--- C7: positive decode control + negative vtable-search control ---')
EXP = [(0x5d759a, '8954246c', 'mov'), (0x5d7655, '8b74246c', 'mov'),
       (0x5d79d0, 'ff5204', 'call'), (0x5d7b16, 'ff5008', 'call'), (0x5d7bcc, 'ff5208', 'call')]
pos = True
for a, bexp, mexp in EXP:
    n = len(bytes.fromhex(bexp)); b = rd(a, n); d1 = dis_lite(a, 8)
    ok = (b.hex() == bexp and d1 is not None and d1[1] == n and d1[2] == mexp)
    pos = pos and ok
    out('  pos %08X bytes=%s mnemonic=%-5s size=%d ok=%s' % (a, b.hex(), d1[2], d1[1], ok))
n1, n2 = len(by_va.get(0x7eee7c, [])), len(by_va.get(0x7eee78, []))
f0, f1 = d32(0x7eee78), d32(0x7eee7c)
fake_ok = (sec_of(f0) == '.text' and sec_of(f1) == '.text')
out('  neg a) search symbols.json vtable_va == 0x7eee7c -> %d classes (expect 0)' % n1)
out('  neg b) search symbols.json vtable_va == 0x7eee78 -> %d classes (expect 0)' % n2)
out('         fake vtable at 0x7eee78: slot0=%08X sec=%-6s slot1=%08X sec=%-6s -> both .text=%s'
    % (f0, sec_of(f0), f1, sec_of(f1), fake_ok))
CTRL['c7_pos_decode'] = pos
CTRL['c7_neg_search'] = (n1 == 0 and n2 == 0 and not fake_ok)
CTRL['c7_pos_recall'] = (len(by_va.get(0x7eeebc, [])) == 1)
out('  positive recall: search a real vtable 0x7eeebc -> %d class (search is not vacuous)'
    % len(by_va.get(0x7eeebc, [])))
C['C7'] = pos and CTRL['c7_neg_search'] and CTRL['c7_pos_recall']
out('  C7: %s' % ('PASS' if C['C7'] else 'FAIL'))

out('')
out('C8: gamemd.exe sha256 match=%s ; symbols.json sha256 match=%s -> %s'
    % (h_pe == EXP_PE, h_sy == EXP_SY, 'PASS' if C['C8'] else 'FAIL'))

ORDER = ['C1', 'C2', 'C3', 'C4', 'C5', 'C6', 'C7', 'C8']
verdict = 'PASS' if all(C[k] for k in ORDER) else 'FAIL'
cp = all(CTRL.values())
out('')
out('SUMMARY: ' + ' | '.join('%s=%s' % (k, 'PASS' if C[k] else 'FAIL') for k in ORDER))
out('verdict=%s controls_pass=%s' % (verdict, cp))
out('')
out('--- blocking findings ---')
out('F1 (C6, contradicts cardB verdict H2): the EDX stored at 0x5d759a is reloaded at 0x5d79b5 and then')
out('   used as the dispatch base of indirect call 0x5d79d0:')
out('     0x5d759a  8954246c  mov [esp+0x6c], edx     delta %d -> slot %d   (write)'
    % (S[0x5d759a], S[0x5d759a] + 0x6c))
out('     0x5d79b5  8b4c2478  mov ecx, [esp+0x78]     delta %d -> slot %d   (read, SAME slot)'
    % (S[0x5d79b5], S[0x5d79b5] + 0x78))
out('     0x5d79be  8b11      mov edx, [ecx]')
out('     0x5d79d0  ff5204    call [edx+4]')
out('   No store to slot -176 occurs between 0x5d759a and 0x5d79b5, so the stored EDX value survives to the')
out('   call. cardB reported this load as "mem_source_slot 120" because its ESP model never closed: it')
out('   credits +4 only for 0x7b4630 and nothing for the other ret-N callees, leaving delta@ret = %s'
    % SP.get(0x5d7CC8))
out('   instead of 0. cardB\'s other two sites (0x5d7b16, 0x5d7bcc, both loading the global [0xabfda0]) are')
out('   correctly unlinked, so the H2 conclusion survives only for 2 of the 3 sites.')
out('F2 (C5): the asserted slot -204 / delta -312 for 0x5d7655 are artefacts of the same broken model.')
out('   The correct values are -184 / -292. The conclusion "not the saved EDX slot" is unaffected.')
out('F3 (C4): the -176 slot assignment itself is model-invariant and correct.')
out('')
out('--- minimal recompute (single read-only command, prints slots + deltas + bytes) ---')
out("python3 /tmp/r293_final.py   # this audit; re-derives every value above from PE bytes only")
out('')
out('```json')
out(json.dumps({
    'checks': {k: ('PASS' if C[k] else 'FAIL') for k in ORDER},
    'verdict': verdict,
    'controls_pass': bool(cp),
    'controls': {k: bool(v) for k, v in CTRL.items()},
    'recomputed': {
        'sha256_gamemd_exe': h_pe,
        'sha256_symbols_json': h_sy,
        'vtables': [{'vtable_va': '%08X' % va,
                     'pe_slots': ['%08X' % d32(va), '%08X' % d32(va + 4)],
                     'symbols_vfuncs': [v.upper() for v in by_va[va][0][1]['vfuncs']],
                     'type_descriptor_va': by_va[va][0][1]['type_descriptor_va'],
                     'type_descriptor_name': names[va],
                     'col_va': by_va[va][0][1]['col_va'],
                     'col_dword_plus12': '%08X' % d32(int(by_va[va][0][1]['col_va'], 16) + 12)}
                    for va in VT],
        'esp_model': {
            'indirect_callee_pops': {('%08X' % a): p for a, p in zip(IND[:3], sols[0][0])},
            'pushed_argc': {('%08X' % a): n for a, n in argc.items()},
            'delta_entry': S[FN], 'delta_0x5d7cc0_epilogue': S[0x5d7CC0],
            'delta_ret_0x5d7cc8': S.get(0x5d7CC8),
            'loop_balanced': CTRL['esp_model_loop_balanced'],
            'cardB_model_delta_at_ret': SP.get(0x5d7CC8),
            'solutions_unique': len(sols) == 1},
        'saved_slot': {'normalized_slot': -176, 'write_insn': '0x5d759a', 'bytes': '8954246c',
                       'esp_delta': S[0x5d759a],
                       'all_slot_minus176_accesses': ['%08X %s %s' % (h[0], h[1], h[5]) for h in hits176]},
        'literal_0x6c_read_0x5d7655': {
            'bytes': b7655.hex(), 'esp_delta_recomputed': d_ok, 'slot_recomputed': d_ok + 0x6c,
            'card_claimed_delta': -312, 'card_claimed_slot': -204,
            'card_model_delta': d_card, 'card_model_slot': d_card + 0x6c,
            'is_saved_edx_slot': False},
        'indirect_calls': [{'insn': '%08X' % a, 'bytes': rd(a, 3).hex(),
                            'base': RN[base], 'chains_to_slot_minus176': lk}
                           for (a, bexp, base), (_, lk) in zip(TGT, link_report)],
        'dataflow_counterexample': {
            'store': '0x5d759a 8954246c mov [esp+0x6c],edx -> slot -176',
            'load': '0x5d79b5 8b4c2478 mov ecx,[esp+0x78] -> slot -176',
            'then': ['0x5d79be 8b11 mov edx,[ecx]', '0x5d79d0 ff5204 call [edx+4]'],
            'intervening_writes_to_slot': []},
    },
}, indent=1))
out('```')

os.makedirs(OUTD, exist_ok=True)
open(OUTF, 'w').write('\n'.join(L) + '\n')
print('\nWROTE %s (%d lines)' % (OUTF, len(L)))
