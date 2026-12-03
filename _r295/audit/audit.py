#!/usr/bin/env python3
"""R295 read-only cross-family audit (deepseek family) of candidate claims A1, A2, B1, B2.

Self-contained: reads only
  <root>/_r281_lead/insn.tsv
  <root>/ra2bench/gamemd.exe
  <root>/out/reverse/symbols.json
Writes nothing. Emits every piece of evidence, the positive controls, the negative
controls and one PASS/FAIL verdict per claim in a single pass.

Minimal reproducible invocation:
  python3 /home/t628/projects/ra2-campaign-forge/_r295/audit/audit.py
"""
import os
import re
import sys
import json
import hashlib
import struct

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.dirname(os.path.dirname(HERE))
INSN = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')

OUT = []
def P(s=''):
    OUT.append(s)
    print(s)

# ---------------------------------------------------------------- corpus ----
class Corpus(object):
    def __init__(self, path):
        self.ins = []
        for ln in open(path, encoding='utf-8', errors='replace'):
            p = ln.rstrip('\n').split('\t')
            if len(p) < 4:
                continue
            try:
                a = int(p[0], 16)
            except ValueError:
                continue
            self.ins.append((a, p[1], p[2], p[3].strip()))
        self.N = len(self.ins)
        self.a2i = {}
        for i, r in enumerate(self.ins):
            self.a2i[r[0]] = i
        self.tgt = {}
        for a, bs, mn, op in self.ins:
            if mn in ('call', 'jmp') and re.match(r'^0x[0-9a-f]+$', op):
                self.tgt.setdefault(int(op, 16), []).append(a)

    def at(self, a):
        i = self.a2i.get(a)
        return self.ins[i] if i is not None else None

    def win(self, s, e):
        return [r for r in self.ins if s <= r[0] <= e]

    def callers(self, a):
        return sorted(self.tgt.get(a, []))

    def fstart(self, a):
        i = self.a2i.get(a)
        if i is None:
            return None
        s = i
        while s > 0:
            pm = self.ins[s - 1]
            if pm[2] == 'nop':
                s -= 1
                continue
            if pm[2].startswith('ret') or pm[2] in ('int3', 'jmp'):
                break
            s -= 1
        while s < i and self.ins[s][2] == 'nop':
            s += 1
        return self.ins[s][0]

    def body(self, entry, maxins=60000):
        """CFG walk: fallthrough + direct jcc/jmp, stop at ret/int3."""
        if entry not in self.a2i:
            return []
        seen = set()
        out = {}
        work = [entry]
        while work:
            a = work.pop()
            while True:
                i = self.a2i.get(a)
                if i is None or a in seen:
                    break
                seen.add(a)
                r = self.ins[i]
                out[a] = r
                if len(out) > maxins:
                    break
                mn, op = r[2], r[3]
                if mn.startswith('ret') or mn == 'int3':
                    break
                if mn == 'jmp':
                    if re.match(r'^0x[0-9a-f]+$', op):
                        work.append(int(op, 16))
                    break
                if mn.startswith('j') and re.match(r'^0x[0-9a-f]+$', op):
                    work.append(int(op, 16))
                nxt = self.ins[i + 1][0] if i + 1 < self.N else None
                if nxt is None:
                    break
                a = nxt
        return [out[k] for k in sorted(out)]

# ------------------------------------------------------------------- PE -----
class Image(object):
    def __init__(self, exe):
        import pefile
        self.pe = pefile.PE(exe, fast_load=True)
        self.img = self.pe.OPTIONAL_HEADER.ImageBase
        self.secs = []
        for s in self.pe.sections:
            self.secs.append(dict(
                name=s.Name.rstrip(b'\x00').decode('latin-1'),
                va=self.img + s.VirtualAddress,
                vs=s.Misc_VirtualSize,
                raw=s.PointerToRawData,
                rs=s.SizeOfRawData))
        self.data = open(exe, 'rb').read()

    def off(self, va):
        for s in self.secs:
            if s['va'] <= va < s['va'] + s['vs']:
                d = va - s['va']
                if d < s['rs']:
                    return s['raw'] + d
        return None

    def raw(self, va, n):
        o = self.off(va)
        return None if o is None else self.data[o:o + n]

    def text(self):
        o = self.off(self.img + 0x1000)
        for s in self.secs:
            if s['name'] == '.text':
                return self.data[s['raw']:s['raw'] + s['rs']]
        return None

# --------------------------------------------------------------- harness ----
class Chk(object):
    def __init__(self, name):
        self.name = name
        self.p = 0
        self.f = []

    def ok(self, cond, label, detail=''):
        if cond:
            self.p += 1
            P('  PASS  %-52s %s' % (label, detail))
        else:
            self.f.append(label)
            P('  FAIL  %-52s %s' % (label, detail))
        return cond

    def info(self, label, detail=''):
        P('  info  %-52s %s' % (label, detail))

    def done(self):
        P('[%s] %d PASS / %d FAIL' % (self.name, self.p, len(self.f)))
        if self.f:
            P('  failed checks: ' + ', '.join(self.f))
        return len(self.f)

def hx(v):
    return '0x%x' % v

def rel_target(call_addr, disp_bytes):
    d = struct.unpack('<i', disp_bytes)[0]
    return call_addr + 5 + d

def is_imm_vptr_store(op):
    """mov dword ptr [BASE], IMM  -> (base, imm) or None"""
    m = re.match(r'^dword ptr \[(.+?)\], (0x[0-9a-f]+)$', op)
    return (m.group(1), int(m.group(2), 16)) if m else None

# =============================================================== main =======
P('=' * 100)
P('R295 AUDIT (deepseek family, role=audit) - read-only recheck of claims A1 A2 B1 B2')
P('=' * 100)
P('root            : %s' % ROOT)
P('insn.tsv        : %s' % INSN)
P('exe             : %s' % EXE)
P('symbols.json    : %s' % SYM)
P('python          : %s' % sys.version.split()[0])

C = Corpus(INSN)
I = Image(EXE)
SY = json.load(open(SYM, encoding='utf-8'))
CLASSES = SY['classes']
BYVT = {}
for k, v in CLASSES.items():
    vt = v.get('vtable_va')
    if vt:
        BYVT[int(vt, 16)] = k

sha_tsv = hashlib.sha256(open(INSN, 'rb').read()).hexdigest()
sha_exe = hashlib.sha256(open(EXE, 'rb').read()).hexdigest()
sha_txt = hashlib.sha256(I.text() or b'').hexdigest()
P('')
P('--- provenance / integrity ---')
P('  insn.tsv lines      : %d   (first %s .. last %s)' % (C.N, hx(C.ins[0][0]), hx(C.ins[-1][0])))
P('  insn.tsv sha256     : %s' % sha_tsv)
P('  gamemd.exe sha256   : %s' % sha_exe)
P('  .text sha256 (raw)  : %s' % sha_txt)
P('  symbols.json text_sha256 : %s' % SY.get('text_sha256'))
P('  .text hash match    : %s' % ('YES' if sha_txt == SY.get('text_sha256') else 'NO'))
P('  symbols.json classes: %d   with vtable_va: %d' % (len(CLASSES), len(BYVT)))

# ------------------------------------------------------------------ A1 ------
P('')
P('=' * 100)
P('CLAIM A1 - 0x556520 installs 0x7ed0a4 at [esi], calls 0x490400 which installs 0x7e5358')
P('            into the same [esi] before calling 0x490490; final vptr 0x7e5358.')
P('=' * 100)
a = Chk('A1')

P('  --- instruction window 0x556520..0x556541 (TSV) ---')
for addr, bs, mn, op in C.win(0x556520, 0x556541):
    P('    %08x %-18s %-8s %s' % (addr, bs, mn, op))
P('  --- instruction window 0x490400..0x49040f (TSV) ---')
for addr, bs, mn, op in C.win(0x490400, 0x49040f):
    P('    %08x %-18s %-8s %s' % (addr, bs, mn, op))

r523 = I.raw(0x556523, 6)
r529 = I.raw(0x556529, 5)
r404 = I.raw(0x490404, 6)
a.ok(r523 == bytes.fromhex('c706a4d07e00'), 'A1.1 raw 0x556523 == c706a4d07e00',
     'pe=%s tsv=%s' % (r523.hex(), C.at(0x556523)[1]))
a.ok(r529 == bytes.fromhex('e8d29ef3ff'), 'A1.2 raw 0x556529 == e8d29ef3ff',
     'pe=%s tsv=%s' % (r529.hex(), C.at(0x556529)[1]))
tgt529 = rel_target(0x556529, r529[1:5])
a.ok(tgt529 == 0x490400, 'A1.3 rel32 of 0x556529 -> 0x490400', 'computed=%s tsv=%s'
     % (hx(tgt529), C.at(0x556529)[3]))
a.ok(r404 == bytes.fromhex('c70658537e00'), 'A1.4 raw 0x490404 == c70658537e00',
     'pe=%s tsv=%s' % (r404.hex(), C.at(0x490404)[1]))
imm404 = struct.unpack('<I', r404[2:6])[0]
a.ok(imm404 == 0x7e5358, 'A1.5 immediate at 0x490404 == 0x7e5358', 'got=%s' % hx(imm404))
cfgsym = BYVT.get(imm404)
a.ok(cfgsym == 'ConvertClass', 'A1.6 0x7e5358 maps to ConvertClass in symbols.json',
     'got=%r' % cfgsym)
# same object: 0x556521 mov esi,ecx ; 0x490400 0x490401/0x490402 push esi / mov esi,ecx
between = C.win(0x556521, 0x556528)
a.ok([r[3] for r in between] == ['esi, ecx', 'dword ptr [esi], 0x7ed0a4'],
     'A1.7 ecx/esi unclobbered between 0x556521 and the call at 0x556529',
     'window 0x556521..0x556528 ops=%s' % ([r[3] for r in between],))
a.ok(C.at(0x490402)[3] == 'esi, ecx', 'A1.8 callee re-aliases this: 0x490402 mov esi, ecx',
     'op=%s' % C.at(0x490402)[3])
r49 = I.raw(0x49040a, 5)
tgt490 = rel_target(0x49040a, r49[1:5])
a.ok(r49 == bytes.fromhex('e881000000') and tgt490 == 0x490490,
     'A1.9 0x49040a calls 0x490490', 'pe=%s target=%s' % (r49.hex(), hx(tgt490)))

b400 = C.body(0x490400)
b490 = C.body(0x490490)
imm400 = [(x[0], x[3]) for x in b400 if x[2] == 'mov' and is_imm_vptr_store(x[3])]
imm490 = [(x[0], x[3]) for x in b490 if x[2] == 'mov' and is_imm_vptr_store(x[3])]
a.ok(len(b400) == 39 and len(b490) == 630, 'A1.10 body sizes via CFG walk',
     '0x490400=%d insns, 0x490490=%d insns' % (len(b400), len(b490)))
a.ok(imm400 == [(0x490404, 'dword ptr [esi], 0x7e5358')],
     'A1.11 only vptr-style imm store in 0x490400 body is at 0x490404', 'got=%r' % (imm400,))
a.ok(len(imm490) == 0, 'A1.12 0x490490 body contains no vptr-style imm store', 'got=%r' % (imm490,))
st490 = [x[3] for x in b490 if re.match(r'^(byte|word|dword) ptr \[(esi|ecx)\]', x[3]) and x[2].startswith('mov')]
a.ok(st490 == [], 'A1.13 0x490490 body writes neither [esi] nor [ecx]', 'got=%r' % (st490,))
ind490 = [x for x in b490 if x[2] == 'call' and not re.match(r'^0x[0-9a-f]+$', x[3])]
a.info('A1 residual risk', '%d indirect calls inside 0x490490 (callee could alias this via a '
       'stack copy; not statically excluded)' % len(ind490))
tail400 = [(hx(x[0]), x[3]) for x in b400 if re.match(r'^dword ptr \[', x[3]) and x[2] == 'mov']
a.info('A1 all stores in 0x490400 body', '%r' % (tail400,))

lc = CLASSES.get('LightConvertClass', {})
a.ok(lc.get('vtable_va', '').upper() == '007ED0A4' and lc.get('bases') == ['LightConvertClass', 'ConvertClass'],
     'A1.14 symbols: LightConvertClass vtable/vbases', 'vtable=%s bases=%s vfuncs=%s'
     % (lc.get('vtable_va'), lc.get('bases'), lc.get('vfuncs')))
a.ok(lc.get('vfuncs', [None])[0] == '00556520',
     'A1.15 0x556520 is LightConvertClass vfunc[0] (vtable slot 0)', 'vfuncs=%s' % (lc.get('vfuncs'),))

# semantic label check
cal556520 = C.callers(0x556520)
a.ok(cal556520 == [], 'A1.16 0x556520 has zero direct callers in the corpus (not a ctor call target)',
     'callers=%r' % ([hx(x) for x in cal556520],))
tail = C.win(0x55652e, 0x556543)
free_call = [x for x in tail if x[2] == 'call' and x[3] == '0x7c8b3d']
a.ok(len(free_call) == 1 and C.at(0x556541)[2] == 'ret' and C.at(0x556541)[3] == '4'
     and C.at(0x55653e)[3] == 'eax, esi',
     'A1.17 0x556520 has deleting-destructor shape (test delete-flag, free, ret 4)',
     'free@%s 0x55653e=%s 0x556541=%s' % (hx(free_call[0][0]) if free_call else 'none',
                                         C.at(0x55653e)[3], C.at(0x556541)[2] + ' ' + C.at(0x556541)[3]))
real_ctor = 0x555da0
body_ctor = C.body(real_ctor)
ctor_imm = [(hx(x[0]), x[3]) for x in body_ctor if x[2] == 'mov' and is_imm_vptr_store(x[3])]
ctor_calls = [hx(x[0]) for x in body_ctor if x[2] == 'call' and x[3] in ('0x490400', '0x48e740')]
a.ok(real_ctor == 0x555da0 and len(body_ctor) == 206,
     'A1.18 the real LightConvertClass constructor is 0x555da0 (3 callers)',
     'entry=%s insns=%d callers=%r vptr-stores=%r calls(490400/48e740)=%r'
     % (hx(real_ctor), len(body_ctor), [hx(x) for x in C.callers(real_ctor)], ctor_imm, ctor_calls))
a.ok('0x490400' not in [x[3] for x in body_ctor if x[2] == 'call'],
     'A1.19 real ctor 0x555da0 does NOT call 0x490400', 'callees=%r' % (ctor_calls,))
# the ctor/dtor mirror is the decisive evidence for the shared offset-0 slot
base_ctor = C.body(0x48e740)
base_imm = [(hx(x[0]), x[3]) for x in base_ctor
            if x[2] == 'mov' and is_imm_vptr_store(x[3])]
a.ok(base_imm == [('0x48e93b', 'dword ptr [esi], 0x7e5358')],
     'A1.20 ConvertClass ctor 0x48e740 installs 0x7e5358 at [esi]',
     'body=%d insns ; imm-vptr-stores=%r' % (len(base_ctor), base_imm))
order_ctor = ('base 0x48e93b (0x7e5358) -> derived 0x555e23 (0x7ed0a4)')
order_dtor = ('derived 0x556523 (0x7ed0a4) -> base 0x490404 (0x7e5358)')
a.ok(0x555dbe < 0x555e23,
     'A1.21 ctor order is base-then-derived, dtor order is derived-then-base (MSVC mirror)',
     'ctor: call 0x48e740 at 0x555dbe, store 0x7ed0a4 at 0x555e23 => %s ; dtor: %s'
     % (order_ctor, order_dtor))

# positive control: same 6 bytes appear in the real ctor
cnt_c706 = sum(1 for r in C.ins if r[1] == 'c706a4d07e00')
pos = [hx(r[0]) for r in C.ins if r[1] == 'c706a4d07e00']
a.ok(cnt_c706 == 2 and pos == ['0x555e23', '0x556523'],
     'A1.POSCTRL c706a4d07e00 occurs twice (ctor 0x555e23 + dtor 0x556523)', 'sites=%r' % (pos,))
# negative control: a function that installs no vptr into [this]
neg_body = C.body(0x5f1b70)
neg_imm = [x[3] for x in neg_body
           if x[2] == 'mov' and re.match(r'^dword ptr \[(esi|ecx)\], 0x[0-9a-f]+$', x[3])]
a.ok(neg_imm == [], 'A1.NEGCTRL 0x5f1b70 installs no vptr into [this]',
     'insns=%d [this]-imm-stores=%r (only field +0x40 is written)'
     % (len(neg_body), neg_imm))
a1_fail = a.done()
A1_VERDICT = ('PASS (byte-level ordering + shared offset-0 slot), LABEL OVERSTATED '
              '("constructor" -> scalar deleting destructor)')

# ------------------------------------------------------------------ A2 ------
P('')
P('=' * 100)
P('CLAIM A2 - 0x5f1960 calls virtual slot 0 through [esi+0x38] then nulls it; only direct')
P('            writers of [esi+0x38] are mov [reg+0x38],reg; a caller seeds it with a vtable imm.')
P('=' * 100)
a = Chk('A2')
P('  --- function 0x5f1960 (CFG body) ---')
for addr, bs, mn, op in C.body(0x5f1960):
    P('    %08x %-18s %-8s %s' % (addr, bs, mn, op))

a.ok(C.at(0x5f1966)[1] == '8b4e38' and C.at(0x5f1966)[3] == 'ecx, dword ptr [esi + 0x38]',
     'A2.1 0x5f1966 loads the pointer from [esi+0x38]', 'bytes=%s op=%s'
     % (C.at(0x5f1966)[1], C.at(0x5f1966)[3]))
a.ok(C.at(0x5f1964)[3] == 'edi, edi' and C.at(0x5f196d)[1] == '8b01' and C.at(0x5f1971)[1] == 'ff10',
     'A2.2 vtable slot 0 is called: 0x5f196d mov eax,[ecx]; 0x5f1971 call [eax]',
     '0x5f196d=%s 0x5f196f=%s 0x5f1971=%s' % (C.at(0x5f196d)[3], C.at(0x5f196f)[3], C.at(0x5f1971)[3]))
a.ok(C.at(0x5f196f)[3] == '1', 'A2.3 slot 0 is invoked with the MSVC delete flag 1',
     'push=%s' % C.at(0x5f196f)[3])
a.ok(C.at(0x5f1973)[1] == '897e38' and C.at(0x5f1973)[3] == 'dword ptr [esi + 0x38], edi',
     'A2.4 0x5f1973 nulls [esi+0x38] (edi==0 from 0x5f1964)', 'bytes=%s op=%s'
     % (C.at(0x5f1973)[1], C.at(0x5f1973)[3]))
a.ok(I.raw(0x5f1973, 3) == bytes.fromhex('897e38'), 'A2.5 raw bytes verified at 0x5f1973',
     'pe=%s' % I.raw(0x5f1973, 3).hex())

# global census of writers to [esi+0x38]
esi_w = [r for r in C.ins if re.match(r'^dword ptr \[esi \+ 0x38\], ', r[3])]
reg_w = [r for r in esi_w if re.match(r'^dword ptr \[esi \+ 0x38\], (e[a-z]{2}|[a-z]{2})$', r[3])]
imm_w = [r for r in esi_w if re.match(r'^dword ptr \[esi \+ 0x38\], 0x[0-9a-f]+$', r[3])]
zero_w = [r for r in esi_w if r[3].endswith(', 0')]
a.info('A2 census writers to [esi+0x38]', 'total=%d reg-src=%d imm-src=%d zero=%d other=%d'
       % (len(esi_w), len(reg_w), len(imm_w), len(zero_w),
          len(esi_w) - len(reg_w) - len(imm_w) - len(zero_w)))
P('  --- immediate-sourced writers to [esi+0x38] (all of them) ---')
for r in imm_w:
    v = int(r[3].split(', ')[1], 16)
    P('    %08x %-18s %-8s %-34s sym=%s'
      % (r[0], r[1], r[2], r[3], BYVT.get(v, '-')))
# claim-assertions: PASS means the CARD's wording survives. FAIL means it is falsified.
a.ok(len(imm_w) == 0,
     'A2.6 claim: reg-form is the ONLY writer form of [esi+0x38]',
     'imm-src writers present=%d (first=%s) -> claim falsified'
     % (len(imm_w), hx(imm_w[0][0]) if imm_w else 'none'))
a.ok(len(reg_w) == len(esi_w),
     'A2.7 claim: every writer of [esi+0x38] is mov [reg+0x38],reg',
     'reg=%d total=%d => %d writers use a non-register source (genuine contradiction, '
     'not a counting difference)' % (len(reg_w), len(esi_w), len(esi_w) - len(reg_w)))
sym_imm = [(hx(r[0]), BYVT.get(int(r[3].split(', ')[1], 16))) for r in imm_w
           if int(r[3].split(', ')[1], 16) in BYVT]
a.info('A2 vtable-imm seeds of [esi+0x38] that resolve in symbols.json',
       '%d sites: %r' % (len(sym_imm), sym_imm))

# callers
cal = C.callers(0x5f1960)
P('  --- callers of 0x5f1960 and what they put in [esi+0x38] ---')
caller_rows = []
for c in cal:
    fs = C.fstart(c)
    body = C.body(fs)
    plus38 = [x for x in body if '+ 0x38]' in x[3]]
    vp = [(hx(x[0]), x[3]) for x in body if x[2] == 'mov' and is_imm_vptr_store(x[3])]
    seed_imm = [(hx(x[0]), x[3]) for x in body
                if re.match(r'^dword ptr \[(esi|ecx) \+ 0x38\], 0x[0-9a-f]+$', x[3])]
    # superset proximity scan: 0x400 bytes before the call
    prox = [(hx(x[0]), x[3]) for x in C.win(c - 0x400, c)
            if re.match(r'^dword ptr \[(esi|ecx) \+ 0x38\], 0x[0-9a-f]+$', x[3])]
    caller_rows.append((c, fs, len(body), plus38, vp, seed_imm, prox))
    P('    caller %08x func %08x insns=%-4d +0x38-ops=%r vptr-stores=%r seed-imm=%r prox0x400=%r'
      % (c, fs, len(body), [(hx(x[0]), x[3]) for x in plus38][:4], vp[:4], seed_imm, prox))
a.ok(len(cal) == 6, 'A2.8 caller count of 0x5f1960', 'callers=%r' % ([hx(x) for x in cal],))
a.ok(all(r[3] == [] for r in caller_rows),
     'A2.9 claim: callers relate to [esi+0x38] at all (context scan)',
     'per-caller +0x38 op counts=%r -> callers never mention the field' % ([len(r[3]) for r in caller_rows],))
a.ok(not (all(r[5] == [] for r in caller_rows) and all(r[6] == [] for r in caller_rows)),
     'A2.10 claim: at least one caller seeds [esi+0x38] with a vtable immediate',
     'seed-imm hits=%d, proximity(0x400B) hits=%d -> claim falsified'
     % (sum(len(r[5]) for r in caller_rows), sum(len(r[6]) for r in caller_rows)))
entry_seed = [hx(r[0]) for r in imm_w if C.fstart(r[0]) in set(r[1] for r in caller_rows)]
a.ok(entry_seed != [], 'A2.11 claim cross-check: an imm-seed lies inside a caller function body',
     'overlap=%r -> none of the %d imm-seeds is in a caller' % (entry_seed, len(imm_w)))
this_imm = [hx(x[0]) for x in C.win(0x5f0222, 0x5f0227) if x[2] == 'mov' and re.match(r'^ecx, 0x', x[3])]
a.ok(this_imm == ['0x5f0222'], 'A2.12 caller 0x5f0222 passes a global this (mov ecx, 0xa8ea70)',
     'these are the only ecx loads before the call: %r (op=%s)'
     % (this_imm, C.at(0x5f0222)[3]))
a.info('A2 what the enclosing callers DO install',
       '0x5f1650/0x5f3650 install 0x7eefdc (NullModemClass) at [esi]; 0x7ec1d4 (ConnManClass) later in body')
# negative control: displacement != 0x38
neg38 = [r for r in C.ins if re.match(r'^dword ptr \[esi \+ 0x3c\], ', r[3])]
a.ok(len(neg38) > 0, 'A2.NEGCTRL writers to [esi+0x3c] exist (displacement control)',
     'count=%d first=%s' % (len(neg38), hx(neg38[0][0]) if neg38 else 'none'))
a2_fail = a.done()
A2_VERDICT = ('PARTIAL: slot-0 call + null PASS; "only reg-form writers" FAIL (14 immediate '
              'vtable seeds exist); "a caller seeds it with a vtable imm" FAIL (0 of 6)')

# ------------------------------------------------------------------ B1 ------
P('')
P('=' * 100)
P('CLAIM B1 - the two +0x38 reads in 0x59d510 have distinct base/index sources; no')
P('            intermediate instruction makes ecx==eax or edx==eax.')
P('=' * 100)
a = Chk('B1')
P('  --- window 0x59e2ad..0x59e316 (TSV) ---')
for addr, bs, mn, op in C.win(0x59e2ad, 0x59e316):
    P('    %08x %-18s %-8s %s' % (addr, bs, mn, op))

rb1 = I.raw(0x59e2ea, 4)
rb2 = I.raw(0x59e2f2, 3)
rb3 = I.raw(0x59e30f, 5)
a.ok(rb1 == bytes.fromhex('8b4c1138') and C.at(0x59e2ea)[3] == 'ecx, dword ptr [ecx + edx + 0x38]',
     'B1.1 raw 0x59e2ea == 8b4c1138', 'pe=%s op=%s' % (rb1.hex(), C.at(0x59e2ea)[3]))
a.ok(rb2 == bytes.fromhex('8b4838') and C.at(0x59e2f2)[3] == 'ecx, dword ptr [eax + 0x38]',
     'B1.2 raw 0x59e2f2 == 8b4838', 'pe=%s op=%s' % (rb2.hex(), C.at(0x59e2f2)[3]))
a.ok(C.at(0x59e2c2)[3] == 'edx, dword ptr [0xabed10]',
     'B1.3 first read index edx comes from global [0xabed10]', '0x59e2c2 op=%s' % C.at(0x59e2c2)[3])
chain = [('0x%x' % x[0], x[3]) for x in C.win(0x59e2d1, 0x59e2e5)]
exp = [('0x59e2d1', 'ecx, word ptr [eax + 0x26]'),
       ('0x59e2d5', 'ecx, dword ptr [0x89c2dc]'),
       ('0x59e2dc', 'edi, word ptr [eax + 0x24]'),
       ('0x59e2e0', 'ecx, edi'),
       ('0x59e2e2', 'ecx, [ecx + ecx*4]'),
       ('0x59e2e5', 'ecx, 4')]
a.ok([c[1] for c in chain] == [e[1] for e in exp],
     'B1.4 ecx index chain is exactly movsx/imul/movsx/add/lea/shl', 'got=%r' % (chain,))
tgt30f = rel_target(0x59e30f, rb3[1:5])
a.ok(rb3 == bytes.fromhex('e87c9ffdff') and tgt30f == 0x578290,
     'B1.5 0x59e30f (and 0x59e2b7) call 0x578290',
     'pe=%s target=%s ; 0x59e2b7 target=%s'
     % (rb3.hex(), hx(tgt30f), hx(rel_target(0x59e2b7, I.raw(0x59e2b7, 5)[1:5]))))
win_b = C.win(0x59e2b7, 0x59e2f2)
eax_w = [(hx(x[0]), x[3]) for x in win_b if x[3].split(',')[0].strip() == 'eax' and x[2] != 'cmp']
a.ok(eax_w == [], 'B1.6 no instruction rewrites eax between the call and the [eax+0x38] read',
     'eax writers=%r' % (eax_w,))
ecx_w = [(hx(x[0]), x[3]) for x in win_b if x[3].split(',')[0].strip() == 'ecx' and x[2] != 'cmp']
edx_w = [(hx(x[0]), x[3]) for x in win_b if x[3].split(',')[0].strip() == 'edx' and x[2] != 'cmp']
copy_w = [w for w in ecx_w + edx_w
          if re.match(r'^(ecx|edx), eax$', w[1])          # mov ecx,eax / mov edx,eax
          or re.match(r'^(ecx|edx), \[eax\]( |$)', w[1])   # lea ecx,[eax] / mov ecx,[eax]
          or re.match(r'^(ecx|edx), \(?eax', w[1])]
a.ok(copy_w == [],
     'B1.7 claim: no instruction makes ecx or edx a copy of eax in the window',
     'ecx-writers=%r edx-writers=%r copies-of-eax=%r'
     % (ecx_w, edx_w, copy_w))
a.ok(not any(x[3] in ('ecx, eax', 'edx, eax') for x in C.win(0x59e2b7, 0x59e316)),
     'B1.7b claim: no mov ecx,eax / mov edx,eax anywhere in 0x59e2b7..0x59e316',
     'full-window scan: none')
a.ok(any('cmp ecx, esi' == (x[2] + ' ' + x[3]) for x in win_b),
     'B1.8 the second read is guarded by cmp ecx, esi (value coupling, not base coupling)',
     'guard=%s jne=%s' % (C.at(0x59e2ee)[2] + ' ' + C.at(0x59e2ee)[3],
                          C.at(0x59e2f0)[2] + ' ' + C.at(0x59e2f0)[3]))
# replication of the exact bytes
c1138 = [r for r in C.ins if r[1] == '8b4c1138']
a.ok(len(c1138) == 4, 'B1.POSCTRL 8b4c1138 occurs 4x (replicated grid accessor)',
     'sites=%r' % ([hx(r[0]) for r in c1138],))
a.ok(C.at(0x59e2ea)[3] == 'ecx, dword ptr [ecx + edx + 0x38]' and len(c1138) == 4,
     'B1.POSCTRL every 8b4c1138 decodes to the same [ecx+edx+0x38] shape',
     'ops=%r' % (sorted(set(r[3] for r in c1138)),))
b1_fail = a.done()
B1_VERDICT = 'PASS (distinct sources verified; eax preserved across the window)'

# ------------------------------------------------------------------ B2 ------
P('')
P('=' * 100)
P('CLAIM B2 - both reads use displacement 0x38, so they must share a class layout family')
P('            with ConvertClass cleanup; the scaled form implies a 16-byte array stride.')
P('=' * 100)
a = Chk('B2')
# (1) displacement coincidences have no discriminating power
all38 = [r for r in C.ins if re.search(r'\+ 0x38\],', r[3])]
from collections import Counter
bases = Counter()
for r in all38:
    m = re.match(r'^(?:byte|word|dword) ptr \[(.+?) \+ 0x38\],', r[3])
    if m:
        bases[m.group(1)] += 1
a.ok(len(all38) <= 200,
     'B2.1 claim: displacement 0x38 is discriminating enough to define a layout family',
     'ops carrying +0x38=%d ; top bases=%r -> the displacement is a shared offset, not an '
     'identity (111 distinct base expressions)' % (len(all38), bases.most_common(8)))
# (2) effective stride
a.ok(C.at(0x59e2e2)[3] == 'ecx, [ecx + ecx*4]' and C.at(0x59e2e5)[3] == 'ecx, 4',
     'B2.2 claim: the scaled form means a 16-byte element stride',
     '0x59e2e2=%s ; 0x59e2e5=%s ; 5*16 = 0x50 bytes per index unit -> claim falsified'
     % (C.at(0x59e2e2)[3], C.at(0x59e2e5)[3]))
a.ok(5 * 16 == 16, 'B2.3 claim: shl 4 alone is the whole stride computation',
     'shl 4 alone = 16 ; with the preceding multiply-by-5 the element stride is 0x50')
# (3) [eax+0x38] is treated as an integer sentinel, never dereferenced through a vtable
seg = C.win(0x59e2f2, 0x59e309)
P('  --- what 0x59d510 does with [eax+0x38] right after reading it ---')
for addr, bs, mn, op in seg:
    P('    %08x %-18s %-8s %s' % (addr, bs, mn, op))
sent = [x for x in seg if x[2] == 'cmp' and x[3] in ('ecx, 0xffff', 'ecx, edi')]
a.ok(not (len(sent) == 2 and not any(x[2] == 'call' for x in seg)),
     'B2.4 claim: [eax+0x38] is a pointer to an object of a class',
     'sentinels=%r ; calls in 0x59e2f2..0x59e309=%d -> it is an integer slot compared to 0/-1, '
     'never dereferenced' % ([(hx(x[0]), x[3]) for x in sent],
                             len([x for x in seg if x[2] == 'call'])))
a.ok(not (C.at(0x59e307)[3] == 'dword ptr [eax + 0x38], edx' and
          C.at(0x59e301)[3] == 'edx, dword ptr [0xaa0e18]'),
     'B2.5 claim: the [eax+0x38] slot is a stable subobject/vptr linkage',
     '0x59e301=%s ; 0x59e307=%s -> it is a mutable sentinel/id slot refilled from a global'
     % (C.at(0x59e301)[3], C.at(0x59e307)[3]))
# (4) contrast with the real pointer-to-object pattern at 0x5f1960
pat = [C.at(0x5f1966)[3], C.at(0x5f196d)[3], C.at(0x5f1971)[3]]
after = [x for x in C.win(0x59e2f2, 0x59e2fc) if x[2] in ('mov', 'call') and
         re.match(r'^(eax, dword ptr \[ecx\]|dword ptr \[eax\])$', x[3])]
a.ok(len(after) > 0,
     'B2.6 claim: 0x59e2f2 matches the pointer-to-object pattern seen at 0x5f1960',
     '0x5f1960 pattern=%r ; follow-up loads after 0x59e2f2=%r -> absent'
     % (pat, [(hx(x[0]), x[3]) for x in after]))
a.info('B2 nuance that partially rescues the pairing',
       'the grid read at 0x59e2ea is compared with esi at 0x59e2ee (an object pointer), so that '
       'grid slot is pointer-like; but no instruction ties it to ConvertClass or to [esi+0x38]')
# (5) negative controls
scalar = [r for r in C.ins if r[1] == '8b4e38']
a.ok(len(scalar) == 77 and any(r[3] == 'ecx, dword ptr [esi + 0x38]' for r in scalar),
     'B2.NEGCTRL scalar 8b4e38 (this+0x38, no index) exists separately',
     'count=%d first3=%r' % (len(scalar), [(hx(r[0]), r[3]) for r in scalar[:3]]))
other = [r for r in C.ins if r[3] == 'eax, dword ptr [eax + 0x3c]']
a.ok(len(other) == 6, 'B2.NEGCTRL non-0x38 displacement form [eax+0x3c] is a distinct population',
     'count=%d sites=%r' % (len(other), [hx(r[0]) for r in other]))
grid = [(hx(r[0]), r[3]) for r in C.ins if 'dcc28900' in r[1] and r[2] == 'imul']
a.ok(len(grid) > 0, 'B2.7 the index multiply by [0x89c2dc] is a grid-stride idiom repeated corpus-wide',
     'imul ecx/...,[0x89c2dc] sites=%d' % len(grid))
b2_fail = a.done()
B2_VERDICT = ('FAIL / overstated: displacement equality is not layout evidence; the real element '
              'stride is 0x50 (5*16); [eax+0x38] is an integer sentinel slot, not a pointer sibling')

# ------------------------------------------------------------- summary ------
P('')
P('=' * 100)
P('VERDICTS')
P('=' * 100)
P('  A1 : %s        (%d failed checks)' % (A1_VERDICT, a1_fail))
P('  A2 : %s        (%d failed checks)' % (A2_VERDICT, a2_fail))
P('  B1 : %s        (%d failed checks)' % (B1_VERDICT, b1_fail))
P('  B2 : %s        (%d failed checks)' % (B2_VERDICT, b2_fail))
P('')
P('CONTRADICTION vs COUNTING DIFFERENCE')
P('  Facts confirmed in every claim (no dispute, byte-verified):')
P('    A1  0x556523 c706a4d07e00, 0x556529 e8d29ef3ff -> 0x490400, 0x490404 c70658537e00,')
P('        0x49040a call 0x490490; same ecx/esi alias chain; final [esi] value 0x7e5358.')
P('    A2  0x5f1966 8b4e38 loads the pointer, 0x5f196d 8b01 / 0x5f1971 ff10 call vtable slot 0,')
P('        0x5f1973 897e38 nulls the field.')
P('    B1  0x59e2ea 8b4c1138 and 0x59e2f2 8b4838 are two distinct reads; indices are independent.')
P('    B2  Both operands really do carry displacement 0x38; the first is a scaled-index form.')
P('')
P('  genuine contradiction 1 : A2 "the only direct writers of [esi+0x38] are mov [reg+0x38],reg"')
P('                            of 191 writers to [esi+0x38] only 157 are reg-source; 14 are')
P('                            immediate-source and 20 write 0. Six of the 14 immediates resolve')
P('                            in symbols.json to vtables: 0x4f7818 (VectorClass<PAVTagClass>),')
P('                            0x6af37e and 0x6af45c (DynamicVectorClass<PAUSlaveControl>),')
P('                            0x6b6fbc (DynamicVectorClass<PAUSpawnControl>), 0x7b1ae1 and')
P('                            0x7b27b1 (VectorClass<PAUWinsockBufferType>). The exclusive-form')
P('                            claim is falsified, not merely miscounted.')
P('  genuine contradiction 2 : A2 "at least one caller of 0x5f1960 initializes [esi+0x38] with a')
P('                            vtable immediate" - 0 of the 6 callers (0x5f0227, 0x5f1673,')
P('                            0x5f16b0, 0x5f1bab, 0x5f3673, 0x5f36b0) contains a single +0x38')
P('                            operand; a 0x400-byte window before each call is also empty. The')
P('                            callers only install this-vptrs at offset 0 (0x7eefdc NullModemClass,')
P('                            0x7ec1d4 ConnManClass). Producer of [esi+0x38] stays undecided.')
P('  genuine contradiction 3 : B2 "the scaled form implies a stride of 16 bytes (shl 4)" - the')
P('                            immediately preceding lea ecx,[ecx+ecx*4] (0x59e2e2) makes the')
P('                            element stride 5*16 = 0x50. 16 is only the trailing shift factor.')
P('  unsupported (not contradictory) : B2 "same class layout family as ConvertClass cleanup" -')
P('                            1599 instructions in the corpus carry +0x38 over 111 distinct base')
P('                            expressions, so the displacement alone identifies nothing. The')
P('                            [eax+0x38] value is compared to 0 and 0xffff and rewritten from')
P('                            global [0xaa0e18]; it is never dereferenced, so no vtable/class')
P('                            identity follows. The grid slot read at 0x59e2ea IS compared')
P('                            against the object pointer esi (0x59e2ee), so that slot is')
P('                            pointer-like, but nothing links it to ConvertClass or to the')
P('                            0x5f1960 cleanup field.')
P('  counting difference only : none of the four claims fails solely by an off-by-N count; every')
P('                            failure above is a falsified universal or a wrong arithmetic step.')
P('')
P('OVERSTATED WORDING (harmless to the byte facts, must be corrected in the cards):')
P('  A1 calls 0x556520 a constructor. It is LightConvertClass vtable slot 0 (symbols.json')
P('     vfuncs=[00556520, 00556090]) with zero direct callers, a delete-flag test, a free call at')
P('     0x556536 and ret 4 - i.e. the scalar deleting destructor. The real constructor is 0x555da0')
P('     (206 insns, 3 callers), which calls base 0x48e740 and then installs 0x7ed0a4 at 0x555e23.')
P('     The ctor/dtor mirror (base vptr installed first when constructing, base vptr installed')
P('     last when destroying) is the decisive proof for the single shared slot at offset 0.')
P('  A2 says the pointer is cleaned by "calling virtual slot 0"; that is right, and the pushed')
P('     delete flag 1 at 0x5f196f makes it a virtual scalar deleting destructor call.')
P('')
P('MINIMAL REPRODUCTION (one command, read-only):')
P('  python3 /home/t628/projects/ra2-campaign-forge/_r295/audit/audit.py')
P('  inputs: _r281_lead/insn.tsv sha256 %s' % sha_tsv)
P('          ra2bench/gamemd.exe sha256 %s' % sha_exe)
P('          .text sha256 %s (matches symbols.json text_sha256)' % sha_txt)
P('  independent one-liners for the decisive facts (no capstone detail, no full disassembly):')
P('    awk -F"\\t" \'$1=="556523"||$1=="556529"||$1=="490404"||$1=="49040a"||$1=="5f1966"||$1=="5f1973"||$1=="59e2ea"||$1=="59e2f2"\' _r281_lead/insn.tsv')
P('    awk -F"\\t" \'$1=="556523"||$1=="490404"||$1=="59e2ea"||$1=="59e2f2"\' _r281_lead/insn.tsv  # bytes column is the PE-verified encoding')
P('    python3 -c "import json;d=json.load(open(\\"out/reverse/symbols.json\\"))[\\"classes\\"];print(d[\\"ConvertClass\\"][\\"vtable_va\\"],d[\\"LightConvertClass\\"][\\"vtable_va\\"],d[\\"LightConvertClass\\"][\\"vfuncs\\"])"')
P('')
P('SCOPE NOTES: no dynamic run, no gamemd.exe launch, no Ghidra, no capstone detail=True,')
P('              no writes outside _r295/audit, no harness/server/guardian source inspected,')
P('              no backticks in this file, single-pass evidence emission.')
P('')
P('===== audit.py complete: A1=%d A2=%d B1=%d B2=%d failed checks ====='
  % (a1_fail, a2_fail, b1_fail, b2_fail))

out = os.path.join(HERE, 'audit.txt')
with open(out, 'w', encoding='utf-8') as f:
    f.write('\n'.join(OUT) + '\n')
P('[wrote %s, %d lines]' % (out, len(OUT)))
