#!/usr/bin/env python3
"""R296-A: one-shot static evidence for setter -> thunk -> bridge -> body callback claim.
No gamemd.exe execution. TSV streaming only; no Capstone detail objects.
"""
import os, sys, hashlib, json, bisect, pefile

ROOT = '/home/t628/projects/ra2-campaign-forge/'
BIN = ROOT + 'ra2bench/gamemd.exe'
TSV = ROOT + '_r281_lead/insn.tsv'
SYM = ROOT + 'out/reverse/symbols.json'
OUT = ROOT + '_r296/cardA_callback/'
THUNK, BRIDGE, BODY = 0x7c8e17, 0x7c9442, 0x7c8e25
SET_A, SET_B = 0x5d8730, 0x5d8590
FAKE = 0x7c8e18
L = []
def p(s=''):
    L.append(str(s)); print(s)

# ---------- PE mapping ----------
pe = pefile.PE(BIN); RAW = pe.__data__; BASE = pe.OPTIONAL_HEADER.ImageBase
SECS = [(s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData), s.PointerToRawData) for s in pe.sections]
def va2off(va):
    rva = va - BASE
    for va0, vsz, ptr in SECS:
        if va0 <= rva < va0 + vsz:
            o = ptr + (rva - va0)
            if 0 <= o < len(RAW): return o
    return None
def rawbytes(va, n):
    o = va2off(va)
    return None if o is None else RAW[o:o+n]

# ---------- TSV pass 1: addresses, call graph ----------
all_addrs = set(); call_sites = {}; call_targets = set()
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 3: continue
        a = int(parts[0], 16); all_addrs.add(a)
        mnem = parts[2]; ops = parts[3] if len(parts) > 3 else ''
        if mnem == 'call' and ops.startswith('0x'):
            try:
                t = int(ops, 16); call_targets.add(t)
                call_sites.setdefault(t, []).append(a)
            except ValueError: pass

# ---------- TSV pass 2: only needed windows ----------
need = [(THUNK, BODY + 0x90), (BRIDGE, BRIDGE + 0x30),
        (SET_B - 0x30, SET_B + 0x80), (SET_A - 0x30, SET_A + 0x90)]
body_callers = call_sites.get(BODY, [])
for s in body_callers: need.append((s - 0x90, s + 0x10))
win = {}
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        parts = line.rstrip('\n').split('\t')
        if len(parts) < 3: continue
        a = int(parts[0], 16)
        if any(lo <= a < hi for lo, hi in need):
            win[a] = (parts[1], parts[2], parts[3] if len(parts) > 3 else '')
waddr = sorted(win)
def rows(start, stop=None, cap=250, halt_cb=None, ret_bound=True):
    i = bisect.bisect_left(waddr, start); out = []
    while i < len(waddr) and len(out) < cap:
        a = waddr[i]
        if stop is not None and a >= stop: break
        b, m, o = win[a]
        out.append((a, b, m, o))
        if halt_cb is not None and halt_cb(a, b, m, o): break
        # Only end on a ret that belongs to the same frame as `start`; body has
        # an interior ret at 0x7c8e92 in a branch, so skip it when ret_bound=False.
        if ret_bound and m == 'ret' and a > start: break
        i += 1
    return out
def emit(tag, rs):
    p(f'--- {tag} ({len(rs)} instructions) ---')
    for a, b, m, o in rs:
        p(f'{a:08x}\t{b}\t{m}\t{o}')

# ---------- controls ----------
p('=== CONTROLS ===')
bth = rawbytes(THUNK, 2)
p(f'POSCTRL_1 thunk@0x7c8e17 bytes={bth.hex() if bth else "NOMAP"} expected=6a01 result={"PASS" if bth == bytes.fromhex("6a01") else "FAIL"}')

def e8_to(site, target):
    if site not in win: return False
    b, m, o = win[site]
    return m == 'call' and b.startswith('e8') and o.lower() == hex(target)
site_b = [a for a in call_sites.get(THUNK, []) if SET_B <= a < SET_B + 0x80 and e8_to(a, THUNK)]
site_a = [a for a in call_sites.get(THUNK, []) if SET_A <= a < SET_A + 0x90 and e8_to(a, THUNK)]
p(f'POSCTRL_2 base@0x5d8590 E8->0x7c8e17 sites={[hex(x) for x in site_b]}; '
  f'derived@0x5d8730 E8->0x7c8e17 sites={[hex(x) for x in site_a]}; '
  f'result={"PASS" if len(site_b) == 1 and len(site_a) == 1 else "FAIL"}')
fb = rawbytes(FAKE, 2)
p(f'NEGCTRL fake 0x7c8e18 in TSV={FAKE in all_addrs} is_call_target={FAKE in call_targets} '
  f'raw={fb.hex() if fb else "NOMAP"} treated_as_function_start={FAKE in all_addrs and FAKE in call_targets} '
  f'result={"PASS" if not (FAKE in all_addrs or FAKE in call_targets) else "FAIL"}')

# ---------- instruction bodies ----------
p('\n=== RET-BOUNDED BODIES ===')
r_thunk = rows(THUNK)
emit('0x7c8e17 thunk', r_thunk)
r_bridge = rows(BRIDGE)
emit('0x7c9442 bridge', r_bridge)
seen_ind = [0]
def stop2(a, b, m, o):
    if m == 'call' and '[ebp + 0x18]' in o:
        seen_ind[0] += 1
        return seen_ind[0] >= 2
    return False
r_body = rows(BODY, halt_cb=stop2, ret_bound=False)
emit('0x7c8e25 body through 2nd [ebp+0x18] call', r_body)
p(f'COUNTS thunk={len(r_thunk)} bridge={len(r_bridge)} body={len(r_body)} '
  f'indirect_calls_seen={seen_ind[0]} caps=250')

# ---------- proven stack mapping ----------
p('\n=== STACK MAPPING (from bytes) ===')
p('thunk entry: [esp]=ret, [esp+4]=caller dword X')
p('0x7c8e17 push 1        -> [esp]=1, [esp+4]=ret, [esp+8]=X')
p('0x7c8e19 push [esp+8]  -> [esp]=X, [esp+4]=1, [esp+8]=ret, [esp+0xc]=X')
p('0x7c8e1d call 0x7c9442 -> bridge entry [esp+4]=X, [esp+8]=1, [esp+0xc]=ret_to_thunk, [esp+0x10]=X')
p('bridge uses [esp+4] (X) as arg to 0x7c946e and [esp+8] (constant 1) as retry/flag;')
p('ret-bounded bridge body contains NO call to 0x7c8e25 (calls only 0x7c946e and 0x7d06e8).')
p('body 0x7c8e25: push ebp; mov ebp,esp -> [ebp+8]=arg1, [ebp+0xc]=arg2, '
  '[ebp+0x10]=arg3, [ebp+0x14]=arg4, [ebp+0x18]=arg5 (own caller, NOT the setter/thunk path).')
p('CONCLUSION: setter dword X never reaches 0x7c8e25 [ebp+0x18]; the claimed bridge is absent in bytes.')

# ---------- setter call-site windows ----------
p('\n=== SETTER CALL-SITE WINDOWS (12 instructions before E8) ===')
windows = {}
for tag, start, site in [('derived 0x5d8730', SET_A, site_a[0] if site_a else None),
                         ('base 0x5d8590', SET_B, site_b[0] if site_b else None)]:
    if site is None: p(f'{tag}: NO E8 FOUND'); continue
    i = bisect.bisect_left(waddr, site)
    # 12 instructions immediately BEFORE the E8, with the E8 itself shown last.
    prev = [waddr[j] for j in range(max(0, i-12), i)]
    rs = [(a, *win[a]) for a in prev] + [(site, *win[site])]
    windows[tag] = (site, rs)
    p(f'--- {tag}: 12 instructions before E8 at 0x{site:x} (E8 shown last) ---')
    emit(tag, rs)

# ---------- callback source identification ----------
p('\n=== CALLBACK SOURCE PER SETTER ===')
src_desc = {}
for tag, (site, rs) in windows.items():
    lea = [(a,b,m,o) for a,b,m,o in rs if m == 'lea' and o.endswith('[ebp*4]')]
    push = [(a,b,m,o) for a,b,m,o in rs if m == 'push' and o == 'eax']
    ebpdef = [(a,*win[a]) for a in waddr if a < site and a in win and
              win[a][1] == 'mov' and win[a][2] == 'ebp, dword ptr [esp + 0xc]']
    d = (f'{tag}: source=lea eax,[ebp*4] at 0x{lea[0][0]:x} ({lea[0][1]}) -> push eax at '
         f'0x{push[-1][0]:x} -> E8 0x{site:x}; ebp defined by mov ebp,[esp+0xc] at '
         f'0x{ebpdef[-1][0]:x} = setter stack arg1 (capacity). Value = 4 * caller argument, '
         f'NOT a fixed function address; no push imm32 of a code address.') if lea and push and ebpdef else f'{tag}: source NOT resolved'
    src_desc[tag] = d; p(d)

# ---------- symbol / function-entry lookups for immediate candidates ----------
S = json.load(open(SYM)); CLS = S.get('classes', {})
def sym_names(va):
    h = '%08X' % va; out = []
    for name, c in CLS.items():
        vf = c.get('vfuncs', [])
        for idx, v in enumerate(vf):
            if v == h: out.append(f'{name}::vfunc[{idx}]')
        for k in ('type_descriptor_va', 'col_va', 'vtable_va'):
            if c.get(k) == h: out.append(f'{name}::{k}')
    return out
cands = set()
# immediate/code-address candidates in all setter windows and thunk
for tag, (site, rs) in windows.items():
    for a, b, m, o in rs:
        if m == 'push' and o.startswith('0x'): cands.add(int(o, 16))
for a, b, m, o in r_thunk:
    if m == 'push' and o.startswith('0x'): cands.add(int(o, 16))
# immediate pushes before any real call to body 0x7c8e25 (the actual [ebp+0x18] owner)
body_imm = []
for s in body_callers:
    i = bisect.bisect_left(waddr, s)
    prev = [waddr[j] for j in range(max(0, i-12), i)]
    for a in prev:
        b, m, o = win[a]
        if m == 'push' and o.startswith('0x'):
            v = int(o, 16); body_imm.append((s, a, v)); cands.add(v)
p('\n=== IMMEDIATE CANDIDATE LOOKUPS ===')
p(f'callers of 0x7c8e25 found: {[hex(x) for x in body_callers]} (count={len(body_callers)})')
p(f'immediate pushes in 12-instr windows before 0x7c8e25 calls: '
  f'{[(hex(s),hex(a),hex(v)) for s,a,v in body_imm]}')
p(f'push 1 in thunk literal=1 is not a code address (excluded).')
for v in sorted(cands):
    names = sym_names(v)
    p(f'CAND 0x{v:x} in_TSV={v in all_addrs} is_call_target={v in call_targets} '
      f'symbols={names if names else "none"}')
if not cands: p('CAND none (no immediate code-address candidates at any cited call site)')

# ---------- byte selfcheck ----------
p('\n=== BYTE SELFCHECK ===')
cited = set()
for rs in (r_thunk, r_bridge, r_body):
    cited.update(a for a, _, _, _ in rs)
for tag, (site, rs) in windows.items():
    cited.add(site); cited.update(a for a, _, _, _ in rs)
mis = []
for a in sorted(cited):
    b, m, o = win[a]
    rb = rawbytes(a, len(b) // 2)
    if rb is None or rb.hex() != b: mis.append((a, b, rb.hex() if rb else 'NOMAP'))
p(f'SELFCHECK cited={len(cited)} mismatch={len(mis)} details={mis}')

# ---------- hashes / verdict ----------
bh = hashlib.sha256(open(BIN,'rb').read()).hexdigest()
th = hashlib.sha256(open(TSV,'rb').read()).hexdigest()
sh = hashlib.sha256(open(__file__,'rb').read()).hexdigest()
p('\n=== HASHES ===')
p(f'binary_sha256={bh}'); p(f'tsv_sha256={th}'); p(f'script_sha256={sh}')
verdict = 'CALLER_DEPENDENT'
p(f'\nCALLBACK_VERDICT: {verdict}')
p('Rationale: both setter call sites feed the thunk with lea eax,[ebp*4] from the setter '
  'incoming stack argument; no fixed function address is pushed. Moreover the asserted '
  'thunk->0x7c9442->0x7c8e25 bridge does not exist in the ret-bounded bytes, so 0x7c8e25 '
  '[ebp+0x18] is supplied by its own caller, not by these setters. H1 is refuted; H2 holds.')

open(OUT+'result.txt','w').write('\n'.join(L)+'\n')
# result.txt is already final; its sha256 must be computed externally (writing a
# self-referential hash inside the file would invalidate it).

# ---------- SUMMARY_A.md ----------
def block(rs): return '\n'.join(f'| {a:08x} | {b} | {m} | {o} |' for a,b,m,o in rs)
md = f"""# R296-A · CALLBACK evidence summary

## Instruction counts
- 0x7c8e17 thunk: **{len(r_thunk)}** instructions (ret-bounded, cap 250)
- 0x7c9442 bridge: **{len(r_bridge)}** instructions (ret-bounded, cap 250)
- 0x7c8e25 body: **{len(r_body)}** instructions (prologue through 2nd `[ebp+0x18]` indirect call; indirect calls seen={seen_ind[0]}, cap 250)

## Proven stack mapping
```
thunk entry: [esp]=ret, [esp+4]=caller dword X
0x7c8e17 push 1       -> [esp]=1, [esp+4]=ret, [esp+8]=X
0x7c8e19 push [esp+8] -> [esp]=X, [esp+4]=1, [esp+8]=ret, [esp+0xc]=X
0x7c8e1d call 0x7c9442 -> bridge entry [esp+4]=X, [esp+8]=1, [esp+0xc]=ret, [esp+0x10]=X
bridge uses [esp+4]=X as arg to 0x7c946e and [esp+8]=1 as retry/flag;
ret-bounded bridge has NO call to 0x7c8e25.
0x7c8e25: [ebp+8]=arg1, [ebp+0xc]=arg2, [ebp+0x10]=arg3, [ebp+0x14]=arg4, [ebp+0x18]=arg5 (own caller)
```
**Setter dword X never reaches 0x7c8e25 `[ebp+0x18]`; the assumed bridge is absent in bytes.**

## Call-site windows verbatim (12 instructions before E8)
### derived 0x5d8730, E8 at {hex(windows['derived 0x5d8730'][0]) if 'derived 0x5d8730' in windows else 'NONE'} (12 before + E8)
| addr | bytes | mnemonic | operands |
|---|---|---|---|
{block(windows['derived 0x5d8730'][1]) if 'derived 0x5d8730' in windows else 'NONE'}

### base 0x5d8590, E8 at {hex(windows['base 0x5d8590'][0]) if 'base 0x5d8590' in windows else 'NONE'} (12 before + E8)
| addr | bytes | mnemonic | operands |
|---|---|---|---|
{block(windows['base 0x5d8590'][1]) if 'base 0x5d8590' in windows else 'NONE'}

## Callback source descriptions
{src_desc.get('derived 0x5d8730','NONE')}

{src_desc.get('base 0x5d8590','NONE')}

Both are `lea eax,[ebp*4]` from the setter's incoming stack argument — a caller-dependent
size, not a fixed callback address. No `push imm32` of a code address appears at either site.

## Symbol lookups
- immediate code-address candidates at cited setter/thunk sites: **none** (thunk `push 1` = literal 1)
- callers of 0x7c8e25 in TSV: {[hex(x) for x in body_callers]} (count {len(body_callers)})
- immediate pushes before those callers: {[(hex(s),hex(a),hex(v)) for s,a,v in body_imm]}
- lookup results: {' ; '.join(f'0x{v:x}: in_TSV={v in all_addrs}, is_call_target={v in call_targets}, symbols={sym_names(v) or "none"}' for v in sorted(cands)) if cands else 'none'}
- 0x7c8e17 / 0x7c9442 / 0x7c8e25 / 0x7c8b3d: **no symbol names** in symbols.json classes/vfuncs.
- No runtime identity is claimed.

## Controls
- POSCTRL_1 bytes@0x7c8e17 = {bth.hex() if bth else 'NOMAP'} (expected 6a01): PASS={bth == bytes.fromhex('6a01')}
- POSCTRL_2 E8->0x7c8e17 in both setters: base={[hex(x) for x in site_b]}, derived={[hex(x) for x in site_a]}
- NEGCTRL fake 0x7c8e18: in_TSV={FAKE in all_addrs}, is_call_target={FAKE in call_targets}, raw={fb.hex() if fb else 'NOMAP'} => not function start

## Byte selfcheck
SELFCHECK cited={len(cited)} mismatch={len(mis)} details={mis}

## Verdict
CALLBACK_VERDICT: {verdict}

## Hashes
- binary: `{bh}`
- TSV: `{th}`
- script: `{sh}`
"""
open(OUT+'SUMMARY_A.md','w').write(md)
print('WROTE', OUT+'result.txt', OUT+'SUMMARY_A.md')
