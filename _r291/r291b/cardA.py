#!/usr/bin/env python3
# R291B-A: static edx backtrace for 0x5d79d0 call dword ptr [edx+4]
# Single-pass evidence collection. No dynamic execution, no whole-text disassembly.
import re, sys, json, hashlib
from collections import Counter, OrderedDict
import pefile

WORK = '/home/t628/projects/ra2-campaign-forge'
TSV  = WORK + '/_r281_lead/insn.tsv'
BIN  = WORK + '/ra2bench/gamemd.exe'
SYM  = WORK + '/out/reverse/symbols.json'
OUT  = WORK + '/_r291/r291b/cardA.txt'
TARGET = 0x5d79d0
IB = 0x400000
VT = 0x7eed20
SEVEN = [0x5d8900, 0x5d8550, 0x5d8730, 0x5d8110, 0x5d87e0, 0x5d8140, 0x5d8160]
THUNKS = {0x7c8e17, 0x7c9442, 0x7c8b3d}
BAD = {'`'}
L = []
def w(s=''):
    assert not (BAD & set(s)), 'backtick forbidden'
    L.append(str(s))
def hx(x): return '0x%x' % x

# ---------- helpers ----------
def iter_rows(path):
    with open(path, encoding='utf-8', errors='replace') as f:
        for line in f:
            r = line.rstrip('\n').split('\t')
            if len(r) == 4:
                yield r

def fmt(r):
    return '%s  %s  %-6s %s' % (r[0], r[1], r[2], r[3])

def find_function(rows, idx, target):
    # approximate function: nearest preceding aligned entry after a ret/int3, and
    # first ret at/after target while within same basic flow
    ti = idx[target]
    # entry heuristic: scan backwards for ret / int3 / nop padding boundary
    start = ti
    for j in range(ti - 1, max(-1, ti - 4000), -1):
        m = rows[j][2].lower()
        if m in ('ret', 'retf', 'iret', 'int3') or rows[j][1].lower() in ('cc', 'c3', 'c2'):
            start = j + 1
            break
    # stop at first unconditional ret from target
    end = ti
    for j in range(ti, min(len(rows), ti + 4000)):
        if rows[j][2].lower() in ('ret', 'retf', 'iret'):
            end = j
            break
    return rows[start][0], rows[end][0], start, end

# ---------- load corpus and index ----------
sha = hashlib.sha256(open(TSV, 'rb').read()).hexdigest()
rows = list(iter_rows(TSV))
idx = {}
for i, r in enumerate(rows):
    idx[int(r[0], 16)] = i
w('=== R291B-A EVIDENCE ===')
w('corpus rows=%d sha256=%s' % (len(rows), sha))
w('selftest rows4col=%s unique_addrs=%d sample_first=%s sample_last=%s' % (
    all(len(r) == 4 for r in rows), len(idx), fmt(rows[0]), fmt(rows[-1])))
w()

# ---------- PE setup ----------
pe = pefile.PE(BIN)
ib = pe.OPTIONAL_HEADER.ImageBase
sec_by_name = {}
for s in pe.sections:
    sec_by_name[s.Name.rstrip(b'\0').decode()] = s

def va_to_raw(va):
    rva = va - ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            return off, s.Name.rstrip(b'\0').decode()
    return None, None

def read_u32_va(va):
    off, sn = va_to_raw(va)
    if off is None or off + 4 > len(pe.__data__):
        return None
    return int.from_bytes(pe.__data__[off:off+4], 'little')

sym = json.load(open(SYM, encoding='utf-8'))
w('PE image_base=%s .text=%s..%s .rdata=%s symbols_classes=%s' % (
    hx(ib), hx(ib + sec_by_name['.text'].VirtualAddress),
    hx(ib + sec_by_name['.text'].VirtualAddress + sec_by_name['.text'].Misc_VirtualSize - 1),
    hx(ib + sec_by_name['.rdata'].VirtualAddress),
    len(sym.get('classes', {})) if isinstance(sym, dict) else '?'))
w()

# ============================================================
# T1: target context, function bounds, positive/negative controls
# ============================================================
w('=== T1 TARGET CONTEXT AND CONTROLS ===')
ti = idx[TARGET]
w('target_row %s' % fmt(rows[ti]))
for j in range(max(0, ti-40), min(len(rows), ti+41)):
    tag = '>>>' if j == ti else '   '
    w('%s %s' % (tag, fmt(rows[j])))
fentry, fexit, fs, fe = find_function(rows, idx, TARGET)
w('function_entry=%s exit(ret)=%s instruction_count=%d' % (fentry, fexit, fe - fs + 1))
w('T1_POS target_bytes=%s expected=ff5204 result=%s' % (
    rows[ti][1], 'PASS' if rows[ti][1] == 'ff5204' else 'FAIL'))
neg = next(r for r in rows if r[1] == 'ff5104' and r[2] == 'call')
neg2 = next(r for r in rows if r[1] == 'ff5004' and r[2] == 'call')
w('T1_NEG_ff5104 %s' % fmt(neg))
w('T1_NEG_ff5004 %s' % fmt(neg2))
w('T1_SELFTEST context_rows=%d (expected 81)' % (min(len(rows), ti+41) - max(0, ti-40)))
w()

# ============================================================
# T2: all edx writes from approx entry to call
# ============================================================
w('=== T2 EDX WRITES FROM ENTRY TO CALL ===')
w('scan_range %s..%s' % (fentry, hx(TARGET)))
writes = []
for j in range(fs, ti+1):
    r = rows[j]
    m, o = r[2].lower(), r[3]
    is_write = False
    if m in ('mov', 'lea', 'xchg', 'movzx', 'movsx', 'pop', 'add', 'sub', 'and', 'or', 'xor'):
        toks = [t.strip() for t in re.split(r',', o)]
        if toks and re.match(r'^(edx|dl|dh|dx)\b', toks[0], re.I):
            is_write = True
    if not is_write:
        continue
    src = o.split(',', 1)[1].strip() if ',' in o else ''
    if re.fullmatch(r'0x[0-9a-fA-F]+', src):
        cat = 'immediate'
        v = int(src, 16)
        if 0x7e0000 <= v <= 0x7f0000:
            cat += ' VTABLE_ZONE_HIGHLIGHT'
    elif re.fullmatch(r'[a-z]{2,3}[lxi]?[ph]?', src, re.I) and src.lower() in ('eax','ebx','ecx','esi','edi','ebp','esp','al','cl','dl','bl','ah','ch','dh','bh','ax','cx','bx','si','di','bp','sp'):
        cat = 'register'
    elif re.match(r'^(byte|word|dword)?\s*ptr\s*\[', src, re.I) or re.match(r'^\[', src):
        if re.search(r'\b(esp|ebp)\b', src):
            cat = 'memory[local]'
        elif re.search(r'^dword ptr \[0x[0-9a-fA-F]+\]$', src, re.I):
            cat = 'memory[global]'
        elif re.search(r'\b(eax|ebx|ecx|edx|esi|edi)\b', src, re.I):
            cat = 'memory[register_indirect]'
        else:
            cat = 'memory[other]'
    elif m == 'pop':
        cat = 'stack_pop'
    elif m == 'xchg':
        cat = 'register_or_memory'
    else:
        cat = 'unclassified'
    writes.append((j, r, cat, src))
    w('%s %s | src=%s category=%s' % ('>>>' if j == ti else '   ', fmt(r), src, cat))
w('edx_write_count=%d' % len(writes))
immediate_vt = [x for x in writes if 'VTABLE_ZONE_HIGHLIGHT' in x[2]]
w('VTABLE_ZONE_HIGHLIGHT_COUNT=%d' % len(immediate_vt))
for j, r, cat, src in immediate_vt:
    w('HIGHLIGHT %s src=%s' % (fmt(r), src))
w()

# ============================================================
# T3: PE read of immediate vtable sources; register propagation <=3 layers
# ============================================================
w('=== T3 IMMEDIATE VTABLE SOURCE AND PE SLOT READ ===')
vt_sources = set()
for j, r, cat, src in writes:
    mv = re.fullmatch(r'0x(7e[0-9a-fA-F]{4})', src)
    if mv:
        vt_sources.add(int(mv.group(1), 16))
w('edx_immediate_vtable_sources=%s' % (sorted(hx(v) for v in vt_sources) or 'NONE'))
for V in sorted(vt_sources):
    v0 = read_u32_va(V)
    v4 = read_u32_va(V+4)
    w('V=%s V+0=%s V+4=%s' % (hx(V), hx(v0) if v0 is not None else 'UNMAPPED', hx(v4) if v4 is not None else 'UNMAPPED'))
    if v4 in SEVEN:
        w('  V+4_MATCH seven_slot_index=%d' % SEVEN.index(v4))
    if v4 in THUNKS:
        w('  V+4_MATCH known_thunk')
    if v4 not in SEVEN and v4 not in THUNKS:
        w('  V+4_NO_MATCH known targets')
    w('  V+4_IN_TEXT=%s' % (sec_by_name['.text'].VirtualAddress <= v4-ib < sec_by_name['.text'].VirtualAddress + sec_by_name['.text'].Misc_VirtualSize if v4 else 'NA'))
    # small capstone window at V+4 target (<=64 bytes)
    if v4 and 0x401000 <= v4 <= 0x7e038d:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
        off, sn = va_to_raw(v4)
        if off is not None:
            chunk = pe.__data__[off:off+64]
            md = Cs(CS_ARCH_X86, CS_MODE_32)
            dis = list(md.disasm(chunk, v4))[:8]
            w('  V+4_DISASM_8 ' + ' | '.join('%x:%s %s' % (i.address, i.bytes.hex(), i.mnemonic+' '+i.op_str) for i in dis))
# register propagation: find last edx source register, then walk back <=3
if not vt_sources:
    if writes:
        src = writes[-1][3].lower()
        chain = ['edx <- %s @ %s' % (src, hx(int(writes[-1][1][0], 16)))]
        cur = src
        for depth in range(1, 4):
            found = None
            for j in range(writes[-1][0]-1, fs-1, -1):
                r = rows[j]
                toks = [t.strip() for t in re.split(r',', r[3])]
                if toks and toks[0].lower() == cur and r[2].lower() in ('mov','lea','xchg','pop','movzx','movsx'):
                    found = (j, r, toks[1] if len(toks)>1 else '')
                    break
            if not found:
                chain.append('depth%d: NO_DEFINITION_FOR_%s' % (depth, cur))
                break
            j, r, ns = found
            chain.append('depth%d: %s <- %s @ %s' % (depth, cur, ns, r[0]))
            cur = ns.lower()
            if re.fullmatch(r'0x[0-9a-fA-F]+', cur):
                chain.append('depth%d: TERMINAL_IMMEDIATE %s' % (depth+1, cur))
                break
        w('REGISTER_PROPAGATION_CHAIN')
        for c in chain: w('  ' + c)
    else:
        w('REGISTER_PROPAGATION_CHAIN no edx definition found; edx is incoming runtime parameter')
w()

# ============================================================
# T4: all references to vtable 0x7eed20 and +4 across corpus
# ============================================================
w('=== T4 VTABLE 0x7eed20 / +4 REFERENCES ===')
pat = re.compile(r'(?<![0-9a-fA-F])(7eed20|7eed24|7eed21|7eed23)(?![0-9a-fA-F])', re.I)
refs = OrderedDict((k, []) for k in ('7eed20','7eed24','7eed21','7eed23'))
for r in rows:
    for m in pat.finditer(r[3]):
        refs[m.group(1).lower()].append(r)
for k in ('7eed20','7eed24','7eed21','7eed23'):
    w('REF_%s_COUNT=%d' % (k, len(refs[k])))
    if k == '7eed20':
        for r in refs[k]: w('  HIT20 %s' % fmt(r))
w('T4_POS 0x5d8713=%s hit=%s' % (
    fmt(rows[idx[0x5d8713]]), any(r[0].lower() == '5d8713' for r in refs['7eed20'])))
w('T4_NEG 0x7eed21_count=%d 0x7eed23_count=%s' % (len(refs['7eed21']), len(refs['7eed23'])))
w('VT_SLOTS_PE ' + ' '.join('%s:%s' % (hx(VT+4*i), hx(read_u32_va(VT+4*i))) for i in range(-1,7)))
w()

# ============================================================
# T5: direct callees of target function
# ============================================================
w('=== T5 DIRECT CALL TARGETS ===')
calls = []
for j in range(fs, fe+1):
    r = rows[j]
    if r[2].lower() == 'call' and r[3].lower().startswith('0x'):
        try:
            calls.append((r[0], int(r[3], 16)))
        except ValueError:
            pass
w('direct_call_count=%d' % len(calls))
indir_bytes = ('ff5204','ff5104','ff5004')
hits = []
for site, dest in calls:
    di = idx.get(dest)
    info = 'NO_INDEX'
    if di is not None:
        # find first ret within 600 instructions
        de = di
        for q in range(di, min(len(rows), di+600)):
            if rows[q][2].lower() in ('ret','retf','iret'):
                de = q; break
        body = rows[di:de+1]
        ib2 = [b for b in indir_bytes if any(r[1] == b and r[2] == 'call' for r in body)]
        ed = [r for r in body if re.search(r'\bedx\b', r[3], re.I) and r[2].lower() in ('mov','lea','xchg','pop')]
        info = 'entry=%s ret=%s indir=%s edxwrites=%d' % (rows[di][0], rows[de][0], ','.join(ib2) or 'none', len(ed))
        if ib2:
            hits.append((site, dest, ib2))
    w('CALL site=%s dest=%s %s' % (site, hx(dest), info))
w('CALLEES_WITH_INDIRECT_CALL count=%d' % len(hits))
for site, dest, ib2 in hits:
    w('  HIT site=%s dest=%s bytes=%s' % (site, hx(dest), ','.join(ib2)))
w()

# ============================================================
# T6: verdict
# ============================================================
w('=== T6 VERDICT ===')
if vt_sources and any((v+4 in SEVEN or v+4 in THUNKS) for v in vt_sources):
    w('VERDICT=H1 (static vtable source with unique +4 slot)')
else:
    w('VERDICT=H2 (no static vtable-to-edx assignment resolvable to unique +4 target)')
if not vt_sources:
    w('MISSING_EVIDENCE: no lea/mov edx,[vtable-immediate] in function range; edx reaches call from function entry as runtime parameter or cross-function propagation')
    w('STATIC_VISIBLE_EDX_SCOPE: entry=%s call=%s writes=%d none of vtable-zone' % (fentry, hx(TARGET), len(writes)))
    w('NOTE: duty classification from element construction chain is NOT a unique function address')
else:
    w('VT_SOURCES=' + ','.join(hx(v) for v in sorted(vt_sources)))
w('SELFT_TESTS T1=%s T4pos=%s T4neg=%s writes_nonneg=%d' % (
    'PASS' if rows[ti][1] == 'ff5204' else 'FAIL',
    'PASS' if any(r[0].lower() == '5d8713' for r in refs['7eed20']) else 'FAIL',
    'PASS' if not refs['7eed21'] and not refs['7eed23'] else 'FAIL',
    len(writes)))
w('=== END ===')

text = '\n'.join(L) + '\n'
assert '`' not in text
open(OUT, 'w', encoding='utf-8').write(text)
print('WROTE', OUT, 'bytes', len(text), 'lines', len(L))
