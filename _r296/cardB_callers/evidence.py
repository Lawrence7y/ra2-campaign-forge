#!/usr/bin/env python3
# R296-B Callers evidence. Static only. One-shot: streams TSV once, emits all evidence.
import sys, os, json, hashlib, struct, bisect
from collections import defaultdict, OrderedDict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV  = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
BIN  = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM  = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
OUT  = os.path.join(ROOT, '_r296', 'cardB_callers', 'result.txt')

TARGET = 0x7c8e17
FAKE   = 0x7c8e18   # negative control

lines = []
def emit(s=''):
    lines.append(str(s))
    print(s)

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

# ---------- PE section mapping ----------
import pefile
pe = pefile.PE(BIN, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sections = []  # (va_start, va_end, ptr_raw, size_raw, name)
for s in pe.sections:
    va = IMAGE_BASE + s.VirtualAddress
    sections.append((va, va + max(s.Misc_VirtualSize, s.SizeOfRawData),
                     s.PointerToRawData, s.SizeOfRawData, s.Name.rstrip(b'\x00').decode('ascii', 'replace')))
sections.sort()
sec_starts = [x[0] for x in sections]

with open(BIN, 'rb') as bf:
    blob = bf.read()

def va_to_off(va, n=1):
    i = bisect.bisect_right(sec_starts, va) - 1
    if i < 0:
        return None
    v0, v1, p0, sz, nm = sections[i]
    if va < v0 or va + n > v0 + sz or va + n > v1:
        return None
    return p0 + (va - v0)

def raw_at(va, n):
    off = va_to_off(va, n)
    if off is None:
        return None
    return blob[off:off + n]

# ---------- stream TSV once ----------
insns = []                      # list of (addr, bytes, mnem, ops, line_no)
addr_to_idx = {}
by_bytes = defaultdict(list)    # for function-start detection
rows = 0
bad = 0
with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
    for lineno, line in enumerate(f, 1):
        rows += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
            b = bytes.fromhex(p[1])
        except Exception:
            bad += 1
            continue
        idx = len(insns)
        insns.append((a, b, p[2], p[3], lineno))
        addr_to_idx[a] = idx
        by_bytes[b].append(idx)

# sorted addresses for nearest-function-start heuristics
addrs = [x[0] for x in insns]
# function entries: any addr that is a direct call/jmp target somewhere in corpus.
# We derive targets from operands of call/jmp mnemonics pointing to 0x... addresses.
call_targets = set()
for a, b, m, o, ln in insns:
    if m in ('call', 'jmp') and o.startswith('0x'):
        try:
            call_targets.add(int(o, 2))
        except Exception:
            pass

def is_func_start(a):
    return a in call_targets

def enclosing_func_start(idx, max_back=400):
    # walk back to nearest earlier function entry (call target) or ret boundary
    a = insns[idx][0]
    start = a
    for j in range(idx - 1, max(-1, idx - max_back), -1):
        ja, jb, jm, jo, jl = insns[j]
        if jm.startswith('ret') or (ja in call_targets):
            start = ja if ja in call_targets else a
            # ret boundary: the function containing idx starts after this ret
            if jm.startswith('ret'):
                start = insns[j + 1][0] if j + 1 < len(insns) else a
            break
    return start

# ---------- decode E8/E9 targets by signed displacement ----------
def disp_target(a, b):
    if len(b) != 5 or b[0] not in (0xE8, 0xE9):
        return None
    disp = struct.unpack('<i', b[1:5])[0]
    return (a + 5 + disp) & 0xFFFFFFFF

decoded_hits = []   # (idx, target)
for idx, (a, b, m, o, ln) in enumerate(insns):
    t = disp_target(a, b)
    if t is None:
        continue
    if t == TARGET or t == FAKE:
        decoded_hits.append((idx, t))

decoded_target = [x for x in decoded_hits if x[1] == TARGET]
decoded_fake   = [x for x in decoded_hits if x[1] == FAKE]

# ---------- raw byte-pattern count (non-authoritative) ----------
# bytes E8/E9 whose raw displacement equals target-(addr+5); requires addr.
raw_pattern_count = 0
raw_pattern_addrs = []
for a, b, m, o, ln in insns:
    if len(b) == 5 and b[0] in (0xE8, 0xE9):
        disp = struct.unpack('<i', b[1:5])[0]
        if ((a + 5 + disp) & 0xFFFFFFFF) == TARGET:
            raw_pattern_count += 1
            raw_pattern_addrs.append(a)

emit('=== R296-B CALLERS EVIDENCE ===')
emit(f'TSV rows={rows} unparsed={bad} decoded_insns={len(insns)}')
emit(f'TSV sha256={sha256(TSV)}')
emit(f'BIN sha256={sha256(BIN)}')
emit(f'IMAGE_BASE=0x{IMAGE_BASE:x} sections=' + ','.join(f'{nm}:0x{v0:x}' for v0,v1,p0,sz,nm in sections))
emit(f'TARGET=0x{TARGET:x} FAKE=0x{FAKE:x}')
emit()
emit('=== STEP 1: decoded direct E8/E9 calls with computed target == 0x7c8e17 ===')
emit(f'DECODED_HIT_COUNT={len(decoded_target)}')
for idx, t in decoded_target:
    a, b, m, o, ln = insns[idx]
    emit(f'  0x{a:x}\t{b.hex()}\t{m}\t{o}\t(TSV line {ln})')
emit()
emit('=== STEP 2: raw-byte-pattern count (NON-AUTHORITATIVE, informational) ===')
emit(f'RAW_PATTERN_COUNT={raw_pattern_count}')
emit(f'RAW_PATTERN_MATCHES_DECODED={raw_pattern_count == len(decoded_target)}')
emit(f'RAW_PATTERN_ADDRS_FIRST20={" ".join(f"0x{a:x}" for a in raw_pattern_addrs[:20])} ... (total {len(raw_pattern_addrs)})')
emit('NOTE: raw byte pattern counts E8/E9 bytes with matching displacement; decoded corpus is authoritative.')
emit()

# ---------- STEP 3: context windows and callback classification ----------
COMMON_PAT = '8b5c2418'  # mov ebx, dword ptr [esp + 0x18] in setter prologue

REGS = ('eax','ebx','ecx','edx','esi','edi','ebp','esp')
def _operand_source(op):
    """Classify an operand text as: immediate, global, caller-arg, this, register, other."""
    op = op.strip()
    if op.startswith('0x'):
        return 'immediate', op
    # Only bare decimal is an immediate when it is the whole pushed operand,
    # not a shift-count RHS such as the '2' in 'shl 2'.
    if op and op[0].isdigit() and ' ' not in op:
        return 'immediate', op
    if op.startswith('dword ptr [') or op.startswith('byte ptr ['):
        inner = op[op.index('[')+1:op.index(']')]
        first = inner.split()[0] if inner else ''
        if first in ('eax','ebx','ecx','edx','esi','edi','ebp','esp'):
            if '[esp +' in op or '[ebp +' in op:
                return 'register-from-caller-argument', op
            return 'register-from-this', op
        return 'global-memory-load', op
    if op in REGS:
        return 'register', op
    return 'other', op

def classify_window(idx):
    """Trace the dword pushed immediately before the call back to its source.
    Returns (classification, detail, source_addr, source_text).
    Immediate and global sources dominate; register sources are traced through
    the preceding 12 instructions. The value pushed last is the callback candidate."""
    w = insns[max(0, idx-12):idx]
    push = w[-1] if w else None
    if not push or push[2] != 'push':
        # Search backwards for the nearest push within the window.
        push = None
        for j in range(len(w)-1, -1, -1):
            if w[j][2] == 'push':
                push = w[j]
                break
        if push is None:
            return ('source-not-in-window', 'no push found in 12-instruction window', None, '')
    cls, src = _operand_source(push[3])
    if cls in ('immediate', 'global-memory-load'):
        return (cls, src, push[0], fmt(push))
    if cls == 'register':
        reg = src
    else:
        return ('other-' + cls, src, push[0], fmt(push))
    # Walk backwards through window, following the register's defining instruction.
    cur = reg
    src_addr, src_text = push[0], fmt(push)
    for j in range(len(w)-2, -1, -1):
        a, b, m, o = w[j][:4]
        parts = [x.strip() for x in o.split(',')]
        if parts and parts[0] == cur and m in ('mov', 'lea', 'xor', 'pop', 'add', 'sub', 'shl'):
            if len(parts) >= 2:
                rhs = ','.join(parts[1:]).strip()
                c2, s2 = _operand_source(rhs)
                src_addr, src_text = a, fmt(w[j])
                if c2 in ('immediate', 'global-memory-load', 'register-from-caller-argument', 'register-from-this'):
                    return (c2, f'{cur} := {m} {rhs}', a, src_text)
                if c2 == 'register':
                    cur = s2
                    continue
            else:
                src_addr, src_text = a, fmt(w[j])
    return (f'register-{cur}-untracked', f'{reg} traced to {cur} (no immediate/global source in window)', src_addr, src_text)


def fmt(ins):
    a, b, m, o, ln = ins
    return f'0x{a:x}\t{b.hex()}\t{m}\t{o}'

emit('=== STEP 3: 12-instruction windows before each decoded caller ===')
classifications = []
for idx, t in decoded_target:
    a, b, m, o, ln = insns[idx]
    fstart = enclosing_func_start(idx)
    cls, detail, src_addr, src_text = classify_window(idx)
    classifications.append((a, cls, detail, src_addr, src_text))
    emit(f'--- CALLER 0x{a:x}  enclosing_func_start=0x{fstart:x}  classification={cls} ---')
    for j in range(max(0, idx-12), idx):
        emit('    ' + fmt(insns[j]))
    emit('    CALL ' + fmt(insns[idx]))
    emit(f'    CALLBACK_SOURCE: {detail}  source_insn={("0x%x" % src_addr) if src_addr is not None else "none"}  {src_text}')
    emit()

emit('=== CLASSIFICATION SUMMARY ===')
for a, cls, detail, src_addr, src_text in classifications:
    emit(f'  0x{a:x}\t{cls}\t{detail}\t@{("0x%x" % src_addr) if src_addr is not None else "none"}')
emit()

# ---------- STEP 4: distinct callback sources ----------
emit('=== STEP 4: distinct callback source set ===')
immediates = OrderedDict()
globals_ = OrderedDict()
for a, cls, detail, src_addr, src_text in classifications:
    if cls == 'immediate':
        immediates.setdefault(detail, []).append(a)
    elif cls == 'global-memory-load':
        globals_.setdefault(detail, []).append(a)
emit(f'DISTINCT_IMMEDIATES={len(immediates)}')
for k, v in immediates.items():
    emit(f'  IMM {k} callers={" ".join(f"0x{x:x}" for x in v)}')
emit(f'DISTINCT_GLOBAL_SOURCES={len(globals_)}')
for k, v in globals_.items():
    emit(f'  GLOBAL {k} callers={" ".join(f"0x{x:x}" for x in v)}')
emit()

# ---------- STEP 5: symbol lookup for immediate candidates that are function entries ----------
sym = json.load(open(SYM, 'r', encoding='utf-8'))
classes = sym.get('classes', {})

def sym_name_for(va):
    vahex = f'{va:08X}'
    valhex = f'{va:08x}'
    hits = []
    for name, obj in classes.items():
        if isinstance(obj, dict):
            for k, v in obj.items():
                if isinstance(v, str) and v.upper() in (vahex, valhex):
                    hits.append(f'{name}.{k}={v}')
            for v in obj.get('vfuncs', []) or []:
                if isinstance(v, str) and v.upper() in (vahex, valhex):
                    hits.append(f'{name}.vfunc={v}')
    return hits

emit('=== STEP 5: immediate callback candidates -> function-entry / symbol lookup ===')
for k in immediates:
    try:
        imm = int(k.split()[0], 16) if k.lower().startswith('0x') else int(k.split()[0])
    except Exception:
        emit(f'  IMM {k}: unparsable; skip symbol lookup')
        continue
    is_entry = imm in addr_to_idx
    names = sym_name_for(imm)
    emit(f'  IMM 0x{imm:x}: function_entry_in_TSV={is_entry} symbols={"|".join(names) if names else "none"}')
emit('NOTE: static symbol lookup only; no runtime identity or success claimed.')
emit()

# ---------- STEP 6: controls ----------
emit('=== STEP 6: controls ===')
caller_addrs_set = set(insns[i][0] for i, t in decoded_target)
entry_hit = 0x5d8730 in caller_addrs_set
exact_hit = any(insns[i][0] == 0x5d8752 for i, t in decoded_target)
pos_ok = entry_hit or exact_hit
emit(f'POSITIVE_CONTROL: 0x5d8730 is the setter function ENTRY (card-G1), its E8 call site is 0x5d8752')
emit(f'POSITIVE_CONTROL: decoded caller at exact site 0x5d8752 found={exact_hit}; caller at entry 0x5d8730 found={entry_hit}; overall={pos_ok}')
_pc_raw = raw_at(0x5d8752, 5)
_pc_tsv = None
for _a, _b, _m, _o, _ln in insns:
    if _a == 0x5d8752:
        _pc_tsv = _b
        break
emit(f'POSITIVE_CONTROL: raw bytes @0x5d8752={_pc_raw.hex() if _pc_raw else None} TSV={_pc_tsv.hex() if _pc_tsv else None} (expect e8c0061f00 -> 0x7c8e17)')
emit(f'NEGATIVE_CONTROL: fake target 0x7c8e18 decoded direct calls={len(decoded_fake)}')
for idx, t in decoded_fake:
    emit('    UNEXPECTED ' + fmt(insns[idx]))
emit(f'RAW_PATTERN_AT_FAKE=' + str(sum(1 for a,b,m,o,ln in insns if len(b)==5 and b[0] in (0xE8,0xE9) and ((a+5+struct.unpack("<i",b[1:5])[0])&0xffffffff)==FAKE)))
emit()

# ---------- STEP 7: byte selfcheck ----------
cited = []
for idx, t in decoded_target:
    for j in range(max(0, idx-12), idx+1):
        cited.append(insns[j][0])
cited = sorted(set(cited))
mismatch = []
for a in cited:
    idx = addr_to_idx.get(a)
    if idx is None:
        mismatch.append((a, 'no TSV row', '', ''))
        continue
    rb = raw_at(a, len(insns[idx][1]))
    if rb != insns[idx][1]:
        mismatch.append((a, insns[idx][1].hex(), rb.hex() if rb else 'unmapped', ''))
emit('=== STEP 7: SELFCHECK (cited instruction addresses vs raw PE bytes) ===')
emit(f'SELFCHECK cited_count={len(cited)} mismatch_count={len(mismatch)}')
for m in mismatch[:20]:
    emit(f'  MISMATCH 0x{m[0]:x} tsv={m[1]} raw={m[2]}')
emit()

# ---------- verdict ----------
emit('=== VERDICT ===')
extra = [a for a, cls, det, sa, st in classifications if a not in (0x5d8704, 0x5d8752, 0x5d85b6)]
emit(f'SETTER_ENTRIES=0x5d8730,0x5d8590 SETTER_CALL_SITES=0x5d8704,0x5d8752,0x5d85b6')
emit(f'EXTRA_CALLERS_COUNT={len(extra)}')
emit(f'EXTRA_CALLERS_FIRST30={" ".join(f"0x{a:x}" for a in extra[:30]) if extra else "none"} ... (total {len(extra)})')
n_imms = len(immediates)
n_glob = len(globals_)
if len(decoded_target) > 2 or extra or n_imms > 1 or n_glob > 1:
    verdict = 'EXTRA_CALLERS'
elif len(decoded_target) == 2 and not extra:
    verdict = 'SETTERS_ONLY'
else:
    verdict = 'UNDETERMINED'
emit(f'CALLER_SET_VERDICT: {verdict}')
emit(f'DECODED_CALLER_COUNT={len(decoded_target)}')
emit('=== HASHES ===')
emit(f'BIN_SHA256={sha256(BIN)}')
emit(f'TSV_SHA256={sha256(TSV)}')
emit(f'SYM_SHA256={sha256(SYM)}')
emit(f'SELF_SCRIPT_SHA256={sha256(os.path.abspath(__file__))}')

result = '\n'.join(lines) + '\n'
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(result)
# result hash appended to external summary (cannot embed self-hash in result itself)
print(f'RESULT_SHA256={hashlib.sha256(result.encode()).hexdigest()}')
print('DONE')
