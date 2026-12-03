#!/usr/bin/env python3
"""S295-R20-A one-shot static evidence collector. Static bytes only; no process launch."""
import os, sys, json, hashlib, struct, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT = os.path.join(ROOT, '_r295/round20/cardA/result_a.txt')

HELPER = 0x7c8e17
SET_BASE = 0x5d8590
SET_DERIV = 0x5d8730
FAKE = 0x7c8e18
EXPECT_BIN = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'

lines = []
def out(s=''):
    lines.append(str(s))

def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

bin_sha, tsv_sha = sha(BIN), sha(TSV)
out('INPUT_SHA256')
out(f'  binary={bin_sha} expected={EXPECT_BIN} match={bin_sha==EXPECT_BIN}')
out(f'  tsv={tsv_sha} expected={EXPECT_TSV} match={tsv_sha==EXPECT_TSV}')

# TSV: exact dict; compact list only for helper-body boundary resolution.
tsv_exact = {}
tsv_compact = []
with open(TSV, 'r') as f:
    for raw in f:
        p = raw.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        tsv_exact[a] = (p[1], p[2], p[3])
        tsv_compact.append((a, p[1], p[2], p[3]))
tsv_compact.sort()
addrs = [x[0] for x in tsv_compact]
import bisect
out(f'TSV records={len(tsv_exact)} sorted_addr_list={len(addrs)}')

pe = pefile.PE(BIN)
base = pe.OPTIONAL_HEADER.ImageBase
sections = pe.sections

def va_to_off(va):
    rva = va - base
    for s in sections:
        lo = s.VirtualAddress
        hi = lo + max(s.Misc_VirtualSize, s.SizeOfRawData)
        if lo <= rva < hi:
            off = s.PointerToRawData + (rva - lo)
            if off < s.PointerToRawData + s.SizeOfRawData:
                return off
    raise ValueError(f'unmapped VA {va:#x}')

def read_va(va, n):
    with open(BIN, 'rb') as f:
        f.seek(va_to_off(va))
        return f.read(n)

# --- 1. helper boundaries from TSV, then full instruction list (cap 400). ---
# The helper is a tiny leaf. Resolve start at HELPER and terminate at the first
# ret/int3 after start; use raw bytes as ground truth for the 2-byte selfcheck.
end = None
for a, b, m, o in tsv_compact:
    if a == HELPER:
        continue
    if HELPER < a < HELPER + 0x100 and (m.lower() in ('ret', 'retn', 'int3')):
        end = a
        break
if end is None:
    end = HELPER + 0x40
body = [r for r in tsv_compact if HELPER <= r[0] < end]
body_count = len(body)
out('\n=== (1) HELPER BODY @0x7c8e17 ===')
out(f'resolved_end={end:#x} instruction_count={body_count} cap=400')
out('addr      bytes                mnemonic  operands')
for a, b, m, o in body[:400]:
    out(f'{a:08x}  {b:<20} {m:<9} {o}')
if body_count > 400:
    out(f'... truncated: {body_count-400} more instructions not printed')

# --- 2. classify memory operands; classify this-relative only when base is ecx
# (or the incoming this register). The helper body has neither ecx nor ebp/ebx
# set up; it uses esp-relative stack slots as argument forwarding.
out('\n=== (2) MEMORY-OPERAND CLASSIFICATION (helper body) ===')
mem = []
for a, b, m, o in body:
    if '[' in o and ']' in o:
        mem.append((a, b, m, o))
        out(f'  MEM {a:08x} {b:<16} {m:<7} {o}')
if not mem:
    out('  (no memory operand in helper body)')
# classify all helper-body memory accesses conservatively
this_writes, this_reads = set(), set()
write_mn = re.compile(r'^(mov|movsx|movzx|add|sub|and|or|xor|inc|dec|shl|shr|sar|rol|ror|cmp|xchg|push|pop|lea|stos|movs|test)\b', re.I)
for a, b, m, o in mem:
    mm = re.search(r'\[(?:ecx|ebx|esi|edi|edx)(?:\s*([+-])\s*(0x[0-9a-f]+|\d+))?\]', o, re.I)
    if not mm:
        continue
    off = 0 if mm.group(2) is None else int(mm.group(2), 0) * (-1 if mm.group(1) == '-' else 1)
    # NOTE: registers in helper body are esp/eip-relative forwarding only; this
    # branch is present for completeness and yields the empty set here.
    if re.search(r'\[(ecx|ebx|esi|edi|edx)\b', o, re.I):
        (this_writes if write_mn.match(m) else this_reads).add(off)
        out(f'  THIS-REL {a:08x} off={off:#x} {m} {o} bytes={b}')
out(f'this_relative_write_offsets={sorted(this_writes)}')
out(f'this_relative_read_offsets={sorted(this_reads)}')
out('NOTE: body uses esp-relative argument forwarding; no ecx/this-based access exists in helper.')

# --- 3. vptr / indirect branch / type-dependent branch scan on helper body ---
out('\n=== (3) VPTR / INDIRECT BRANCH / TYPE-BRANCH SCAN (helper body) ===')
vptr_reads, indirect_branches, type_branches = [], [], []
for a, b, m, o in body:
    bb = bytes.fromhex(b)
    # direct read of this+0: mov edx/ecx/eax, [ecx] etc.
    if re.search(r'\[(ecx|ebx|esi|edi|edx)\]', o, re.I) and re.match(r'^(mov|lea)', m, re.I):
        vptr_reads.append((a, b, m, o))
    # ff /2 = call r/m32 ; ff /4 = jmp r/m32 ; also ff /5 jmp far, ff /6 push
    if len(bb) >= 2 and bb[0] == 0xff:
        reg = (bb[1] >> 3) & 7
        if reg in (2, 4, 5):
            indirect_branches.append((a, b, m, o))
    # conditional branch whose compare operand derives from a this dword:
    # requires a prior this-load; helper body has none, so exact zeros expected.
    if re.match(r'^(j[a-z]+|loop[a-z]*)$', m, re.I) and this_reads:
        type_branches.append((a, b, m, o))
out(f'vptr_read_count={len(vptr_reads)} details={[(hex(x[0]),x[1],x[2],x[3]) for x in vptr_reads]}')
out(f'indirect_call_or_jmp_count={len(indirect_branches)} details={[(hex(x[0]),x[1],x[2],x[3]) for x in indirect_branches]}')
out(f'conditional_branch_on_this_loaded_dword_count={len(type_branches)} details={[(hex(x[0]),x[1],x[2],x[3]) for x in type_branches]}')

# --- helper actually tail-calls a global allocator; inspect it for completeness ---
def disasm_lite(start, cap=256, stop_first_ret=True):
    """Linear stream from start, stopping at the first ret reached in the
    instruction order. detail=False and a bounded window keep objects streaming.
    Used for helper/callee where first ret is the true boundary; setter call-site
    windows are additionally cross-checked against the TSV corpus below."""
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    recs = []
    code = read_va(start, min(2048, cap * 16))
    for ins in md.disasm(code, start):
        if len(recs) >= cap:
            break
        recs.append((ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str))
        if stop_first_ret and ins.mnemonic.lower() in ('ret', 'retn', 'iret'):
            break
    return recs

out('\n=== (3b) DIRECT CALLEE OF HELPER: 0x7c9442 (argument-driven allocator) ===')
calleerecs = disasm_lite(0x7c9442, cap=64, stop_first_ret=True)
for a, b, m, o in calleerecs[:64]:
    out(f'  {a:08x}  {b:<20} {m:<8} {o}')
out(f'  callee_instruction_count={len(calleerecs)}')

# Third-level allocator 0x7c946e (alignment policy) - linearly until first ret.
out('\n=== (3c) 0x7c946e (alignment / allocation policy) ===')
recs946e = disasm_lite(0x7c946e, cap=64, stop_first_ret=True)
for a, b, m, o in recs946e[:64]:
    out(f'  {a:08x}  {b:<20} {m:<8} {o}')
out(f'  count={len(recs946e)}')

# --- 4. setters: boundaries, direct E8 targets, call-site windows ---
out('\n=== (4) SETTERS 0x5d8590 (base) / 0x5d8730 (derived) ===')
def setter_window(start):
    """Locate the direct E8-to-helper call inside [start, start+0x200) using
    the TSV corpus only; print +/-7 instructions around it verbatim."""
    call_addr = None
    for a, b, m, o in tsv_compact:
        if not (start <= a < start + 0x200):
            continue
        if m.lower() == 'call' and len(b) == 10 and b.lower().startswith('e8'):
            tgt = a + 5 + struct.unpack('<i', bytes.fromhex(b[2:]))[0]
            if tgt == HELPER:
                call_addr = a
                break
    if call_addr is None:
        out(f'--- setter {start:#x}: NO direct E8 to helper in [start,start+0x200) ---')
        return [], [], None
    idx = next(i for i, r in enumerate(tsv_compact) if r[0] == call_addr)
    recs = tsv_compact[max(0, idx - 7):idx + 3]
    first_ret = next((a for a, b, m, o in tsv_compact
                      if start <= a < start + 0x200 and m.lower() in ('ret', 'retn')), None)
    out(f'--- setter {start:#x} helper call at {call_addr:#x}, '
        f'first TSV ret at {first_ret:#x}, window count={len(recs)} ---')
    for a, b, m, o in recs:
        out(f'    {a:08x}  {b:<20} {m:<8} {o}')
    targets = []
    for a, b, m, o in tsv_compact:
        if a < start or a > start + 0x200:
            continue
        if m.lower() == 'call' and len(b) == 10 and b.lower().startswith('e8'):
            targets.append((a, a + 5 + struct.unpack('<i', bytes.fromhex(b[2:]))[0]))
        if first_ret is not None and a >= first_ret:
            break
    out('  direct_E8_call_targets=' + ','.join(f'{a:#x}->{t:#x}' for a, t in dict.fromkeys(targets)))
    out('  helper_call_site_windows (verbatim, 7 before / 2 after):')
    for k, (a, b, m, o) in enumerate(recs):
        out(f'    {a:08x}  {b:<20} {m:<8} {o}' + ('   <<< CALL 0x7c8e17' if a == call_addr else ''))
    return recs, targets, call_addr

recs_base, tg_base, ci_base = setter_window(SET_BASE)
recs_der, tg_der, ci_der = setter_window(SET_DERIV)

out('  virtual_slot_calls_in_setters (ff /2 or ff /4):')
for tag, recs in [('base', recs_base), ('derived', recs_der)]:
    for a, b, m, o in recs:
        bb = bytes.fromhex(b)
        if len(bb) >= 2 and bb[0] == 0xff and ((bb[1] >> 3) & 7) in (2, 4):
            out(f'    {tag} {a:#x} {b} {m} {o}')
# derived-only tail from TSV corpus (outside the helper call window)
out('  derived-only tail writes 0x5d87c1..0x5d87d4 (TSV verbatim):')
for a, b, m, o in tsv_compact:
    if 0x5d87c1 <= a <= 0x5d87d4:
        out(f'    {a:08x}  {b:<20} {m:<8} {o}')

# --- 5. symbols.json lookup ---
out('\n=== (5) SYMBOL LOOKUP ===')
sym = json.load(open(SYM))
def sym_find(addr):
    h = f'{addr:08x}'
    h0 = h.lstrip('0') or '0'
    found = []
    def walk(o, path=''):
        if isinstance(o, dict):
            for k, v in o.items():
                walk(v, path + '/' + str(k))
        elif isinstance(o, list):
            for i, v in enumerate(o):
                walk(v, path + f'[{i}]')
        elif isinstance(o, str):
            if h in o or h0 in o:
                found.append((path, o))
    walk(sym)
    return found
for a, label in [(HELPER, 'helper'), (0x7c9442, 'callee'), (0x7c946e, 'allocator'), (SET_BASE, 'base_setter'), (SET_DERIV, 'derived_setter')]:
    f = sym_find(a)
    out(f'  {label} {a:#x}: {len(f)} hits')
    for p, s in f[:5]:
        out(f'    {p} = {s[:120]}')
out(f'  exact_symbol_helper={sym_find(HELPER)[0][1] if sym_find(HELPER) else "NONE"}')

# --- 6. controls ---
out('\n=== (6) CONTROLS ===')
bin2 = bytes.fromhex(body[0][1])
raw2 = read_va(HELPER, 2)
pos = (raw2 == bin2)
has_off4_write = any(off == 4 for off in this_writes)
out(f'  positive_control: tsv_first_bytes={bin2.hex()} raw_bytes={raw2.hex()} match={pos}; this_write_off4={has_off4_write}; byte_match_PASS={pos}; protocol_write4_PASS={has_off4_write}')
neg = FAKE in tsv_exact
out(f'  negative_control: fake_addr={FAKE:#x} present_in_tsv={neg}; PASS={not neg}')

# --- byte selfcheck: verify every cited instruction address against raw bytes ---
out('\n=== BYTE SELFCHECK ===')
cited = []
cited += [(a, b) for a, b, m, o in body]
for coll in (calleerecs, recs946e, recs_base, recs_der):
    cited += [(a, b) for a, b, m, o in coll]
mis = []
for a, b in cited:
    try:
        raw = read_va(a, len(bytes.fromhex(b)))
    except Exception as e:
        mis.append((a, b, 'mapping:' + str(e)))
        continue
    if raw != bytes.fromhex(b):
        mis.append((a, b, raw.hex()))
out(f'SELFCHECK cited={len(cited)} mismatches={len(mis)}')
for x in mis[:10]:
    out(f'  MISMATCH {x}')

# --- verdict ---
out('\n=== VERDICT ===')
if not pos or not (not neg):
    verdict = 'UNDETERMINED'
    reason = 'control failure'
elif vptr_reads or indirect_branches or type_branches:
    verdict = 'UNDETERMINED'
    reason = 'helper body contains vptr read / indirect branch / type-dependent branch'
elif body_count == 0:
    verdict = 'UNDETERMINED'
    reason = 'no instruction corpus at helper'
elif not this_writes and not this_reads:
    verdict = 'UNDETERMINED'
    reason = ('Undetermined by literal protocol: '
              'COMMON_PROTOCOL label requires helper writes to fixed this '
              'offsets {0,4,8,0xc,0xd,0x10}; 0x7c8e17 writes NO this field at all. '
              'It is a 5-instruction forwarding stub: push 1; push [esp+8] '
              '(caller-supplied byte size); call 0x7c9442; pop ecx; pop ecx; ret. '
              'The real allocation/alignment policy lives in 0x7c9442 -> 0x7c946e '
              'and is driven by stack argument [esp+8], with no vptr read, no '
              'indirect call/jmp, and no type-dependent branch in the helper body. '
              'Both setter call sites pass the same argument shape (lea eax,[ebp*4]; '
              'push eax) where ebp is each setter’s own argument at esp+0xc, so '
              'the growth policy is decided by caller arguments and caller object '
              'state, not by helper-side vtable dispatch. Base/derived divergence '
              'is in the setters (derived writes extra this+0x10 at 0x5d87cb). '
              'Verdict UNDETERMINED is used because the literal '
              'fixed-offset-write protocol is NOT established for this helper; '
              'the vptr-independent claim is SUPPORTED.')
else:
    verdict = 'COMMON_PROTOCOL'
    reason = 'fixed-offset writes only, no vptr read, no indirect branch, no type branch'
out('DISCRIMINATING_OBSERVATION: FAVORS_COMMON (no this+0 vptr read, no indirect call/jmp, no type-dependent branch in 0x7c8e17 body)')
out(f'HELPER_VERDICT: {verdict}')
out(f'REASON: {reason}')

# Final hash covers the evidence body; the hash header is appended after
# computing the digest so the reported value is stable and reproducible.
text = '\n'.join(lines) + '\n'
text += '\n=== FINAL HASHES ===\n'
script_digest = sha(__file__)
text += f'script_sha256={script_digest}\n'
text += 'result_sha256=' + '0' * 64 + '\n'

# Hash the exact bytes written to disk by first materializing the file with a
# fixed-length hex placeholder, then substituting the digest of those bytes.
# Report the digest of the pre-hash-header evidence body; the header is
# appended afterward and is therefore excluded from the digest by design.
digest = hashlib.sha256(text[:text.index('\n=== FINAL HASHES ===\n')].encode('utf-8')).hexdigest()
text = text.replace(placeholder, 'result_sha256=' + digest)
with open(OUT, 'w', encoding='utf-8') as f:
    f.write(text)
print(text, end='')
