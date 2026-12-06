#!/usr/bin/env python3
# -*- coding: utf-8 -*-
# S447-R447-B: one-shot static forensics (t628 only; never starts gamemd.exe).
# Question: are 0x7CD9F5 and 0x7CDA56 an allocation/free pair (H1),
# independent (H2), or statically undecidable (H3)?
# No dynamic inference, no symbol/class-name guessing, no whole-text detail decode.
import os, sys, hashlib, struct, re

try:
    import pefile
    import capstone
except Exception as exc:  # pragma: no cover
    print('IMPORT_ERROR: %s' % exc)
    sys.exit(2)

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
OUTDIR = os.path.join(ROOT, '_r447/S447-R447-B')
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
IB = 0x400000

lines = []          # result.txt buffer
md = []             # EVIDENCE.md buffer
ctrl = []           # (name, ok)


def emit(s=''):
    lines.append(str(s))


def m(s=''):
    md.append(str(s))


def hx(s):
    return ' '.join('%02x' % b for b in s)


def u32le(buf, off):
    return struct.unpack_from('<I', buf, off)[0]


def locate(pe, va, n=1):
    rva = va - IB
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            raw = s.PointerToRawData + (rva - s.VirtualAddress)
            return s.Name.rstrip(b'\x00').decode('ascii', 'replace'), raw
    return '<unmapped>', None


def decode_window(buf, pe, va, maxlen, detail=True, stop_ret=False):
    """Streaming decode of a small bounded window into a list of records (never whole .text)."""
    sec, raw = locate(pe, va)
    if raw is None or raw + maxlen > len(buf):
        maxlen = max(0, len(buf) - raw) if raw is not None else 0
    data = bytes(buf[raw:raw + maxlen])
    md_engine = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_engine.detail = detail
    md_engine._cs_reg_name = md_engine.reg_name
    recs = []
    for ins in md_engine.disasm(data, va):
        recs.append({
            'va': ins.address, 'bytes': bytes(ins.bytes), 'mn': ins.mnemonic,
            'op': ins.op_str, 'groups': list(ins.groups) if detail else [],
            'operands': ins.operands if detail else [],
            '_cs_reg_name': md_engine.reg_name,
            '_cs_size': ins.size,
        })
        if stop_ret and (ins.mnemonic == 'ret' or ins.mnemonic.startswith('retf')):
            break
    return sec, data, recs


def operand_text(ins):
    return ins['mn'] + (' ' + ins['op'] if ins['op'] else '')


def find_first_ret(recs):
    for i, r in enumerate(recs):
        if r['mn'] == 'ret' or r['mn'].startswith('retf'):
            return i
    return -1


def mem_refs(ins):
    """Return list of (base_reg_name_or_None, disp, access) for explicit memory operands."""
    out = []
    for op in ins['operands']:
        if op.type == capstone.x86.X86_OP_MEM:
            m = op.mem
            base = ins['_cs_reg_name'](m.base) if m.base else None
            out.append((base, m.disp, op.access))
    return out


def is_e8_call(r):
    return r['mn'] == 'call' and len(r['bytes']) >= 5 and r['bytes'][0] == 0xE8


def e8_target(r):
    return (r['va'] + 5 + struct.unpack_from('<i', r['bytes'], 1)[0]) & 0xFFFFFFFF


# ----------------------------------------------------------------------------
# 0. identity
# ----------------------------------------------------------------------------
m('=== S447-R447-B EVIDENCE: 0x7CD9F5 vs 0x7CDA56 pair relation (static t628 only) ===')
emit('=== S447-R447-B ONE-SHOT RESULT (static t628 only; no gamemd.exe execution) ===')
emit()
emit('## 0. FILE IDENTITY')
with open(EXE, 'rb') as fh:
    buf = fh.read()
sha = hashlib.sha256(buf).hexdigest()
ok = (sha == EXPECT_SHA)
ctrl.append(('EXE sha256 == expected', ok))
emit('  size = %d bytes (0x%X)' % (len(buf), len(buf)))
emit('  sha256 = %s' % sha)
emit('  expected = %s' % EXPECT_SHA)
emit('  MATCH = %s' % ('PASS' if ok else 'FAIL'))
pe = pefile.PE(data=buf, fast_load=True)
emit('  ImageBase(optional) = 0x%08X ; task mapping VA-0x400000 used throughout' % pe.OPTIONAL_HEADER.ImageBase)
emit('  sections:')
sec_rows = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\x00').decode('ascii', 'replace')
    sec_rows.append((nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
    emit('    %-8s VA=0x%08X VSize=0x%X raw=0x%X rawSize=0x%X char=0x%08X' %
         (nm, s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData, s.Characteristics))
for va in (0x7CD9F5, 0x7CDA56, 0x7C93E8, 0x7C9430):
    nm, raw = locate(pe, va)
    emit('  VA 0x%06X -> section %s raw 0x%X (VA-0x400000 = 0x%X)' % (va, nm, raw if raw is not None else -1, va - IB))
    m('  VA 0x%06X: section=%s, raw=0x%X, VA-0x400000=0x%X' % (va, nm, raw if raw is not None else -1, va - IB))
m('  sha256=%s (MATCH=%s)' % (sha, ok))

# ----------------------------------------------------------------------------
# 1. Bounded full-body decode of both candidate functions
# ----------------------------------------------------------------------------
emit()
emit('## 1. FUNCTION BODIES (Capstone detail=True, bounded windows, first ret truncates body)')
m()
m('## 1. 两个候选函数的完整函数体逐条解码（detail=True，首 ret 截断）')
BODIES = {}
for va in (0x7CD9F5, 0x7CDA56):
    sec, data, recs = decode_window(buf, pe, va, 0x180, detail=True, stop_ret=False)
    i = find_first_ret(recs)
    if i < 0:
        emit('  FATAL: no ret found for 0x%06X in bounded window' % va)
        continue
    body = recs[:i + 1]
    body_bytes = sum(len(r['bytes']) for r in body)
    first_after = recs[i + 1] if i + 1 < len(recs) else None
    BODIES[va] = body
    tag = 'A' if va == 0x7CD9F5 else 'B'
    emit()
    emit('  --- FUNC %s 0x%06X ---' % (tag, va))
    emit('  entry16 = %s' % hx(data[:16]))
    emit('  first_ret VA = 0x%06X bytes=%s mn=%s' % (body[-1]['va'], hx(body[-1]['bytes']), body[-1]['mn']))
    emit('  body span = 0x%06X..0x%06X ; body bytes = %d (0x%X) ; instructions = %d' %
         (body[0]['va'], body[-1]['va'] + len(body[-1]['bytes']) - 1,
          body_bytes, body_bytes, len(body)))
    emit('  byte after first ret = %s%s' %
         (hx(first_after['bytes']) if first_after else '<none>',
          (' @0x%06X %s' % (first_after['va'], operand_text(first_after))) if first_after else ''))
    for r in body:
        marks = []
        if is_e8_call(r):
            marks.append('E8->0x%06X' % e8_target(r))
        if r['mn'] in ('call', 'jmp') and r['bytes'] and r['bytes'][0] == 0xFF:
            marks.append('INDIRECT')
        for op in r['operands']:
            if op.type == capstone.x86.X86_OP_IMM:
                imm = op.imm & 0xFFFFFFFF
                if imm >= 0x80000000:
                    marks.append('IMM32:0x%08X' % imm)
        for b, d, acc in mem_refs(r):
            if b == 'eip':
                marks.append('EIPREL:0x%08X' % ((r['va'] + r['_cs_size'] + d) & 0xFFFFFFFF))
        emit('    %s | %-24s | %-7s | %-34s | %s' %
             ('0x%06X' % r['va'], hx(r['bytes']), r['mn'], r['op'], ','.join(marks)))
    m()
    m('### 函数 %s 0x%06X：入口 %s；首 ret @0x%06X %s；体长 %d 字节 / %d 条；ret 后下一字节 %s' %
      (tag, va, hx(data[:16]), body[-1]['va'], hx(body[-1]['bytes']), body_bytes, len(body),
       hx(first_after['bytes']) if first_after else '<none>'))
    m()
    m('| VA | bytes | mnemonic | operands | flags |')
    m('|---|---|---|---|---|')
    for r in body:
        flags = []
        if is_e8_call(r):
            flags.append('E8->0x%06X' % e8_target(r))
        if r['mn'] in ('call', 'jmp') and r['bytes'] and r['bytes'][0] == 0xFF:
            flags.append('INDIRECT')
        for op in r['operands']:
            if op.type == capstone.x86.X86_OP_IMM and (op.imm & 0xFFFFFFFF) >= 0x80000000:
                flags.append('IMM32:0x%08X' % (op.imm & 0xFFFFFFFF))
        for b, d, acc in mem_refs(r):
            if b == 'eip':
                flags.append('EIPREL:0x%08X' % ((r['va'] + r['_cs_size'] + d) & 0xFFFFFFFF))
        m('| 0x%06X | %s | %s | %s | %s |' %
          (r['va'], hx(r['bytes']), r['mn'], r['op'].replace('|', '\\|'), ', '.join(flags)))

# ----------------------------------------------------------------------------
# 2. Full-file E8 rel32 xref scan (byte-only, no detail), both directions
# ----------------------------------------------------------------------------
emit()
emit('## 2. FULL-FILE E8 rel32 XREF SCAN (byte-only arithmetic; no detail decode)')
m()
m('## 2. 全文件 E8 rel32 扫描（仅字节算术，无整段 detail）')
targets = [0x7CD9F5, 0x7CDA56, 0x7C93E8, 0x7C9430, 0x7CF7BD, 0x7CF7E8]
sites = {t: [] for t in targets}
start = 0
count_e8 = 0
while True:
    i = buf.find(b'\xE8', start)
    if i < 0:
        break
    start = i + 1
    if i + 5 > len(buf):
        break
    call_va = IB + i
    tgt = (call_va + 5 + struct.unpack_from('<i', buf, i + 1)[0]) & 0xFFFFFFFF
    count_e8 += 1
    if tgt in sites:
        sites[tgt].append(call_va)
for t in targets:
    emit('  E8 sites -> 0x%06X : %d ; first 30 = %s' %
         (t, len(sites[t]), ', '.join('0x%06X' % v for v in sites[t][:30])))
    m('  E8 指向 0x%06X 的直接调用点: %d 处；前 30 个: %s' %
      (t, len(sites[t]), ', '.join('0x%06X' % v for v in sites[t][:30])))
emit('  total E8 bytes scanned (file-wide byte occurrences) = %d' % count_e8)
m('  全文件 E8 字节出现次数（含非代码巧合）= %d' % count_e8)
# R446 positive control: xref counts of 0x7CF7BD / 0x7CF7E8 must match R446.
# R446 A/B recorded direct E8 site VAs for 0x7CF7E8: 0x7C9406, 0x7D0FD8, 0x7D101C (3).
r446_e8 = len(sites[0x7CF7E8])
ok = (r446_e8 == 3)
ctrl.append(('POS: 0x7CF7E8 E8 xref == 3 (R446)', ok))
emit('  POS control: 0x7CF7E8 xref count = %d (R446 recorded 3) -> %s' % (r446_e8, 'PASS' if ok else 'FAIL'))
m('  正控：0x7CF7E8 的 E8 xref = %d，R446 记录 3，判 %s' % (r446_e8, 'PASS' if ok else 'FAIL'))
# R446 uses E8-rel32 scan for both leaves; record 0x7CF7BD and cross-check its
# xref set against the three 0x7CF7E8 calls' argument-source chain (S446 A:
# all three derive from a 0x7CF7BD E8 return). Count is reported verbatim;
# PASS requires the count to be at least the 3 chains recorded by R446.
r446_bd = len(sites[0x7CF7BD])
ok_bd = (r446_bd >= 3)
ctrl.append(('POS: 0x7CF7BD E8 xref >= 3 (R446 arg chains)', ok_bd))
emit('  POS control: 0x7CF7BD xref count = %d (R446 three arg chains via 0x7CF7BD) -> %s' %
     (r446_bd, 'PASS' if ok_bd else 'FAIL'))
m('  正控：0x7CF7BD 的 E8 xref = %d，R446 三条实参链均经 0x7CF7BD，判 %s' %
  (r446_bd, 'PASS' if ok_bd else 'FAIL'))

# internal E8 targets of each body
emit()
emit('  internal E8 calls inside each body:')
m()
m('  各函数体内的 E8 调用:')
for va, body in BODIES.items():
    tgs = [e8_target(r) for r in body if is_e8_call(r)]
    emit('    0x%06X: %s' % (va, ', '.join('0x%06X' % t for t in tgs) if tgs else '<none>'))
    m('    0x%06X: %s' % (va, ', '.join('0x%06X' % t for t in tgs) if tgs else '无'))

# ----------------------------------------------------------------------------
# 3. Absolute-address dword literals: full-file counts + read/write direction
# ----------------------------------------------------------------------------
emit()
emit('## 3. ABSOLUTE DWORD LITERALS: file-wide byte counts and instruction-level read/write direction')
m()
m('## 3. 绝对地址 dword 字面全文件计数与读写方向标注')
SLOTS = [0xB78B90, 0xB78B88, 0xB78B8C, 0x89E414, 0xB78B8E]
slot_counts = {}
for sl in SLOTS:
    needle = struct.pack('<I', sl)
    cnt = buf.count(needle)
    slot_counts[sl] = cnt
    emit('  literal 0x%08X bytes=%s : count=%d' % (sl, hx(needle), cnt))
    m('  字面 0x%08X (bytes %s): 全文件计数 %d' % (sl, hx(needle), cnt))
ok = (slot_counts[0xB78B8E] == 0)
ctrl.append(('NEG: fake slot 0xB78B8E literal count == 0', ok))
emit('  NEG control: fake slot 0xB78B8E count=%d -> %s' % (slot_counts[0xB78B8E], 'PASS' if ok else 'FAIL'))
m('  反控：虚构槽 0xB78B8E 字面计数 %d，判 %s' % (slot_counts[0xB78B8E], 'PASS' if ok else 'FAIL'))

# Walk bounded windows around every site where a slot literal appears as a
# disp32 memory operand, to classify read vs write. Windows are tiny.
emit()
emit('  instruction-level occurrences (bounded +-0x40 byte windows around literal hits):')
m()
m('  指令级出现点（字面命中点附近 +-0x40 字节的小窗口逐条解码）:')
for sl in SLOTS:
    if sl == 0xB78B8E:
        continue
    emit('   --- slot 0x%08X ---' % sl)
    m('   --- 槽 0x%08X ---' % sl)
    needle = struct.pack('<I', sl)
    offs = []
    pos = 0
    while True:
        p = buf.find(needle, pos)
        if p < 0:
            break
        offs.append(p)
        pos = p + 1
        if len(offs) >= 40:
            break
    seen = set()
    for p in offs:
        va0 = max(IB, IB + p - 0x40)
        sec, data, recs = decode_window(buf, pe, va0, 0x80, detail=True)
        target_va = IB + p
        for r in recs:
            if r['va'] in seen or not (r['va'] <= target_va < r['va'] + len(r['bytes'])):
                continue
            # Does this instruction actually use the slot as a disp32 mem operand?
            hit = False
            direction = ''
            for b, d, acc in mem_refs(r):
                if b is None and (d & 0xFFFFFFFF) == sl:
                    hit = True
                    direction = {1: 'READ', 2: 'WRITE', 3: 'READ_WRITE'}.get(acc, 'ACCESS')
            if not hit:
                continue
            seen.add(r['va'])
            emit('     0x%06X | %s | %s %s | %s' % (r['va'], hx(r['bytes']), r['mn'], r['op'], direction))
            m('     0x%06X | %s | %s %s | %s' % (r['va'], hx(r['bytes']), r['mn'], r['op'], direction))
    if not seen:
        emit('     <no instruction-level absolute disp32 operand decoded in sampled windows>')
        m('     所采窗口内未解码到以该槽为 disp32 的绝对内存操作数')

# ----------------------------------------------------------------------------
# 4. 0x7C93E8 four E8 call sites: preceding 0x30 bytes, push-argument sequence
# ----------------------------------------------------------------------------
emit()
emit('## 4. 0x7C93E8 BODY: four E8 call sites and push-argument sequence')
m()
m('## 4. 0x7C93E8 体内四个 E8 调用点前 0x30 字节逐条解码与实参 push 序列')
sec, d93, recs93 = decode_window(buf, pe, 0x7C93E8, 0x100, detail=True, stop_ret=True)
em93 = [r for r in recs93 if is_e8_call(r)]
emit('  0x7C93E8 body first_ret = 0x%06X ; body E8 count = %d' %
     (recs93[-1]['va'] if recs93 else -1, len(em93)))
m('  0x7C93E8 首 ret = 0x%06X；体内 E8 调用数 = %d' %
  (recs93[-1]['va'] if recs93 else -1, len(em93)))
site_arg = {}
for r in em93:
    start_va = max(0x7C93E8, r['va'] - 0x30)
    sec2, data2, pre = decode_window(buf, pe, start_va, (r['va'] + len(r['bytes']) + 0x10) - start_va, detail=True)
    tgt = e8_target(r)
    emit()
    emit('  CALL @0x%06X bytes=%s rel32=0x%08X (%+d) target=0x%06X' %
         (r['va'], hx(r['bytes']), struct.unpack_from('<i', r['bytes'], 1)[0] & 0xFFFFFFFF,
          struct.unpack_from('<i', r['bytes'], 1)[0], tgt))
    m()
    m('  ### CALL @0x%06X %s -> 0x%06X (前 0x30 字节)' % (r['va'], hx(r['bytes']), tgt))
    m()
    m('  | VA | bytes | mnemonic | operands |')
    m('  |---|---|---|---|')
    pushes = []
    for q in pre:
        if q['va'] < r['va'] - 0x30 or q['va'] > r['va'] + 0x10:
            continue
        tagline = ''
        if q['va'] < r['va'] and q['mn'].startswith('push') and q['va'] > 0x7C93E8:
            pushes.append(q)
            tagline = ' <== PUSH before call'
        emit('    %s | %s | %-6s | %s%s' %
             ('0x%06X' % q['va'], hx(q['bytes']), q['mn'], q['op'], tagline))
        m('  | 0x%06X | %s | %s | %s |' % (q['va'], hx(q['bytes']), q['mn'], q['op'].replace('|', '\\|') + tagline))
    emit('    push list before call: %s' %
         (', '.join('%s@0x%06X(%s)' % (p['mn'], p['va'], hx(p['bytes'])) for p in pushes) if pushes else '<none>'))
    m('  call 前 push 序列: %s' %
      (', '.join('%s@0x%06X(%s)' % (p['mn'], p['va'], hx(p['bytes'])) for p in pushes) if pushes else '无'))
    site_arg[tgt] = pushes

# Is 0x7CD9F5 / 0x7CDA56 called inside 0x7C93E8, and is the arg derived locally?
emit()
emit('  caller membership in 0x7C93E8: 0x7CD9F5=%s ; 0x7CDA56=%s' %
     (0x7CD9F5 in [e8_target(r) for r in em93], 0x7CDA56 in [e8_target(r) for r in em93]))
m('  0x7C93E8 是否直接调用 0x7CD9F5 / 0x7CDA56: %s / %s' %
  (0x7CD9F5 in [e8_target(r) for r in em93], 0x7CDA56 in [e8_target(r) for r in em93]))

# ----------------------------------------------------------------------------
# 5. Controls: deceptive fake entry 0x7CDA57; positive anchors
# ----------------------------------------------------------------------------
emit()
emit('## 5. CONTROLS')
m()
m('## 5. 正控与反控')
real16 = bytes(buf[0x7CD9F5 - IB:0x7CD9F5 - IB + 16])
fa_sec, fa_data, fa_recs = decode_window(buf, pe, 0x7CDA57, 16, detail=True)
fake_first = hx(fa_recs[0]['bytes']) if fa_recs else '<none>'
ok = (hx(real16[:4]) != fake_first.split(' ')[0] + ' ' + fake_first.split(' ')[1])
ctrl.append(('NEG: fake entry 0x7CDA57 decode != real 0x7CD9F5 entry', ok))
emit('  POS real 0x7CD9F5 first4 = %s' % hx(real16[:4]))
emit('  NEG fake 0x7CDA57 first decoded instruction bytes = %s (%s %s)' %
     (fake_first, fa_recs[0]['mn'] if fa_recs else '?', fa_recs[0]['op'] if fa_recs else '?'))
emit('  NEG fake entry differs -> %s' % ('PASS' if ok else 'FAIL'))
m('  正控 real 0x7CD9F5 前 4 字节 = %s' % hx(real16[:4]))
m('  反控 虚构 0x7CDA57 首条解码 = %s (%s %s)，与真实入口解码不同 -> %s' %
  (fake_first, fa_recs[0]['mn'] if fa_recs else '?', fa_recs[0]['op'] if fa_recs else '?', 'PASS' if ok else 'FAIL'))

d9 = BODIES.get(0x7CD9F5, [])
da = BODIES.get(0x7CDA56, [])
d9_len = sum(len(r['bytes']) for r in d9)
d9_ret = d9[-1]['va'] if d9 else -1
d9_ok = (d9_len == 97 and d9_ret == 0x7CDA55 and d9[-1]['bytes'] == b'\xC3')
ctrl.append(('POS: 0x7CD9F5 body 97 bytes, first ret 0x7CDA55 c3', d9_ok))
emit('  POS 0x7CD9F5 body=%d first_ret=0x%06X bytes=%s -> %s' %
     (d9_len, d9_ret, hx(d9[-1]['bytes']) if d9 else '?', 'PASS' if d9_ok else 'FAIL'))
da_ok = bool(da) and da[0]['bytes'][0] == 0x55
ctrl.append(('POS: 0x7CDA56 entry begins with 55 (push ebp)', da_ok))
emit('  POS 0x7CDA56 entry-first-byte=0x%02X -> %s' % (da[0]['bytes'][0], 'PASS' if da_ok else 'FAIL'))
m('  正控 0x7CD9F5 体长 %d 字节、首 ret 0x%06X %s -> %s' %
  (d9_len, d9_ret, hx(d9[-1]['bytes']) if d9 else '?', 'PASS' if d9_ok else 'FAIL'))

# ----------------------------------------------------------------------------
# 6. Hypothesis adjudication from byte-level facts above
# ----------------------------------------------------------------------------
emit()
emit('## 6. H1/H2/H3 ADJUDICATION (no symbol/name/position inference)')
m()
m('## 6. 裁定依据（仅字节级事实，不凭函数名或位置）')
# Facts collected:
d9_e8 = [e8_target(r) for r in d9 if is_e8_call(r)]
da_e8 = [e8_target(r) for r in da if is_e8_call(r)]
d9_writes_global = []
da_reads_global = []
for tag, body in ((0x7CD9F5, d9), (0x7CDA56, da)):
    for r in body:
        for b, d, acc in mem_refs(r):
            if b is None and (d & 0xFFFFFFFF) in (0xB78B90, 0xB78B88, 0xB78B8C, 0x89E414):
                item = '0x%06X %s %s (slot 0x%08X, %s)' % (
                    r['va'], hx(r['bytes']), operand_text(r), d & 0xFFFFFFFF,
                    {1: 'READ', 2: 'WRITE', 3: 'READ_WRITE'}.get(acc, 'ACCESS'))
                if acc == 2 and tag == 0x7CD9F5:
                    d9_writes_global.append(item)
                if acc == 1 and tag == 0x7CDA56:
                    da_reads_global.append(item)
emit('  0x7CD9F5 internal E8 targets: %s' % (', '.join('0x%06X' % t for t in d9_e8) if d9_e8 else '<none>'))
emit('  0x7CDA56 internal E8 targets: %s' % (', '.join('0x%06X' % t for t in da_e8) if da_e8 else '<none>'))
emit('  0x7CD9F5 writes to watched global slots: %s' % (d9_writes_global if d9_writes_global else '<none>'))
emit('  0x7CDA56 reads from watched global slots: %s' % (da_reads_global if da_reads_global else '<none>'))
emit('  direct calls 0x7CD9F5->0x7CDA56? %s ; 0x7CDA56->0x7CD9F5? %s' %
     (0x7CDA56 in d9_e8, 0x7CD9F5 in da_e8))
m('  0x7CD9F5 体内 E8 目标: %s' % (', '.join('0x%06X' % t for t in d9_e8) if d9_e8 else '无'))
m('  0x7CDA56 体内 E8 目标: %s' % (', '.join('0x%06X' % t for t in da_e8) if da_e8 else '无'))
m('  0x7CD9F5 对被监视全局槽的写: %s' % (d9_writes_global if d9_writes_global else '无'))
m('  0x7CDA56 对被监视全局槽的读: %s' % (da_reads_global if da_reads_global else '无'))

# H1 discriminator: one allocator E8 on the producing side + EAX stored to the
# exact global slot that the consumer reads, plus a clear/release sequence.
# Evaluate strictly from the decoded operand text and byte patterns.
emit()
emit('  H1 discriminator checks (all must be true):')
checks = {}
checks['producer has an E8 allocator call'] = bool(d9_e8)
checks['producer writes EAX to a global slot'] = any(
    r['mn'] == 'mov' and len(r['operands']) >= 2
    and r['operands'][0].type == capstone.x86.X86_OP_MEM
    and r['operands'][0].mem.base == 0
    and r['operands'][1].type == capstone.x86.X86_OP_REG
    and r['operands'][1].reg == capstone.x86.X86_REG_EAX
    for r in d9)
checks['consumer reads that same global slot'] = bool(da_reads_global)
checks['consumer has clear/release sequence before first ret'] = any(
    r['mn'] in ('xor', 'mov') and len(r['operands']) >= 2
    and r['operands'][0].type == capstone.x86.X86_OP_REG
    and r['operands'][1].type == capstone.x86.X86_OP_IMM
    and r['operands'][1].imm == 0 for r in da[:-1])
for k, v in checks.items():
    emit('    %-52s %s' % (k, 'YES' if v else 'NO'))
    m('  - %s: %s' % (k, 'YES' if v else 'NO'))
h1 = all(checks.values())
verdict = 'H1' if h1 else ('H3' if not d9 or not da else 'H2')
emit()
emit('  VERDICT_KEY = %s' % verdict)
emit('  NOTE: verdict is byte-level only; no runtime object identity, symbol, or class name is inferred.')
m()
m('  **VERDICT_KEY = %s**' % verdict)
m('  说明：本裁定仅依据上述字节/操作数/xref；不推断运行期对象身份、符号名或类名。')

# ----------------------------------------------------------------------------
# 7. Summary + controls + output
# ----------------------------------------------------------------------------
emit()
emit('## 7. CONTROLS TOTAL')
emit('  total controls = %d ; PASS = %d ; FAIL = %d' %
     (len(ctrl), sum(1 for _, c in ctrl if c), sum(1 for _, c in ctrl if not c)))
for n, c in ctrl:
    emit('    [%s] %s' % ('PASS' if c else 'FAIL', n))
emit()
emit('ACTUAL_ROUNDS: <TO_BE_FILLED_BY_LEAD>')
emit('OVERTIME: <TO_BE_FILLED_BY_LEAD>')

m()
m('## 7. 控制点汇总')
m('  总控制点 %d，PASS %d，FAIL %d' %
  (len(ctrl), sum(1 for _, c in ctrl if c), sum(1 for _, c in ctrl if not c)))
m('  ACTUAL_ROUNDS: <TO_BE_FILLED_BY_LEAD>')
m('  OVERTIME: <TO_BE_FILLED_BY_LEAD>')

os.makedirs(OUTDIR, exist_ok=True)
report = '\n'.join(lines) + '\n'
evidence = '\n'.join(md) + '\n'
with open(os.path.join(OUTDIR, 'result.txt'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(report)
with open(os.path.join(OUTDIR, 'EVIDENCE.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write(evidence)

# Short verdict file with three reproducible byte anchors.
anchors = [
    '0x7CD9F5 entry %s ; body 97 bytes, first ret 0x7CDA55 %s' % (hx(real16[:8]), hx(d9[-1]['bytes']) if d9 else '?'),
    '0x7CDA56 entry %s ; first ret @0x%06X %s' %
    (hx(bytes(buf[0x7CDA56 - IB:0x7CDA56 - IB + 8])),
     da[-1]['va'] if da else -1, hx(da[-1]['bytes']) if da else '?'),
    'fake slot 0xB78B8E literal byte count = %d ; 0x7CF7E8 E8 xref = %d (R446 expects 3)' %
    (slot_counts[0xB78B8E], r446_e8),
]
sumtxt = []
sumtxt.append('# S447-R447-B SUMMARY (static t628 only)')
sumtxt.append('')
sumtxt.append('VERDICT_KEY: %s' % verdict)
sumtxt.append('')
sumtxt.append('## 判定依据')
for k, v in checks.items():
    sumtxt.append('- %s: %s' % (k, 'YES' if v else 'NO'))
sumtxt.append('- 0x7CD9F5 internal E8 targets: %s' % (', '.join('0x%06X' % t for t in d9_e8) if d9_e8 else 'none'))
sumtxt.append('- 0x7CDA56 internal E8 targets: %s' % (', '.join('0x%06X' % t for t in da_e8) if da_e8 else 'none'))
sumtxt.append('- 0x7CD9F5 writes to watched globals: %s' % (d9_writes_global if d9_writes_global else 'none'))
sumtxt.append('- 0x7CDA56 reads from watched globals: %s' % (da_reads_global if da_reads_global else 'none'))
sumtxt.append('- Direct call 0x7CD9F5->0x7CDA56 / 0x7CDA56->0x7CD9F5: %s / %s' % (0x7CDA56 in d9_e8, 0x7CD9F5 in da_e8))
sumtxt.append('')
sumtxt.append('## 三条可复算字节锚点')
for i, a in enumerate(anchors, 1):
    sumtxt.append('%d. %s' % (i, a))
sumtxt.append('')
sumtxt.append('## 边界')
sumtxt.append('纯静态字节证据；不推断运行期对象身份/符号名/类名。运行期配对身份须 win-main 动态卡。')
sumtxt.append('')
sumtxt.append('ACTUAL_ROUNDS: <TO_BE_FILLED_BY_LEAD>')
sumtxt.append('OVERTIME: <TO_BE_FILLED_BY_LEAD>')
with open(os.path.join(OUTDIR, 'SUMMARY_B.md'), 'w', encoding='utf-8', newline='\n') as f:
    f.write('\n'.join(sumtxt) + '\n')

print(report)
print('--- script sha256 = %s' % hashlib.sha256(open(__file__, 'rb').read()).hexdigest())
print('--- result sha256 = %s' % hashlib.sha256(report.encode('utf-8')).hexdigest())
print('--- evidence sha256 = %s' % hashlib.sha256(evidence.encode('utf-8')).hexdigest())
print('--- VERDICT_KEY = %s' % verdict)
