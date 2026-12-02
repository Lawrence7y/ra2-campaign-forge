#!/usr/bin/env python3
# R291F-B independent recount. Static only: PE bytes + insn.tsv text scan + narrow objdump.
# No card-A results are read. No dynamic sampling. No full-section disassembly.
import hashlib
import json
import os
import re
import subprocess
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
OUT = []


def emit(s=''):
    OUT.append(str(s))


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return '0x%x' % v


import pefile
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase
sections = [(s.Name.decode('ascii', 'replace').rstrip('\0'), IB + s.VirtualAddress,
             IB + s.VirtualAddress + s.Misc_VirtualSize, s.VirtualAddress,
             s.PointerToRawData, s.SizeOfRawData) for s in pe.sections]


def sec_of(va):
    for name, lo, hi, rva, raw, rawsz in sections:
        if lo <= va < hi:
            return name
    return None


def rd(va, n):
    return pe.get_data(va - IB, n)


def u32(va):
    return int.from_bytes(rd(va, 4), 'little')


def in_text(va):
    return sec_of(va) == '.text'


emit('R291F-B 独立复算报告 / exec hy4 / 仅静态取证')
emit('TASK: 六元 slot+4 目标集合的独立复算与候选解释交叉检验')
emit('')
emit('== 0. 输入与可复算基线 ==')
emit('cwd = ' + os.getcwd())
emit('exe  sha256 = ' + sha256(EXE))
emit('tsv  sha256 = ' + sha256(TSV))
emit('sym  sha256 = ' + sha256(SYM))
with open(TSV, 'rb') as f:
    tsv_lines = sum(1 for _ in f)
emit('tsv lines = %d' % tsv_lines)
emit('ImageBase = ' + hx(IB))
for name, lo, hi, rva, raw, rawsz in sections:
    emit('  section %-8s VA %s..%s RVA %s raw %s' % (name, hx(lo), hx(hi), hx(rva), hx(raw)))
emit('')

# ---- stream TSV once into a small window index (bounded memory) ----
Windows = {
    'site': (0x5d7590, 0x5d7a00),
    'callers': (0x5d7d40, 0x5d7e60),
    'neg': (0x5d8700, 0x5d8740),
}
ins = {k: [] for k in Windows}
ff5204_addrs = []
ff5x04 = {}
operand_ptd = {}
ptd_list = [0x830b40, 0x830af8, 0x830ab0, 0x830a68, 0x830a28, 0x830b88]
ptd_set = set(ptd_list)
malformed = 0
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            malformed += 1
            continue
        try:
            va = int(p[0], 16)
        except ValueError:
            malformed += 1
            continue
        b, mnemonic, operand = p[1], p[2], p[3]
        if b == 'ff5204':
            ff5204_addrs.append((va, mnemonic, operand))
        if re.fullmatch(r'ff5[0-9a-f]04', b or ''):
            ff5x04[b] = ff5x04.get(b, 0) + 1
        for k, (lo, hi) in Windows.items():
            if lo <= va <= hi:
                ins[k].append((va, b, mnemonic, operand))
        # operand-level address count: token equal to the pTD value (not substring in bytes/opcodes)
        for tok in re.findall(r'0x[0-9a-fA-F]+', operand):
            try:
                tv = int(tok, 16)
            except ValueError:
                continue
            if tv in ptd_set:
                operand_ptd[tv] = operand_ptd.get(tv, 0) + 1
emit('TSV malformed lines = %d' % malformed)

# ---- T1 ----
emit('')
emit('== T1. 六元集合独立复算 ==')
emit('T1-a 调用点 0x5d79d0:')
site_rows = [r for r in ins['site'] if r[0] in (0x5d7590, 0x5d759a, 0x5d79b4, 0x5d79b5, 0x5d79be, 0x5d79d0)]
for va, b, m, o in site_rows:
    emit('  %s  %-12s %-22s %s' % (hx(va), b, m, o))
site_hit = [(va, b, m, o) for va, b, m, o in ins['site'] if va == 0x5d79d0]
emit('  0x5d79d0 rows = %d; bytes=%s; mnemonic=%s; operand=%s' % (
    len(site_hit), site_hit[0][1] if site_hit else 'NA',
    site_hit[0][2] if site_hit else 'NA', site_hit[0][3] if site_hit else 'NA'))
pe_site = rd(0x5d79d0, 3).hex()
emit('  PE bytes at 0x5d79d0 = %s (ff5204 expected)' % pe_site)
# stack-slot consistency: entry sub esp,0x114 then pushes at 5d7596/5d7597/5d79b4
# write at 5d759a uses [esp+0x6c], read at 5d79b5 uses [esp+0x78]; delta 0xc = 3 pushes
slot_w_hex = None
slot_r_hex = None
for va, b, m, o in ins['site']:
    if va == 0x5d759a:
        mm = re.search(r'\[esp \+ (0x[0-9a-f]+)\]', o)
        slot_w_hex = int(mm.group(1), 16) if mm else None
    if va == 0x5d79b5:
        mm = re.search(r'\[esp \+ (0x[0-9a-f]+)\]', o)
        slot_r_hex = int(mm.group(1), 16) if mm else None
push_count = sum(1 for va, b, m, o in ins['site'] if 0x5d7590 <= va < 0x5d79b5 and m == 'push' and o in ('ebx', 'edi', 'esi'))
delta_ok = (slot_w_hex is not None and slot_r_hex is not None and slot_r_hex - slot_w_hex == 0xc)
emit('  stack: write[esp+%s] at 5d759a, read[esp+%s] at 5d79b5, delta=%s, reg pushes before read=%d -> %s' % (
    hx(slot_w_hex) if slot_w_hex is not None else 'NA',
    hx(slot_r_hex) if slot_r_hex is not None else 'NA',
    hx(slot_r_hex - slot_w_hex) if (slot_w_hex is not None and slot_r_hex is not None) else 'NA',
    push_count, 'CONSISTENT(-0xb0)' if delta_ok else 'CHECK'))

emit('T1-b 六个调用者以及虚表常量:')
# walk the caller window: a vtable write is mov [esp+OFF], imm; the next call to 0x5d7590 is one caller
callers = []
pending_vt = None
for va, b, m, o in sorted(ins['callers']):
    if m == 'mov' and o.startswith('dword ptr [esp') and ', 0x' in o:
        rhs = o.rsplit(', ', 1)[1]
        try:
            v = int(rhs, 16)
        except ValueError:
            continue
        if 0x7e0000 <= v <= 0x7effff:
            pending_vt = (va, v, o)
    if m == 'call' and o == '0x5d7590':
        callers.append((va, pending_vt))
        pending_vt = None
targets = []
for call_va, vt in callers:
    if vt is None:
        emit('  CALLER %s: NO_VTABLE (FAIL)' % hx(call_va))
        continue
    vt_va, vt_val, vt_insn = vt
    slot0 = u32(vt_val)
    slot4 = u32(vt_val + 4)
    targets.append(slot4)
    emit('  CALLER %s  VT-WRITE %s %s  vt=%s slot0=%s slot4=%s slot4_sec=%s' % (
        hx(call_va), hx(vt_va), vt_insn, hx(vt_val), hx(slot0), hx(slot4), sec_of(slot4)))
target_set = set(targets)
emit('  caller count = %d, target set size = %d, targets = %s' % (
    len(callers), len(target_set), ','.join(hx(x) for x in sorted(target_set))))
emit('  all targets in .text = %s' % all(in_text(x) for x in target_set))
emit('  POS-CTRL T1: target set size 6 AND 0x5d79d0 unique -> %s' % (
    'PASS' if (len(target_set) == 6 and len(site_hit) == 1 and site_hit[0][1] == 'ff5204') else 'FAIL'))
emit('T1-c 反控 0x5d8713 / 0x7eed20:')
for va, b, m, o in ins['neg']:
    if va in (0x5d8704, 0x5d8713):
        emit('  %s %-10s %-8s %s' % (hx(va), b, m, o))
neg_rows = [r for r in ins['neg'] if r[0] == 0x5d8713 and '0x7eed20' in r[3]]
in_caller_set = any(r[0] == 0x5d8713 for r in ins['callers'])
emit('  0x5d8713 writes 0x7eed20 = %s; appears in caller window = %s; 0x7eed20 in target set = %s -> NEG-CTRL %s' % (
    bool(neg_rows), in_caller_set, 0x7eed20 in target_set,
    'PASS' if (neg_rows and not in_caller_set and 0x7eed20 not in target_set) else 'FAIL'))

# ---- T2 ----
emit('')
emit('== T2. 六虚表 RTTI 链独立验证 (COL -> CHD -> pTD -> name) ==')
sym = json.load(open(SYM, encoding='utf-8'))
classes = sym['classes']


def va_of(v):
    if v is None:
        return None
    return int(v, 16) if isinstance(v, str) else int(v)


by_vt = {}
by_col = {}
for name, rec in classes.items():
    if rec.get('vtable_va') is not None:
        by_vt.setdefault(va_of(rec['vtable_va']), []).append((name, rec))
    if rec.get('col_va') is not None:
        by_col.setdefault(va_of(rec['col_va']), []).append((name, rec))
rtti_results = []
for call_va, vt in callers:
    if vt is None:
        emit('  vt entry missing for caller %s (FAIL)' % hx(call_va))
        continue
    vt = vt[1]
    chain = {'vt': vt, 'ok': True, 'notes': []}
    col = u32(vt - 4)  # vtable[-1]
    chain['col'] = col
    if not in_text(col) and sec_of(col) not in ('.rdata', '.data'):
        chain['ok'] = False
        chain['notes'].append('COL out of image')
    ptd = u32(col + 0xc)  # COL::pTypeDescriptor at +0xc for MSVC x86
    chain['ptd'] = ptd
    if sec_of(ptd) not in ('.rdata', '.data'):
        chain['ok'] = False
        chain['notes'].append('pTD out of rdata/data')
    name = None
    if chain['ok'] or sec_of(ptd) in ('.rdata', '.data'):
        raw = rd(ptd + 8, 128)
        nul = raw.find(b'\0')
        if nul < 0:
            chain['notes'].append('name not NUL terminated in 128B')
        else:
            name = raw[:nul].decode('ascii', 'replace')
            chain['name'] = name
    chain['match_vt'] = [n for n, r in by_vt.get(vt, [])]
    chain['match_col'] = [n for n, r in by_col.get(col, [])]
    chain['match_ptd'] = [n for n, r in classes.items() if r.get('type_descriptor_va') and va_of(r['type_descriptor_va']) == ptd]
    chain['pos_name'] = bool(name and name.startswith('.') and 'Initializer' in name and 'MultiplayerGameMode' in name)
    if not (chain['match_vt'] and chain['match_col']):
        chain['ok'] = False
        chain['notes'].append('no exact symbols.json class match by vt/col')
    if not chain['pos_name']:
        chain['ok'] = False
        chain['notes'].append('name control failed')
    rtti_results.append(chain)
    emit('  vt=%s  COL=%s(%s)  CHD=%s  pTD=%s(%s)  name=%s' % (
        hx(vt), hx(col), sec_of(col), hx(u32(col + 0x10)), hx(ptd), sec_of(ptd), name))
    emit('      matches vt=%s col=%s pTD=%s' % (
        chain['match_vt'], chain['match_col'], chain['match_ptd']))
    emit('      chain=%s notes=%s' % ('OK' if chain['ok'] else 'FAIL', chain['notes']))
emit('  POS-CTRL T2: all 6 chains OK and names dotted+Initializer+MultiplayerGameMode -> %s' % (
    'PASS' if all(c['ok'] for c in rtti_results) else 'FAIL'))
emit('  NEG-CTRL T2: broken chain at any step must print FAIL (done per row; no guessed names)')

# ---- T3 ----
emit('')
emit('== T3. 六目标函数小窗反汇编 (objdump, 0x40 B each) ==')
t3 = {}
for va in sorted(target_set):
    stop = va + 0x40
    try:
        p = subprocess.run(['i686-w64-mingw32-objdump', '-d',
                            '--start-address=' + hx(va), '--stop-address=' + hx(stop), EXE],
                           stdout=subprocess.PIPE, stderr=subprocess.PIPE, timeout=30)
        text = p.stdout.decode('utf-8', 'replace')
    except Exception as e:
        text = ''
        emit('  objdump error for %s: %s' % (hx(va), e))
    rows = []
    for line in text.splitlines():
        mm = re.match(r'\s*([0-9a-f]+):\s+(?:[0-9a-f]{2}\s+)+\s*(.*)$', line)
        if mm:
            rows.append((int(mm.group(1), 16), mm.group(2).strip()))
    first8 = rows[:8]
    push_imm = None
    if first8:
        m = re.match(r'push\s+\$?(0x[0-9a-f]+)', first8[0][1])
        if m:
            push_imm = int(m.group(1), 16)
    newcall = [a for a, t in rows if re.search(r'call\s+0x7c8e17', t)]
    ctorcall = [a for a, t in rows if re.search(r'call\s+0x', t) and a not in newcall]
    rets = [(a, t) for a, t in rows if t.startswith('ret')]
    t3[va] = dict(push=push_imm, newcall=newcall, ctor=ctorcall, rets=rets, rows=rows)
    emit('  TARGET %s first %d insns:' % (hx(va), len(first8)))
    for a, t in first8:
        emit('      %s  %s' % (hx(a), t))
    emit('      first push imm=%s; call 0x7c8e17 at %s; ctor call at %s; ret %s' % (
        hx(push_imm) if push_imm is not None else 'NA',
        [hx(x) for x in newcall], [hx(x) for x in ctorcall],
        [(hx(a), t) for a, t in rets]))
push40 = sum(1 for v in t3.values() if v['push'] == 0x40)
emit('  POS-CTRL T3: >=5 targets start with push 0x40 -> %s (%d/6)' % ('PASS' if push40 >= 5 else 'FAIL', push40))
b = 0x5d82b0
emit('  NEG-CTRL T3: 0x5d82b0 first push = %s (different size, call out separately) -> %s' % (
    hx(t3[b]['push']) if b in t3 and t3[b]['push'] is not None else 'NA',
    'PASS' if b in t3 and t3[b]['push'] == 0x344 else 'FAIL'))

# ---- T4 ----
emit('')
emit('== T4. 全语料统计 ==')
emit('  ff5204 (call dword ptr [edx+4]) rows = %d (distinct addresses = %d; forms = %s)' % (
    len(ff5204_addrs), len(set(a for a, _, _ in ff5204_addrs)), set(o for _, _, o in ff5204_addrs)))
emit('  0x5d79d0 in ff5204 set = %s' % any(a == 0x5d79d0 for a, _, _ in ff5204_addrs))
emit('  other ff5?04 byte forms = %s' % sorted(ff5x04.items()))
emit('  pTD operand-level counts (exact 0x token in operand column):')
for p in ptd_list:
    emit('      %s -> %d' % (hx(p), operand_ptd.get(p, 0)))
emit('  POS-CTRL T4: ff5204 total is 187 -> %s' % ('PASS' if len(ff5204_addrs) == 187 else 'FAIL'))
emit('  NEG-CTRL T4: pTD operand-level 0 does NOT imply unused at runtime (RTTI reached via vtable[-1] -> COL, implicit addressing)')

# ---- T5 ----
emit('')
emit('== T5. 交叉检验与裁决 ==')
c1 = (len(target_set) == 6 and len(callers) == 6 and delta_ok and site_hit and site_hit[0][1] == 'ff5204')
c2 = all(c['ok'] for c in rtti_results) and all(len(c['match_vt']) >= 1 and len(c['match_col']) >= 1 for c in rtti_results)
c3 = push40 >= 5 and all(t3[v]['newcall'] for v in target_set)
c4 = len(ff5204_addrs) == 187
emit('  T1 六元集合+栈槽一致: %s' % ('PASS' if c1 else 'FAIL'))
emit('  T2 六链 RTTI 归属: %s' % ('PASS' if c2 else 'FAIL'))
emit('  T3 六目标同构工厂: %s' % ('PASS' if c3 else 'FAIL'))
emit('  T4 统计正控: %s' % ('PASS' if c4 else 'FAIL'))
emit('  E1 (六元集合正确、各属不同 Initializer 派生类、slot+4 同构分配): %s' % ('SUPPORTED' if (c1 and c2 and c3 and c4) else 'NOT SUPPORTED'))
emit('  E2 (集合遗漏/归属错配/语义不同): %s' % ('REJECTED' if (c1 and c2 and c3 and c4) else 'NOT REJECTED'))
emit('  仍缺证据: 运行时 typeid/dynamic_cast 比较点、win-main 动态采样、构造后返回对象类型是否来自 MultiplayerGameMode 派生链的完整 CFG（本卡仅看前 8 条 + ret 结构）。')
emit('  静态边界: 操作数级 pTD 0 次属寻址形式不可见，不得写作运行时不用。')
emit('')
emit('== 脚本自测 ==')
emit('  sha256(exe)=%s' % sha256(EXE))
emit('  sha256(tsv)=%s lines=%d' % (sha256(TSV), tsv_lines))
emit('  PE read u32(0x7eeebc)=%s u32(0x7eeebc+4)=%s' % (hx(u32(0x7eeebc)), hx(u32(0x7eeebc + 4))))
emit('  windows captured: %s' % {k: len(v) for k, v in ins.items()})
emit('  sorted target set = %s' % ','.join(hx(x) for x in sorted(target_set)))
emit('  END static-only; no gamemd.exe launched.')

text = '\n'.join(OUT) + '\n'
dst = os.path.join(ROOT, '_r291', 'r291f', 'cardB.txt')
with open(dst, 'w', encoding='utf-8') as f:
    f.write(text)
sys.stdout.write(text)
