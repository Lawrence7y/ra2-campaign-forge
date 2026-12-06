#!/usr/bin/env python3
"""R302 Card B: COL pointer decoded-reference evidence (one bounded pass)."""
import hashlib
import json
import os
import re
import struct
import sys

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
PE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
SYM = os.path.join(ROOT, 'out', 'reverse', 'symbols.json')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUT = os.path.join(os.path.dirname(os.path.abspath(__file__)), 'result.txt')
IMAGE_BASE = 0x400000
COL_VAS = [0x007FAFC0, 0x007FB160, 0x00804F10, 0x00808180]
VPTRS = {0x007E1FB4, 0x007E1FBC, 0x007ECF64, 0x007F0064}
FAKE_COL = 0x007FAFC4  # plausible but unlisted: 0x7FAFC0 + 4
KNOWN = {
    PE: '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    SYM: '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
    TSV: '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
}
EXPECTED_ROWS = 1392706
EXPECTED_CLASSES = ['INoticeSink', 'INoticeSource', 'LoadProgressMgr', 'ProgressScreenClass']
EXPECTED_TDS = [0x00816B50, 0x008177E8, 0x00829898, 0x00836E90]
EXPECTED_VTS = [0x007E1FBC, 0x007E1FB4, 0x007ECF64, 0x007F0064]
HEX = re.compile(r'0[xX]([0-9a-fA-F]+)')
STORE_RE = re.compile(r'^mov\s+(?:dword\s+ptr\s+)?\[', re.I)
MEM_RE = re.compile(r'^mov\s+(?:byte|word|dword|qword)?\s*ptr\s+\[', re.I)


def sha(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


L = []
def out(s=''):
    L.append(str(s))


ok_all = True
out('=== SECTION 1: INPUT HASHES AND ROW COUNT ===')
hashes = {}
for p in (PE, SYM, TSV):
    h = sha(p)
    hashes[p] = h
    verdict = 'PASS' if h == KNOWN[p] else 'FAIL'
    ok_all &= verdict == 'PASS'
    out(f'{os.path.relpath(p, ROOT)} sha256={h} expected={KNOWN[p]} {verdict}')
with open(TSV, 'rb') as f:
    rows = sum(1 for _ in f)
row_ok = 'PASS' if rows == EXPECTED_ROWS else 'FAIL'
ok_all &= row_ok == 'PASS'
out(f'TSV decoded rows={rows} expected={EXPECTED_ROWS} {row_ok}')
out('')

out('=== SECTION 2: ONE-PASS TSV SCAN ===')
sym = json.load(open(SYM, encoding='utf-8'))
classes = sym['classes']
by_col = {}
for name, rec in classes.items():
    try:
        by_col[int(rec.get('col_va', ''), 16)] = (name, rec)
    except (ValueError, TypeError):
        pass
col_set = set(COL_VAS)
all_watch = col_set | {0x7FAFC1, 0x7FB161, 0x804F11, 0x808181, FAKE_COL}

class Row:
    __slots__ = ('line', 'addr', 'bts', 'mn', 'ops')
    def __init__(self, line, p):
        self.line = line
        self.addr = int(p[0], 16)
        self.bts = p[1]
        self.mn = p[2]
        self.ops = p[3]
    def fmt(self):
        return f'line={self.line} addr={self.addr:08X} bytes={self.bts} mnemonic={self.mn} operands={self.ops}'


def store_imm_value(r):
    """Return (dst_kind, imm, disp) for mov [mem], imm; disp is displacement substring."""
    if r.mn.lower() != 'mov':
        return None
    ops = r.ops
    if '[' not in ops or ',' not in ops:
        return None
    dst, src = ops.split(',', 1)
    m = HEX.search(src)
    if not m:
        return None
    imm = int(m.group(1), 16)
    if '[' not in dst or ']' not in dst:
        return None
    inner = dst[dst.index('[') + 1:dst.index(']')]
    if '0x' not in inner.lower():
        return None
    dm = HEX.search(inner)
    disp = int(dm.group(1), 16) if dm else None
    return ('mem_store', imm, disp, inner)


mentions = {va: 0 for va in all_watch}
imm_store_rows = {va: [] for va in all_watch}
edge_rows = {va: [] for va in all_watch}
all_rows = []
stream_lines = 0
with open(TSV, encoding='utf-8') as f:
    for lineno, line in enumerate(f, 1):
        stream_lines += 1
        p = line.rstrip('\n').split('\t')
        if len(p) < 4:
            continue
        r = Row(lineno, p)
        all_rows.append(r)
        vals = [int(x, 16) for x in HEX.findall(r.ops)]
        for v in vals:
            if v in mentions:
                mentions[v] += 1
        # immediate stores whose encoded displacement or immediate equals a watched VA
        st = store_imm_value(r)
        if st and st[1] in all_watch:
            imm_store_rows[st[1]].append((r, st[2], st[3]))
        elif st and st[2] in all_watch:
            imm_store_rows[st[2]].append((r, st[1], st[3]))
        # E8/E9 rel32 decoded edges: trust decoded target operand, verify with bytes
        if len(r.bts) == 10 and r.bts[:2] in ('e8', 'e9') and r.mn.lower() in ('call', 'jmp'):
            rel = struct.unpack('<i', bytes.fromhex(r.bts[2:]))[0]
            target = (r.addr + len(r.bts) // 2 + rel) & 0xffffffff
            try:
                decoded = int(vals[0])
            except (IndexError, ValueError):
                decoded = None
            if decoded == target and target in all_watch:
                edge_rows[target].append(r)

out(f'streamed_lines={stream_lines} parsed_rows={len(all_rows)}')
for va in sorted(all_watch):
    tag = 'COL' if va in col_set else ('PLUS1' if va != FAKE_COL else 'FAKE')
    out(f'VA={va:08X} tag={tag} operand_mentions={mentions[va]} '
        f'immediate_store_rows={len(imm_store_rows[va])} rel32_edges={len(edge_rows[va])}')
    for r, other, disp in imm_store_rows[va]:
        out('  IMM_STORE ' + r.fmt() + f' other_value={other:08X}' if isinstance(other, int) else '  IMM_STORE ' + r.fmt() + f' other={other}')
    for r in edge_rows[va]:
        out('  REL32_EDGE ' + r.fmt())
out('')

out('=== SECTION 3: SYMBOL RESOLUTION ===')
class_map = {}
for i, va in enumerate(COL_VAS):
    name, rec = by_col.get(va, (None, None))
    if rec is None:
        out(f'COL={va:08X} NOT_FOUND')
        ok_all = False
        continue
    class_map[va] = (name, rec)
    td = int(rec.get('type_descriptor_va', '0'), 16)
    vt = int(rec.get('vtable_va', '0'), 16)
    ok = (name == EXPECTED_CLASSES[i] and td == EXPECTED_TDS[i] and vt == EXPECTED_VTS[i])
    ok_all &= ok
    out(f'COL={va:08X} name={name} kind={rec.get("kind")} type_descriptor_va={td:08X} '
        f'col_va={int(rec.get("col_va", "0"), 16):08X} vtable_va={vt:08X} '
        f'vfunc_count={rec.get("vfunc_count")} bases={rec.get("bases")} expected={EXPECTED_CLASSES[i]} {"PASS" if ok else "FAIL"}')
out(f'all_four_expected_mapping={"PASS" if len(class_map) == 4 and all(class_map[v][0] == EXPECTED_CLASSES[i] for i, v in enumerate(COL_VAS)) else "FAIL"}')
out('')

out('=== SECTION 4: PE BOUNDED SEEKS ===')
import pefile
peobj = pefile.PE(PE, fast_load=True)
imgbase = peobj.OPTIONAL_HEADER.ImageBase
secs = [(imgbase + s.VirtualAddress, s.Misc_VirtualSize, s.PointerToRawData, s.SizeOfRawData)
        for s in peobj.sections]
out(f'PE_default_image_base={imgbase:08X} sections={len(secs)}')


def off_for(va):
    for vb, vs, ro, rs in secs:
        if vb <= va < vb + vs:
            delta = va - vb
            if delta < rs:
                return ro + delta
    return None


def read16(va):
    fo = off_for(va)
    if fo is None:
        return None, None
    with open(PE, 'rb') as f:
        f.seek(fo)
        b = f.read(16)
    return fo, b

td_va_by_col = {}
for va in COL_VAS:
    for label, addr in (('COL', va), ('COL-4', va - 4), ('COL+1', va + 1)):
        fo, b = read16(addr)
        hx = b.hex() if b else 'UNMAPPED'
        out(f'{label} VA={addr:08X} file_offset={fo} hex16={hx}')
        if label == 'COL-4' and b and len(b) >= 4:
            p = struct.unpack('<I', b[:4])[0]
            td_va_by_col[va] = p
            known_td = any(int(r.get('type_descriptor_va', '0'), 16) == p for r in classes.values())
            out(f'  COL-4 first_dword={p:08X} is_listed_type_descriptor_va={"PASS" if known_td else "FAIL"}')
        if label == 'COL' and b and len(b) >= 16:
            p12 = struct.unpack('<I', b[12:16])[0]
            expected_td = int(class_map[va][1].get('type_descriptor_va', '0'), 16) if va in class_map else None
            out(f'  COL+12 first_dword={p12:08X} expected_type_descriptor_va={expected_td:08X} '
                f'{"PASS" if p12 == expected_td else "FAIL"}')
out('')

out('=== SECTION 5: RET-BOUNDED BODIES FOR IMMEDIATE STORES ===')
addr_row = {r.addr: r for r in all_rows}
bodies = []
for va in COL_VAS:
    for r, other, disp in imm_store_rows[va]:
        if other != va:  # only stores whose immediate is the COL VA
            continue
        body = [r]
        bytes_total = len(r.bts) // 2
        stop = False
        cur = r
        for _ in range(63):
            nxt = addr_row.get(cur.addr + len(cur.bts) // 2)
            if nxt is None:
                break
            body.append(nxt)
            bytes_total += len(nxt.bts) // 2
            if nxt.mn.lower().startswith('ret'):
                stop = True
                break
            if bytes_total > 256:
                break
            cur = nxt
        col_addrs = [x.addr for x in body if x.mn.lower() == 'mov' and any(v == va for v in (int(h, 16) for h in HEX.findall(x.ops)))]
        vptr_addrs = []
        for x in body:
            if x.mn.lower() != 'mov':
                continue
            for h in HEX.findall(x.ops):
                if int(h, 16) in VPTRS:
                    vptr_addrs.append((x.addr, int(h, 16)))
                    break
        paired = bool(vptr_addrs)
        ok_all &= not paired  # H2 requires no pairing
        bodies.append((va, r.addr, len(body), bytes_total, stop, col_addrs, vptr_addrs))
        out(f'COL={va:08X} store_addr={r.addr:08X} body_instructions={len(body)} body_bytes={bytes_total} '
            f'ret_terminated={stop} col_store_addrs={[hex(a) for a in col_addrs]} '
            f'vptr_stores={[(hex(a), hex(v)) for a, v in vptr_addrs]} '
            f'pairing={"H1" if paired else "none"}')
        for x in body[:64]:
            out('  BODY ' + x.fmt())
out(f'body_count={len(bodies)} paired_body_count={sum(1 for b in bodies if b[6])}')
out('')

out('=== SECTION 6: NEGATIVE CONTROLS ===')
ctrl_ok = True
for va in COL_VAS:
    c = va + 1
    m = mentions[c]
    s = len(imm_store_rows[c])
    e = len(edge_rows[c])
    good = m == 0 and s == 0 and e == 0
    ctrl_ok &= good
    out(f'PLUS1 VA={c:08X} mentions={m} stores={s} edges={e} {"PASS" if good else "FAIL"}')
m = mentions[FAKE_COL]
s = len(imm_store_rows[FAKE_COL])
e = len(edge_rows[FAKE_COL])
good = m == 0 and s == 0 and e == 0
ctrl_ok &= good
out(f'FAKE VA={FAKE_COL:08X} mentions={m} stores={s} edges={e} {"PASS" if good else "FAIL"}')
out(f'controls={"PASS" if ctrl_ok else "FAIL"}')
out('')

out('=== SECTION 7: SELF TEST ===')
data = ('\n'.join(L) + '\n').encode('utf-8')
assert b'\r' not in data
assert b'`' not in data
final = hashlib.sha256(data).hexdigest()
out(f'final_sha256_preceding_bytes={final}')
out(f'self_test LF_only=PASS zero_CR=PASS zero_backticks=PASS')
out(f'overall_input_verification={"PASS" if ok_all else "FAIL"}')
open(OUT, 'wb').write(('\n'.join(L) + '\n').encode('utf-8'))
print(f'wrote {OUT} bytes={len(open(OUT,"rb").read())} lines={len(L)+1}')
print(f'FINAL_SHA256={hashlib.sha256(open(OUT,"rb").read()).hexdigest()}')
print(f'body_count={len(bodies)} paired={sum(1 for b in bodies if b[6])} controls={"PASS" if ctrl_ok else "FAIL"}')
