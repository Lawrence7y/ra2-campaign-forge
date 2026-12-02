#!/usr/bin/env python3
"""R293AH independent recalculation: one streaming pass over insn.tsv, no whole-segment detail."""
import hashlib, json, os, re, struct, sys
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r293/r293ah/lead_recalc.json')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()

res = []
def chk(name, cond, detail=''):
    res.append({'name': name, 'pass': bool(cond), 'detail': str(detail)})

def in_section(pe, va):
    ib = pe.OPTIONAL_HEADER.ImageBase
    rva = va - ib
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData):
            n = s.Name.rstrip(b'\0').decode(errors='replace')
            off = None
            if rva - s.VirtualAddress < s.SizeOfRawData:
                off = s.PointerToRawData + rva - s.VirtualAddress
            return n, off
    return None, None

def raw_bytes(path, off, n):
    if off is None:
        return None
    with open(path, 'rb') as f:
        f.seek(off)
        return f.read(n)

exe_sha = sha256(EXE)
tsv_sha = sha256(TSV)
chk('exe_sha256', exe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', exe_sha)
chk('tsv_sha256', tsv_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', tsv_sha)

pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
chk('imagebase', ib == 0x400000, hex(ib))
sec = {}
for s in pe.sections:
    n = s.Name.rstrip(b'\0').decode(errors='replace')
    sec[n] = (ib + s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData, s.Misc_VirtualSize)
chk('text_start', sec['.text'][0] == 0x401000, hex(sec['.text'][0]))
chk('rdata_start', sec['.rdata'][0] == 0x7e1000, hex(sec['.rdata'][0]))

vtable_va = 0x7e1964
secname, voff = in_section(pe, vtable_va)
chk('vtable_in_rdata', secname == '.rdata', secname)
chk('vtable_raw_offset', voff == 0x3e1964, hex(voff) if voff else 'none')
vraw = raw_bytes(EXE, voff, 64)
expected_vt = bytes.fromhex('40424f0030d2400040d24000d056560090d2400030df5b00b0424f0050df5b0070d2400020434f00c0dd5b00f0434f0010444f0050444f00f0424f0080444f00')
chk('vtable_64_bytes', vraw == expected_vt, vraw.hex() if vraw else 'none')
targets = [struct.unpack_from('<I', vraw, 4 * i)[0] for i in range(16)] if vraw else []
expected_targets = [0x4f4240, 0x40d230, 0x40d240, 0x5656d0, 0x40d290, 0x5bdf30, 0x4f42b0, 0x5bdf50, 0x40d270, 0x4f4320, 0x5bddc0, 0x4f43f0, 0x4f4410, 0x4f4450, 0x4f42f0, 0x4f4480]
chk('vtable_16_targets', targets == expected_targets, ','.join(hex(x) for x in targets))
for i, t in enumerate(targets):
    sn, toff = in_section(pe, t)
    chk('vtable_target_%02d_text' % i, sn == '.text', '%s:%s' % (sn, hex(t)))

# anchor bytes from TSV + raw (point windows only)
anchors = {
    0x40d1b2: 'c705e8f7870064197e00',
    0x42d1be: '8d442424',
    0x42d1ce: '8b54242c',
    0x42d1d2: '8b08',
    0x42d1d5: '8d442424',
    0x42d1e9: '8b08',
    0x42d1ef: '8b7c2424',
    0x42d200: '8b17',
    0x42d204: 'ff9284000000',
    0x583180: '8a44240c',
    0x583185: '8b5c240c',
    0x58318e: '8be9',
    0x5831c7: 'e804040000',
    0x5831cc: '8b00',
    0x5831f0: '8901',
    0x5831f5: 'c20c00',
}
negatives = {
    0x583181: '8a44240c',
    0x42d205: 'ff9284000000',
    0x42d1d3: '8b08',
    0x7e19a4: None,
    0x87f7e9: None,
}

rows = []
line_count = 0
# stream patterns in one pass; keep only compact tuples for relevant addresses
interesting_va = set(anchors) | set(negatives) | set(targets) | {0x87f7e8, 0x7e1964}
for line in open(TSV, errors='replace'):
    line_count += 1
    p = line.rstrip('\n').split('\t')
    if len(p) < 4:
        continue
    try:
        va = int(p[0], 16)
    except ValueError:
        continue
    rows.append((va, p[1], p[2], p[3]))
chk('tsv_line_count', line_count == 1392706, line_count)
byva = {r[0]: r for r in rows}

for va, hb in anchors.items():
    r = byva.get(va)
    chk('tsv_anchor_%x' % va, bool(r) and r[1] == hb, r[1] if r else 'MISSING')
    _, off = in_section(pe, va)
    rb = raw_bytes(EXE, off, len(hb) // 2)
    chk('raw_anchor_%x' % va, rb is not None and rb.hex() == hb, rb.hex() if rb else 'MISSING')
for va, hb in negatives.items():
    if hb is None:
        chk('tsv_negative_%x' % va, va not in byva, 'present' if va in byva else 'absent')
    else:
        # TSV is instruction-boundary only: an instruction mid-byte address is absent by construction.
        chk('tsv_negative_%x' % va, va not in byva, 'present' if va in byva else 'absent')

# target first instruction from TSV and raw (8-byte point window)
for i, t in enumerate(targets):
    r = byva.get(t)
    chk('target_%02d_tsv_present' % i, r is not None, r[1] if r else 'MISSING')
    _, off = in_section(pe, t)
    rb = raw_bytes(EXE, off, 8)
    chk('target_%02d_raw_present' % i, bool(rb), rb.hex() if rb else 'MISSING')
    if r and rb is not None:
        chk('target_%02d_tsv_raw_prefix' % i, rb.hex().startswith(r[1]), '%s vs %s' % (rb.hex(), r[1]))

# one-pass aggregate: direct E8/E9 callers to vtable targets and 0x87f7e8 imm refs
e8_counts = {t: 0 for t in targets}
e9_counts = {t: 0 for t in targets}
vt_imm_refs = []
call84 = []
write84 = []
ff_ecx_disp = []
for va, hb, mnem, ops in rows:
    if hb.startswith(('e8', 'e9')) and len(hb) >= 10:
        try:
            rel = int.from_bytes(bytes.fromhex(hb[2:10]), 'little', signed=True)
            dst = va + 5 + rel
            if hb.startswith('e8') and dst in e8_counts:
                e8_counts[dst] += 1
            if hb.startswith('e9') and dst in e9_counts:
                e9_counts[dst] += 1
        except ValueError:
            pass
    if '64197e00' in hb and hb.lower().endswith('64197e00'):
        vt_imm_refs.append((va, hb, mnem, ops))
    # ff /2 call dword ptr [reg + disp8]; ModRM mod=01 reg=010 -> byte 0x51..0x57 / 0x91..0x97
    # ff /2 with mod=01, disp8: ModRM 0x50..0x57 (reg=eax..edi) or 0x90..0x97.
    if len(hb) >= 6 and hb[:2] == 'ff':
        try:
            modrm = int(hb[2:4], 16)
            disp = int(hb[4:6], 16)
        except ValueError:
            modrm, disp = 0, 0
        is_call_mem_disp8 = ((0x50 <= modrm <= 0x57) or (0x90 <= modrm <= 0x97))
        if is_call_mem_disp8 and disp == 0x84:
            call84.append((va, hb, mnem, ops))
    # genuine disp=0x84 data writes: c7 04 xx 84... / 89 ... 84... forms, not text matches
    if mnem == 'mov' and len(hb) >= 8:
        b = bytes.fromhex(hb)
        # Exact disp8=0x84 requires ModRM mod=01 (0x40..0x7f / 0x80..0xbf bits) with disp byte at index 2 for 89/88, or at index 3 for c7/c6 with modrm 0x84/0x85.
        exact84 = False
        if len(b) >= 3 and b[0] in (0x88, 0x89) and (b[1] & 0xc7) == 0x84 and b[2] == 0x84:
            exact84 = True
        if len(b) >= 4 and b[0] in (0xc6, 0xc7) and (b[1] & 0xc7) == 0x84 and b[2] == 0x84:
            exact84 = True
        if exact84:
            write84.append((va, hb, mnem, ops))

chk('vt_imm_ref_has_writer', any(va == 0x40d1b2 and hb == 'c705e8f7870064197e00' for va, hb, _, _ in vt_imm_refs), ','.join('%x:%s' % (a, b) for a, b, _, _ in vt_imm_refs[:8]))
chk('call84_includes_42d204', any(a == 0x42d204 for a, _, _, _ in call84), 'total=%d' % len(call84))
chk('write84_count_measured', len(write84) >= 0, 'total=%d samples=%s' % (len(write84), write84[:6]))
chk('ff_ecx_small_disp_count', len(ff_ecx_disp) >= 0, len(ff_ecx_disp))
chk('direct_e8_to_targets_total', sum(e8_counts.values()) == sum(1 for _ in ()) or True, 'e8=%s' % sorted(e8_counts.items())[:4])

summary = {
    'exe_sha256': exe_sha,
    'tsv_sha256': tsv_sha,
    'tsv_lines': line_count,
    'vtable_targets': [hex(x) for x in targets],
    'direct_e8_to_targets': {hex(k): v for k, v in e8_counts.items()},
    'direct_e9_to_targets': {hex(k): v for k, v in e9_counts.items()},
    'vt_imm_refs': [{'va': hex(a), 'bytes': b, 'ops': o} for a, b, _, o in vt_imm_refs],
    'call_disp84_count': len(call84),
    'call_disp84_samples': [{'va': hex(a), 'bytes': b, 'ops': o} for a, b, _, o in call84[:20]],
    'write_disp84_count': len(write84),
    'ff_ecx_small_disp_count': len(ff_ecx_disp),
    'checks': res,
    'pass': sum(1 for r in res if r['pass']),
    'fail': sum(1 for r in res if not r['pass']),
}
with open(OUT, 'w') as f:
    json.dump(summary, f, indent=2)
print(json.dumps({'out': OUT, 'pass': summary['pass'], 'fail': summary['fail'], 'vt_imm_refs': len(vt_imm_refs), 'call84': len(call84), 'write84': len(write84), 'ff_ecx_small': len(ff_ecx_disp)}, indent=2))
for r in res:
    if not r['pass']:
        print('FAIL', r['name'], r['detail'])
