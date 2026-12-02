#!/usr/bin/env python3
"""R293AI lead independent recalculation: one streaming pass, no whole-segment detail."""
import hashlib, json, os, struct
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
OUT = os.path.join(ROOT, '_r293/r293ai/lead_recalc.json')

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()

res = []
def chk(name, cond, detail=''):
    res.append({'name': name, 'pass': bool(cond), 'detail': str(detail)})

exe_sha = sha256(EXE)
tsv_sha = sha256(TSV)
chk('exe_sha256', exe_sha == '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476', exe_sha)
chk('tsv_sha256', tsv_sha == '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e', tsv_sha)

pe = pefile.PE(EXE, fast_load=True)
ib = pe.OPTIONAL_HEADER.ImageBase
chk('imagebase', ib == 0x400000, hex(ib))
secs = {}
for s in pe.sections:
    n = s.Name.rstrip(b'\0').decode(errors='replace')
    secs[n] = {
        'va': ib + s.VirtualAddress,
        'raw': s.PointerToRawData,
        'raw_size': s.SizeOfRawData,
        'virt_size': s.Misc_VirtualSize,
    }
chk('text_start', secs['.text']['va'] == 0x401000, hex(secs['.text']['va']))
chk('rdata_start', secs['.rdata']['va'] == 0x7e1000, hex(secs['.rdata']['va']))

def in_section(va):
    for n, d in secs.items():
        lo, hi = d['va'], d['va'] + max(d['virt_size'], d['raw_size'])
        if lo <= va < hi:
            raw_off = None
            if d['va'] <= va < d['va'] + d['raw_size']:
                raw_off = d['raw'] + (va - d['va'])
            return n, raw_off
    return None, None

def raw_bytes(off, n):
    if off is None:
        return None
    with open(EXE, 'rb') as f:
        f.seek(off)
        return f.read(n)

vt2 = 0x7e195c
secname, voff = in_section(vt2)
chk('vt2_in_rdata', secname == '.rdata', str(secname))
chk('vt2_raw_offset', voff == 0x3e195c, hex(voff) if voff else 'none')
prefix = raw_bytes(0x3e193c, 0x20)
chk('vt2_prefix_32bytes', prefix is not None and len(prefix) == 32, prefix.hex() if prefix else 'none')
vraw = raw_bytes(voff, 128)
chk('vt2_raw_128bytes', vraw is not None and len(vraw) == 128, vraw.hex() if vraw else 'none')
dws = list(struct.unpack('<32I', vraw)) if vraw else []
chk('vt2_first_dword', dws[0] == 0x6d1770 if dws else False, hex(dws[0]) if dws else 'none')
chk('vt2_second_dword', dws[1] == 0x7fab38 if dws else False, hex(dws[1]) if dws else 'none')
chk('vt2_alias_vtable1', dws[2:18] == [0x4f4240,0x40d230,0x40d240,0x5656d0,0x40d290,0x5bdf30,0x4f42b0,0x5bdf50,0x40d270,0x4f4320,0x5bddc0,0x4f43f0,0x4f4410,0x4f4450,0x4f42f0,0x4f4480] if dws else False, [hex(x) for x in dws[2:18]] if dws else 'none')
classes = []
for i, d in enumerate(dws):
    sn, off = in_section(d)
    classes.append({'slot': i, 'addr': hex(vt2 + i*4), 'dword': hex(d), 'section': sn or 'OUTSIDE', 'raw': hex(off) if off else None})
text_slots = [c for c in classes if c['section'] == '.text']

anchors = {
    0x40d1b2: 'c705e8f7870064197e00',
    0x40d1bc: 'c705004d88005c197e00',
    0x40d295: 'c70364197e00',
    0x40d29b: 'c783185500005c197e00',
    0x5bda4a: 'c70664197e00',
    0x5bda68: 'c786185500005c197e00',
    0x5be0ad: 'c7450064197e00',
    0x5be0b4: 'c785185500005c197e00',
    0x42d204: 'ff9284000000',
}
negatives = {0x7e195d, 0x884d01, 0x87f7e9, 0x7fa9b9}
target_set = {d for d in dws} | set(anchors) | {vt2, 0x7e1964, 0x87f7e8}
byva = {}
ref_5c = []
ref_64 = []
ref_884d00 = []
ref_5518 = []
line_count = 0
for line in open(TSV, errors='replace'):
    line_count += 1
    p = line.rstrip('\n').split('\t')
    if len(p) < 4:
        continue
    try:
        va = int(p[0], 16)
    except ValueError:
        continue
    hb, mnem, ops = p[1], p[2], p[3]
    if va in target_set:
        byva[va] = (hb, mnem, ops)
    if hb.lower().endswith('5c197e00'):
        ref_5c.append((va, hb, mnem, ops))
    if hb.lower().endswith('64197e00'):
        ref_64.append((va, hb, mnem, ops))
    if '0x884d00' in ops.lower() or '008d8800' in hb.lower() or '884d00' in ops.lower().replace('0x',''):
        ref_884d00.append((va, hb, mnem, ops))
    if '0x5518' in ops.lower() or '18550000' in hb.lower():
        ref_5518.append((va, hb, mnem, ops))

chk('tsv_line_count', line_count == 1392706, line_count)
chk('imm5c_count_4', len(ref_5c) == 4, [hex(x[0]) for x in ref_5c])
chk('imm64_count_4', len(ref_64) == 4, [hex(x[0]) for x in ref_64])
chk('global_writers_distance', (0x40d1bc - 0x40d1b2) == 0xa, hex(0x40d1bc - 0x40d1b2))
for va, hb in anchors.items():
    r = byva.get(va)
    chk('anchor_tsv_%x' % va, bool(r) and r[0] == hb, r[0] if r else 'MISSING')
    _, off = in_section(va)
    rb = raw_bytes(off, len(hb)//2)
    chk('anchor_raw_%x' % va, rb is not None and rb.hex() == hb, rb.hex() if rb else 'MISSING')
for va in sorted(negatives):
    chk('tsv_negative_%x' % va, va not in byva and not any(r[0] == va for r in ref_884d00), 'absent')
# target first instruction and raw prefix
for c in classes:
    t = int(c['dword'], 16)
    r = byva.get(t)
    _, off = in_section(t)
    rb = raw_bytes(off, 8) if off is not None else None
    if c['section'] == '.text':
        chk('text_slot_%02d_tsv' % c['slot'], r is not None, r[0] if r else 'MISSING')
        chk('text_slot_%02d_raw_prefix' % c['slot'], bool(r and rb and rb.hex().startswith(r[0])), (rb.hex() if rb else 'none') + ' vs ' + (r[0] if r else 'none'))
    c['tsv_first'] = list(r) if r else None
    c['raw8'] = rb.hex() if rb else None

summary = {
    'exe_sha256': exe_sha,
    'tsv_sha256': tsv_sha,
    'tsv_lines': line_count,
    'sections': secs,
    'vt2_raw_prefix': prefix.hex() if prefix else None,
    'vt2_raw_128': vraw.hex() if vraw else None,
    'vt2_classes': classes,
    'vt2_text_slot_count': len(text_slots),
    'imm5c_refs': [{'va': hex(a), 'bytes': b, 'mnem': m, 'ops': o} for a,b,m,o in ref_5c],
    'imm64_refs': [{'va': hex(a), 'bytes': b, 'mnem': m, 'ops': o} for a,b,m,o in ref_64],
    'ref_884d00_count': len(ref_884d00),
    'ref_884d00': [{'va': hex(a), 'bytes': b, 'mnem': m, 'ops': o} for a,b,m,o in ref_884d00[:80]],
    'ref_5518_count': len(ref_5518),
    'ref_5518': [{'va': hex(a), 'bytes': b, 'mnem': m, 'ops': o} for a,b,m,o in ref_5518[:80]],
    'checks': res,
    'pass': sum(1 for r in res if r['pass']),
    'fail': sum(1 for r in res if not r['pass']),
}
with open(OUT, 'w') as f:
    json.dump(summary, f, indent=2)
print(json.dumps({
    'out': OUT, 'pass': summary['pass'], 'fail': summary['fail'],
    'vt2_text_slots': len(text_slots),
    'vt2_classes': [(c['slot'], c['dword'], c['section']) for c in classes],
    'imm5c_refs': [hex(a) for a,b,m,o in ref_5c],
    'imm64_refs': [hex(a) for a,b,m,o in ref_64],
    'ref_884d00_count': len(ref_884d00),
    'ref_5518_count': len(ref_5518),
}, indent=2))
for r in res:
    if not r['pass']:
        print('FAIL', r['name'], r['detail'])
