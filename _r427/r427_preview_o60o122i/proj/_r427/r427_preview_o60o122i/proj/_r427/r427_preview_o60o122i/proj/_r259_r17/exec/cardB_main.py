#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R259 card B: independent RTTI chain + constructor byte evidence.
One command does all Q1-Q5 and writes cardB_rtti.json only.
"""
import sys, struct, json, hashlib, random, re, subprocess, collections
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, ROOT + '/_r185')
import pe185 as P
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

def hx(v): return '0x%08x' % (v & 0xffffffff)
def s32(v): return struct.unpack('<i', struct.pack('<I', v & 0xffffffff))[0]
def dump(v): return ' '.join('%02x' % b for b in v)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
md_lite = Cs(CS_ARCH_X86, CS_MODE_32)

# ---------- parser, self-pointer-native COL (V-4 is COL addr, COL[0..4]=self,sig,off,cd,pTD,pCHD) ----------
def td_name(ptd):
    if P.where(ptd) not in ('.data', '.rdata'): return None
    nm = P.cstr(ptd + 8, 400)
    if not nm or not nm.startswith(b'.?A') or not nm.endswith(b'@@'): return None
    return nm.decode('latin1')

def read_col(col, override=None):
    """override: dict slot->value for negative controls; dict {'pchd':v} / {'colptr':0}."""
    if override and override.get('colptr', 1) == 0:
        return {'error': 'no_COL'}
    # COL fields start at sig: [sig, offset, cdOffset, pTD, pCHD]
    sig, off, cd, pTD, pCHD = [P.dw(col + 4 * i) for i in range(5)]
    if override and 'pchd' in override: pCHD = override['pchd']
    nm = td_name(pTD)
    if nm is None: return {'error': 'bad_TD'}
    if sig not in (0, 1, 2): return {'error': 'bad_sig'}
    if cd != 0: return {'error': 'bad_cdOffset'}
    if P.where(pCHD) != '.rdata': return {'error': 'bad_pCHD_section'}
    ch = [P.dw(pCHD + 4 * i) for i in range(4)]
    if any(v is None for v in ch): return {'error': 'unreadable_CHD'}
    csig, attrs, nbc, pbca = ch
    if csig != 0: return {'error': 'bad_CHD_sig'}
    # cycle/self-reference detection: CHD pointer array must not alias the CHD or COL itself
    if pbca == pCHD or pbca == col: return {'error': 'CHD_cycle'}
    if nbc > 200 or nbc < 0: return {'error': 'nbc_out_of_range'}
    if P.where(pbca) != '.rdata': return {'error': 'bad_pBCA_section'}
    bases = []
    seen_bcd = set()
    for i in range(nbc):
        b = P.dw(pbca + 4 * i)
        if b is None or P.where(b) != '.rdata':
            return {'error': 'bad_BCD_ptr', 'i': i}
        if b in seen_bcd: return {'error': 'BCD_cycle_or_dup'}
        seen_bcd.add(b)
        f = [P.dw(b + 4 * j) for j in range(6)]
        if any(v is None for v in f[:6]): return {'error': 'unreadable_BCD', 'i': i}
        btd, ncb, mdisp, pdisp, vdisp, battr = f
        bn = td_name(btd)
        if bn is None: return {'error': 'bad_BCD_TD', 'i': i}
        # cycle check: a BCD pointing to an already visited CHD is legal (base shared), but
        # a CHD pointing to itself via pBCA/bcd is not; explicit N2 check done separately.
        bases.append({'name': bn, 'mdisp': s32(mdisp), 'numContainedBases': ncb,
                      'pdisp': s32(pdisp), 'vdisp': s32(vdisp), 'attributes': battr,
                      'bcd': hx(b)})
    return {'ok': True, 'name': nm, 'sig': sig, 'offset': s32(off), 'cdOffset': cd,
            'pTD': hx(pTD), 'pCHD': hx(pCHD), 'chd_sig': csig, 'attrs': attrs,
            'numBaseClasses': nbc, 'pBCA': hx(pbca), 'bases': bases}

def parse_v(V, override=None):
    colp = P.dw(V - 4)
    if colp is None: return {'error': 'no_COL'}
    if override and override.get('colptr', 1) == 0: colp = 0
    if not colp or P.where(colp) != '.rdata': return {'error': 'no_COL'}
    r = read_col(colp, override)
    r['V'] = hx(V); r['col'] = hx(colp)
    return r

# ---------- Q4 positive controls before full run ----------
controls = {}
p1 = parse_v(0x7e195c)
controls['P1'] = {'V': '0x7e195c', 'ok': bool(p1.get('ok')),
    'class': p1.get('name'), 'mdisp21784': [b for b in p1.get('bases', []) if b['mdisp'] == 21784]}
p2 = parse_v(0x7e1f24)
controls['P2'] = {'V': '0x7e1f24', 'ok': bool(p2.get('ok')),
    'md_expect': [0,0,0,0,4,4,8,12],
    'md_actual': sorted(b['mdisp'] for b in p2.get('bases', []))}
random.seed(20261117)
rdata = P.B['.rdata']; lo = rdata['lo']; hi = rdata['lo'] + rdata['rawsize']
# P3: 20 genuine vtable addresses from the established 1214-table set
sample20 = sorted(random.sample([t['V'] for t in json.load(open(ROOT + '/_r255_r17/m7.json'))], 20))
p3rows = []
for a in sample20:
    r = parse_v(a)
    p3rows.append({'V': hx(a), 'ok': bool(r.get('ok')),
                   'pBCA_sec': P.where(int(r['pBCA'], 16)) if r.get('ok') else None,
                   'nbc': r.get('numBaseClasses')})
controls['P3'] = {'sample_n': 20, 'rows': p3rows,
    'all_pBCA_in_rdata_and_nbc_le_200': all(x['ok'] and x['pBCA_sec'] == '.rdata' and x['nbc'] <= 200 for x in p3rows)}
# N1: colptr=0
n1 = parse_v(0x7e195c, {'colptr': 0})
controls['N1'] = {'V': '0x7e195c', 'result': n1, 'pass': n1.get('error') == 'no_COL'}
# N2: pCHD self -> should be detected, not infinite loop
col = P.dw(0x7e195c - 4)
# pCHD -> self: P.dw(pCHD)=pCHD (self-read), CHD sig becomes nonzero -> reject
n2 = read_col(col, {'pchd': col})
controls['N2'] = {'V': '0x7e195c', 'pCHD_override': hx(col),
    'result': n2.get('error', 'PARSED'),
    'detail': 'pCHD set to COL address; pBCA read from COL = COL self-pointer (0x7fa9b8) -> bad_pBCA_section; any rejection proves no infinite loop',
    'pass': n2.get('error') in ('CHD_cycle','bad_CHD_sig','bad_pBCA_section','nbc_out_of_range')}
# N3: 100 random .rdata addresses as fake vtable
fake = random.sample(range(lo, hi - 64, 4), 100)
fake_hits = sum(1 for a in fake if parse_v(a).get('ok'))
controls['N3'] = {'n': 100, 'hits': fake_hits, 'hit_pct': round(fake_hits, 2),
                  'seed': 20261117}

# ---------- Q1: all 1214 tables from m7 ----------
tabs = json.load(open(ROOT + '/_r255_r17/m7.json'))
allrows = []
errs = collections.Counter()
for t in tabs:
    V = t['V']
    r = parse_v(V)
    row = {'V': hx(V), 'name_in_m7': [b for b in t['bcdnames']]}
    if r.get('ok'):
        row.update({'class': r['name'], 'sig': r['sig'], 'offset': r['offset'], 'pTD': r['pTD'],
                    'pCHD': r['pCHD'], 'attrs': r['attrs'], 'numBaseClasses': r['numBaseClasses'],
                    'pBCA': r['pBCA'],
                    'bases': [{'name': b['name'], 'mdisp': b['mdisp'], 'attributes': b['attributes'],
                               'numContainedBases': b['numContainedBases'], 'bcd': b['bcd']}
                              for b in r['bases']]})
    else:
        errs[r.get('error', 'unknown')] += 1
        row['error'] = r.get('error')
    allrows.append(row)
q1 = {'table_count': len(tabs), 'parsed': sum(1 for x in allrows if 'class' in x),
      'failed': sum(errs.values()), 'failure_reasons': dict(errs),
      'rows': allrows}

# ---------- Q2/Q3: 8 pairs ----------
PAIRS = [
 ('0x7f0508','0x7e180c',224), ('0x7ea5f4','0x7e1b04',12),
 ('0x7ea6ac','0x7e37ec',16), ('0x7eea94','0x7eea54',68),
 ('0x7efee4','0x7efec4',32), ('0x7f4108','0x7f4154',28),
 ('0x7f6f3c','0x7f6f7c',24), ('0x7f0954','0x7f7144',188),
]
byV = {int(x['V'], 16): x for x in allrows}
pairs = []
for hs, vs, disp in PAIRS:
    H, V = byV[int(hs, 16)], byV[int(vs, 16)]
    hn = H.get('class'); vn = V.get('class')
    hnames = set(b['name'] for b in H.get('bases', []))
    vnames = set(b['name'] for b in V.get('bases', []))
    # compare class names as-is (decorated); also undecorated family names for robustness
    def fam(n):
        if not n: return ''
        return n.replace('.?AV', '').replace('.?AU', '').rstrip('@')
    Hchain = set(map(fam, hnames)); Vchain = set(map(fam, vnames))
    pairs.append({'H': hs, 'V': vs, 'disp': disp,
        'H_class': hn, 'V_class': vn,
        'H_bases': [b['name'] for b in H.get('bases', [])],
        'V_bases': [b['name'] for b in V.get('bases', [])],
        'V_in_H_chain_exact': vn in hnames, 'H_in_V_chain_exact': hn in vnames,
        'V_in_H_chain_family': bool(fam(vn)) and fam(vn) in Hchain,
        'H_in_V_chain_family': bool(fam(hn)) and fam(hn) in Vchain,
        'attrs_H': H.get('attrs'), 'attrs_V': V.get('attrs'),
        'H_bit0': (H.get('attrs', 0) & 1), 'V_bit0': (V.get('attrs', 0) & 1),
        'H_numBaseClasses': H.get('numBaseClasses'), 'V_numBaseClasses': V.get('numBaseClasses')})

# ---------- Q5: byte evidence via capstone small windows ----------
def insns_near(addr, back=8, fwd=8, span=96):
    o = P.r2o(addr)
    startb = max(P.B['.text']['rawptr'], o - span)
    n = min(span * 2, P.B['.text']['rawptr'] + P.B['.text']['rawsize'] - startb)
    blob = P.RAW[startb:startb + n]
    va0 = P.B['.text']['lo'] + (startb - P.B['.text']['rawptr'])
    out = []
    for i in md_lite.disasm(blob, va0):
        if abs(i.address - addr) < 400: out.append(i)
    return out

def store_sites(imm):
    """Load from one-pass streaming scan (avoids three full .text passes)."""
    global _SITE_CACHE
    if '_SITE_CACHE' not in globals():
        _SITE_CACHE = json.load(open(ROOT + '/_r259_r17/exec/_q5_sites.json'))
    return _SITE_CACHE.get(hex(imm), [])

def window(addr, n=8):
    """Return n instructions before and after addr; each side <=64 insns."""
    blob_start = max(P.B['.text']['lo'], addr - 128)
    blob_end = min(P.B['.text']['lo'] + P.B['.text']['rawsize'], addr + 128)
    b = P.RAW[P.r2o(blob_start):P.r2o(blob_start) + blob_end - blob_start]
    arr = list(md_lite.disasm(b, blob_start))
    idx = next((i for i, x in enumerate(arr) if x.address == addr), None)
    if idx is None: return {'error': 'store instruction not at exact boundary'}
    sel = arr[max(0, idx - 8):min(len(arr), idx + 9)]
    return {'center_index_in_window': min(8, idx), 'count': len(sel),
            'lines': [{'addr': hx(i.address), 'bytes': dump(i.bytes),
                       'text': '%s %s' % (i.mnemonic, i.op_str)} for i in sel]}

q5 = []
for hs, vs, disp in [(PAIRS[7][0], PAIRS[7][1], PAIRS[7][2]),
                     (PAIRS[0][0], PAIRS[0][1], PAIRS[0][2]),
                     (PAIRS[6][0], PAIRS[6][1], PAIRS[6][2])]:
    H = int(hs, 16); V = int(vs, 16)
    hsites = store_sites(H); vsites = store_sites(V)
    rec = {'H': hs, 'V': vs, 'disp': disp,
           'H_store_count': len(hsites), 'V_store_count': len(vsites),
           'H_sites': hsites[:40], 'V_sites': vsites[:40]}
    for kind, sites in [('H', hsites), ('V', vsites)]:
        if sites:
            s = sites[0]
            w = window(s['addr'])
            rec[kind + '_first_window'] = w
    # try to identify a constructor: H store followed by V store on same base reg with disp match
    chain = []
    for a in hsites:
        for b in vsites:
            if a['base'] and a['base'] == b['base'] and b['disp'] == disp and a['addr'] <= b['addr'] and b['addr'] - a['addr'] <= 512:
                chain.append({'H_site': a, 'V_site': b, 'delta': b['addr'] - a['addr'],
                              'window': window(b['addr'])})
    rec['matched_chains'] = chain[:5]
    rec['matched_chain_count'] = len(chain)
    q5.append(rec)

exe_sha = hashlib.sha256(open(ROOT + '/ra2bench/gamemd.exe', 'rb').read()).hexdigest()
out = {'exe_sha256': exe_sha, 'COL_layout': 'V-4 points to COL; COL=[sig,offset,cdOffset,pTD,pCHD]; CHD=[sig,attributes,numBaseClasses,pBCA]; BCD=6 dwords pTD,ncb,mdisp,pdisp,vdisp,attributes',
       'Q1': q1, 'Q2_Q3_pairs': pairs, 'Q4_controls': controls, 'Q5_byte_evidence': q5,
       'command_line': 'python3 _r259_r17/exec/cardB_main.py'}
json.dump(out, open(ROOT + '/_r259_r17/exec/cardB_rtti.json', 'w'), indent=1, ensure_ascii=False)

print('EXE_SHA', exe_sha)
print('Q1 tables=%d parsed=%d failed=%d reasons=%s' % (q1['table_count'], q1['parsed'], q1['failed'], errs))
print('Q2 H_in_V_exact=%d V_in_H_exact=%d H_in_V_family=%d V_in_H_family=%d' % (
      sum(p['H_in_V_chain_exact'] for p in pairs), sum(p['V_in_H_chain_exact'] for p in pairs),
      sum(p['H_in_V_chain_family'] for p in pairs), sum(p['V_in_H_chain_family'] for p in pairs)))
print('Q3 attrs_H=%s attrs_V=%s Hbit0=%d Vbit0=%d' % (
      [p['attrs_H'] for p in pairs], [p['attrs_V'] for p in pairs],
      sum(p['H_bit0'] for p in pairs), sum(p['V_bit0'] for p in pairs)))
print('Q4 P1=%s P2=%s P3=%s N1=%s N2=%s N3=%s' % (
      controls['P1']['ok'], controls['P2']['md_actual'] == controls['P2']['md_expect'],
      controls['P3']['all_pBCA_in_rdata_and_nbc_le_200'], controls['N1']['pass'],
      controls['N2']['pass'], controls['N3']['hit_pct']))
print('P1 mdisp21784=%s' % controls['P1']['mdisp21784'])
print('P2 md_actual=%s' % controls['P2']['md_actual'])
print('N3 hits=%d/%d = %.2f%%' % (controls['N3']['hits'], controls['N3']['n'], controls['N3']['hit_pct']))
for p in pairs:
    print('PAIR H=%s V=%s disp=%d Hcls=%s Vcls=%s V_in_H=%s H_in_V=%s attrsH=%d attrsV=%d' % (
        p['H'], p['V'], p['disp'], p['H_class'], p['V_class'],
        p['V_in_H_chain_exact'], p['H_in_V_chain_exact'], p['attrs_H'], p['attrs_V']))
for x in q5:
    print('Q5 H=%s V=%d disp=%d Hstores=%d Vstores=%d chains=%d' % (
        x['H'], int(x['V'], 16), x['disp'], x['H_store_count'], x['V_store_count'], x['matched_chain_count']))
print('DONE')
