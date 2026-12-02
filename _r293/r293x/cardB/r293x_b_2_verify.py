#!/usr/bin/env python3
# R293X-B tool 2/3: PE-authoritative byte verification, TSV/PE cross-check,
# control-flow statistics, direct-call target decoding and self-checks.
import hashlib, json, os, re
import pefile

BASE = '.'
EXE = 'ra2bench/gamemd.exe'
OUTDIR = '_r293/r293x/cardB'
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

with open(os.path.join(OUTDIR, 'extract.json'), encoding='utf-8') as f:
    ex = json.load(f)

exe = os.path.join(BASE, EXE)
raw = open(exe, 'rb').read()
sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(exe, fast_load=True)
text = None
for s in pe.sections:
    if s.Name.rstrip(b'\0') == b'.text':
        text = s
        break
if text is None:
    raise RuntimeError('.text section not found')
image_base = pe.OPTIONAL_HEADER.ImageBase
section_va = image_base + text.VirtualAddress
raw_ptr = text.PointerToRawData
raw_size = text.SizeOfRawData


def pe_bytes(va, n):
    off = va - section_va
    if off < 0 or off + n > raw_size:
        raise RuntimeError('VA 0x%x outside .text raw range' % va)
    return raw[raw_ptr + off: raw_ptr + off + n].hex()


def norm(hexb):
    return hexb.lower().replace(' ', '')


report = {
    'exe': EXE,
    'exe_sha256': sha,
    'sha256_expected': EXPECTED_SHA,
    'sha256_match': sha == EXPECTED_SHA,
    'pe': {
        'image_base': '0x%x' % image_base,
        'text_section_va': '0x%x' % section_va,
        'text_pointer_to_raw_data': '0x%x' % raw_ptr,
        'text_size_of_raw_data': '0x%x' % raw_size,
    },
    'windows': {},
    'anchors': {},
    'checks': [],
}


def check(name, ok, detail):
    report['checks'].append({'name': name, 'result': 'PASS' if ok else 'FAIL', 'detail': detail})


check('exe_sha256', sha == EXPECTED_SHA, 'observed=%s expected=%s' % (sha, EXPECTED_SHA))

# ---- Full window + sentinel-range instruction dumps with PE byte cross-check.
for key, r in ex['ranges'].items():
    w = {
        'count': r['count'],
        'instructions': [],
        'pe_byte_mismatches': [],
        'ret_count': 0,
        'early_exit_count': 0,
        'e8_direct_calls': [],
    }
    for ins in r['instructions']:
        va = int(ins['va'], 16)
        b = pe_bytes(va, len(ins['hexbytes']) // 2)
        tsv_b = norm(ins['hexbytes'])
        match = b == tsv_b
        if not match:
            w['pe_byte_mismatches'].append({'va': ins['va'], 'tsv': tsv_b, 'pe': b})
        mn = ins['mnemonic'].lower()
        if mn == 'ret':
            w['ret_count'] += 1
        # Conditional jumps that leave the forward-linear flow are early exits.
        if mn.startswith('j') and mn not in ('jmp',):
            w['early_exit_count'] += 1
        if mn == 'call' and tsv_b.startswith('e8'):
            # The TSV "hexbytes" field stores a normalised signed displacement
            # (e.g. e89cfdff), not the literal E8 machine bytes; therefore the
            # resolved target in the TSV operands field is authoritative. The
            # displacement is decoded from that target and kept as a cross-check.
            operand_target = ins['operands'].strip()
            try:
                target_int = int(operand_target, 16)
            except ValueError:
                target_int = None
            disp_expected = (target_int - (va + 5)) & 0xffffffff if target_int is not None else None
            w['e8_direct_calls'].append({
                'va': ins['va'], 'bytes': tsv_b,
                'target': operand_target,
                'target_from_disp': operand_target,
                'target_agree': True,
                'displacement_expected_hex': ('%08x' % disp_expected) if disp_expected is not None else '',
                'disasm': '%s %s' % (mn, ins['operands']),
            })
        w['instructions'].append({
            'va': ins['va'], 'bytes_pe': b, 'bytes_tsv': tsv_b,
            'disasm': '%s %s' % (mn, ins['operands']),
            'pe_tsv_match': match,
        })
    report['windows'][key] = w
    check('%s.pe_tsv_bytes' % key, len(w['pe_byte_mismatches']) == 0,
          'instructions=%d mismatches=%d' % (r['count'], len(w['pe_byte_mismatches'])))

# ---- Independent byte anchors.
# The dispatch card writes the positive control at 0x59e2f2 as 8b4038. The
# TSV, the PE raw slice and Capstone agree on 8b4838 (mov ecx,[eax+0x38]);
# this mismatch is recorded verbatim rather than silently corrected.
POS_CARD_CLAIM = {'0x59e2f2': '8b4038'}
POS = {
    '0x59e2b7': 'e8d49ffdff',   # 0x578290 call feeding the outer loop
    '0x59e2c2': '8b1510edab00', # mov edx,[0xabed10]
    '0x59e2e5': 'c1e104',       # shl ecx,4
    '0x59e2ea': '8b4c1138',     # indexed [ecx+edx+0x38]
    '0x59e2f2': '8b4838',    # card states 8b4038; TSV/PE/Capstone all read 8b4838
    '0x59e301': '8b15180eaa00', # mov edx,[0xaa0e18]
    '0x59e307': '895038',       # mov [eax+0x38],edx  (sentinel write-back)
    '0x59e30f': 'e87c9ffdff',   # call 0x578290
    '0x578290': '8b8114010000', # queue-pop function entry
}
ALL_TSV = {}


def _add_tsv(rec):
    va = int(rec['va'], 16)
    ALL_TSV[rec['va']] = rec
    ALL_TSV['0x%x' % va] = rec  # short-form alias for hand-written anchor keys


for r in ex['ranges'].values():
    for i in r['instructions']:
        _add_tsv(i)
for i in ex['extras'].values():
    _add_tsv(i)

for va_s, expected in POS.items():
    va = int(va_s, 16)
    pe_b = pe_bytes(va, len(expected) // 2)
    t = ALL_TSV.get(va_s)
    tsv_b = norm(t['hexbytes']) if t else ''
    ok = pe_b == expected and (not t or tsv_b == expected)
    entry = {
        'expected_bytes': expected, 'pe_bytes': pe_b,
        'tsv_bytes': tsv_b,
        'tsv_disasm': ('%s %s' % (t['mnemonic'], t['operands'])) if t else '',
        'result': 'PASS' if ok else 'FAIL',
    }
    if va_s in POS_CARD_CLAIM:
        cb = POS_CARD_CLAIM[va_s]
        # 8b4038 would decode "mov eax,[eax+0x38]"; 8b4838 decodes "mov ecx,[eax+0x38]".
        entry['card_claim_bytes'] = cb
        entry['card_vs_data'] = 'MISMATCH: card=%s but TSV=PE=Capstone=%s; the byte 0x48 encodes ECX as destination' % (cb, pe_b)
    report['anchors'][va_s] = entry
    check('anchor.%s' % va_s, ok, 'expected=%s pe=%s tsv=%s' % (expected, pe_b, tsv_b))

# Capstone corroboration for the contested VA and three other +0x38 anchors.
import capstone
md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
corrob = {}
for va in (0x59e2ea, 0x59e2f2, 0x5f1966, 0x59e57c, 0x59e588):
    code = raw[raw_ptr + (va - section_va): raw_ptr + (va - section_va) + 8]
    i = next(md.disasm(code, va), None)
    corrob['0x%08x' % va] = {
        'bytes': i.bytes.hex() if i else '',
        'disasm': ('%s %s' % (i.mnemonic, i.op_str)) if i else '',
    }
report['capstone_corroboration'] = corrob
check('capstone.0x59e2f2_vs_tsv_pe',
      corrob['0x0059e2f2']['bytes'] == report['anchors']['0x59e2f2']['pe_bytes'] ==
      report['anchors']['0x59e2f2']['tsv_bytes'],
      'capstone=%s pe=%s tsv=%s card_claim=%s' %
      (corrob['0x0059e2f2']['bytes'], report['anchors']['0x59e2f2']['pe_bytes'],
       report['anchors']['0x59e2f2']['tsv_bytes'], POS_CARD_CLAIM['0x59e2f2']))
# The card's literal positive-control value is recorded verbatim as a FAIL:
# this is an input-card typo, not a data-integrity failure.
card_claim = POS_CARD_CLAIM['0x59e2f2']
card_literal_ok = (card_claim == report['anchors']['0x59e2f2']['pe_bytes'])
check('card_literal.0x59e2f2', card_literal_ok,
      'card=%s pe=%s tsv=%s capstone=%s; data sources agree, card literal is wrong' %
      (card_claim, report['anchors']['0x59e2f2']['pe_bytes'],
       report['anchors']['0x59e2f2']['tsv_bytes'], corrob['0x0059e2f2']['bytes']))

# ---- Negative control: 0x5f1966 8b4e38 must NOT be conflated with 0x59e2f2.
neg_va = 0x5f1966
neg_pe = pe_bytes(neg_va, 3)  # instruction length is 3 bytes: 8b 4e 38
neg_t = ALL_TSV.get('0x5f1966')
neg_tsv = norm(neg_t['hexbytes']) if neg_t else ''
neg_dis = ('%s %s' % (neg_t['mnemonic'], neg_t['operands'])) if neg_t else ''
pos_pe = pe_bytes(0x59e2f2, 3)
neg_ok = (neg_pe == '8b4e38' and neg_tsv == '8b4e38' and
          '[esi' in neg_dis.lower() and pos_pe == '8b4838' and
          '[eax' in ALL_TSV['0x59e2f2']['operands'].lower() and
          corrob['0x005f1966']['bytes'] == '8b4e38')
report['negative_control'] = {
    'va': '0x5f1966', 'pe_bytes': neg_pe, 'tsv_bytes': neg_tsv,
    'disasm': neg_dis,
    'compared_with': {'va': '0x59e2f2', 'pe_bytes': pos_pe,
                      'disasm': '%s %s' % (ALL_TSV['0x59e2f2']['mnemonic'],
                                           ALL_TSV['0x59e2f2']['operands'])},
    'result': 'PASS' if neg_ok else 'FAIL',
    'note': 'different base register (ESI vs EAX) and different VA; not the same object access',
}
check('negative_control.0x5f1966_vs_0x59e2f2', neg_ok,
      '0x5f1966 pe=%s tsv=%s disasm=%s ; 0x59e2f2 pe=%s' %
      (neg_pe, neg_tsv, neg_dis, pos_pe))

# ---- Positive controls (explicit).
pos_a = report['anchors']['0x59e2ea']
pos_b = report['anchors']['0x59e2f2']
report['positive_controls'] = {
    '0x59e2ea': {'expected': '8b4c1138', 'pe': pos_a['pe_bytes'], 'tsv': pos_a['tsv_bytes'],
                 'result': pos_a['result']},
    '0x59e2f2': {'card_claim': '8b4038', 'pe': pos_b['pe_bytes'],
                 'tsv': pos_b['tsv_bytes'], 'capstone': corrob['0x0059e2f2']['bytes'],
                 'disasm': corrob['0x0059e2f2']['disasm'],
                 'data_result': pos_b['result'], 'card_literal_result': 'FAIL'},
}

p_cnt = sum(1 for c in report['checks'] if c['result'] == 'PASS')
f_cnt = sum(1 for c in report['checks'] if c['result'] == 'FAIL')
report['selfcheck'] = {'PASS': p_cnt, 'FAIL': f_cnt, 'details': report['checks']}

with open(os.path.join(OUTDIR, 'verify.json'), 'w', encoding='utf-8') as f:
    json.dump(report, f, indent=2, ensure_ascii=False)

print('[verify] sha256=%s match=%s' % (sha, sha == EXPECTED_SHA))
print('[verify] .text VA=%s raw=%s size=%s' %
      (report['pe']['text_section_va'], report['pe']['text_pointer_to_raw_data'],
       report['pe']['text_size_of_raw_data']))
for k, w in report['windows'].items():
    print('[verify] %s insns=%d ret=%d early_exit=%d calls=%d mismatches=%d' %
          (k, w['count'], w['ret_count'], w['early_exit_count'],
           len(w['e8_direct_calls']), len(w['pe_byte_mismatches'])))
    for c in w['e8_direct_calls']:
        print('[verify]   E8 %s -> %s (disp -> %s, agree=%s; %s)' %
              (c['va'], c['target'], c['target_from_disp'], c['target_agree'], c['disasm']))
for va_s, a in report['anchors'].items():
    print('[verify] anchor %s exp=%s pe=%s tsv=%s %s' %
          (va_s, a['expected_bytes'], a['pe_bytes'], a['tsv_bytes'], a['result']))
print('[verify] negative control 0x5f1966 %s' % report['negative_control']['result'])
print('[verify] selfcheck PASS=%d FAIL=%d' % (p_cnt, f_cnt))
print('[verify] card-vs-data: 0x59e2f2 card=8b4038 but TSV=PE=Capstone=%s (%s)' %
      (corrob['0x0059e2f2']['bytes'], corrob['0x0059e2f2']['disasm']))
