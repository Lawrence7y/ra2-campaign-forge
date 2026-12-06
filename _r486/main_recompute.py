#!/usr/bin/env python3
"""R486 main-session rule-D recompute, independent of card claims.
Checks raw PE anchors, vtable thunks and method bytes, installer windows, dispatch target,
card self-test accounting and evidence fingerprints. All full-.text sweeps use disasm_lite.
"""
from pathlib import Path
import json, hashlib, struct, sys
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = Path('/home/t628/projects/ra2-campaign-forge')
EXE = ROOT / 'ra2bench/gamemd.exe'
OUT = ROOT / '_r486/main_recompute.json'
EV = {c: ROOT / f'_r486/card{c}/evidence.json' for c in 'AB'}
EXE_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_EV_SHA = {'A': '80c736a18d914142', 'B': '0f31bcf0801bcd82'}
SITES = [0x4d088d, 0x4d0909, 0x4d0a06, 0x4d0cb2, 0x4d0fa5, 0x4d140e, 0x4d1663, 0x4d255c]
CONSTANTS = [0x7e8b38, 0x7e8b1c, 0x7e8b14, 0x7e8b0c]
checks = []


def C(name, got, expect, detail=''):
    ok = got == expect
    checks.append({'name': name, 'got': got, 'expect': expect, 'ok': ok, 'detail': detail})
    return ok


def sha(data):
    return hashlib.sha256(data).hexdigest()


pe = pefile.PE(str(EXE))
data = pe.__data__
ib = pe.OPTIONAL_HEADER.ImageBase
text = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text')
rdata = next(s for s in pe.sections if s.Name.rstrip(b'\0') == b'.rdata')
text_lo = ib + text.VirtualAddress
text_hi = text_lo + text.Misc_VirtualSize
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False

C('exe_sha256', sha(data), EXE_SHA)
C('image_base', hex(ib), '0x400000')
C('text_va', hex(text_lo), '0x401000')
C('rdata_va', hex(ib + rdata.VirtualAddress), '0x7e1000')
C('text_raw_size', text.SizeOfRawData, 4063232)


def table_entries(va, n):
    off = pe.get_offset_from_rva(va - ib)
    return [struct.unpack_from('<I', data, off + 4 * i)[0] for i in range(n)]


e38 = table_entries(0x7e8b38, 25)
e1c = table_entries(0x7e8b1c, 6)
all_entries = e38 + e1c
C('table38_len', len(e38), 25)
C('table1c_len', len(e1c), 6)
C('all_entries_in_text', sum(text_lo <= v < text_hi for v in all_entries), 31)
C('all_entries_distinct', len(set(all_entries)), 31)
C('slot24_target', hex(e38[24]), '0x4d28d0')
C('slot24_unique', sum(v == e38[24] for v in e38), 1)

# Positive control: direct E8 inbound to the Card A positive address and six nonzero entries.
counts = {}
for pos in range(0, text.SizeOfRawData - 5):
    if data[text.PointerToRawData + pos] != 0xE8:
        continue
    target = text_lo + pos + 5 + struct.unpack_from('<i', data, text.PointerToRawData + pos + 1)[0]
    counts[target] = counts.get(target, 0) + 1
for va, n in ((0x7c8b3d, 4499), (0x410220, 14), (0x410230, 37), (0x410260, 1),
              (0x410300, 1), (0x410310, 1), (0x4103e0, 2)):
    C('e8_inbound_%x' % va, counts.get(va, 0), n)
C('slot24_e8_inbound', counts.get(e38[24], 0), 0)
C('e8_total_cardA', sum(counts.values()), 81715)

# Raw bytes, thunks and method bodies (detail only at individual addresses).
md.detail = True

def insns(va, nbytes=40, limit=40):
    off = pe.get_offset_from_rva(va - ib)
    return list(md.disasm(data[off:off + nbytes], va))[:limit]


def raw_bytes(va, nbytes):
    off = pe.get_offset_from_rva(va - ib)
    return data[off:off + nbytes].hex()


C('thunk_bytes_1', raw_bytes(0x4105e0, 10), '836c240404e976fcffff')
C('thunk_bytes_2', raw_bytes(0x4105f0, 10), '836c240404e906fdffff')
C('thunk_bytes_3', raw_bytes(0x410600, 10), '836c240404e906fdffff')
for idx, (src, dst) in enumerate(zip(e1c[:3], e38[:3])):
    seq = insns(src, 16)
    C('thunk%d_shape' % idx,
      (seq[0].mnemonic, '[esp + 4]' in seq[0].op_str, seq[1].mnemonic, seq[1].op_str),
      ('sub', True, 'jmp', hex(dst)))

C('qi_bytes', raw_bytes(0x410260, 4), '8b44240c')
C('qi_ret', (insns(0x410260, 24)[6].mnemonic, insns(0x410260, 24)[6].op_str), ('ret', '0xc'))
C('stub1_bytes', raw_bytes(0x410300, 10), 'b801000000c204009090')
C('stub2_bytes', raw_bytes(0x410310, 10), 'b801000000c204009090')
C('slot_reset_bytes', raw_bytes(0x410230, 12), '8b0d30b2a80085c9750c8b4c')
C('slot_reset_writes', sum(1 for x in insns(0x410230, 64, 40) if x.mnemonic == 'mov' and '[ecx + 0xc]' in x.op_str and x.op_str.startswith('dword ptr [')), 1)

target = e38[24]
tseq = insns(target, 96, 40)
C('slot24_first', (tseq[0].mnemonic, tseq[0].op_str), ('push', 'ecx'))
C('slot24_reads', [x.op_str for x in tseq if x.mnemonic == 'mov' and '[ecx + 0x34]' in x.op_str or
                   (x.mnemonic == 'mov' and '[ecx + 0x38]' in x.op_str)],
  ['eax, dword ptr [ecx + 0x34]', 'eax, dword ptr [ecx + 0x38]'])
C('slot24_ret4', any(x.mnemonic == 'ret' and x.op_str == '4' for x in tseq), True)

# Installer windows: exact four immediates in order and allocation call at 0x4d2547.
site_windows = []
for site in SITES:
    off = pe.get_offset_from_rva(site - ib)
    seq = list(md.disasm(data[off:off + 72], site))
    writes = [x.op_str.split(', ')[-1] for x in seq[:6]
              if x.mnemonic == 'mov' and x.op_str.startswith('dword ptr [') and ', 0x7e8b' in x.op_str]
    site_windows.append({'site': hex(site), 'writes': writes[:4]})
    C('site_writes_%x' % site, writes[:4], [hex(x) for x in CONSTANTS])
setup = insns(0x4d2544, 36, 12)
C('setup_call', [x.op_str for x in setup if x.mnemonic == 'call'][:1], ['0x4d2db0'])
C('callee_first', [(x.mnemonic, x.op_str) for x in insns(0x4d2db0, 24, 6)][:2],
  [('push', 'ebx'), ('push', 'esi')])
C('callee_vtable_write', any(x.mnemonic == 'mov' and x.op_str == 'dword ptr [esi], 0x7e8bc0'
                             for x in insns(0x4d2db0, 40, 20)), True)
dispatch = insns(0x4d2665, 20, 10)
C('dispatch_mov', (dispatch[0].address, dispatch[0].op_str), (0x4d2665, 'edx, dword ptr [edi]'))
C('dispatch_call', (dispatch[4].address, dispatch[4].op_str), (0x4d266e, 'dword ptr [edx + 0x60]'))
C('no_direct_slot0_overwrite', sum(1 for x in insns(0x4d2577, 0x4d2665 - 0x4d2577, 200)
                                    if x.mnemonic == 'mov' and x.op_str.startswith('dword ptr [edi')
                                    and x.op_str.endswith(', edi')), 0)

# Evidence fingerprint and self-test accounting, no trust in card numbers beyond declared metadata.
ev = {}
for c in 'AB':
    raw = EV[c].read_bytes()
    ev[c] = json.loads(raw)
    C('evidence_sha_card%s' % c, sha(raw)[:16], EXPECT_EV_SHA[c])
    C('evidence_exe_sha_card%s' % c, ev[c]['meta']['exe_sha256'], EXE_SHA)
C('cardA_method_count', len(ev['A']['method_entries']), 31)
C('cardA_installer_count', len(ev['A']['installers']), 8)
C('cardA_selftests', (ev['A']['self_test_pass'], ev['A']['self_test_total']), (25, 25))
C('cardA_selftest_failure_names', [x['name'] for x in ev['A']['self_tests'] if not x['pass']],
  [])
C('cardA_sweep', (ev['A']['meta']['sweep_instructions'], ev['A']['meta']['e8_calls_seen']),
  (1150117, 55424))
C('cardA_inbound_total', sum(x['count'] for x in ev['A']['verdict']['per_entry_inbound'].values()), 52)
C('cardA_positive_control', ev['A']['controls']['positive']['inbound_e8_count'], 3790)
C('cardB_selftests', (ev['B']['self_tests']['all_passed'], len(ev['B']['self_tests']['failed'])),
  (True, 0))
C('cardB_sweep', (ev['B']['text_scan']['instruction_count'], ev['B']['text_scan']['edx60_pattern_match_count']),
  (1394226, 112))
C('cardB_positive_control', ev['B']['controls']['positive_control_e8'], 44)
C('cardB_dispatch_target', ev['B']['vtable_slot24']['target'].lower(), hex(target))
C('cardB_edi_origin', ev['B']['verdict']['edi_origin'].split(':')[0], 'incoming EDI value at function entry')

passed = sum(x['ok'] for x in checks)
OUT.write_text(json.dumps({'round': 486, 'checks': checks, 'pass': passed, 'total': len(checks)},
                          indent=2) + '\n', encoding='utf-8')
print('R486 rule-D recompute %d/%d PASS' % (passed, len(checks)))
for x in checks:
    if not x['ok']:
        print('FAIL', x['name'], 'got', x['got'], 'expect', x['expect'], x['detail'])
sys.exit(0 if passed == len(checks) else 1)
