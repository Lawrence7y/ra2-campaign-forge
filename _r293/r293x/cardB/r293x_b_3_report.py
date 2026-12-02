#!/usr/bin/env python3
# R293X-B tool 3/3: origin-chain analysis, human-readable report and summary.json.
import json, os

OUTDIR = '_r293/r293x/cardB'
with open(os.path.join(OUTDIR, 'extract.json'), encoding='utf-8') as f:
    ex = json.load(f)
with open(os.path.join(OUTDIR, 'verify.json'), encoding='utf-8') as f:
    ver = json.load(f)

idx = {}
for r in ex['ranges'].values():
    for i in r['instructions']:
        idx[int(i['va'], 16)] = i
for s, i in ex['extras'].items():
    idx[int(s, 16)] = i


def fmt(va):
    i = idx.get(va)
    if i is None:
        return '0x%08x <not in TSV subset>' % va
    return '0x%08x  %s  %s %s' % (va, i['hexbytes'], i['mnemonic'], i['operands'])


# Origin chains transcribed from the contiguous TSV instruction stream.
COMMON_A = [
    0x59e54d,  # call 0x578290 -> EAX = queue popped object
    0x59e552,  # cmp eax,edi / je exit
    0x59e556,  # mov edx,[eax+0x24] -> EAX is the popped object
    0x59e55d,  # movsx ecx,[esp+0x2a]
    0x59e562,  # imul ecx,[0x89c2dc]
    0x59e569,  # movsx edx,dx
    0x59e56c,  # add ecx,edx
    0x59e56e,  # mov edx,[0xabed10] -> grid slot base
    0x59e574,  # lea ecx,[ecx+ecx*4]
    0x59e577,  # shl ecx,4
    0x59e57a,  # add ecx,edx -> indexed slot base
]
COMMON_B = [
    0x59e5c8,  # call 0x578290 -> EAX = queue popped object
    0x59e5cd,  # cmp eax,edi / je exit
    0x59e5d1,  # mov edx,[eax+0x24]
    0x59e5d8,  # movsx ecx,[esp+0x2a]
    0x59e5dd,  # imul ecx,[0x89c2dc]
    0x59e5e4,  # movsx edx,dx
    0x59e5e7,  # add ecx,edx
    0x59e5e9,  # mov edx,[0xabed10]
    0x59e5ef,  # lea ecx,[ecx+ecx*4]
    0x59e5f2,  # shl ecx,4
    0x59e5f5,  # add ecx,edx
]
EAX_CHAIN_A = [0x59e54d, 0x59e552, 0x59e556]
EAX_CHAIN_B = [0x59e5c8, 0x59e5cd, 0x59e5d1]

SITES = [
    {
        'va': '0x59e57c', 'bytes': '397138', 'base_reg': 'ECX',
        'insn': 'cmp dword ptr [ecx+0x38], esi',
        'origin': 'index_grid_slot',
        'origin_chain': COMMON_A,
        'conclusion': 'grid slot object indexed by [0xabed10]+index*80; NOT the queue popped object',
    },
    {
        'va': '0x59e581', 'bytes': '897938', 'base_reg': 'ECX',
        'insn': 'mov dword ptr [ecx+0x38], edi',
        'origin': 'index_grid_slot',
        'origin_chain': COMMON_A,
        'conclusion': 'same indexed grid slot base as 0x59e57c (clearing the slot token)',
    },
    {
        'va': '0x59e588', 'bytes': '897838', 'base_reg': 'EAX',
        'insn': 'mov dword ptr [eax+0x38], edi',
        'origin': 'queue_pop_0x578290',
        'origin_chain': EAX_CHAIN_A,
        'conclusion': 'EAX is the 0x578290 return value: queue popped object',
    },
    {
        'va': '0x59e5f7', 'bytes': '397138', 'base_reg': 'ECX',
        'insn': 'cmp dword ptr [ecx+0x38], esi',
        'origin': 'index_grid_slot',
        'origin_chain': COMMON_B,
        'conclusion': 'same indexed grid slot base in the second (esi-1) loop',
    },
    {
        'va': '0x59e5fc', 'bytes': '897938', 'base_reg': 'ECX',
        'insn': 'mov dword ptr [ecx+0x38], edi',
        'origin': 'index_grid_slot',
        'origin_chain': COMMON_B,
        'conclusion': 'clears the indexed grid slot field',
    },
    {
        'va': '0x59e603', 'bytes': '897838', 'base_reg': 'EAX',
        'insn': 'mov dword ptr [eax+0x38], edi',
        'origin': 'queue_pop_0x578290',
        'origin_chain': EAX_CHAIN_B,
        'conclusion': 'EAX is the 0x578290 return value: queue popped object',
    },
]

for s in SITES:
    va = int(s['va'], 16)
    s['origin_chain_lines'] = [fmt(v) for v in s['origin_chain']]

SENTINEL = {
    'va': '0x59e2f2',
    'bytes': '8b4838',
    'bytes_card_claim': '8b4038',
    'bytes_card_note': 'card states 8b4038; TSV/PE/Capstone all read 8b4838 (modrm 0x48 = ECX dest)',
    'insn': 'mov ecx, dword ptr [eax + 0x38]',
    'sentinel_test': [
        '0x59e2f5  cmp ecx, edi',
        '0x59e2f9  cmp ecx, 0xffff',
    ],
    'replacement': [
        '0x59e301  8b15180eaa00  mov edx, dword ptr [0xaa0e18]',
        '0x59e307  895038        mov dword ptr [eax + 0x38], edx',
    ],
    'indexed_form': '0x59e2ea  8b4c1138  mov ecx, dword ptr [ecx + edx + 0x38]',
    'scalar_form': '0x59e2f2  8b4838    mov ecx, dword ptr [eax + 0x38]  (card wrote 8b4038; data says 8b4838)',
    'aa0e18_writes': [
        {'va': i['va'], 'bytes': i['hexbytes'], 'disasm': '%s %s' % (i['mnemonic'], i['operands'])}
        for i in ex['aa0e18_writes']
    ],
    'loop_producer': '0x59e2b7  e8d49ffdff  call 0x578290',
    'conclusion': (
        '0x59e2ea reads a grid-slot local with index*80 + [0xabed10] base. '
        '0x59e2f2 reads field +0x38 of the popped object in EAX; if it is 0 or '
        '0xffff, [0xaa0e18] is written back into that field, then 0x59e30f calls '
        '0x578290 again. The two +0x38 accesses are different objects.'
    ),
}

# ---------- human readable report ----------
L = []
L.append('R293X-B 静态取证报告')
L.append('=' * 78)
L.append('exe: %s' % ver['exe'])
L.append('sha256: %s (matched=%s)' % (ver['exe_sha256'], ver['sha256_match']))
L.append('PE .text: VA=%s raw=%s size=%s' %
         (ver['pe']['text_section_va'], ver['pe']['text_pointer_to_raw_data'],
          ver['pe']['text_size_of_raw_data']))
L.append('')
L.append('1) TSV 指令逐条输出（PE 字节双验）')
for k, w in ver['windows'].items():
    L.append('--- %s ---' % k)
    L.append('指令数=%d ret=%d 早退条件跳转=%d E8直接调用=%d PE/TSV不一致=%d' %
             (w['count'], w['ret_count'], w['early_exit_count'],
              len(w['e8_direct_calls']), len(w['pe_byte_mismatches'])))
    for c in w['e8_direct_calls']:
        L.append('  E8 call %s %s -> %s (disp->%s agree=%s)' %
                 (c['va'], c['bytes'], c['target'], c['target_from_disp'], c['target_agree']))
    for i in w['instructions']:
        L.append('  %s  %s  %s  [%s]' %
                 (i['va'], i['bytes_pe'], i['disasm'],
                  'OK' if i['pe_tsv_match'] else 'MISMATCH tsv=' + i['bytes_tsv']))
    L.append('')

L.append('2) 六处 +0x38 访存基址与支配定义回溯')
for s in SITES:
    L.append('--- %s %s %s ---' % (s['va'], s['bytes'], s['insn']))
    L.append('  基址寄存器: %s' % s['base_reg'])
    L.append('  来源分类: %s' % s['origin'])
    L.append('  结论: %s' % s['conclusion'])
    for line in s['origin_chain_lines']:
        L.append('    %s' % line)
    L.append('')

L.append('3) 0x59e2c0..0x59e330 哨兵锚点与 0xaa0e18 写入点')
for i in ex['ranges']['sentinel_0x59e2c0_0x59e330']['instructions']:
    L.append('  %s  %s  %s %s' % (i['va'], i['hexbytes'], i['mnemonic'], i['operands']))
L.append('  0x59e2f2 cmp / 哨兵替换（独立字节锚点）:')
for x in SENTINEL['sentinel_test'] + SENTINEL['replacement']:
    L.append('    %s' % x)
L.append('  索引式 vs 标量式:')
L.append('    %s' % SENTINEL['indexed_form'])
L.append('    %s' % SENTINEL['scalar_form'])
L.append('  [0xaa0e18] 全局写入点（TSV 全表扫描）:')
for w in SENTINEL['aa0e18_writes']:
    L.append('    %s  %s  %s' % (w['va'], w['bytes'], w['disasm']))
L.append('  ' + SENTINEL['conclusion'])
L.append('')

L.append('4) 正反控与卡片字节差异')
for va_s, a in ver['anchors'].items():
    L.append('  正控 %s exp=%s pe=%s tsv=%s %s' %
             (va_s, a['expected_bytes'], a['pe_bytes'], a['tsv_bytes'], a['result']))
    if 'card_claim_bytes' in a:
        L.append('    卡片原文写 %s；TSV/PE/Capstone 一致为 %s（%s）。' %
                 (a['card_claim_bytes'], a['pe_bytes'], a['card_vs_data']))
nc = ver['negative_control']
L.append('  负控 %s pe=%s tsv=%s %s' %
         (nc['va'], nc['pe_bytes'], nc['tsv_bytes'], nc['result']))
L.append('  说明: %s' % nc['note'])
L.append('  Capstone 交叉验证:')
for va_s, c in ver['capstone_corroboration'].items():
    L.append('    %s %s %s' % (va_s, c['bytes'], c['disasm']))
L.append('')
L.append('  总自检: PASS=%d FAIL=%d（FAIL 1 项为卡片字节字面值 8b4038 与二进制 8b4838 不符，非数据损坏）' %
         (ver['selfcheck']['PASS'], ver['selfcheck']['FAIL']))
for c in ver['selfcheck']['details']:
    L.append('    [%s] %s :: %s' % (c['result'], c['name'], c['detail']))
L.append('')
L.append('结论：0x59e533 之后 6 处 +0x38 访存中，4 处（0x59e57c/0x59e581/0x59e5f7/0x59e5fc）')
L.append('基址为 ECX = [0xabed10] + index*80，作用于 0x59e2ea 索引网格槽对象；')
L.append('2 处（0x59e588/0x59e603）基址为 EAX = 0x578290 返回值，作用于队列弹出对象；')
L.append('0x59e2f2 的标量 [eax+0x38] 及其 0/0xffff 哨兵替换作用于 EAX 指向的队列弹出对象，')
L.append('与索引式 [ecx+edx+0x38] 不是同一对象。无静态不可判项。')

with open(os.path.join(OUTDIR, 'report.txt'), 'w', encoding='utf-8') as f:
    f.write('\n'.join(L) + '\n')

# ---------- summary.json ----------
summary = {
    'exe_sha256': ver['exe_sha256'],
    'window_start': '0x59e533',
    'window_end': '0x59e62f',
    'insn_count': ver['windows']['window_0x59e533_0x59e62f']['count'],
    'ret_count': ver['windows']['window_0x59e533_0x59e62f']['ret_count'],
    'early_exit_count': ver['windows']['window_0x59e533_0x59e62f']['early_exit_count'],
    'e8_direct_calls': ver['windows']['window_0x59e533_0x59e62f']['e8_direct_calls'],
    'pe_byte_mismatches': ver['windows']['window_0x59e533_0x59e62f']['pe_byte_mismatches'],
    'plus38_sites': [
        {
            'va': s['va'], 'bytes': s['bytes'], 'base_reg': s['base_reg'],
            'origin': s['origin'], 'origin_chain': s['origin_chain_lines'],
            'conclusion': s['conclusion'],
        }
        for s in SITES
    ],
    'sentinel_anchor': SENTINEL,
    'positive_controls': ver['positive_controls'],
    'capstone_corroboration': ver['capstone_corroboration'],
    'card_byte_discrepancy': {
        'va': '0x59e2f2', 'card_claim': '8b4038',
        'tsv_pe_capstone': '8b4838',
        'note': 'literal byte in card does not match the binary; all three independent sources agree on 8b4838',
    },
    'negative_control': ver['negative_control'],
    'selfcheck': {
        'PASS': ver['selfcheck']['PASS'],
        'FAIL': ver['selfcheck']['FAIL'],
        'details': ver['selfcheck']['details'],
    },
    'verdict': (
        'grid_slot=4 sites (0x59e57c,0x59e581,0x59e5f7,0x59e5fc); '
        'queue_pop=2 sites (0x59e588,0x59e603); statically_undetermined=0'
    ),
}
with open(os.path.join(OUTDIR, 'summary.json'), 'w', encoding='utf-8') as f:
    json.dump(summary, f, indent=2, ensure_ascii=False)

print('[report] wrote report.txt (%d lines) and summary.json' % len(L))
print('[report] window insn_count=%d ret=%d early_exit=%d' %
      (summary['insn_count'], summary['ret_count'], summary['early_exit_count']))
for s in SITES:
    print('[report] site %s %s base=%s origin=%s' %
          (s['va'], s['bytes'], s['base_reg'], s['origin']))
print('[report] verdict=%s' % summary['verdict'])
print('[report] selfcheck PASS=%d FAIL=%d' %
      (ver['selfcheck']['PASS'], ver['selfcheck']['FAIL']))
