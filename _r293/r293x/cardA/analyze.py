#!/usr/bin/env python3
"""R293X-A step 2: reconstruct offsets/gaps, trace objects, emit report + summary."""
import json, os, re
OUT = os.path.dirname(os.path.abspath(__file__))
ev = json.load(open(os.path.join(OUT, 'evidence.json')))
init = ev['init']; calls = ev['calls']; func = ev['func585d']['instrs']
EXPECTED_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
OBJ_STRIDE = 0x50
MEM = re.compile(r'\[(?:eax|ecx|edx|ebx|esi|edi|ebp)(?: \+ (0x[0-9a-f]+|\d+))?\]')
WIDTH = {'byte': 1, 'word': 2, 'dword': 4}

def mem_write(ins):
    """Return (disp, width) if ins writes a memory destination with register base."""
    op = ins['op']
    if 'ptr [' not in op or ',' not in op:
        return None
    dst = op.split(',', 1)[0]
    if 'ptr [' not in dst:
        return None
    m = MEM.search(dst)
    if not m:
        return None
    disp = int(m.group(1), 16) if m.group(1) else 0
    w = next((WIDTH[t] for t in WIDTH if dst.startswith(t + ' ptr')), None)
    return (disp, w) if w else None

def bytes_written(ins):
    mw = mem_write(ins)
    return set(range(mw[0], mw[0]+mw[1])) if mw else set()

# ---- initializer write union / gaps over one 0x50-byte object ----
union = set(); writes = []
for ins in init:
    bs = bytes_written(ins)
    if bs:
        writes.append({'va': hex(ins['va']), 'bytes': ins['pe_bytes'],
                       'disasm': ins['mn'] + ' ' + ins['op'],
                       'disp': hex(min(bs)), 'width': len(bs)})
        union |= bs
gap = set(range(0, OBJ_STRIDE)) - union

# ---- object register provenance, backward slice of the ecx assignment ----
# rebuild ordered global instruction list from context windows (global idx in rec)
CTX = {}
for c in calls:
    for r in c['before30'] + [c['call_site']] + c['after30']:
        CTX[r['va']] = r
ALL = [CTX[k] for k in sorted(CTX)]
POS = {r['va']: n for n, r in enumerate(ALL)}

def reg_source(call_ins):
    ci = POS[call_ins['va']]
    chain = []
    target = 'ecx'
    for k in range(ci-1, max(-1, ci-45), -1):
        r = ALL[k]
        if r['mn'] != 'mov':
            continue
        m = re.match(r'^(\w+),\s*(\w+)$', r['op'])
        if m and m.group(1) == target:
            src = m.group(2)
            chain.append({'va': hex(r['va']), 'bytes': r['pe_bytes'],
                          'ins': r['mn'] + ' ' + r['op']})
            if src == 'eax':
                # walk back to nearest call whose result is eax, skipping flags ops
                q = k-1
                while q >= 0 and ALL[q]['mn'] in ('cmp','test','jne','je','jl','jle','jg','jge','jmp'):
                    q -= 1
                if q >= 0 and ALL[q]['mn'] == 'call':
                    chain.append({'va': hex(ALL[q]['va']), 'bytes': ALL[q]['pe_bytes'],
                                  'ins': ALL[q]['mn'] + ' ' + ALL[q]['op'],
                                  'note': 'allocator returns object base in eax'})
                    break
            target = src
            if len(chain) >= 5:
                break
    return chain

callers = []
for c in calls:
    cs = c['call_site']
    post = c['after30'][:20]
    pw = []
    for r in post:
        mw = mem_write(r)
        if mw:
            pw.append({'va': hex(r['va']), 'bytes': r['pe_bytes'],
                       'disasm': r['mn']+' '+r['op'], 'disp': hex(mw[0]),
                       'width': mw[1]})
    gap_hits = [p for p in pw if any((int(p['disp'], 16)+i) in gap for i in range(p['width']))]
    callers.append({
        'va': hex(cs['va']), 'call_site': hex(cs['va']),
        'call_bytes': cs['pe_bytes'], 'call_disasm': cs['mn']+' '+cs['op'],
        'obj_reg_source': reg_source(cs),
        'post_call_writes': pw, 'post_call_gap_writes': gap_hits,
        'before30': c['before30'], 'after30': c['after30'],
    })

# ---- 0x585d4e cluster specific checks ----
fwrites = []
for r in func:
    mw = mem_write(r)
    if mw:
        fwrites.append({'va': hex(r['va']), 'bytes': r['pe_bytes'],
                        'disasm': r['mn']+' '+r['op'], 'disp': hex(mw[0]), 'width': mw[1]})
fgap = [w for w in fwrites if any((int(w['disp'], 16)+i) in gap for i in range(w['width']))]
alt_writes = [mem_write(r) for r in ev['alt_ctor']]
alt_has_writes = any(alt_writes)

# ---- self checks ----
sc = []
def chk(name, cond, detail):
    sc.append({'name': name, 'status': 'PASS' if cond else 'FAIL', 'detail': detail})

chk('exe_sha256', ev['exe_sha256'] == EXPECTED_SHA, ev['exe_sha256'])
chk('init_instruction_count_28', len(init) == 28, 'count=%d' % len(init))
chk('init_last_is_ret_c3', init[-1]['mn'] == 'ret' and init[-1]['pe_bytes'] == 'c3',
    'va=%s bytes=%s' % (hex(init[-1]['va']), init[-1]['pe_bytes']))
z38 = [r for r in init if r['va'] == 0x58bdef]
chk('zero_at_plus_0x38', bool(z38) and z38[0]['pe_bytes'] == '894838' and z38[0]['op'].endswith('0x38], ecx'),
    'va=58bdef bytes=%s disasm=%s' % (z38[0]['pe_bytes'], z38[0]['mn']+' '+z38[0]['op']) if z38 else 'missing')
p4a = [r for r in init if r['va'] == 0x58be0e]
chk('one_at_plus_0x4a', bool(p4a) and p4a[0]['pe_bytes'] == 'c6404a01',
    'va=58be0e bytes=%s disasm=%s' % (p4a[0]['pe_bytes'], p4a[0]['mn']+' '+p4a[0]['op']) if p4a else 'missing')
chk('gap_set_exact', gap == {4,5,6,7,0x4c,0x4d,0x4e,0x4f},
    'gap=%s' % sorted(hex(x) for x in gap))
chk('callers_count_4', len(calls) == 4, [hex(c['call_site']['va']) for c in calls])
neg = ev['negative_control']
chk('negative_control_isolated', neg['va'] == 0x5f1966 and neg['pe_bytes'] == '8b4e38'
    and not (0x58bdc0 <= neg['va'] <= init[-1]['va']),
    'va=%s bytes=%s disasm=%s outside_init=%s' % (hex(neg['va']), neg['pe_bytes'],
        neg['mn']+' '+neg['op'], not (0x58bdc0 <= neg['va'] <= init[-1]['va'])))
d4 = next(c for c in callers if c['call_site'] == '0x585d4e')
chk('585d4e_no_post_call_gap_write_in_20', len(d4['post_call_gap_writes']) == 0,
    'post_call_writes=%s gap_writes=%d' % (
        [(w['va'], w['disasm']) for w in d4['post_call_writes']], len(d4['post_call_gap_writes'])))
chk('585d4e_function_no_gap_write', len(fgap) == 0,
    'func=%s..%s instrs=%d gap_writes=%d' % (hex(ev['func585d']['entry']),
        hex(ev['func585d']['ret']), ev['func585d']['count'], len(fgap)))
chk('alt_helper_no_field_writes', not alt_has_writes,
    '0x58c2c0 instrs=%d writes=%s' % (len(ev['alt_ctor']), alt_writes))
chk('tsv_pe_bytes_agree_init', all(r['tsv_bytes'] == r['pe_bytes'] for r in init),
    'all %d init instructions byte-identical' % len(init))

# ---- report ----
L = []
def w(s=''):
    L.append(s)
w('R293X-A 静态取证报告 / card A')
w('EXE sha256: ' + ev['exe_sha256'])
w('.text image base: %s  raw ptr: %s  virtual size: %s' % (
    hex(ev['text_base']), hex(ev['text_raw_ptr']), hex(ev['text_virtual_size'])))
w('TSV total instructions: %d' % ev['insn_total'])
w('')
w('== 1. 0x58bdc0 函数体（PE 原始字节 + TSV 反汇编，%d 条）==' % len(init))
for r in init:
    w('%s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
w('')
w('== 2. E8 直接调用者（全 TSV 扫描，计数 %d）==' % len(calls))
w('caller VAs: ' + ', '.join(hex(c['call_site']['va']) for c in calls))
for c in callers:
    w('')
    w('-- caller %s  bytes=%s  %s' % (c['call_site'], c['call_bytes'], c['call_disasm']))
    w('   object register provenance (backward slice):')
    for t in c['obj_reg_source']:
        w('     %s  %s  %s%s' % (t['va'], t['bytes'], t['ins'],
                                '  [' + t['note'] + ']' if 'note' in t else ''))
    w('   post-call 20 instructions field writes: %d' % len(c['post_call_writes']))
    for p in c['post_call_writes']:
        w('     %s  %s  %s  disp=%s width=%d%s' % (p['va'], p['bytes'], p['disasm'],
            p['disp'], p['width'], '  GAP-HIT' if p in c['post_call_gap_writes'] else ''))
    w('   before 30 instructions:')
    for r in c['before30']:
        w('     %s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
    w('   call site:')
    w('     %s  %s  %s %s' % (c['call_site'], c['call_bytes'], 'call', '0x58bdc0'))
    w('   after 30 instructions:')
    for r in c['after30']:
        w('     %s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
w('')
w('== 3. 0x585d4e 调用簇所在函数全展开 ==')
w('entry=%s  next ret=%s  instruction count=%d' % (hex(ev['func585d']['entry']),
    hex(ev['func585d']['ret']), ev['func585d']['count']))
for r in func:
    w('%s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
w('function field writes: %d' % len(fwrites))
for x in fwrites:
    w('  %s  %s  %s  disp=%s width=%d%s' % (x['va'], x['bytes'], x['disasm'], x['disp'],
        x['width'], '  GAP-HIT' if x in fgap else ''))
w('function writes touching gap bytes: %d' % len(fgap))
w('')
w('alternate helper 0x58c2c0 (called at 0x585d7d on the other branch):')
for r in ev['alt_ctor']:
    w('%s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
w('field writes in 0x58c2c0: %s' % alt_writes)
w('allocator 0x7c8e17 head:')
for r in ev['alloc']:
    w('%s  %s  %s %s' % (hex(r['va']), r['pe_bytes'], r['mn'], r['op']))
w('')
w('== 4. 写偏移并集与缺口（对象 stride 0x50）==')
w('write instructions: %d' % len(writes))
for x in writes:
    w('  %s  %s  %s  disp=%s width=%d' % (x['va'], x['bytes'], x['disasm'], x['disp'], x['width']))
w('offset union (%d distinct byte offsets): %s' % (len(union),
    ' '.join(hex(x) for x in sorted(union))))
w('gap set (%d byte offsets): %s' % (len(gap), ' '.join(hex(x) for x in sorted(gap))))
w('')
w('== 5. 正反控 ==')
for s in sc:
    w('%s  %s  %s' % (s['status'], s['name'], json.dumps(s['detail'], ensure_ascii=False)))
w('PASS=%d FAIL=%d' % (sum(s['status']=='PASS' for s in sc), sum(s['status']=='FAIL' for s in sc)))
w('')
w('== 6. 结论 ==')
w('4 个直接调用者全部由 call 0x7c8e17 以 ecx*0x50 字节分配所得堆基址装配 ecx；')
w('0x585d4e 中对象链为 [0x89c2dc]^2 * 0x50 -> push -> call 0x7c8e17 -> eax -> ebx -> esi -> ecx，')
w('随后 add esi,0x50 循环逐元素调用 0x58bdc0。')
w('0x58bdc0 写 %d/0x50 字节，缺口 %s。' % (len(union), ' '.join(hex(x) for x in sorted(gap))))
w('0x585d4e 调用点后 20 条指令内对同一对象无 +0x04..0x07 或 +0x4c..0x4f 写入；')
w('所在函数 %s..%s 全段亦无缺口写。' % (hex(ev['func585d']['entry']), hex(ev['func585d']['ret'])))
w('唯一后写 c6404a01 位于另一分支 (global != 0)，且目标 eax 来自 0x58c2c0 指针运算助手，')
w('该助手不含任何字段写，写的是 +0x4a 而非缺口。')
w('因此该簇缺口字节在静态可见范围内保持未初始化；其它函数后续是否写入，静态不可判。')
txt = '\n'.join(L) + '\n'
assert '`' not in txt, 'backtick in report'
open(os.path.join(OUT, 'report.txt'), 'w').write(txt)
summary = {
    'exe_sha256': ev['exe_sha256'],
    'text_base': hex(ev['text_base']), 'text_raw_ptr': hex(ev['text_raw_ptr']),
    'insn_total': ev['insn_total'],
    'callers': [{k: c[k] for k in ('va','call_site','call_bytes','call_disasm','obj_reg_source',
                                  'post_call_writes','post_call_gap_writes')} for c in callers],
    'call_count': len(calls), 'known_callers': ['0x578ea7','0x57a109','0x5856ff','0x585d4e'],
    'offset_union': sorted(hex(x) for x in union),
    'offset_union_count': len(union), 'gap_set': [hex(x) for x in sorted(gap)],
    'gap_count': len(gap), 'object_stride': hex(OBJ_STRIDE),
    'init_instr_count': len(init), 'init_ret': {'va': hex(init[-1]['va']), 'bytes': init[-1]['pe_bytes']},
    'func_585d4e': {'entry': hex(ev['func585d']['entry']), 'ret': hex(ev['func585d']['ret']),
                    'instr_count': ev['func585d']['count'], 'field_writes': fwrites,
                    'gap_writes': fgap},
    'alt_helper_0x58c2c0': {'instr_count': len(ev['alt_ctor']), 'field_writes': alt_writes},
    'negative_control': {'va': hex(neg['va']), 'bytes': neg['pe_bytes'],
                         'disasm': neg['mn']+' '+neg['op']},
    'selfcheck': {'PASS': sum(s['status']=='PASS' for s in sc),
                  'FAIL': sum(s['status']=='FAIL' for s in sc), 'details': sc},
    'conclusion': '0x585d4e 对象来自 call 0x7c8e17 的 0x50 字节/元素堆分配；call 后 20 条及所在函数全段无缺口写；缺口静态保持未初始化。',
}
json.dump(summary, open(os.path.join(OUT, 'summary.json'), 'w'), indent=2, ensure_ascii=False)
print('analyze.py OK union=%d gap=%d callers=%d PASS=%d FAIL=%d report_lines=%d' % (
    len(union), len(gap), len(calls), summary['selfcheck']['PASS'],
    summary['selfcheck']['FAIL'], len(L)))
for s in sc:
    print(' ', s['status'], s['name'], json.dumps(s['detail'], ensure_ascii=False)[:180])
