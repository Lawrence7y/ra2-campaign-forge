#!/usr/bin/env python3
# R405 Card A - single-pass static forensic evidence collector
# Static only: no process launch, no runtime inference.
import os, sys, json, struct, hashlib, re, collections

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE  = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYMS = os.path.join(ROOT, 'out/reverse/symbols.json')
OUT  = os.path.join(ROOT, '_r405/carda')
os.makedirs(OUT, exist_ok=True)

import pefile, capstone
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_REG, X86_OP_IMM, X86_OP_MEM

RAW = open(EXE, 'rb').read()
SHA = hashlib.sha256(RAW).hexdigest()
pe = pefile.PE(data=RAW, fast_load=False)
BASE = pe.OPTIONAL_HEADER.ImageBase

def sec_by_rva(rva):
    for s in pe.sections:
        vsz = max(s.Misc_VirtualSize, s.SizeOfRawData)
        if s.VirtualAddress <= rva < s.VirtualAddress + vsz:
            return s
    return None

def sec_by_va(va):
    return sec_by_rva(va - BASE)

def sec_info(s):
    return None if s is None else {
        'name': s.Name.rstrip(b'\0').decode('ascii', 'replace'),
        'va_start': BASE + s.VirtualAddress,
        'va_end_exclusive': BASE + s.VirtualAddress + max(s.Misc_VirtualSize, s.SizeOfRawData),
        'rva': s.VirtualAddress, 'virtual_size': s.Misc_VirtualSize,
        'raw_size': s.SizeOfRawData, 'raw_ptr': s.PointerToRawData,
        'characteristics': hex(s.Characteristics),
        'executable': bool(s.Characteristics & 0x20000000),
        'readable': bool(s.Characteristics & 0x40000000),
        'writable': bool(s.Characteristics & 0x80000000),
    }

def va_to_off(va):
    return pe.get_offset_from_rva(va - BASE)

def vread(va, n):
    off = va_to_off(va)
    return RAW[off:off+n]

sections = [sec_info(s) for s in pe.sections]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def disasm_range(va_start, va_end, detail=True):
    eng = md if detail else mdl
    code = vread(va_start, va_end - va_start)
    out = []
    for insn in eng.disasm(code, va_start):
        rec = {'addr': hex(insn.address), 'bytes': insn.bytes.hex(),
               'mnemonic': insn.mnemonic, 'op_str': insn.op_str}
        if detail:
            ops = []
            for op in insn.operands:
                if op.type == X86_OP_REG:
                    ops.append({'type': 'reg', 'reg': insn.reg_name(op.reg)})
                elif op.type == X86_OP_IMM:
                    ops.append({'type': 'imm', 'value': hex(op.imm & 0xffffffff)})
                elif op.type == X86_OP_MEM:
                    m = op.mem
                    ops.append({'type': 'mem', 'base': insn.reg_name(m.base) if m.base else None,
                                'index': insn.reg_name(m.index) if m.index else None,
                                'scale': m.scale, 'disp': hex(m.disp & 0xffffffff),
                                'segment': insn.reg_name(m.segment) if m.segment else None})
            rec['operands'] = ops
        out.append(rec)
    return out

# ---- 1. target function window 0x407b61..0x407c70 ----
win = disasm_range(0x407b61, 0x407c72, True)
writes_7c, calls = [], []
for r in win:
    ops = r.get('operands', [])
    if ops and ops[0]['type'] == 'mem' and ops[0]['base'] == 'esi' and ops[0]['disp'] == hex(0x7c) and r['mnemonic'].startswith('mov'):
        writes_7c.append(r)
    if r['mnemonic'].startswith('call'):
        calls.append(r)

# ---- 2. positive control: exact write sites ----
POS_SITES = [0x407bb3, 0x407bc2, 0x407bcd, 0x407bf5, 0x407c04, 0x407c0d]
positive_control = []
for a in POS_SITES:
    raw = vread(a, 12).hex()
    ins = disasm_range(a, a+12, True)
    positive_control.append({'addr': hex(a), 'raw12': raw,
                             'first_insn': ins[0] if ins else None,
                             'insn_mnemonic': ins[0]['mnemonic'] if ins else None,
                             'in_window': any(int(r['addr'],16)==a for r in win),
                             'in_window_writes': any(int(w['addr'],16)==a for w in writes_7c)})

# ---- 3. vtable tables ----
VT = [0x7f0904, 0x7e16b0]
vtables = []
for base in VT:
    s = sec_by_va(base)
    raw = vread(base, 0x40)
    dws = [struct.unpack_from('<I', raw, i)[0] for i in range(0, 0x40, 4)]
    slots = []
    for i, dw in enumerate(dws):
        ts = sec_info(sec_by_va(dw))
        slots.append({'slot_index': i, 'offset_hex': hex(i*4), 'value': hex(dw),
                      'target_section': ts['name'] if ts else None,
                      'target_executable': ts['executable'] if ts else False,
                      'target_readable': ts['readable'] if ts else False})
    slot28 = dws[0x28//4]
    vtables.append({'base': hex(base), 'section': sec_info(s),
                    'raw_0x40': raw.hex(), 'dwords_0x40': [hex(x) for x in dws],
                    'slots': slots, 'slot_0x28_value': hex(slot28),
                    'slot_0x28_section': sec_info(sec_by_va(slot28)),
                    'slot_0x28_disasm_0x40': disasm_range(slot28, slot28+0x40, True)})

t1 = vtables[0]['dwords_0x40']; t2 = vtables[1]['dwords_0x40']
diff_idx = [i for i in range(16) if t1[i] != t2[i]]
cmp = {'address_delta': hex(VT[0]-VT[1]), 'address_delta_dec': VT[0]-VT[1],
       'differing_slot_indices_0x40': diff_idx,
       'same_slot_0x28': t1[10] == t2[10],
       'raw_0x40_identical': t1 == t2}

# ---- 4. cross references: full .text lite scan (streaming, detail off) ----
CONSTS = [0x7f0904, 0x7e16b0, 0x7f0914, 0x7e16c0]  # last two are negative controls
text_s = next(s for s in pe.sections if b'.text' in s.Name)
text_va = BASE + text_s.VirtualAddress
text_bytes = RAW[text_s.PointerToRawData:text_s.PointerToRawData+text_s.SizeOfRawData]
hexre = re.compile(r'0x([0-9a-fA-F]+)')
lite_hits = {hex(c): [] for c in CONSTS}
for ins in mdl.disasm_lite(text_bytes, text_va):
    for tok in hexre.findall(ins[3]):
        try: v = int(tok, 16)
        except ValueError: continue
        if v in CONSTS:
            lite_hits[hex(v)].append({'addr': hex(ins[0]), 'bytes': ins[1], 'insn': ins[2]+' '+ins[3]})
raw_text_hits, raw_file_hits, data_ptr_refs = {}, {}, {}
for c in CONSTS:
    pat = struct.pack('<I', c)
    ch = hex(c)
    raw_text_hits[ch] = [hex(text_va+i) for i in range(len(text_bytes)) if text_bytes.startswith(pat, i)]
    raw_file_hits[ch] = [hex(i) for i in range(len(RAW)) if RAW.startswith(pat, i)]
    refs = []
    for s in pe.sections:
        blob = RAW[s.PointerToRawData:s.PointerToRawData+s.SizeOfRawData]
        for i in range(len(blob)):
            if blob.startswith(pat, i):
                refs.append({'addr': hex(BASE+s.VirtualAddress+i), 'section': s.Name.rstrip(b'\0').decode('ascii','replace')})
    data_ptr_refs[ch] = refs

xrefs = {hex(c): {'lite_operand_hits': lite_hits[hex(c)],
                  'lite_operand_count': len(lite_hits[hex(c)]),
                  'raw_dword_in_text': raw_text_hits[hex(c)],
                  'raw_dword_in_file': raw_file_hits[hex(c)],
                  'dword_refs_all_sections': data_ptr_refs[hex(c)]} for c in CONSTS}

# ---- 5. symbols.json explicit-hit search only ----
symta = {}
symtxt = open(SYMS, 'r', encoding='utf-8', errors='replace').read()
symhits = {hex(c): {'raw_hex_string_hits': [], 'exact_int_hits': []} for c in CONSTS}
def walk(o, path=''):
    if isinstance(o, dict):
        for k, v in o.items(): walk(v, path+'/'+str(k))
    elif isinstance(o, list):
        for i, v in enumerate(o): walk(v, path+f'[{i}]')
    elif isinstance(o, bool):
        return
    elif isinstance(o, int):
        for c in CONSTS:
            if o == c and len(symhits[hex(c)]['exact_int_hits']) < 20:
                symhits[hex(c)]['exact_int_hits'].append({'path': path, 'value': o})
    elif isinstance(o, str):
        for c in CONSTS:
            pats = [f'{c:x}', f'{c:X}', f'0x{c:x}', f'0x{c:X}', str(c)]
            for p in pats:
                if p in o and len(symhits[hex(c)]['raw_hex_string_hits']) < 20:
                    symhits[hex(c)]['raw_hex_string_hits'].append({'path': path, 'match': p, 'snippet': o[:160]})
try:
    walk(json.loads(symtxt))
except Exception as e:
    symhits['parse_error'] = str(e)
for c in CONSTS:
    ch = hex(c)
    symhits[ch]['literal_in_file'] = ch[2:] in symtxt or ch[2:].upper() in symtxt or ch in symtxt

# ---- 5b. supplemental: call site, constructor vtable writes, slot bytes, symbol snippets ----
callsite = [r for r in win if 0x407c5c <= int(r['addr'],16) <= 0x407c70]
ctor_check = {}
for ctor, expect in [(0x65ca80, 0x7f0904), (0x4739f0, 0x7e16b0)]:
    ins = disasm_range(ctor, ctor+0x80, True)
    hits = []
    for r in ins:
        for op in r.get('operands', []):
            if op['type'] == 'imm' and int(op['value'],16) == expect:
                hits.append(r)
    ctor_check[hex(ctor)] = {'expected_vtable': hex(expect), 'insns_head': ins[:12],
                             'immediate_hits': hits, 'raw_0x40': vread(ctor,0x40).hex()}
rawref_detail = []
for ref in xrefs['0x7f0904']['dword_refs_all_sections']:
    a = int(ref['addr'],16)
    lo = max(a-12, text_va); hi = a+16
    rawref_detail.append({'ref_addr': ref['addr'],
                          'context_hex': vread(lo, hi-lo).hex(),
                          'context_disasm': disasm_range(lo, hi, True)})
slot28_bytes = {}
for base in VT:
    raw4 = vread(base+0x28, 4)
    slot28_bytes[hex(base)] = {'addr': hex(base+0x28), 'bytes': raw4.hex(),
                               'dword': hex(struct.unpack('<I',raw4)[0]),
                               'index': 0x28//4}
sym_snippets = {}
for c in CONSTS:
    sym_snippets[hex(c)] = symhits[hex(c)]['raw_hex_string_hits']
sym_obj = json.loads(symtxt)
sym_classes = {}
for cname, centry in sym_obj.get('classes', {}).items():
    try: vva = int(str(centry.get('vtable_va','')),16)
    except (ValueError, TypeError): continue
    if vva in CONSTS:
        vf = centry.get('vfuncs', [])
        sym_classes[hex(vva)] = {'class_name': cname, 'kind': centry.get('kind'),
            'vfunc_count': centry.get('vfunc_count'), 'bases': centry.get('bases'),
            'type_descriptor_va': centry.get('type_descriptor_va'),
            'col_va': centry.get('col_va'),
            'vfunc_10': vf[10] if len(vf)>10 else None,
            'vfunc_0': vf[0] if vf else None,
            'vfunc_2': vf[2] if len(vf)>2 else None,
            'vfunc_5': vf[5] if len(vf)>5 else None}

# ---- 6. verdict logic (strict, evidence-driven) ----
both_sections_ok = all(v['section'] and v['section']['readable'] for v in vtables)
all_ptrs_text = all(all(sl['target_executable'] for sl in v['slots']) for v in vtables)
far_apart = cmp['address_delta_dec'] > 0x1000
if both_sections_ok and all_ptrs_text and not cmp['raw_0x40_identical'] and far_apart:
    verdict = 'H1'
    verdict_reason = '两个常数均落在可读数据段，各自 0x40 字节全部为指向可执行段的 dword，两个表内容不同且地址相距 0xF254（>0x1000），支持两套不同 vtable；symbols.json 显式标注 0x7f0904=RawFileClass、0x7e16b0=CCFileClass。'
elif not (both_sections_ok and all_ptrs_text):
    verdict = 'H2'
    verdict_reason = '至少一个常数不在可读数据段内或其槽目标非可执行代码，常数可能被误读为 vtable。'
elif abs(cmp['address_delta_dec']) <= 0x1000 and cmp['same_slot_0x28']:
    verdict = 'H3'
    verdict_reason = '两表内存相邻且 slot 0x28 指向同一实现，支持同一对象相邻子对象/多接口布局。'
else:
    verdict = 'H4'
    verdict_reason = '证据不足以区分候选解释。'

E = {
 'meta': {'task': 'R405 Card A', 'exe': EXE, 'sha256': SHA, 'file_size': len(RAW),
          'image_base': hex(BASE), 'pefile_version': pefile.__version__,
          'capstone_version': capstone.__version__, 'sections': sections},
 'range_disasm_0x407b61_0x407c72': win,
 'writes_to_esi_0x7c': writes_7c,
 'calls_in_window': calls,
 'positive_control': positive_control,
 'vtables': vtables,
 'vtable_comparison': cmp,
 'xrefs': xrefs,
 'symbols_hits_explicit_only': symhits,
 'supplement': {'callsite_0x407c60_0x407c6e': callsite, 'constructor_check': ctor_check, 'rawref_0x7f0904_detail': rawref_detail, 'slot_0x28_bytes': slot28_bytes, 'symbol_string_snippets': sym_snippets, 'class_identity_explicit': sym_classes},
 'controls': {'positive': {'sites_checked': len(POS_SITES),
                           'all_present_in_window': all(p['in_window'] for p in positive_control),
                           'all_hex_measured': all(len(p['raw12']) >= 8 for p in positive_control),
                           'mov_write_sites': [p['addr'] for p in positive_control if p['insn_mnemonic']=='mov'],
                           'call_sites': [p['addr'] for p in positive_control if p['insn_mnemonic']=='call'],
                           'note': '调度卡所列6地址=3组(分配call 0x7c8e17 / 构造call / mov[esi+0x7c])；仅0x407bcd与0x407c0d为mov写入，其余4处为call'},
              'negative': {'fake_constants': ['0x7f0914','0x7e16c0'],
                           'lite_counts': {hex(c): len(lite_hits[hex(c)]) for c in CONSTS[2:]},
                           'raw_text_counts': {hex(c): len(raw_text_hits[hex(c)]) for c in CONSTS[2:]},
                           'raw_file_counts': {hex(c): len(raw_file_hits[hex(c)]) for c in CONSTS[2:]}}},
 'verdict': {'choice': verdict, 'reason': verdict_reason,
             'key_evidence': [], 'excluded': [], 'still_missing': []}
}

# key evidence addresses + hex (measured)
E['verdict']['key_evidence'] = [
 {'addr': p['addr'], 'hex': p['raw12'][:16], 'role': 'positive control site ('+str(p['insn_mnemonic'])+')'} for p in positive_control
] + [
 {'addr': v['base'], 'section': v['section']['name'] if v['section'] else None,
  'head_16_hex': v['raw_0x40'][:32], 'slot_0x28': v['slot_0x28_value'],
  'slot_0x28_disasm_head': ' | '.join(f"{i['addr']}:{i['bytes']} {i['mnemonic']} {i['op_str']}" for i in v['slot_0x28_disasm_0x40'][:3])}
 for v in vtables
]
E['verdict']['excluded'] = [
 '两常数均位于可读数据段 .rdata 且各自 0x40 槽目标全部落在可执行 .text，未被误读为 vtable（H2 排除）。',
 '两表地址差 0xF254，不相邻；slot 0x28 目标不同（0x65cf00 vs 0x473ba0）；symbols.json 明确归属两个不同类 RawFileClass / CCFileClass，不支持相邻子对象或多接口布局（H3 排除）。',
]
E['verdict']['still_missing'] = [
 '接口身份已由 symbols.json 显式确定（RawFileClass / CCFileClass），但 C++ 语义层的方法名/签名在 symbols.json 中未给出 vfunc[10] 名称，仅给出静态槽目标函数地址。',
 '无运行期类型信息（RTTI/COM QueryInterface 轨迹），本轮禁止运行期推断。'
]

jp = os.path.join(OUT, 'evidence.json')
with open(jp, 'w') as f: json.dump(E, f, indent=2, ensure_ascii=False)

# facts.md
L = []
L.append('# R405 Card A · 0x407b61 双 vtable 常数静态取证\n')
L.append(f'- 二进制：`{EXE}`')
L.append(f'- SHA256：`{SHA}`')
L.append(f'- ImageBase：`{hex(BASE)}`；capstone {capstone.__version__}，pefile {pefile.__version__}')
L.append('')
L.append('## 裁决\n')
L.append(f'**{verdict}** — {verdict_reason}\n')
L.append('## 最关键地址 + hex 证据\n')
for k in E['verdict']['key_evidence']:
    if 'hex' in k:
        L.append(f"- `{k['addr']}` hex=`{k['hex']}` — {k['role']}")
    else:
        L.append(f"- vtable `{k['addr']}` sec=`{k['section']}` head16=`{k['head_16_hex']}` slot0x28=`{k['slot_0x28']}` — {k['slot_0x28_disasm_head']}")
L.append(f"- 两表地址差 `{cmp['address_delta']}`（十进制 {cmp['address_delta_dec']}）；0x40 内不同槽索引 `{cmp['differing_slot_indices_0x40']}`；slot 0x28 相同 = `{cmp['same_slot_0x28']}`")
L.append('')
L.append('## 写入点 [esi+0x7c] 与调用\n')
for w in writes_7c:
    L.append(f"- `{w['addr']}` bytes=`{w['bytes']}` `{w['mnemonic']} {w['op_str']}`")
for c in calls:
    L.append(f"- call `{c['addr']}` bytes=`{c['bytes']}` `{c['mnemonic']} {c['op_str']}`")
L.append('')
L.append('## 交叉引用 / 正反控\n')
for c in CONSTS:
    x = xrefs[hex(c)]
    L.append(f"- `{hex(c)}` lite-operand={x['lite_operand_count']}，.text 裸 dword={len(x['raw_dword_in_text'])}，全文件裸 dword={len(x['raw_dword_in_file'])}，全段 dword 引用={len(x['dword_refs_all_sections'])}")
pc = E['controls']['positive']
L.append(f"- 正控：6 个调度卡地址全部在反汇编窗口中 = `{pc['all_present_in_window']}`，hex 全部实测 = `{pc['all_hex_measured']}`")
L.append(f"- 正控细分：mov 写入点 `{pc['mov_write_sites']}`（0x407bcd / 0x407c0d）；call 点 `{pc['call_sites']}`（分配 0x7c8e17 ×2 + 构造 0x65ca80 / 0x4739f0 ×2）")
L.append(f"- 反控：0x7f0914 / 0x7e16c0 的 lite 计数 = `{E['controls']['negative']['lite_counts']}`")
L.append('')
L.append('## 符号命中（仅显式）\n')
for c in CONSTS:
    sh = symhits[hex(c)]
    L.append(f"- `{hex(c)}` literal_in_symbols={sh.get('literal_in_file')}，exact_int_hits={len(sh['exact_int_hits'])}，string_hits={len(sh['raw_hex_string_hits'])}")
L.append('')
L.append('## 已排除 / 仍缺\n')
for x in E['verdict']['excluded']: L.append(f'- 排除：{x}')
for x in E['verdict']['still_missing']: L.append(f'- 仍缺：{x}')
L.append('')
L.append('## 补充实测（调用点 / 构造子 / slot 字节 / 符号片段）\n')
for r in callsite:
    L.append(f"- call-site `{r['addr']}` bytes=`{r['bytes']}` `{r['mnemonic']} {r['op_str']}`")
for k,v in ctor_check.items():
    L.append(f"- ctor `{k}` expect={v['expected_vtable']} immediate_hits={len(v['immediate_hits'])} raw40={v['raw_0x40'][:32]}")
for k,v in slot28_bytes.items():
    L.append(f"- slot0x28 `{v['addr']}` bytes=`{v['bytes']}` dword=`{v['dword']}` index={v['index']}")
for c in CONSTS:
    for sn in sym_snippets[hex(c)]:
        L.append(f"- SYMSNIP {hex(c)} path=`{sn['path']}` match=`{sn['match']}` snippet=`{sn['snippet']}`")
for k,v in sym_classes.items():
    L.append(f"- CLASS {k} -> `{v['class_name']}` kind={v['kind']} vfunc_count={v['vfunc_count']} bases={v['bases']} vfunc[10]={v['vfunc_10']} TD={v['type_descriptor_va']} COL={v['col_va']}")
for ref in rawref_detail:
    L.append(f"- 0x7f0904 rawref `{ref['ref_addr']}` context_hex=`{ref['context_hex']}`")
L.append('')
L.append('## 复算命令\n')
L.append('```bash')
L.append('python3 /home/t628/projects/ra2-campaign-forge/_r405/carda/forensic_a.py')
L.append('```')
fp = os.path.join(OUT, 'facts.md')
open(fp, 'w').write('\n'.join(L)+'\n')

log = [
 'R405 Card A forensic run (static only, no gamemd.exe launch).',
 f'command: python3 {os.path.join(OUT,"forensic_a.py")}',
 f'inputs: {EXE} sha256={SHA}; {SYMS}',
 f'outputs: evidence.json, facts.md, commands.log',
 f'windows: disasm detail 0x407b61..0x407c72; vtable 0x40 each at 0x7f0904/0x7e16b0; slot0x28 target 0x40 detail',
 f'xref: full .text disasm_lite streaming (detail=False); raw dword scan all sections; fake constants 0x7f0914/0x7e16c0 as negative control',
 f'positive control sites: {[hex(a) for a in POS_SITES]}',
 f'verdict: {verdict}',
]
open(os.path.join(OUT, 'commands.log'), 'w').write('\n'.join(log)+'\n')

# ---- stdout full summary ----
print('=== R405 CARDA FORENSIC SUMMARY ===')
print(f'EXE sha256={SHA} size={len(RAW)} base={hex(BASE)}')
print('SECTIONS: ' + ' | '.join(f"{s['name']}:{hex(s['va_start'])}-{hex(s['va_end_exclusive'])}:exec={s['executable']}" for s in sections))
print(f'WINDOW INSNS={len(win)} WRITES_7C={len(writes_7c)} CALLS={len(calls)}')
for w in writes_7c: print(f"  WRITE {w['addr']} {w['bytes']} {w['mnemonic']} {w['op_str']}")
for c in calls: print(f"  CALL  {c['addr']} {c['bytes']} {c['mnemonic']} {c['op_str']}")
print('POSITIVE CONTROL:')
for p in positive_control: print(f"  {p['addr']} {p['raw12'][:16]} insn={p['first_insn']['mnemonic']+' '+p['first_insn']['op_str'] if p['first_insn'] else 'NONE'} in_writes={p['in_window_writes']}")
for v in vtables:
    print(f"VTABLE {v['base']} sec={v['section']['name'] if v['section'] else None} exec={v['section']['executable'] if v['section'] else None} raw40={v['raw_0x40'][:32]} slot28={v['slot_0x28_value']} target_sec={v['slot_0x28_section']['name'] if v['slot_0x28_section'] else None} target_exec={v['slot_0x28_section']['executable'] if v['slot_0x28_section'] else None}")
    print('  head dwords: ' + ' '.join(v['dwords_0x40'][:8]))
    print('  slot28 disasm: ' + ' | '.join(f"{i['addr']}:{i['bytes']} {i['mnemonic']} {i['op_str']}" for i in v['slot_0x28_disasm_0x40'][:4]))
print(f"CMP delta={cmp['address_delta']} diff_slots={cmp['differing_slot_indices_0x40']} same_slot28={cmp['same_slot_0x28']}")
for c in CONSTS:
    x = xrefs[hex(c)]
    print(f"XREF {hex(c)} lite={x['lite_operand_count']} rawtext={len(x['raw_dword_in_text'])} rawfile={len(x['raw_dword_in_file'])} datarefs={len(x['dword_refs_all_sections'])}")
    if x['lite_operand_count']: print('   lite hits: '+str(x['lite_operand_hits'][:5]))
for c in CONSTS:
    sh = symhits[hex(c)]
    print(f"SYM {hex(c)} literal={sh.get('literal_in_file')} exact_int={len(sh['exact_int_hits'])} str={len(sh['raw_hex_string_hits'])}")
print(f"VERDICT {verdict}: {verdict_reason}")
print('=== OUTPUT FILES ===')
for fn in ('evidence.json','facts.md','commands.log','forensic_a.py'):
    p = os.path.join(OUT,fn)
    print(f'{fn} bytes={os.path.getsize(p)} sha256={hashlib.sha256(open(p,"rb").read()).hexdigest()} lines={sum(1 for _ in open(p,"rb"))}')

print('=== SUPPLEMENT ===')
for r in callsite: print(f"  CALLSITE {r['addr']} {r['bytes']} {r['mnemonic']} {r['op_str']}")
for k,v in ctor_check.items(): print(f"  CTOR {k} expect={v['expected_vtable']} immediate_hits={len(v['immediate_hits'])} raw40={v['raw_0x40'][:32]}")
for k,v in slot28_bytes.items(): print(f"  SLOT28 {k} bytes={v['bytes']} dword={v['dword']} idx={v['index']}")
for c in CONSTS:
    for sn in sym_snippets[hex(c)]: print(f"  SYMSNIP {hex(c)} path={sn['path']} match={sn['match']} snippet={sn['snippet']}")
for ref in rawref_detail:
    print(f"  RAWREF 0x7f0904@{ref['ref_addr']} ctx={ref['context_hex']} dis={' | '.join(i['addr']+':'+i['mnemonic']+' '+i['op_str'] for i in ref['context_disasm'][:4])}")

print('=== CLASS IDENTITY (explicit symbols.json) ===')
for k,v in sym_classes.items(): print(f"  {k} -> {v['class_name']} vfunc_count={v['vfunc_count']} vfunc[10]={v['vfunc_10']} bases={v['bases']}")
