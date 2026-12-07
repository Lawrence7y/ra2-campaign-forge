#!/usr/bin/env python3
# R497 card A forensic: 0x4d1c00 call 0x4aed70 return semantics & 0x822cf1 write site
# Static-only. Full .text scanned with 64KB chunked disasm_lite; detail only on targets.
import os, sys, json, hashlib, struct
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_MEM, X86_REG_EAX

EXE = 'ra2bench/gamemd.exe'
OUTDIR = '_r497/cardA'
CALL_TARGET = 0x4AED70
CALL_SITE   = 0x4D1C00
JMP_SITE    = 0x4D1C04
FIELD_VA    = 0x822CF1
NEEDLE      = struct.pack('<I', FIELD_VA)          # f1 2c 82 00
DEADBEEF    = 0xDEADBEEF
DB_NEEDLE   = struct.pack('<I', DEADBEEF)
CHUNK       = 0x10000

os.makedirs(OUTDIR, exist_ok=True)
with open(EXE, 'rb') as f:
    data = f.read()
sha = hashlib.sha256(data).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
IMAGE_BASE = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    sections.append({'name': name, 'rva': s.VirtualAddress,
                     'vsize': s.Misc_VirtualSize, 'raw': s.PointerToRawData,
                     'rawsize': s.SizeOfRawData})

def va_to_raw(va):
    rva = va - IMAGE_BASE
    for s in sections:
        if s['rva'] <= rva < s['rva'] + max(s['vsize'], s['rawsize']):
            off = s['raw'] + (rva - s['rva'])
            if s['raw'] <= off < s['raw'] + s['rawsize']:
                return off, s['name']
    return None, None

def raw_at(va, n):
    off, sec = va_to_raw(va)
    if off is None: return None, sec
    return data[off:off+n], sec

ev = {'meta': {'exe': EXE, 'sha256': sha, 'size': len(data),
               'image_base': hex(IMAGE_BASE), 'sections': sections},
      'anchors': {}, 'function_body': {}, 'text_scan': {},
      'data_dwords': {}, 'controls': {}, 'verdict': {}}

# ---------- 1. anchors ----------
b_call, _ = raw_at(CALL_SITE, 8)
b_jmp,  _ = raw_at(JMP_SITE, 8)
b_fn,   _ = raw_at(CALL_TARGET, 16)
exp_call = bytes.fromhex('e86bd1fdff')
exp_jmp  = bytes.fromhex('ffa0f12c8200')
ev['anchors'] = {
    '0x4d1c00_bytes': b_call.hex() if b_call else None,
    '0x4d1c00_expected': exp_call.hex(),
    '0x4d1c00_match': b_call[:5] == exp_call if b_call else False,
    '0x4d1c04_bytes': b_jmp.hex() if b_jmp else None,
    '0x4d1c04_expected': exp_jmp.hex(),
    '0x4d1c04_match': b_jmp[:6] == exp_jmp if b_jmp else False,
    '0x4aed70_first16': b_fn.hex() if b_fn else None,
}

ts0 = next(sc for sc in sections if sc['name'] == '.text')
ts_runtime = (ts0['rva'], ts0['rawsize'])   # for call-target plausibility filter
e8_artifacts = []
md  = Cs(CS_ARCH_X86, CS_MODE_32)   # lite for whole .text
mdl = Cs(CS_ARCH_X86, CS_MODE_32)   # detail only on targets
mdl.detail = True

# ---------- 2. function body: linear detail to first ret ----------
foff, _ = va_to_raw(CALL_TARGET)
body = []
e8_targets = []
push_size_cnt = 0
add_esp_after_call = 0
mov_eax_disp_cnt = 0
rep_stos_cnt = 0
rep_movsd_cnt = 0
prev_was_call = False
limit = 512
pos = foff
cur_va = CALL_TARGET
for _ in range(limit):
    insns = list(mdl.disasm(data[pos:pos+24], cur_va, count=1))
    if not insns: break
    ins = insns[0]
    body.append({'addr': hex(ins.address), 'bytes': ins.bytes.hex(),
                 'mnem': ins.mnemonic, 'ops': ins.op_str})
    if ins.mnemonic == 'call':
        prev_was_call = True
        # operand imm may be VaVal
        try:
            imm = int(ins.operands[0].imm)
            if IMAGE_BASE + ts_runtime[0] <= imm < IMAGE_BASE + ts_runtime[0] + ts_runtime[1]:
                e8_targets.append(hex(imm))
            else:
                e8_artifacts.append(hex(imm))
        except Exception:
            e8_artifacts.append('nonimm:' + ins.op_str)
    else:
        if prev_was_call and ins.mnemonic == 'add' and 'esp' in ins.op_str:
            add_esp_after_call += 1
        prev_was_call = False
    if ins.mnemonic == 'push':
        push_size_cnt += 1
    if ins.mnemonic.startswith('rep') and 'stos' in ins.mnemonic:
        rep_stos_cnt += 1
    if ins.mnemonic.startswith('rep') and 'movs' in ins.mnemonic:
        rep_movsd_cnt += 1
    for op in ins.operands:
        if op.type == X86_OP_MEM and op.mem.base == X86_REG_EAX and op.mem.disp != 0:
            mov_eax_disp_cnt += 1
            break
    if ins.mnemonic in ('ret', 'retn', 'iretd', 'retf'):
        break
    pos += ins.size
    cur_va += ins.size
ev['function_body'] = {
    'start': hex(CALL_TARGET), 'decoded': len(body),
    'first_ret_reached': bool(body and body[-1]['mnem'] in ('ret','retn','retf','iretd')),
    'body_length_bytes': (cur_va - CALL_TARGET) if body else 0,
    'first_80': body[:80],
    'call_targets': e8_targets,
    'call_target_discarded_artifacts': e8_artifacts,
    'push_count': push_size_cnt,
    'add_esp_after_call_count': add_esp_after_call,
    'mov_mem_eax_disp_count': mov_eax_disp_cnt,
    'rep_stos_count': rep_stos_cnt,
    'rep_movsd_count': rep_movsd_cnt,
}

# ---------- 3. whole .text scan ----------
ts = next(s for s in sections if s['name'] == '.text')
code = data[ts['raw']:ts['raw']+ts['rawsize']]
BASE_VA = IMAGE_BASE + ts['rva']   # 0x401000

# 3a. byte-exact E8 rel32 target scan (independent of disasm alignment)
e8_sites = []
n = len(code)
i = 0
while i < n - 4:
    if code[i] == 0xE8:
        rel = struct.unpack_from('<i', code, i+1)[0]
        dst = BASE_VA + i + 5 + rel
        if dst == CALL_TARGET:
            e8_sites.append(hex(BASE_VA + i))
        if dst == 0x410170:
            ev['controls'].setdefault('e8_inbound_0x410170', 0)
            ev['controls']['e8_inbound_0x410170'] += 1
        if dst == 0x565730:
            ev['controls'].setdefault('e8_inbound_0x565730', 0)
            ev['controls']['e8_inbound_0x565730'] += 1
        if dst == DEADBEEF:
            ev['controls'].setdefault('e8_inbound_deadbeef', 0)
            ev['controls']['e8_inbound_deadbeef'] += 1
        i += 1
    else:
        i += 1

# 3b. disasm_lite chunked scan: E8 sites + disp literal offsets (cross-check)
lite_e8 = []
lite_disp = []
for cs_ in range(0, n, CHUNK):
    end = min(cs_ + CHUNK, n)
    buf = code[cs_:min(end+16, n)]          # 16-byte overlap, keep only instructions inside chunk
    for addr, size, mnem, ops in md.disasm_lite(buf, BASE_VA + cs_):
        if addr >= BASE_VA + end:
            break
        if mnem == 'call' and size == 5 and ops.startswith('0x'):
            try:
                if int(ops, 16) == CALL_TARGET:
                    lite_e8.append(hex(addr))
            except ValueError:
                pass

# 3c. all literal disp32 == FIELD_VA occurrences (byte-exact)
lit_offsets = []
p = code.find(NEEDLE)
while p != -1:
    lit_offsets.append(p)
    p = code.find(NEEDLE, p+1)

# detail backtrace: find instruction covering [va_p, va_p+4) with mem.disp == FIELD_VA
field_hits = []
for off in lit_offsets:
    va_p = BASE_VA + off
    modrm = code[off-1] if off >= 1 else None
    is_eax_base = (modrm is not None and (modrm & 0xC7) == 0x80)
    ins_found = None
    for st in range(max(0, off-15), off+1):
        one = list(mdl.disasm(code[st:min(st+24,n)], BASE_VA + st, count=1))
        if not one: continue
        ins = one[0]
        if ins.address <= va_p and ins.address + ins.size >= va_p + 4:
            for op in ins.operands:
                if op.type == X86_OP_MEM and op.mem.disp == FIELD_VA:
                    ins_found = {'addr': hex(ins.address), 'bytes': ins.bytes.hex(),
                                 'mnem': ins.mnemonic, 'ops': ins.op_str,
                                 'base_reg': ins.reg_name(op.mem.base) if op.mem.base else None}
                    break
            if ins_found: break
    field_hits.append({'disp_field_va': hex(va_p), 'raw_off': hex(ts['raw']+off),
                       'modrm': hex(modrm) if modrm is not None else None,
                       'is_eax_base_modrm': is_eax_base, 'instruction': ins_found})

# 3d. context (8 instructions before/after) for each key hit address
def context(va, before=8, after=8):
    off, _ = va_to_raw(va)
    rel = off - ts['raw']
    start = max(0, rel - 96)
    seq = []
    for addr, size, mnem, ops in md.disasm_lite(code[start:min(rel+64,n)], BASE_VA + start):
        seq.append({'addr': hex(addr), 'mnem': mnem, 'ops': ops})
    idx = next((k for k,x in enumerate(seq) if x['addr'] == hex(va)), None)
    if idx is None:
        idx = next((k for k,x in enumerate(seq) if int(x['addr'],16) <= va < int(x['addr'],16)+8), None)
    if idx is None: return {'before': [], 'at': None, 'after': []}
    return {'before': seq[max(0,idx-before):idx], 'at': seq[idx],
            'after': seq[idx+1:idx+1+after]}

key_addrs = [CALL_SITE, JMP_SITE] + [int(x,16) for x in e8_sites[:16]] + \
            [int(h['instruction']['addr'],16) for h in field_hits if h['instruction']][:16]
contexts = {hex(a): context(a) for a in dict.fromkeys(key_addrs)}

ev['text_scan'] = {
    'text_base_va': hex(BASE_VA), 'text_raw_size': ts['rawsize'], 'chunk_size': CHUNK,
    'e8_call_target_sites_by_bytes': e8_sites,
    'e8_call_target_sites_by_lite': lite_e8,
    'e8_byte_lite_agreement': e8_sites == lite_e8,
    'disp32_literal_count': len(lit_offsets),
    'disp32_literal_VAs': [hex(BASE_VA+o) for o in lit_offsets],
    'field_hits': field_hits,
    'contexts': contexts,
}

# ---------- 4. .data dword window at 0x822cf1 ----------
doff, dsec = va_to_raw(FIELD_VA)
window = data[doff:doff+64*4]
dwords = list(struct.unpack('<64I', window)) if len(window) >= 256 else []
def classify(va):
    rva = va - IMAGE_BASE
    for s in sections:
        if s['rva'] <= rva < s['rva'] + max(s['vsize'], s['rawsize']):
            return s['name']
    return 'outside'
cls = {}
for v in dwords:
    c = classify(v)
    cls[c] = cls.get(c, 0) + 1
ev['data_dwords'] = {
    'field_va': hex(FIELD_VA), 'section': dsec, 'raw_off': hex(doff),
    'count': len(dwords),
    'first16_hex': [hex(v) for v in dwords[:16]],
    'classify_as_va': cls,
    'text_pointer_count': cls.get('.text', 0),
}

# ---------- 5. controls ----------
b_956, _ = raw_at(0x4D0956, 3)
pos_ctrl = {
    'ff_a0_at_0x4d1c04': bool(b_jmp and b_jmp[:2] == b'\xff\xa0'),
    'ff_50_08_at_0x4d0956': bool(b_956 and b_956[:3] == b'\xff\x50\x08'),
    'e8_inbound_0x410170': ev['controls'].get('e8_inbound_0x410170', 0),
    'e8_inbound_0x565730': ev['controls'].get('e8_inbound_0x565730', 0),
}
# wrong-anchor: +1/+2 must NOT equal the expected anchor bytes
wrong_anchor = {
    'call_site_plus1_matches': bool(b_call and b_call[1:6] == exp_call),
    'call_site_plus2_matches': bool(b_call and b_call[2:7] == exp_call),
    'jmp_site_plus1_matches': bool(b_jmp and b_jmp[1:7] == exp_jmp),
    'jmp_site_plus2_matches': bool(b_jmp and b_jmp[2:8] == exp_jmp),
}
db_lit = code.find(DB_NEEDLE)
db_lit_count = 0
while db_lit != -1:
    db_lit_count += 1
    db_lit = code.find(DB_NEEDLE, db_lit+1)
neg_ctrl = {
    'wrong_anchor_any_match': any(wrong_anchor.values()),
    'e8_inbound_deadbeef': ev['controls'].get('e8_inbound_deadbeef', 0),
    'disp32_literal_deadbeef': db_lit_count,
    'details': wrong_anchor,
}
ev['controls'] = {'positive': pos_ctrl, 'negative': neg_ctrl,
                  'positive_pass': all([pos_ctrl['ff_a0_at_0x4d1c04'],
                       pos_ctrl['ff_50_08_at_0x4d0956'],
                       pos_ctrl['e8_inbound_0x410170'] > 0,
                       pos_ctrl['e8_inbound_0x565730'] > 0,
                       (pos_ctrl['e8_inbound_0x410170'] + pos_ctrl['e8_inbound_0x565730']) >= 3]),
                  'negative_pass': not any([neg_ctrl['wrong_anchor_any_match'],
                       neg_ctrl['e8_inbound_deadbeef'] > 0,
                       neg_ctrl['disp32_literal_deadbeef'] > 0])}

# ---------- 6. verdict logic (numbers only; narrative in summary) ----------
text_ptrs = ev['data_dwords']['text_pointer_count']
eax_field_writes = [h for h in field_hits if h['is_eax_base_modrm'] and h['instruction']]
h1 = text_ptrs == 0
h2_site_after_write = False
for s in e8_sites:
    ctx = contexts.get(s, {})
    for ins in ctx.get('after', [])[:8]:
        if '0x822cf1' in ins['ops'].lower() and ('[' in ins['ops']):
            h2_site_after_write = True
call_ctx = contexts.get(hex(CALL_SITE), {})
jmp_ctx = contexts.get(hex(JMP_SITE), {})
call_follows_field = any('0x822cf1' in x['ops'].lower() and '[' in x['ops']
                         for x in call_ctx.get('after', [])[:8])
jmp_is_field = bool(jmp_ctx.get('at') and '0x822cf1' in jmp_ctx['at']['ops'].lower())
h2_write_hits = [h for h in field_hits if h['instruction'] and
                 '0x822cf1' in h['instruction']['ops'].lower() and
                 any(m in h['instruction']['mnem'] for m in ('add','mov','sub','or','and','xor'))]
ev['verdict'] = {
    'H1_function_pointer_table_excluded': h1,
    'H1_reason': '64 dwords at 0x822cf1 have %d .text pointers (need >0/many)' % text_ptrs,
    'H2_eax_field_hits': len(eax_field_writes),
    'H2_call_site_then_eax_field_write': h2_site_after_write,
    'H2_call_followed_by_indirect_jmp_via_field': call_follows_field or jmp_is_field,
    'H2_field_write_instructions': [{'addr': h['instruction']['addr'],
        'bytes': h['instruction']['bytes'], 'mnem': h['instruction']['mnem'],
        'ops': h['instruction']['ops']} for h in h2_write_hits],
    'function_looks_like_allocator': (ev['function_body']['rep_stos_count'] > 0 or
        ev['function_body']['mov_mem_eax_disp_count'] > 2 or
        ev['function_body']['add_esp_after_call_count'] > 0),
}

# ---------- write evidence.json ----------
with open(os.path.join(OUTDIR, 'evidence.json'), 'w') as f:
    json.dump(ev, f, indent=2, ensure_ascii=False)

# ---------- write summary.md ----------
fb = ev['function_body']
tsc = ev['text_scan']
ctl = ev['controls']
vd = ev['verdict']
lines = []
A = lines.append
A('# S497-R497-A · forensic summary')
A('')
A('## 1. 元信息与锚点')
A('- EXE: `%s`  sha256 `%s`  size %d  ImageBase `%s`' % (EXE, sha, len(data), hex(IMAGE_BASE)))
A('- 节表: ' + '; '.join('%s VA=%s VS=%s raw=%s RS=%s' % (s['name'],hex(s['rva']),hex(s['vsize']),hex(s['raw']),hex(s['rawsize'])) for s in sections))
A('- `0x4d1c00` = `%s` (期望 `e86bd1fdff`, match=%s)' % (ev['anchors']['0x4d1c00_bytes'], ev['anchors']['0x4d1c00_match']))
A('- `0x4d1c04` = `%s` (期望 `ffa0f12c8200`, match=%s)' % (ev['anchors']['0x4d1c04_bytes'], ev['anchors']['0x4d1c04_match']))
A('- `0x4aed70` 首16字节 = `%s`' % ev['anchors']['0x4aed70_first16'])
A('')
A('## 2. 0x4aed70 函数体（detail 线性到首 ret）')
A('- 解码 %d 条，体长 %d 字节，首 ret 到达=%s' % (fb['decoded'], fb['body_length_bytes'], fb['first_ret_reached']))
A('- E8 目标（落在 .text 的合法目标）: %s' % (', '.join(fb['call_targets'][:32]) if fb['call_targets'] else '无'))
A('- 线性反汇编失步产生的伪目标（已剔除，%d 个）: %s' % (len(fb['call_target_discarded_artifacts']), ', '.join(fb['call_target_discarded_artifacts'][:8])))
A('- push=%d, call 后 add esp=%d, [eax+disp] 计数=%d, rep stos=%d, rep movsd=%d' % (
    fb['push_count'], fb['add_esp_after_call_count'], fb['mov_mem_eax_disp_count'],
    fb['rep_stos_count'], fb['rep_movsd_count']))
A('- 前 12 条:')
for x in fb['first_80'][:12]:
    A('  - `%s  %s  %s %s`' % (x['addr'], x['bytes'], x['mnem'], x['ops']))
A('')
A('## 3. 全 .text 扫描（64KB 分块 disasm_lite；命中单独 detail）')
A('- 字节精确 E8→0x4aed70 站点数 = %d: %s' % (len(tsc['e8_call_target_sites_by_bytes']), ', '.join(tsc['e8_call_target_sites_by_bytes'][:40])))
A('- lite 法站点数 = %d, 与字节法一致=%s（分块边界会漏跨块站点，字节精确 rel32 扫描为权威）' % (len(tsc['e8_call_target_sites_by_lite']), tsc['e8_byte_lite_agreement']))
A('- disp32=0x822cf1 字面出现数 = %d: %s' % (tsc['disp32_literal_count'], ', '.join(tsc['disp32_literal_VAs'][:40])))
A('- 其中 [eax+disp32] modrm 命中 = %d；回溯到完整指令的 = %d' % (
    len([h for h in tsc['field_hits'] if h['is_eax_base_modrm']]),
    len([h for h in tsc['field_hits'] if h['instruction']])))
for h in tsc['field_hits'][:24]:
    ins = h['instruction']
    A('  - disp@%s modrm=%s eaxbase=%s 指令=%s' % (h['disp_field_va'], h['modrm'], h['is_eax_base_modrm'],
        ('%s %s @%s bytes=%s base=%s' % (ins['mnem'],ins['ops'],ins['addr'],ins['bytes'],ins['base_reg'])) if ins else 'NONE'))
A('- 关键地址上下文已写入 evidence.json.contexts（%d 处）' % len(tsc['contexts']))
A('')
A('## 4. 0x822cf1 的 .data 窗口')
dd = ev['data_dwords']
A('- 节 `%s` raw `%s`，64 dword 分类: %s' % (dd['section'], dd['raw_off'], json.dumps(dd['classify_as_va'])))
A('- .text 指针数 = %d；前16 dword: %s' % (dd['text_pointer_count'], ', '.join(dd['first16_hex'])))
A('')
A('## 5. 正反控自测')
A('- 正控: ' + json.dumps(ctl['positive']) + ' => PASS=%s' % ctl['positive_pass'])
A('- 负控: ' + json.dumps({k:v for k,v in ctl['negative'].items() if k!='details'}) + ' => PASS=%s' % ctl['negative_pass'])
A('')
A('## 6. 判定')
A('- H1（函数指针表）: %s — %s' % ('排除' if vd['H1_function_pointer_table_excluded'] else '未排除', vd['H1_reason']))
A('- H2（对象字段）: eax 基址字段命中 %d 处，调用站点后 8 条内出现字段写 = %s，call 后立即经该字段间接跳转 = %s，字段写指令 = %s，函数呈分配/构造迹象 = %s' % (
    vd['H2_eax_field_hits'], vd['H2_call_site_then_eax_field_write'],
    vd['H2_call_followed_by_indirect_jmp_via_field'],
    json.dumps(vd['H2_field_write_instructions'], ensure_ascii=False),
    vd['function_looks_like_allocator']))
A('- H3（静态不足）: 若 H2 两项均为否，则只能给出指令字节与缺证，字段值由运行期计算/库填充。')
A('')
A('## 7. 仍缺证据')
A('- 0x4aed70 的真实返回语义需结合其完整函数体控制流与调用方对 eax 的后续传播；本卡只做静态字节/指令级取证。')
A('- 0x822cf1 处若为对象字段，其对象分配点/this 来源无法仅凭单个 disp32 字面确认。')
A('- 动态写入（DirectDraw/库填充/运行期计算）无法在静态取证中排除。')
with open(os.path.join(OUTDIR, 'summary.md'), 'w') as f:
    f.write('\n'.join(lines) + '\n')

# ---------- console digest: all numbers in one shot ----------
print(json.dumps({
    'sha256': sha, 'size': len(data), 'image_base': hex(IMAGE_BASE),
    'anchors': ev['anchors'],
    'function': {k: fb[k] for k in ('decoded','body_length_bytes','first_ret_reached','call_targets',
        'call_target_discarded_artifacts','push_count','add_esp_after_call_count',
        'mov_mem_eax_disp_count','rep_stos_count','rep_movsd_count')},
    'function_first12': fb['first_80'][:12],
    'e8_sites': e8_sites, 'e8_lite': lite_e8, 'e8_agree': tsc['e8_byte_lite_agreement'],
    'disp32_count': tsc['disp32_literal_count'],
    'field_hits': [{'disp':h['disp_field_va'],'modrm':h['modrm'],'eax':h['is_eax_base_modrm'],
                    'ins':h['instruction']} for h in tsc['field_hits']],
    'data_dwords': dd,
    'controls': ctl,
    'verdict': vd,
    'outputs': [os.path.join(OUTDIR,'forensic.py'), os.path.join(OUTDIR,'evidence.json'),
                os.path.join(OUTDIR,'summary.md')],
}, indent=2, ensure_ascii=False))
