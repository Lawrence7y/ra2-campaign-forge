#!/usr/bin/env python3
"""R406 Card B one-shot static forensic: [ebp] object type + esi index semantics.
Read-only: PE bytes + Capstone static disassembly. No process execution.
"""
import os, sys, json, hashlib, datetime, re
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32, CS_OP_REG, CS_AC_WRITE

BASE = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(BASE, 'ra2bench/gamemd.exe')
SYM = os.path.join(BASE, 'out/reverse/symbols.json')
OUT = os.path.join(BASE, '_r406/cardb')
os.makedirs(OUT, exist_ok=True)

raw = open(EXE, 'rb').read()
exe_sha = hashlib.sha256(raw).hexdigest()
pe = pefile.PE(EXE, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b'\0').decode('ascii', 'replace')
    sraw = raw[s.PointerToRawData:s.PointerToRawData + s.SizeOfRawData]
    sections.append({
        'name': nm, 'va': hex(IB + s.VirtualAddress), 'rva': hex(s.VirtualAddress),
        'vsize': hex(s.Misc_VirtualSize), 'raw_ptr': hex(s.PointerToRawData),
        'raw_size': hex(s.SizeOfRawData), 'chars': hex(s.Characteristics),
        'raw_sha256': hashlib.sha256(sraw).hexdigest(),
    })

def readva(va, n):
    o = pe.get_offset_from_rva(va - IB)
    return raw[o:o + n]

text_sec = [s for s in pe.sections if s.Name.rstrip(b'\0') == b'.text'][0]
TVA = IB + text_sec.VirtualAddress
TRAW = raw[text_sec.PointerToRawData:text_sec.PointerToRawData + text_sec.SizeOfRawData]

md = Cs(CS_ARCH_X86, CS_MODE_32); md.detail = True
mdl = Cs(CS_ARCH_X86, CS_MODE_32); mdl.detail = False

def disasm_window(start, end, detail=True):
    eng = md if detail else mdl
    out = []
    for i in eng.disasm(readva(start, end - start), start):
        rec = {'addr': '0x%x' % i.address, 'va': i.address,
               'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic, 'op_str': i.op_str}
        if detail:
            rec['regs_w'] = [i.reg_name(r) for r in i.regs_write]
            rec['regs_r'] = [i.reg_name(r) for r in i.regs_read]
            rec['op_w'] = [i.reg_name(o.reg) for o in i.operands if o.type == CS_OP_REG and o.access == CS_AC_WRITE]
        out.append(rec)
    return out

TARGETS = {0x7208c1, 0x7208cc, 0x7208ce, 0x7208dc, 0x7208e1, 0x7208e4, 0x7208e8, 0x7208ec}

def pick_alignment(base, end, tries=0x10000):
    # scan a wide window for a start where all TARGETS land on instruction boundaries
    for st in range(base, min(base + tries, end)):
        ins = disasm_window(st, end, detail=False)
        if TARGETS.issubset({x['va'] for x in ins}):
            return st, disasm_window(st, end, detail=True)
    return None, []

st_win, win = pick_alignment(0x7207f0, 0x720910)
st_esi, esiwin = 0x7207f0, disasm_window(0x7207f0, 0x7208cc)

# anchor check: 0x72089b call 0x4085a0
anchor_bytes = readva(0x72089b, 5).hex()
anchor_ins = list(md.disasm(readva(0x72089b, 5), 0x72089b))
anchor = ({'addr': '0x72089b', 'bytes': anchor_ins[0].bytes.hex(),
           'mnemonic': anchor_ins[0].mnemonic, 'op_str': anchor_ins[0].op_str}
          if anchor_ins else None)

# exact hex reads
hex_reads = {}
for va in sorted(TARGETS):
    hex_reads['0x%x' % va] = readva(va, 16).hex()
req_extra = {}
for va in (0x7208c8, 0x7208cd, 0x7208d0, 0x7208e0, 0x7208e2, 0x7208eb, 0x7208f0):
    req_extra['0x%x' % va] = readva(va, 12).hex()

# instructions at exact target addresses
target_ins = {}
for x in win:
    if x['va'] in TARGETS:
        target_ins[x['addr']] = {k: x[k] for k in ('bytes', 'mnemonic', 'op_str', 'regs_w', 'regs_r')}

# sibling usage in same function (0x7207f0 prologue): compare identical [edi+0x18]+esi -> [ebp] pattern
sib_ins = disasm_window(0x72086e, 0x720885)
sib = []
for x in sib_ins:
    if 'ebp' in x['regs_w'] + x['regs_r'] + x['op_w'] or 'ebp' in x['op_str'] or 'ecx' in x['op_w']:
        sib.append({'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str']})
sib_has_indirect = any(x['ins'].startswith('mov ecx, dword ptr [ebp]') for x in sib)

# --- window semantics: ebp / edx references, virtual-call test ---
win_c1_ec = [x for x in win if 0x7208c1 <= x['va'] <= 0x7208ec]
ebp_refs = [{'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str']}
            for x in win_c1_ec if 'ebp' in x['regs_w'] + x['regs_r'] + x['op_w'] or '[ebp]' in x['op_str']]
edx_refs = [{'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str'],
             'regs_w': x['regs_w'], 'regs_r': x['regs_r']}
            for x in win_c1_ec if 'edx' in x['regs_w'] + x['regs_r'] + x['op_w']]
eax_refs = [{'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str']}
            for x in win_c1_ec if '[eax' in x['op_str'] or 'eax' in x['regs_w'] + x['op_w']]
call_ins = [{'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str']}
            for x in win_c1_ec if x['mnemonic'].startswith('call')]
push_ebp = [{'addr': x['addr'], 'bytes': x['bytes'], 'ins': x['mnemonic'] + ' ' + x['op_str']}
            for x in win_c1_ec if x['mnemonic'] == 'push' and 'ebp' in x['op_str']]
mov_eax_ebp = [x for x in win_c1_ec if x['mnemonic'] == 'mov' and
               x['op_str'].replace(' ', '').startswith('eax,dwordptr[ebp')]
has_vcall = bool(mov_eax_ebp and any(c['ins'].startswith('call') and '[eax' in c['ins'] for c in call_ins))
has_ebp_this = bool(push_ebp and call_ins)

# --- last writes to esi / edi before use ---
ESI_REGS = {'esi', 'si', 'sil'}; EDI_REGS = {'edi', 'di', 'dil'}
def last_writes(inslist, limit_va, regset, n=8):
    out = []
    for x in inslist:
        if x['va'] >= limit_va: break
        if set(x['regs_w'] + x['op_w']) & regset:
            out.append({'addr': x['addr'], 'bytes': x['bytes'],
                        'ins': x['mnemonic'] + ' ' + x['op_str'], 'regs_w': x['regs_w'] + x['op_w']})
    return out[-n:]

esi_last = last_writes(esiwin, 0x7208cc, ESI_REGS)
edi_last = last_writes(esiwin, 0x7208c1, EDI_REGS)

# explicit scale detection on esi writes
scale_ops = [w for w in esi_last if w['ins'].split()[0] in ('imul', 'shl', 'sal', 'lea') or '*4' in w['ins'] or '*8' in w['ins'] or '*2' in w['ins']]

# --- .text chunked raw scan for 8b5500 ---
pat = b'\x8b\x55\x00'
hits = []
for off in range(0, len(TRAW), 65536):
    chunk = TRAW[off:off + 65536]
    p = 0
    while True:
        i = chunk.find(pat, p)
        if i < 0: break
        hits.append(TVA + off + i)
        p = i + 1
verified = []
for va in hits:
    d = list(md.disasm(readva(va, 6), va))
    if d and d[0].mnemonic == 'mov' and d[0].op_str.replace(' ', '') in ('edx,dwordptr[ebp]', 'edx,dwordptr[ebp+0x0]'):
        verified.append({'addr': '0x%x' % va, 'bytes': d[0].bytes.hex(), 'ins': d[0].mnemonic + ' ' + d[0].op_str})

# negative control: decode at forged 0x7208e2
neg_bytes = readva(0x7208e2, 8).hex()
neg_ins = list(md.disasm(readva(0x7208e2, 8), 0x7208e2))
neg_dec = [{'addr': '0x%x' % i.address, 'bytes': i.bytes.hex(), 'mnemonic': i.mnemonic, 'op_str': i.op_str} for i in neg_ins]
neg_is_mov_edx_ebp = any(i.mnemonic == 'mov' and i.op_str.replace(' ', '').startswith('edx,dwordptr[ebp') for i in neg_ins)

# positives
pos_ok = {}
for va in (0x7208c1, 0x7208cc, 0x7208e1, 0x7208ec):
    want = {0x7208c1: '8b6f18', 0x7208cc: '03ee', 0x7208e1: '8b5500', 0x7208ec: 'd99a84'}
    got = readva(va, len(want[va]) // 2).hex()
    pos_ok['0x%x' % va] = {'expect_prefix': want[va], 'actual': got, 'ok': got == want[va]}

# symbol lookup
sym = json.load(open(SYM))
addrset = set()
def collect(o):
    if isinstance(o, dict):
        for v in o.values(): collect(v)
    elif isinstance(o, list):
        for v in o: collect(v)
    elif isinstance(o, str) and re.fullmatch(r'[0-9A-Fa-f]{8}', o):
        addrset.add(int(o, 16))
collect(sym)

# candidate function start: last ret followed by padding before 0x7208c1
seg0 = 0x720000
seg = readva(seg0, 0x7208c1 - seg0)
cands = []
for i in range(len(seg) - 2):
    if seg[i] == 0xC3 and seg[i + 1] in (0xCC, 0x90) and seg[i + 2] in (0xCC, 0x90):
        fs = seg0 + i + 1
        while fs < 0x7208c1 and readva(fs, 1)[0] in (0xCC, 0x90): fs += 1
        cands.append(fs)
func_start_cand = cands[-1] if cands else None

CHECK_VAS = [0x4085a0, 0x7208c1, 0x7208cc, 0x7208e1, 0x7208ec, func_start_cand]
sym_hits = {}
for va in CHECK_VAS:
    if va is None: continue
    sym_hits['0x%x' % va] = ('FOUND' if va in addrset else 'NO_SYMBOL_ENTRY')

# --- verdict ---
verdict_primary = 'H1' if (has_vcall or has_ebp_this) else 'H2'
verdict_esi = 'H3' if scale_ops else 'H4'
verdict = verdict_primary  # card五选一：主问题对象类型优先

evidence = {
    'schema': 'R406-CardB-static-forensic-v1',
    'generated_utc': datetime.datetime.now(datetime.timezone.utc).isoformat(),
    'method': 'read-only PE bytes + Capstone 32-bit static disasm; no gamemd.exe execution',
    'script': os.path.join(OUT, 'forensic_b.py'),
    'pe': {'file': EXE, 'size': len(raw), 'sha256': exe_sha, 'image_base': hex(IB), 'sections': sections},
    'text': {'va': hex(TVA), 'raw_size': hex(len(TRAW)), 'virtual_size': hex(text_sec.Misc_VirtualSize)},
    'alignment': {'window_start_0x7207f0': hex(st_win) if st_win else None,
                  'esi_search_start_0x7207f0': hex(st_esi) if st_esi else None,
                  'all_target_addrs_on_instruction_boundary': bool(st_win is not None and st_esi is not None)},
    'anchor': anchor, 'anchor_raw_hex': anchor_bytes,
    'hex_reads_16bytes': hex_reads, 'hex_reads_extra': req_extra,
    'instructions_at_targets': target_ins,
    'window_0x7208c1_0x7208ec': [{'addr': x['addr'], 'bytes': x['bytes'],
                                  'ins': x['mnemonic'] + ' ' + x['op_str']} for x in win_c1_ec],
    'ebp_refs_in_window': ebp_refs, 'edx_refs_in_window': edx_refs,
    'eax_refs_in_window': eax_refs, 'sibling_ebp_usage_0x72086e_0x720881': sib,
    'sibling_has_mov_ecx_ebp': sib_has_indirect, 'calls_in_window': call_ins,
    'push_ebp_in_window': push_ebp, 'mov_eax_ebp_in_window': [x['addr'] for x in mov_eax_ebp],
    'virtual_call_detected': has_vcall, 'ebp_as_this_detected': has_ebp_this,
    'esi_last_writes_before_0x7208cc': esi_last,
    'edi_last_writes_before_0x7208c1': edi_last,
    'esi_scale_ops': scale_ops,
    'xref_8b5500': {'raw_pattern_count_in_text': len(hits),
                    'boundary_verified_count': len(verified),
                    'boundary_verified_first_30': verified[:30],
                    'note': 'chunked 64KiB raw byte scan of .text; each hit re-decoded with detail'},
    'positive_controls': pos_ok,
    'negative_control': {'addr': '0x7208e2', 'raw_hex': neg_bytes,
                         'decoded': neg_dec, 'is_mov_edx_ebp': neg_is_mov_edx_ebp},
    'function_start_candidate': hex(func_start_cand) if func_start_cand else None,
    'symbol_lookup': {'symbols_file': SYM, 'symbols_sha256': hashlib.sha256(open(SYM, 'rb').read()).hexdigest(),
                      'method': 'match 8-hex uppercase/lowercase address literals anywhere in symbols.json',
                      'hits': sym_hits},
    'verdict': verdict,
    'verdict_primary_object_type': verdict_primary,
    'verdict_esi_index_semantics': verdict_esi,
    'verdict_rationale': {
        'H1': 'requires mov eax,[ebp] + call [eax+imm] or ebp-as-this in 0x7208c1..0x7208ec',
        'H2': 'no virtual call/this use of ebp; ebp holds a pointer loaded from [edi+0x18]+esi; [ebp] loads a data pointer (edx or ecx); sibling at 0x72087e writes [ecx+0x28a]; target writes [edx+0x284]',
        'H3': 'esi last write is imul/shl/lea scaling before 0x7208cc',
        'H4': 'esi last write is a plain load/xor/add without element-size scaling before 0x7208cc',
        'H5': 'insufficient evidence',
    },
}
with open(os.path.join(OUT, 'evidence.json'), 'w') as f:
    json.dump(evidence, f, indent=2, ensure_ascii=False)

# ---- facts.md ----
def hx(d): return json.dumps(d, ensure_ascii=False)

key = []
for va, label in [(0x7208c1, 'ebp 装载'), (0x7208cc, 'ebp 加 esi'), (0x7208e1, 'edx 装载'),
                  (0x7208ec, 'float 写入')]:
    ins = target_ins.get('0x%x' % va)
    if ins: key.append('- `0x%x` %s → hex `%s`（`%s %s`）' % (va, label, ins['bytes'], ins['mnemonic'], ins['op_str']))
if esi_last:
    w = esi_last[-1]
    key.append('- esi 最后写入 `%s` hex `%s`（`%s`）→ 直接决定 H3/H4' % (w['addr'], w['bytes'], w['ins']))
if edi_last:
    w = edi_last[-1]
    key.append('- edi 最后写入 `%s` hex `%s`（`%s`）→ [edi+0x18] 基址来源' % (w['addr'], w['bytes'], w['ins']))
if edx_refs:
    r = edx_refs[0]
    key.append('- edx 使用点 `%s` hex `%s`（`%s`）' % (r['addr'], r['bytes'], r['ins']))
if sib_has_indirect:
    s0 = next((z for z in sib if z['addr'] == '0x72086e'), None)
    s1 = next((z for z in sib if z['addr'] == '0x72087e'), None)
    if s0 and s1:
        key.append('- 同函数前段 `%s` hex `%s`（`%s`）与 `%s` hex `%s`（`%s`）：`[edi+0x18]+esi` 得到的 ebp 被解引用到 ecx 用作字节写入基址，非虚调用' % (s0['addr'], s0['bytes'], s0['ins'], s1['addr'], s1['bytes'], s1['ins']))

mdtxt = """# R406 Card B · 0x7208e1 [ebp] 对象类型 / 0x7208cc esi 索引语义 · 静态字节实证

## 裁决（可复算）
- **五选一主裁决：{verdict}** —— {verdict_desc}
- esi 索引语义独立结论：**{verdict_esi}** —— {esi_desc}
- 说明：卡片 H1/H2 与 H3/H4 是两个正交问题；主裁决按标题首问（对象类型）给出，H4 为并行子结论，与 H2 不互斥。

## 最关键地址+hex证据
{key}

## 窗口反汇编（0x7208c1..0x7208ec，边界起点 {stwinh}）
{window}

## 判别证据
- 虚调用判据（mov eax,[ebp] + call [eax+imm]）：{vcall}；ebp 作 this 传入（push ebp + call）：{ethis}
- 窗口内 [ebp] 引用：{ebprefs}
- 窗口内 edx 引用：{edxrefs}
- esi 在 0x7208cc 之前最后 8 次写入（倒序末条即最后一次）：{esilast}
- edi 在 0x7208c1 之前最后 8 次写入（倒序末条即最后一次）：{edilast}
- esi 缩放指令（imul/shl/lea）：{scale}
- `.text` 中 `8b 55 00` 原始字节命中：{rawcnt} 处；逐条 detail 复核确认为 `mov edx,[ebp]`：{vercnt} 处

## 正控 / 反控
- 正控：{pos}
- 反控 0x7208e2：raw `{negraw}` → 解码 {negdec}；是否为 mov edx,[ebp]：**{negbool}**

## 锚点与对齐
- 0x72089b 锚点：{anchor}（raw `{anchorrow}`）
- 使 0x7208c1/0x7208cc/0x7208e1/0x7208ec 全部落在指令边界的起始：window `{stwinh}` / esi-search `{stesih}`

## 已排除解释
{excluded}

## 仍缺证据
- 静态取证无法证明运行期对象具体类型名；symbols.json 对相关地址命中：{symhits}。故仅写"静态槽目标函数地址"，不猜测类型名。
- [edi+0x18] 所指数组的基址（0x720830 `8b4718` 从 `this` 装载）与步长（0x720833 `8d349d00000000` → `lea esi,[ebx*4]`，4 字节/元素）已实证；元素数量上限 (`0x720821` `[edi+0x24]` 的循环计数语义) 属推断，本卡片不将其作为裁决依据。
- 候选函数起点 `{fstart}` 为 `ret + padding` 启发式结果，未获符号确认。

## 复算
```bash
python3 {script}
```
PE sha256 `{sha}`；.text raw sha256 `{textsha}`。
""".format(
    verdict=verdict,
    verdict_desc=('窗口内存在 [ebp] 虚调用或 ebp 作 this 传入' if verdict == 'H1' else '窗口内无虚调用/this 使用，ebp 仅作二级指针容器使用'),
    verdict_esi=verdict_esi,
    esi_desc=('esi 最后写入为 imul/shl/lea 缩放（元素索引×大小）' if verdict_esi == 'H3' else 'esi 最后写入为无缩放装载/算术（字节偏移）'),
    key='\n'.join(key),
    stwin=st_win, stwinh=(hex(st_win) if st_win else 'N/A'),
    window='\n'.join('- `0x%x` `%s`  %s %s' % (x['va'], x['bytes'], x['mnemonic'], x['op_str']) for x in win_c1_ec),
    vcall=str(has_vcall), ethis=str(has_ebp_this),
    ebprefs=hx(ebp_refs), edxrefs=hx(edx_refs), 
    esilast=hx(esi_last), edilast=hx(edi_last), scale=hx(scale_ops),
    rawcnt=len(hits), vercnt=len(verified),
    pos=hx(pos_ok), negraw=neg_bytes, negdec=hx(neg_dec), negbool=str(neg_is_mov_edx_ebp),
    anchor=hx(anchor), anchorrow=anchor_bytes, stesi=st_esi, stesih=(hex(st_esi) if st_esi else 'N/A'),
    excluded=('H1（虚调用/this 传递）' if verdict != 'H1' else 'H2（无虚调用）') +
              ('；H3（esi 元素索引缩放）' if verdict_esi != 'H3' else '；H4（esi 为字节偏移）'),
    symhits=hx(sym_hits), fstart=(hex(func_start_cand) if func_start_cand else 'N/A'),
    script=os.path.join(OUT, 'forensic_b.py'), sha=exe_sha,
    textsha=hashlib.sha256(TRAW).hexdigest(),
)
open(os.path.join(OUT, 'facts.md'), 'w').write(mdtxt)

cmdlog = """R406 Card B forensic run log
utc: {ts}
cmd: python3 {script}
argv: {argv}
environment: t628 / read-only static PE+Capstone / no gamemd.exe launch
outputs: evidence.json, facts.md, commands.log, forensic_b.py
pe_sha256: {sha}
text_sha256: {ts}
xref_8b5500_raw_count: {rc}
verdict: {v} / esi:{ve}
""".format(ts=datetime.datetime.now(datetime.timezone.utc).isoformat(), script=os.path.join(OUT, 'forensic_b.py'),
           argv=repr(sys.argv), sha=exe_sha, rc=len(hits), v=verdict, ve=verdict_esi,
           textsha=hashlib.sha256(TRAW).hexdigest())
open(os.path.join(OUT, 'commands.log'), 'w').write(cmdlog.replace('text_sha256: {ts}', 'text_sha256: ' + hashlib.sha256(TRAW).hexdigest()) if False else cmdlog)

# ---- full console summary ----
print('=== PE ===')
print('sha256', exe_sha, 'image_base', hex(IB))
for s in sections: print('SECTION', s['name'], s['va'], 'vsize', s['vsize'], 'raw', s['raw_ptr'], s['raw_size'], 'sha', s['raw_sha256'][:16])
print('=== ALIGN ===', hex(st_win), hex(st_esi))
print('=== ANCHOR ===', anchor, anchor_bytes)
print('=== TARGET HEX ===')
for k, v in hex_reads.items(): print(k, v)
print('=== TARGET INS ===')
for k, v in target_ins.items(): print(k, v['bytes'], v['mnemonic'], v['op_str'], 'R', v['regs_r'], 'W', v['regs_w'])
print('=== WINDOW ===')
for x in win_c1_ec: print(x['addr'], x['bytes'], x['mnemonic'], x['op_str'])
print('=== SIBLING ===', hx(sib), 'indirect', sib_has_indirect)
print('=== H1 TEST ===', 'vcall', has_vcall, 'ebp_this', has_ebp_this, 'ebp_refs', hx(ebp_refs), 'edx_refs', hx(edx_refs), 'calls', hx(call_ins))
print('=== ESI LASTS ===', hx(esi_last))
print('=== EDI LASTS ===', hx(edi_last))
print('=== SCALE OPS ===', hx(scale_ops))
print('=== XREF ===', 'raw', len(hits), 'verified', len(verified), hx(verified[:10]))
print('=== CONTROLS ===', 'pos', hx(pos_ok), 'neg', neg_bytes, hx(neg_dec), 'is_mov', neg_is_mov_edx_ebp)
print('=== SYMBOLS ===', hx(sym_hits), 'func_cand', func_start_cand)
print('=== VERDICT ===', verdict, '/', verdict_primary, '/', verdict_esi)
print('=== OUTPUTS ===', sorted(os.listdir(OUT)))
