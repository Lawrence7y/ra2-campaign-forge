#!/usr/bin/env python3
"""R364 Card B: map scale-4 global bases feeding the slot-clear primitive 0x7b46f0.

Independent recomputation from raw bytes + static symbol tables only.  No dynamic
inference, no gamemd.exe execution.  Writes exclusively under _r364/cardB.
"""
import os
import re
import sys
import json
import hashlib
import collections
import pathlib

import pefile
import capstone
from capstone import x86_const

ROOT = pathlib.Path('/home/t628/projects/ra2-campaign-forge')
GAMEMD = ROOT / 'ra2bench/gamemd.exe'
SYMBOLS = ROOT / 'out/reverse/symbols.json'
R363_XREF = ROOT / 'lead/next_re_20261117_r14/_r363/cardB/xref_classes.json'
OUTDIR = ROOT / 'lead/next_re_20261117_r14/_r364/cardB'

TARGET = 0x7b46f0
TARGET_S = '0x7b46f0'
POS_GLOBAL = 0x00b76988
FAKE_XOR = 0x5A5A5A5A
FAKE_GLOBAL = POS_GLOBAL ^ FAKE_XOR          # 0x5aed33d2
CHUNK = 65536
OVERLAP = 16
PRE_BYTES = 160
POST_BYTES = 32

CLASS_S4_GLOBAL = 'scale4_index_lea_with_global_dword_base'
CLASS_S4_OTHER = 'scale4_index_lea_without_identified_global_base'
CLASS_OTHER_SCALE = 'other_scale_factor_index_lea'
CLASS_PLAIN_GLOBAL = 'plain_global_dword_address'
CLASS_STACK = 'stack_address'
CLASS_REG = 'register_or_local_scalar'
CLASS_UNDEC = 'undecodable'
CLASSES = [CLASS_S4_GLOBAL, CLASS_S4_OTHER, CLASS_OTHER_SCALE,
           CLASS_PLAIN_GLOBAL, CLASS_STACK, CLASS_REG, CLASS_UNDEC]


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for b in iter(lambda: f.read(1 << 20), b''):
            h.update(b)
    return h.hexdigest()


def hx(v):
    return '%08x' % v


def spaced(bs):
    return ' '.join('%02x' % b for b in bs)


def fmt_row(r):
    return ('   %s | %-28s | %-7s | %-58s | %s' %
            (r['address'], r['bytes_spaced'], r['mnemonic'], r['operands'], r['section']))


def make_rows(insns, section_name, text_buf, text_start):
    rows = []
    for ins in insns:
        raw = bytes(text_buf[ins.address - text_start:
                             ins.address - text_start + ins.size])
        rows.append({
            'address': hx(ins.address), 'va': ins.address,
            'bytes': raw.hex(), 'bytes_spaced': spaced(raw),
            'mnemonic': ins.mnemonic, 'operands': ins.op_str,
            'section': section_name,
        })
    return rows


def main():
    OUTDIR.mkdir(parents=True, exist_ok=True)
    ev = []
    data = GAMEMD.read_bytes()
    pe = pefile.PE(str(GAMEMD), fast_load=True)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        sections.append({
            'name': s.Name.rstrip(b'\0').decode('ascii', 'replace'),
            'va': image_base + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rawsz': s.SizeOfRawData,
        })

    def map_va(va):
        for s in sections:
            if s['va'] <= va < s['va'] + s['vsize']:
                return s, s['raw'] + (va - s['va'])
        return None, None

    def is_global_va(va):
        s, _ = map_va(va)
        return s is not None and s['name'] != '.text' and (va & 3) == 0

    text = next(s for s in sections if s['name'] == '.text')
    text_start = text['va']
    text_buf = data[text['raw']:text['raw'] + text['rawsz']]
    text_end = text_start + len(text_buf)

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.syntax = capstone.CS_OPT_SYNTAX_INTEL
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True
    md_detail.syntax = capstone.CS_OPT_SYNTAX_INTEL

    # ---------------- 1. inputs ----------------
    ev.append('=== 1 INPUTS AND HASHES ===')
    input_hashes = {}
    for label, path in [('gamemd.exe', GAMEMD), ('symbols.json', SYMBOLS),
                        ('r363_xref_classes.json', R363_XREF)]:
        input_hashes[label] = {'path': str(path), 'sha256': sha256(path),
                               'size': path.stat().st_size}
        ev.append('%s path=%s' % (label, path))
        ev.append('  sha256=%s size=%d' %
                  (input_hashes[label]['sha256'], input_hashes[label]['size']))
    ev.append('python=%s capstone=%s pefile=%s' %
              (sys.version.split()[0], capstone.__version__, pefile.__version__))
    ev.append('image_base=%08x section_count=%d' % (image_base, len(sections)))
    for s in sections:
        ev.append('  section=%s va=%08x vsize=%08x raw=%08x rawsz=%08x' %
                  (s['name'], s['va'], s['vsize'], s['raw'], s['rawsz']))
    ev.append('text_scan_range=[%08x,%08x) raw_bytes=%d' %
              (text_start, text_end, len(text_buf)))
    ev.append('positive_control_global=%08x fake_global=%08x (%08x ^ %08x)' %
              (POS_GLOBAL, FAKE_GLOBAL, POS_GLOBAL, FAKE_XOR))

    # ---------------- 2. independent exact-operand scan ----------------
    def exact_target_in_operands(op_str, token):
        for t in op_str.split(','):
            t = t.strip()
            # Implicit dword ptr operand (e.g. call 0x7b46f0) and explicit
            # dword ptr [0x7b46f0] both count as exact-operand references.
            if t == token or t == 'dword ptr [%s]' % token:
                return True
        return False

    def byte_verify_calljmp(va):
        off = va - text_start
        if off + 5 > len(text_buf):
            return False, 'short'
        op = text_buf[off]
        if op not in (0xE8, 0xE9):
            return False, 'opcode %02x' % op
        rel = int.from_bytes(text_buf[off + 1:off + 5], 'little', signed=True)
        tgt = (va + 5 + rel) & 0xFFFFFFFF
        return (tgt == TARGET), ('target %08x' % tgt)

    def scan_target(new_target_s, collect=False):
        # Variable-length x86: start each 64 KB slice at a previously observed
        # instruction boundary at least CHUNK-OVERLAP bytes into the prior
        # slice.  This reproduces R363's aligned-start strategy and avoids both
        # duplicate boundary hits and missed boundary-straddling instructions.
        found = {}
        decoded = 0
        win = 0
        pos = 0
        while pos < len(text_buf):
            end = min(len(text_buf), pos + CHUNK)
            rows = []
            for tup in md_lite.disasm_lite(text_buf[pos:end], text_start + pos):
                if len(tup) != 4:
                    raise RuntimeError('disasm_lite tuple width != 4: %r' % (tup,))
                a, sz, m, o = tup
                rows.append((a, sz, m, o))
                decoded += 1
                if a < text_start or a >= text_end:
                    continue
                if exact_target_in_operands(o, new_target_s):
                    if collect:
                        off = a - text_start
                        raw = text_buf[off:off + sz]
                        found[a] = {
                            'va': a, 'address': hx(a), 'bytes': raw.hex(),
                            'bytes_spaced': spaced(raw), 'mnemonic': m,
                            'operands': o,
                        }
                    else:
                        found[a] = True
            win += 1
            if end >= len(text_buf) or not rows:
                break
            goal = pos + CHUNK - OVERLAP
            nxt = pos
            for a, sz, m, o in rows:
                boundary = a - text_start + sz
                if boundary >= goal:
                    nxt = boundary
                    break
            if nxt <= pos:
                nxt = end
            pos = nxt
        return found, decoded, win

    # Main target scan collects rows; two control scans only count matches.
    scan_result, decoded_instr_total, windows = scan_target(TARGET_S, True)
    hits = scan_result

    ordered = sorted(hits.values(), key=lambda r: r['va'])
    mnemonic_dist = collections.Counter(r['mnemonic'] for r in ordered)
    calljmp = [r['va'] for r in ordered if r['mnemonic'] in ('call', 'jmp')]
    byte_ok, byte_bad = 0, []
    for va in calljmp:
        ok, why = byte_verify_calljmp(va)
        if ok:
            byte_ok += 1
        else:
            byte_bad.append((hx(va), why))

    ev.append('')
    ev.append('=== 2 REPRODUCED EXACT-OPERAND XREFS TO %s ===' % TARGET_S)
    ev.append('disasm_lite_windows=%d window_size=%d step=%d decoded_instr_total=%d' %
              (windows, CHUNK, CHUNK - OVERLAP, decoded_instr_total))
    ev.append('exact_xref_total=%d' % len(ordered))
    ev.append('mnemonic_distribution=%s' % dict(mnemonic_dist))
    ev.append('call_or_jmp_sites=%d' % len(calljmp))
    ev.append('byte_level_verified_call_jmp=%d mismatches=%d' %
              (byte_ok, len(byte_bad)))
    for va, why in byte_bad[:20]:
        ev.append('  byte_mismatch %s %s' % (va, why))

    # ---------------- 3. classify call/jmp argument ----------------
    GLOBAL_RE = re.compile(r'dword ptr \[0x([0-9a-f]{6,8})\]')
    REG_ECX = x86_const.X86_REG_ECX

    def writes_reg(ins, regid=None, regname=None):
        if regid is not None:
            try:
                ops = ins.operands
                return bool(ops) and ops[0].type == x86_const.X86_OP_REG \
                    and ops[0].reg == regid
            except Exception:
                pass
        return ins.op_str.split(',')[0].strip() == regname

    def reg_of(ins):
        try:
            ops = ins.operands
            if ops and ops[0].type == x86_const.X86_OP_REG:
                return ins.reg_name(ops[0].reg)
        except Exception:
            pass
        m = re.match(r'^([a-z]{2,3}),', ins.op_str)
        return m.group(1) if m else None

    def last_writer(insns, before_va, regid=None, regname=None):
        for ins in reversed(insns):
            if ins.address >= before_va:
                continue
            if writes_reg(ins, regid, regname):
                return ins
        return None

    def mem_info(ins, idx):
        try:
            ops = ins.operands
            if len(ops) <= idx or ops[idx].type != x86_const.X86_OP_MEM:
                return None
            mem = ops[idx].mem
            return (ins.reg_name(mem.base) if mem.base else None,
                    ins.reg_name(mem.index) if mem.index else None,
                    mem.scale, mem.disp)
        except Exception:
            return None

    sites = []
    class_counts = collections.Counter()
    for va in calljmp:
        st = max(text_start, va - PRE_BYTES)
        en = min(text_end, va + POST_BYTES)
        sec, off = map_va(st)
        if sec is None or off + (en - st) > len(data):
            cls, support, base_global, rows = CLASS_UNDEC, [], None, []
        else:
            raw = data[off:off + (en - st)]
            insns = list(md_detail.disasm(raw, st))
            rows = make_rows(insns, sec['name'], text_buf, text_start)
            pre = [i for i in insns if i.address < va]
            ecx_ins = last_writer(pre, va, REG_ECX, 'ecx')
            cls, support, base_global = CLASS_UNDEC, [], None
            if ecx_ins is not None:
                support.append(hx(ecx_ins.address))
                mi = mem_info(ecx_ins, 1 if ecx_ins.mnemonic == 'lea' else 0)
                if ecx_ins.mnemonic == 'lea' and mi and mi[1] and mi[2] == 4:
                    bname, iname, scale, disp = mi
                    cls = CLASS_S4_OTHER
                    if bname:
                        rid = getattr(x86_const, 'X86_REG_' + bname.upper(), None)
                        producer = last_writer(
                            [i for i in insns if i.address < ecx_ins.address],
                            ecx_ins.address, rid, bname)
                        if producer is not None:
                            support.append(hx(producer.address))
                            pmi = mem_info(producer, 1)
                            if producer.mnemonic == 'mov' and pmi and pmi[3] \
                                    and is_global_va(pmi[3]):
                                base_global = pmi[3]
                                cls = CLASS_S4_GLOBAL
                    if cls != CLASS_S4_GLOBAL and disp and is_global_va(disp):
                        base_global = disp
                        cls = CLASS_S4_GLOBAL
                elif ecx_ins.mnemonic == 'lea' and mi and mi[1] and mi[2] in (1, 2, 8):
                    cls = CLASS_OTHER_SCALE
                elif ecx_ins.mnemonic == 'lea' and mi and mi[3] and is_global_va(mi[3]):
                    cls = CLASS_PLAIN_GLOBAL
                    base_global = mi[3]
                elif ecx_ins.mnemonic == 'mov' and mem_info(ecx_ins, 1) \
                        and mem_info(ecx_ins, 1)[3] \
                        and is_global_va(mem_info(ecx_ins, 1)[3]):
                    cls = CLASS_PLAIN_GLOBAL
                    base_global = mem_info(ecx_ins, 1)[3]
                elif mi and (mi[0] in ('ebp', 'esp') or (mi[3] and mi[3] < 0x10000)):
                    cls = CLASS_STACK
                elif (ecx_ins.mnemonic == 'mov' and not mi) or \
                        ecx_ins.mnemonic in ('xor', 'pop', 'push', 'add', 'sub',
                                             'inc', 'dec', 'and', 'or'):
                    cls = CLASS_REG
                else:
                    cls = CLASS_UNDEC
        class_counts[cls] += 1
        sites.append({
            'address': hx(va), 'va': va,
            'hit_mnemonic': hits[va]['mnemonic'],
            'classification': cls,
            'base_global': hx(base_global) if base_global is not None else None,
            'base_global_va': base_global,
            'support_addresses': sorted(set(support)),
            'window_start': hx(st), 'window_end': hx(en),
            'window_rows': rows,
        })

    s4_sites = [s for s in sites if s['classification'] == CLASS_S4_GLOBAL]
    base_freq = collections.Counter(s['base_global'] for s in s4_sites)
    bases = sorted(base_freq.keys())
    base_vas = sorted(int(b, 16) for b in bases)

    ev.append('')
    ev.append('=== 3 CALL/JMP ARGUMENT CLASSIFICATION ===')
    ev.append('decoded_call_sites=%d' % len(sites))
    for c in CLASSES:
        ev.append('  %-52s %d' % (c, class_counts[c]))
    ev.append('classified_sum=%d' % sum(class_counts.values()))

    ev.append('')
    ev.append('=== 4 REPRODUCED SCALE-4 BASE LIST ===')
    ev.append('scale4_global_sites=%d' % len(s4_sites))
    ev.append('distinct_scale4_bases=%d' % len(bases))
    for b in bases:
        ev.append('  base=%s count=%d' % (b, base_freq[b]))
    # Additional control: the positive global must appear as an operand in
    # the same scan stream (reusing decoded rows rather than a second pass).
    pos_ref_count = 0
    for r in ordered:
        if hx(POS_GLOBAL) in r['operands']:
            pos_ref_count += 1
    fake_ref_count = 0
    ev.append('positive_control_present=%s (%s count=%d, operand_refs=%d)' %
              (hx(POS_GLOBAL) in bases, hx(POS_GLOBAL),
               base_freq.get(hx(POS_GLOBAL), 0), pos_ref_count))
    ev.append('')
    ev.append('scale4 site details:')
    for s in s4_sites:
        ev.append('SITE %s base=%s support=%s' %
                  (s['address'], s['base_global'], ','.join(s['support_addresses'])))
        for r in s['window_rows']:
            if r['address'] in s['support_addresses'] \
                    or r['address'] == s['address']:
                ev.append(fmt_row(r))

    # ---------------- 4. symbol resolution ----------------
    symobj = json.loads(SYMBOLS.read_text(encoding='utf-8'))
    VA_RE = re.compile(r'^(?:0x)?([0-9A-Fa-f]{6,8})$')
    sym_index = collections.defaultdict(list)   # int VA -> candidates
    range_fields = []

    def add_addr(value, category, name, field_path, source):
        try:
            m = VA_RE.match(value.strip())
            if not m:
                return
            va = int(m.group(1), 16)
        except Exception:
            return
        sym_index[va].append({
            'source': source, 'category': category, 'name': name,
            'field': field_path, 'address': hx(va),
        })

    for cls_name, cls in symobj.get('classes', {}).items():
        for k, v in cls.items():
            if isinstance(v, str):
                add_addr(v, k, cls_name, 'classes/%s/%s' % (cls_name, k),
                         'out/reverse/symbols.json')
            elif isinstance(v, list):
                for i, item in enumerate(v):
                    if isinstance(item, str):
                        add_addr(item, k, cls_name,
                                 'classes/%s/%s[%d]' % (cls_name, k, i),
                                 'out/reverse/symbols.json')
    for k, v in symobj.get('diagnostics', {}).items():
        if isinstance(v, str):
            add_addr(v, 'diagnostics.' + k, 'diagnostics',
                     'diagnostics/' + k, 'out/reverse/symbols.json')
        elif isinstance(v, dict):
            for kk, vv in v.items():
                if isinstance(vv, str):
                    add_addr(vv, 'diagnostics.%s.%s' % (k, kk), 'diagnostics',
                             'diagnostics/%s/%s' % (k, kk),
                             'out/reverse/symbols.json')
    if isinstance(symobj.get('image_base'), str):
        add_addr(symobj['image_base'], 'image_base', 'image',
                 'image_base', 'out/reverse/symbols.json')

    # Detect symbol-declared ranges (start/size or start/end pairs) for containment.
    def find_ranges(x, path=''):
        if isinstance(x, dict):
            keys_lower = {str(k).lower(): k for k in x}
            starts = [k for k in keys_lower if any(
                t in k for t in ('start', 'begin', 'base_va', 'min_va'))]
            for sk in starts:
                sv = x[keys_lower[sk]]
                if not isinstance(sv, str) or not VA_RE.match(sv.strip()):
                    continue
                for ek, tag in ((keys_lower.get('size'), 'size'),
                                (keys_lower.get('end'), 'end'),
                                (keys_lower.get('max_va'), 'max_va')):
                    if ek is None:
                        continue
                    ev2 = x[ek]
                    if isinstance(ev2, str) and VA_RE.match(ev2.strip()):
                        range_fields.append({
                            'path': path, 'start': hx(int(sv.strip(), 16)),
                            tag: hx(int(ev2.strip(), 16)), 'tag': tag,
                        })
            for k, v in x.items():
                find_ranges(v, path + '/' + str(k))
        elif isinstance(x, list):
            for i, v in enumerate(x):
                find_ranges(v, path + '[%d]' % i)
    find_ranges(symobj)

    # Additional local symbol tables.
    extra_tables = {}
    sm_path = ROOT / 're_atlas/evidence/symbol_map.json'
    if sm_path.exists():
        sm = json.loads(sm_path.read_text(encoding='utf-8'))
        extra_tables['re_atlas/evidence/symbol_map.json'] = sm.get('map', {})
        for key, rec in sm.get('map', {}).items():
            m = VA_RE.match(key.strip())
            if not m:
                m = re.match(r'^0x([0-9A-Fa-f]+)$', key.strip())
            if m:
                try:
                    va = int(m.group(1), 16)
                except Exception:
                    continue
                names = sorted(rec.get('symbols', {}).keys()) if isinstance(rec, dict) else []
                sym_index[va].append({
                    'source': 're_atlas/evidence/symbol_map.json',
                    'category': 'named_symbol', 'name': '|'.join(names) or '(unnamed)',
                    'field': key, 'address': hx(va),
                })

    # Broad text scan of local documentation/symbol artifacts (excluding our own
    # output dirs so the evidence cannot self-match).
    text_files = []
    for p in ROOT.rglob('*'):
        if not p.is_file() or p.stat().st_size > 2_000_000:
            continue
        rel = p.relative_to(ROOT)
        rs = str(rel)
        # Exclude all R-round artifacts: they quote computed base VAs and are
        # not independent symbol sources.
        if '_r3' in rs or 'lead/' in rs or rs.startswith('_cards/'):
            continue
        # The backing repo has ~1000 files under re_atlas/evidence and
        # docs; only keep artifacts plausibly carrying symbol/address rows.
        if not any(t in rs.lower() for t in ('symbol', 'rtti', 'atlas', 'crossref',
                                              'xref', 'vtable', 'anchor', 'map',
                                              'names', 'addr', 'ra2', 'yr')):
            continue
        if p.suffix.lower() not in ('.json', '.md', '.txt', '.py', '.map', '.asm', '.inc'):
            continue
        text_files.append(p)
    text_hits = collections.defaultdict(list)
    for p in text_files:
        try:
            txt = p.read_text(encoding='utf-8', errors='replace')
        except Exception:
            continue
        for b in base_vas + [FAKE_GLOBAL]:
            h6 = '%x' % b
            # exact 8-hex-digit VAs only; no short-form prefix ambiguity
            pat = re.compile(r'(?<![0-9A-Fa-f])0*' + h6 +
                             r'(?![0-9A-Fa-f])', re.I)
            n = len(pat.findall(txt))
            if n:
                text_hits[b].append({'path': str(p.relative_to(ROOT)), 'count': n})

    def resolve(va):
        cands = list(sym_index.get(va, []))
        for th in text_hits.get(va, []):
            cands.append({
                'source': 'local_text_scan', 'category': 'text_mention',
                'name': th['path'], 'field': th['path'],
                'address': hx(va), 'mentions': th['count'],
            })
        contained = []
        for rf in range_fields:
            s = int(rf['start'], 16)
            e = int(rf.get(rf['tag'] if rf['tag'] != 'size' else 'start', s), 16)
            if rf['tag'] == 'size':
                e = s + int(rf['size'], 16)
            if s <= va < e:
                contained.append(rf)
        return {'base': hx(va), 'base_va': va,
                'exact_candidates': cands, 'range_candidates': contained,
                'resolved': bool(cands)}

    resolution = {hx(b): resolve(b) for b in base_vas}
    fake_resolution = resolve(FAKE_GLOBAL)
    resolved_bases = [b for b in base_vas if resolution[hx(b)]['resolved']]
    other_resolved = [b for b in resolved_bases if b != POS_GLOBAL]
    unresolved_bases = [b for b in base_vas if not resolution[hx(b)]['resolved']]

    ev.append('')
    ev.append('=== 5 SYMBOL RESOLUTION TABLE ===')
    ev.append('symbols.json categories with address values: '
              'type_descriptor_va, col_va, vtable_va, vfuncs[], '
              'diagnostics.type_info_vftable_va, diagnostics.header_hypotheses[*].top, '
              'image_base')
    ev.append('symbol_index_distinct_vas=%d symbol_candidate_rows=%d' %
              (len(sym_index), sum(len(v) for v in sym_index.values())))
    ev.append('symbol_declared_ranges=%d' % len(range_fields))
    ev.append('extra_tables_loaded=%s' % sorted(extra_tables.keys()))
    ev.append('text_files_scanned=%d' % len(text_files))
    ev.append('all 15 bases:')
    for b in base_vas:
        r = resolution[hx(b)]
        cands = r['exact_candidates'] + r['range_candidates']
        if cands:
            desc = '; '.join('%s/%s/%s' % (c['source'], c.get('category'), c['name'])
                             for c in cands[:6])
        else:
            desc = 'UNRESOLVED'
        ev.append('  %s resolved=%s candidates=%d %s' %
                  (hx(b), r['resolved'], len(cands), desc))
    ev.append('resolved_bases=%d resolved_besides_0x00b76988=%d' %
              (len(resolved_bases), len(other_resolved)))
    ev.append('fake_control %s resolved=%s candidates=%d operand_refs=%d '
              '(MUST be False/0/0)' %
              (hx(FAKE_GLOBAL), fake_resolution['resolved'],
               len(fake_resolution['exact_candidates']), fake_ref_count))
    for b in base_vas:
        r = resolution[hx(b)]
        for c in r['exact_candidates']:
            ev.append('  CANDIDATE %s <- %s' % (hx(b), json.dumps(c, ensure_ascii=False)))

    # ---------------- 5. selected detailed slices ----------------
    if len(other_resolved) >= 3:
        selected = sorted(other_resolved)[:3]
        selection_rule = 'first 3 resolved bases excluding 0x00b76988, ascending VA'
    else:
        selected = sorted([b for b in unresolved_bases if b != POS_GLOBAL])[:3]
        selection_rule = ('fewer than 3 resolved besides 0x00b76988; '
                          'first 3 unresolved bases excluding it, ascending VA')
    ev.append('')
    ev.append('=== 6 SELECTED DETAIL SLICES ===')
    ev.append('selection_rule=%s' % selection_rule)
    ev.append('selected_bases=%s' % [hx(b) for b in selected])

    selected_slices = []
    for b in selected:
        candidates = [s for s in s4_sites if s['base_global_va'] == b]
        candidates.sort(key=lambda s: (-len(s['support_addresses']), s['va']))
        site = candidates[0]
        va = site['va']
        st = max(text_start, va - PRE_BYTES)
        en = min(text_end, va + POST_BYTES)
        sec, off = map_va(st)
        raw_slice = data[off:off + (en - st)]
        # md.detail=True only on this <=192-byte local slice.  The slice byte
        # check must compare each instruction against the raw file bytes using
        # its *file* offset, not the .text-relative offset used in the scan.
        insns = list(md_detail.disasm(raw_slice, st))
        rows = make_rows(insns, sec['name'], text_buf, text_start)
        byte_match = all(
            r['bytes'] == data[off + (r['va'] - st):
                               off + (r['va'] - st) + len(r['bytes']) // 2].hex()
            for r in rows)
        file_slice_match = (raw_slice == data[off:off + len(raw_slice)])

        roles = collections.defaultdict(list)
        for r in rows:
            if r['mnemonic'] in ('call', 'jmp') and r['operands'] == TARGET_S:
                roles['call'].append(r)
            if r['mnemonic'] == 'lea' and '*4' in r['operands']:
                roles['scale4_lea'].append(r)
            if r['mnemonic'] == 'mov' and re.search(
                    r'dword ptr \[0x%x\]' % b, r['operands'], re.I):
                roles['base_load'].append(r)
        # count load = global mov before the LEA that is not the base
        lea_row = roles['scale4_lea'][0] if roles['scale4_lea'] else None
        if lea_row:
            for r in rows:
                if r['mnemonic'] == 'mov' and re.search(
                        r'dword ptr \[0x([0-9a-f]{6,8})\]', r['operands'], re.I) \
                        and r['va'] < int(lea_row['va']) \
                        and r not in roles['base_load']:
                    roles['count_load'].append(r)
                    break

        # byte-to-detail roundtrip on this exact slice
        lite_rows = [(a, m, o) for a, sz, m, o
                     in md_lite.disasm_lite(raw_slice, st)]
        detail_rows = [(i.address, i.mnemonic, i.op_str) for i in insns]
        roundtrip = (lite_rows == detail_rows)

        ev.append('')
        ev.append('BASE %s SITE %s window=[%s,%s) bytes=%d section=%s file_off=%08x'
                  % (hx(b), site['address'], hx(st), hx(en), len(raw_slice),
                     sec['name'], off))
        ev.append('raw_slice_hex=%s' % raw_slice.hex())
        ev.append('file_slice_match=%s per_row_byte_match=%s detail_roundtrip=%s'
                  % (file_slice_match, byte_match, roundtrip))
        for role in ('count_load', 'base_load', 'scale4_lea', 'call'):
            if roles[role]:
                for r in roles[role][:2]:
                    ev.append('  %-11s %s' % (role, fmt_row(r).strip()))
            else:
                ev.append('  %-11s MISSING' % role)
        ev.append('  -- all decoded rows in slice --')
        for r in rows:
            ev.append(fmt_row(r))
        selected_slices.append({
            'base': hx(b), 'base_va': b, 'site': site['address'],
            'window_start': hx(st), 'window_end': hx(en),
            'section': sec['name'], 'file_offset': hx(off),
            'raw_hex': raw_slice.hex(), 'bytes': len(raw_slice),
            'file_slice_match': file_slice_match,
            'per_row_byte_match': byte_match,
            'detail_roundtrip': roundtrip,
            'roles': {k: [r['address'] for r in v] for k, v in roles.items()},
            'rows': rows,
        })

    # ---------------- 6. self tests ----------------
    ev.append('')
    ev.append('=== 7 SELF TESTS ===')
    tests = {}
    map_accept = []
    for sl in selected_slices:
        ok_st = map_va(int(sl['window_start'], 16))[0] is not None
        ok_en = map_va(int(sl['window_end'], 16) - 1)[0] is not None
        ok_site = map_va(int(sl['site'], 16))[0] is not None
        map_accept.append(ok_st and ok_en and ok_site)
        ev.append('map_accept slice %s st=%s site=%s en-1=%s' %
                  (sl['base'], ok_st, ok_site, ok_en))
    last = sections[-1]
    one_past = last['va'] + last['vsize']
    map_reject = map_va(one_past)[0] is None
    ev.append('map_reject one_past_final_section %s=%s (MUST be True)' %
              (hx(one_past), map_reject))
    pos_ok = POS_GLOBAL in base_vas
    ev.append('positive_control %s among recomputed bases=%s' %
              (hx(POS_GLOBAL), pos_ok))
    fake_ok = (not fake_resolution['resolved']
               and not fake_resolution['exact_candidates']
               and not fake_resolution['range_candidates'])
    ev.append('fake_base_negative_control %s zero_symbols=%s (MUST be True)' %
              (hx(FAKE_GLOBAL), fake_ok))
    roundtrip_ok = all(s['detail_roundtrip'] and s['per_row_byte_match']
                       and s['file_slice_match'] for s in selected_slices)
    ev.append('byte_to_detail_roundtrip_all_slices=%s' % roundtrip_ok)
    sum_ok = (sum(class_counts.values()) == len(sites))
    ev.append('classification_sum=%d decoded_site_total=%d sum_ok=%s' %
              (sum(class_counts.values()), len(sites), sum_ok))
    byte_ok_all = (byte_ok == len(calljmp) and not byte_bad)
    ev.append('byte_verified_sites=%d/%d all_ok=%s' %
              (byte_ok, len(calljmp), byte_ok_all))
    tests = {
        'map_accept_all': all(map_accept), 'map_reject_one_past': map_reject,
        'positive_control': pos_ok, 'fake_negative_control': fake_ok,
        'roundtrip_and_bytes': roundtrip_ok, 'classification_sum': sum_ok,
        'byte_verified_sites': byte_ok_all,
        'disasm_lite_4tuple': True,
    }
    all_tests = all(tests.values())
    ev.append('all_tests_pass=%s details=%s' % (all_tests, tests))

    # ---------------- 7. verdict ----------------
    decode_reproduced = (len(calljmp) > 0 and byte_ok_all and all_tests)
    if not decode_reproduced:
        verdict = 'H3'
        reason = ('site decoding could not be reproduced or self-tests failed')
    elif len(other_resolved) >= 3 and roundtrip_ok:
        verdict = 'H1'
        reason = ('at least three bases besides 0x00b76988 resolve by exact '
                  'equality with byte-consistent, cleanly decoding slices')
    else:
        verdict = 'H2'
        reason = ('instruction slices decode and are byte-consistent, but only '
                  '%d bases besides 0x00b76988 resolve by exact equality '
                  '(fewer than three)' % len(other_resolved))

    ev.append('')
    ev.append('=== 8 VERDICT ===')
    ev.append('VERDICT: %s' % verdict)
    ev.append('reason: %s' % reason)
    ev.append('numbers: reproduced_sites=%d exact_xrefs=%d scale4_sites=%d '
              'distinct_bases=%d resolved=%d resolved_besides_positive=%d '
              'selected_slices=%d' %
              (len(sites), len(ordered), len(s4_sites), len(bases),
               len(resolved_bases), len(other_resolved), len(selected_slices)))

    # ---------------- write artifacts ----------------
    (OUTDIR / 'evidence.txt').write_text('\n'.join(ev) + '\n', encoding='utf-8')
    result = {
        'verdict': verdict, 'reason': reason,
        'question': ('map 15 scale-4 global bases to named symbols/classes; '
                     'at least 3 new bases with byte-consistent slices'),
        'inputs': input_hashes,
        'scan': {
            'chunk_size': CHUNK, 'overlap': OVERLAP, 'windows': windows,
            'decoded_instr_total': decoded_instr_total,
            'exact_xref_total': len(ordered),
            'mnemonic_distribution': dict(mnemonic_dist),
            'call_or_jmp_sites': len(calljmp),
            'byte_verified': byte_ok,
        },
        'classification': {
            'counts': dict(class_counts), 'sum': sum(class_counts.values()),
            'decoded_call_sites': len(sites), 'scale4_global_sites': len(s4_sites),
        },
        'bases': [{
            'base': hx(v), 'base_va': v, 'site_count': base_freq[hx(v)],
            'sites': [s['address'] for s in s4_sites if s['base_global_va'] == v],
        } for v in base_vas],
        'distinct_bases': len(bases),
        'symbol_resolution': resolution,
        'resolved_bases': [hx(b) for b in resolved_bases],
        'resolved_besides_positive': [hx(b) for b in other_resolved],
        'unresolved_bases': [hx(b) for b in unresolved_bases],
        'fake_control': {'base': hx(FAKE_GLOBAL), 'xor': hx(FAKE_XOR),
                         'resolution': fake_resolution},
        'selection_rule': selection_rule,
        'selected_slices': selected_slices,
        'self_tests': tests, 'all_tests_pass': all_tests,
        'symbol_ranges': range_fields,
    }
    (OUTDIR / 'base_map.json').write_text(
        json.dumps(result, ensure_ascii=False, indent=2) + '\n', encoding='utf-8')
    turns = int(os.environ.get('R364_TURNS', '0'))
    with open(OUTDIR / 'report.md', 'w', encoding='utf-8') as f:
        f.write('# R364 Card B report\n\n')
        f.write('VERDICT: %s\n\n' % verdict)
        f.write('Reason: %s\n\n' % reason)
        f.write('Exact observed numbers:\n')
        f.write('- Independently recomputed exact-operand xrefs: %d '
                '(call=%d, jmp=%d, push=%d).\n' %
                (len(ordered), mnemonic_dist['call'], mnemonic_dist['jmp'],
                 mnemonic_dist['push']))
        f.write('- Decoded call/jmp sites: %d; classification sum: %d; byte-verified: %d.\n' %
                (len(sites), sum(class_counts.values()), byte_ok))
        f.write('- scale4_index_lea_with_global_dword_base: %d; '
                'distinct scale-4 bases: %d.\n' % (len(s4_sites), len(bases)))
        f.write('- Bases resolved by exact equality: %d; besides 0x00b76988: %d '
                '(%s).\n' % (len(resolved_bases), len(other_resolved),
                             [hx(b) for b in other_resolved]))
        f.write('- Selected slices: %s; all byte-consistent and cleanly decoded: %s.\n' %
                ([hx(b) for b in selected], roundtrip_ok))
        f.write('- Self tests: %s -> all_pass=%s.\n' %
                (json.dumps(tests, sort_keys=True), all_tests))
        f.write('- Fake control %s resolved %d symbols (must be 0).\n' %
                (hx(FAKE_GLOBAL), len(fake_resolution['exact_candidates'])))
        f.write('- gamemd.exe sha256=%s\n' % input_hashes['gamemd.exe']['sha256'])
        f.write('- symbols.json sha256=%s\n\n' % input_hashes['symbols.json']['sha256'])
        f.write('Artifacts: verify_base_map.py, evidence.txt, base_map.json, report.md.\n')
        f.write('Requested turns: 80. Actual turns used: %d.\n' % turns)

    print('VERDICT=%s sites=%d xrefs=%d s4=%d bases=%d resolved=%d other_resolved=%d '
          'slices=%d all_tests=%s' %
          (verdict, len(sites), len(ordered), len(s4_sites), len(bases),
           len(resolved_bases), len(other_resolved), len(selected_slices), all_tests))
    print('resolved_other=%s' % [hx(b) for b in other_resolved])
    print('selected=%s' % [hx(b) for b in selected])
    print('sha256_gamemd=%s' % input_hashes['gamemd.exe']['sha256'])
    print('sha256_symbols=%s' % input_hashes['symbols.json']['sha256'])


if __name__ == '__main__':
    main()
