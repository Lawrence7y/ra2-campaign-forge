#!/usr/bin/env python3
# R307B Card A evidence collector.
# One streaming TSV pass plus bounded PE and symbols reads; no gamemd.exe launch.
import hashlib
import json
import os
import re
import struct
from collections import deque

ROOT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(ROOT, '_r281_lead/insn.tsv')
PE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYM = os.path.join(ROOT, 'out/reverse/symbols.json')
OUTDIR = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r307b/cardA')
RESULT = os.path.join(OUTDIR, 'result.txt')

IMAGE_BASE = 0x400000
GLOBAL = 0xB78BC4
FAKE_GLOBAL_TOKEN = 'b78bc5'
OBJ_BASE = 0x87BF50
OBJ_STRIDE = 0x20
OBJ_COUNT = 20
ANCHOR_LEN = 24
BODY_CAP = 200
HISTORY_LEN = 600

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_SYM = '4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688'

KNOWN_XREF = [
    0x7CB277, 0x7CB290, 0x7CB2D2, 0x7CB365, 0x7CB37E, 0x7CB397,
    0x7D2DC3, 0x7D2DDE, 0x7D2E11, 0x7D2E1A, 0x7D2E30, 0x7D2E42,
    0x7D3419, 0x7D3442, 0x7D3454, 0x7D3461,
    0x7D57A7, 0x7D57BA, 0x7D57D8,
]
KNOWN_STORES = [0x7CB365, 0x7CB37E]

REGS32 = {'eax', 'ebx', 'ecx', 'edx', 'esi', 'edi', 'ebp', 'esp'}
SUBREG = {
    'ax': 'eax', 'al': 'eax', 'ah': 'eax',
    'bx': 'ebx', 'bl': 'ebx', 'bh': 'ebx',
    'cx': 'ecx', 'cl': 'ecx', 'ch': 'ecx',
    'dx': 'edx', 'dl': 'edx', 'dh': 'edx',
    'si': 'esi', 'di': 'edi', 'bp': 'ebp', 'sp': 'esp',
}
ZERO_TOKEN = re.compile(r'(0x0|0)')


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()


def norm_reg(s):
    if s is None:
        return None
    s = s.strip().lower()
    if s in REGS32:
        return s
    return SUBREG.get(s)


def parse_hex(v):
    if v is None:
        return None
    v = str(v).strip().lower()
    if v.startswith('0x'):
        v = v[2:]
    if not re.fullmatch(r'[0-9a-f]+', v):
        return None
    return int(v, 16)


def parse_mem(ops_compact):
    # ops_compact has all whitespace removed; return one dict per bracket pair.
    result = []
    for m in re.finditer(r'\[([^\[\]]+)\]', ops_compact):
        expr = m.group(1)
        plain = []
        scaled = None
        disp = 0
        sign = 1
        for tok in re.split(r'([+-])', expr):
            if tok == '':
                continue
            if tok == '+':
                sign = 1
                continue
            if tok == '-':
                sign = -1
                continue
            if '*' in tok:
                a, b = tok.split('*', 1)
                r = norm_reg(a)
                try:
                    sc = int(b, 0)
                except ValueError:
                    sc = None
                if r and sc in (1, 2, 4, 8):
                    scaled = (r, sc)
            elif re.fullmatch(r'(0x[0-9a-f]+|[0-9]+)', tok):
                disp += sign * int(tok, 0)
            else:
                r = norm_reg(tok)
                if r:
                    plain.append(r)
            sign = 1
        result.append({'expr': expr, 'plain': plain, 'scaled': scaled, 'disp': disp})
    return result


def first_reg(operand):
    return norm_reg(operand)


def pe_sections(path):
    with open(path, 'rb') as f:
        head = f.read(0x1000)
    e = struct.unpack_from('<I', head, 0x3C)[0]
    assert head[e:e + 4] == b'PE\0\0'
    coff = e + 4
    nsec = struct.unpack_from('<H', head, coff + 2)[0]
    opt_size = struct.unpack_from('<H', head, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from('<H', head, opt)[0]
    base = struct.unpack_from('<I', head, opt + 28)[0]
    sec_off = opt + opt_size
    sections = []
    for i in range(nsec):
        p = sec_off + 40 * i
        name_raw = head[p:p + 8].rstrip(b'\0')
        name = ''.join(chr(c) if (0x20 <= c < 0x7F and c != 0x60) else '?' for c in name_raw)
        vsize, va, raw_size, raw_off = struct.unpack_from('<IIII', head, p + 8)
        sections.append((name, va, vsize, raw_off, raw_size))
    return base, magic, sections


def va_to_file(va, sections):
    rva = va - IMAGE_BASE
    for name, sva, vsize, raw_off, raw_size in sections:
        if sva <= rva < sva + max(vsize, raw_size):
            delta = rva - sva
            if delta >= raw_size:
                return name, None, delta
            return name, raw_off + delta, delta
    return None, None, None


def profile_body(body):
    table_regs = set()
    obj_regs = set()
    shl = {}
    pushed = set()
    scales = set()
    offsets = set()
    table_disp = set()
    call_use = False
    zero_cmp = False
    call_examples = []
    zero_examples = []
    field_examples = []
    scale_examples = []
    slot_loads = []

    for r in body:
        mn = r['mn']
        ops = r['ops']
        compact = re.sub(r'\s+', '', ops)
        mems = parse_mem(compact)
        oparts = [x.strip() for x in ops.split(',')]
        dest = first_reg(oparts[0]) if oparts else None
        tracked = table_regs | obj_regs

        # Scale and field-offset evidence from every memory operand.
        for mem in mems:
            regs = list(mem['plain']) + ([mem['scaled'][0]] if mem['scaled'] else [])
            table_hit = [x for x in regs if x in table_regs]
            if table_hit:
                sc = None
                if mem['scaled'] is not None:
                    sc = mem['scaled'][1]
                if sc is None:
                    for x in regs:
                        if x not in table_regs and x in shl:
                            sc = shl[x]
                            break
                if sc is None and len(mem['plain']) >= 2:
                    sc = 1
                if sc in (1, 2, 4, 8):
                    scales.add(sc)
                    scale_examples.append('%08x:%s' % (r['addr'], mem['expr']))
                table_disp.add(mem['disp'])
            obj_hit = [x for x in mem['plain'] if x in obj_regs]
            if obj_hit:
                offsets.add(mem['disp'])
                field_examples.append('%08x:%s:+0x%x' % (r['addr'], mem['expr'], mem['disp']))

        is_global_load = ('0xb78bc4' in compact and dest in REGS32 and mn.startswith('mov'))
        is_slot_load = False
        if mn in ('mov', 'movzx', 'movsx') and dest in REGS32 and len(mems) == 1:
            mem = mems[0]
            if mem['plain'] and any(x in table_regs for x in mem['plain']):
                if mem['scaled'] is not None or any(
                        x in shl for x in mem['plain'] if x not in table_regs):
                    is_slot_load = True
                    slot_loads.append(r['addr'])
        if mn in ('add', 'sub') and dest in REGS32 and len(oparts) > 1:
            imm = parse_hex(oparts[1])
            if imm is not None and dest in obj_regs and imm < OBJ_STRIDE:
                offsets.add(imm)
                field_examples.append('%08x:%s:derived_add_0x%x' % (r['addr'], ops, imm))

        # Register dataflow (linear, kill-on-write).
        if mn == 'mov' and dest in REGS32:
            src = first_reg(oparts[1]) if len(oparts) > 1 else None
            if is_global_load:
                obj_regs.discard(dest)
                table_regs.add(dest)
                shl.pop(dest, None)
            elif is_slot_load:
                table_regs.discard(dest)
                obj_regs.add(dest)
                shl.pop(dest, None)
            elif src in table_regs:
                obj_regs.discard(dest)
                table_regs.add(dest)
                shl.pop(dest, None)
            elif src in obj_regs:
                table_regs.discard(dest)
                obj_regs.add(dest)
                shl.pop(dest, None)
            else:
                table_regs.discard(dest)
                obj_regs.discard(dest)
                shl.pop(dest, None)
        elif mn in ('shl', 'sal') and dest in REGS32 and len(oparts) > 1:
            cnt = parse_hex(oparts[1])
            if cnt is not None and cnt in (0, 1, 2, 3):
                shl[dest] = 1 << cnt
            else:
                shl.pop(dest, None)
        elif mn == 'add' and dest in REGS32 and len(oparts) > 1 and first_reg(oparts[1]) == dest:
            shl[dest] = 2
        elif dest in REGS32:
            table_regs.discard(dest)
            obj_regs.discard(dest)
            shl.pop(dest, None)

        operand_text = re.sub(r'\s+', '', ops)
        if mn == 'push' and operand_text.startswith('dwordptr['):
            for mem in mems:
                if any(x in (table_regs | obj_regs) for x in mem['plain']):
                    pushed.add('mem:' + ','.join(mem['plain']))
                    break
        if mn == 'push' and oparts:
            pr = first_reg(oparts[0])
            if pr in (table_regs | obj_regs):
                pushed.add(pr)
        if mn.startswith('call'):
            if pushed:
                call_use = True
                call_examples.append('%08x:pushed=%s' % (r['addr'], ','.join(sorted(pushed))))
            cr = first_reg(oparts[0]) if oparts else None
            if cr in (table_regs | obj_regs):
                call_use = True
                call_examples.append('%08x:callreg=%s' % (r['addr'], cr))
        if mn in ('push', 'call'):
            # A push keeps its value on the stack; it is consumed by the next
            # call, so defer clearing until the call is actually seen.
            if mn == 'call':
                pushed.clear()
        if mn in ('cmp', 'test'):
            has_zero = any(ZERO_TOKEN.fullmatch(re.sub(r'\s+', '', x)) for x in oparts)
            has_tracked = any(
                (first_reg(x) in tracked) or
                any(m['plain'] and m['plain'][0] in tracked for m in parse_mem(re.sub(r'\s+', '', x)))
                for x in oparts
            )
            if has_zero and has_tracked:
                zero_cmp = True
                zero_examples.append('%08x:%s' % (r['addr'], ops))

    key = (tuple(sorted(scales)), tuple(sorted(offsets)), call_use, zero_cmp)
    detail = {
        'scales': sorted(scales),
        'offsets': sorted(offsets),
        'call_use': call_use,
        'zero_cmp': zero_cmp,
        'call_examples': call_examples[:8],
        'zero_examples': zero_examples[:8],
        'field_examples': field_examples[:16],
        'scale_examples': scale_examples[:12],
        'slot_loads': sorted(set(slot_loads)),
        'table_disp': sorted(table_disp),
    }
    return key, detail


def main():
    out = []
    W = out.append

    tsv_sha = sha256_file(TSV)
    pe_sha = sha256_file(PE)
    sym_sha = sha256_file(SYM)

    W('=== R307B CARD A EVIDENCE ===')
    W('TSV_PATH %s' % TSV)
    W('TSV_SHA256 %s EXPECT %s MATCH=%s' % (tsv_sha, EXPECT_TSV, tsv_sha == EXPECT_TSV))
    W('PE_PATH %s' % PE)
    W('PE_SHA256 %s EXPECT %s MATCH=%s' % (pe_sha, EXPECT_PE, pe_sha == EXPECT_PE))
    W('SYMBOLS_PATH %s' % SYM)
    W('SYM_SHA256 %s EXPECT %s MATCH=%s' % (sym_sha, EXPECT_SYM, sym_sha == EXPECT_SYM))
    W('IMAGE_BASE 0x%X GLOBAL 0x%X OBJ_BASE 0x%X OBJ_STRIDE 0x%X OBJ_COUNT %d' % (
        IMAGE_BASE, GLOBAL, OBJ_BASE, OBJ_STRIDE, OBJ_COUNT))
    W('BODY_CAP %d HISTORY_LEN %d ANCHOR_LEN %d' % (BODY_CAP, HISTORY_LEN, ANCHOR_LEN))

    pe_base, pe_magic, sections = pe_sections(PE)
    W('PE_IMAGE_BASE_FROM_HEADER 0x%X MAGIC 0x%X NSECTIONS %d' % (pe_base, pe_magic, len(sections)))
    for name, va, vsize, raw_off, raw_size in sections:
        W('PE_SECTION %s VA=0x%X VSIZE=0x%X RAW_OFF=0x%X RAW_SIZE=0x%X' % (
            name, IMAGE_BASE + va, vsize, raw_off, raw_size))

    with open(SYM, 'r', encoding='utf-8') as f:
        sym = json.load(f)
    classes = sym.get('classes', {}) or {}
    vtable_vals = set()
    vfunc_vals = set()
    n_vfuncs = 0
    for cdata in classes.values():
        if not isinstance(cdata, dict):
            continue
        v = parse_hex(cdata.get('vtable_va'))
        if v is not None:
            vtable_vals.add(v)
        for s in (cdata.get('vfuncs') or []):
            n_vfuncs += 1
            v = parse_hex(s)
            if v is not None:
                vfunc_vals.add(v)
    obj_vas = {OBJ_BASE + OBJ_STRIDE * k for k in range(OBJ_COUNT)}
    sym_hits = []
    for k in range(OBJ_COUNT):
        va = OBJ_BASE + OBJ_STRIDE * k
        in_vt = va in vtable_vals
        in_vf = va in vfunc_vals
        if in_vt or in_vf:
            sym_hits.append((va, in_vt, in_vf))
    W('SYMBOLS_PARSE_OK classes=%d vfunc_entries=%d distinct_vtables=%d distinct_vfuncs=%d' % (
        len(classes), n_vfuncs, len(vtable_vals), len(vfunc_vals)))
    W('SYMBOL_OBJ_ADDRESS_MATCHES count=%d' % len(sym_hits))
    for va, in_vt, in_vf in sym_hits:
        W('SYMBOL_OBJ_MATCH VA=0x%X vtable=%d vfunc=%d' % (va, in_vt, in_vf))

    # ---- ONE streaming TSV pass ----
    rows = 0
    hits = []
    fake_rows = 0
    history = deque(maxlen=HISTORY_LEN)
    active = {}
    with open(TSV, 'r', encoding='utf-8', errors='replace') as f:
        for lineno, line in enumerate(f, 1):
            rows += 1
            parts = line.rstrip('\n').split('\t')
            if len(parts) < 4:
                continue
            addr = int(parts[0], 16)
            bts = parts[1].strip()
            mn = parts[2].strip().lower()
            ops = parts[3].strip()
            row = {'ln': lineno, 'addr': addr, 'bytes': bts, 'mn': mn, 'ops': ops}
            compact = re.sub(r'\s+', '', ops)
            low = compact.lower()
            if FAKE_GLOBAL_TOKEN in low:
                fake_rows += 1

            new_sites = []
            if 'b78bc4' in low:
                is_store = mn.startswith('mov') and compact.startswith('dwordptr[0xb78bc4]')
                role = 'STORE' if is_store else 'LOAD'
                hits.append(dict(row, role=role))
                if role == 'LOAD' and addr not in active:
                    new_sites.append(addr)

            for st in active.values():
                if st['done']:
                    continue
                st['body'].append(row)
                if mn.startswith('ret'):
                    st['done'] = True
                    st['end'] = addr
                elif len(st['body']) >= BODY_CAP:
                    st['done'] = True
                    st['capped'] = True

            for addr2 in new_sites:
                pre = list(history) + [row]
                pre_ret = None
                for i, pr in enumerate(pre):
                    if pr['mn'].startswith('ret'):
                        pre_ret = pr['addr']
                        start = i + 1
                if pre_ret is None:
                    start = 0
                active[addr2] = {
                    'body': pre[start:],
                    'done': False,
                    'capped': False,
                    'pre_ret': pre_ret,
                    'end': None,
                }
            history.append(row)

    W('TSV_ROWS %d EXPECT 1392706 MATCH=%s' % (rows, rows == 1392706))
    W('TOKEN_HITS count=%d EXPECT 19 MATCH=%s' % (len(hits), len(hits) == 19))
    W('FAKE_GLOBAL %s OPERAND_ROWS %d EXPECT 0 MATCH=%s' % (
        FAKE_GLOBAL_TOKEN, fake_rows, fake_rows == 0))

    W('')
    W('=== ITEM 1 TOKEN CENSUS ===')
    for h in hits:
        W('XREF line=%d addr=0x%X role=%s bytes=%s mn=%s ops=%s' % (
            h['ln'], h['addr'], h['role'], h['bytes'], h['mn'], h['ops']))
    loads = [h for h in hits if h['role'] == 'LOAD']
    stores = [h for h in hits if h['role'] == 'STORE']
    W('LOAD_COUNT %d STORE_COUNT %d' % (len(loads), len(stores)))
    W('STORE_ADDRESSES %s' % ','.join('0x%X' % h['addr'] for h in stores))
    hit_addrs = {h['addr'] for h in hits}
    known_set = set(KNOWN_XREF)
    W('POSITIVE_KNOWN_LIST expected=%d got=%d missing=%s extra=%s' % (
        len(KNOWN_XREF), len(hit_addrs),
        ','.join('0x%X' % a for a in sorted(known_set - hit_addrs)) or 'NONE',
        ','.join('0x%X' % a for a in sorted(hit_addrs - known_set)) or 'NONE'))
    store_addrs = {h['addr'] for h in stores}
    W('POSITIVE_WRITERS %s' % ','.join(
        '0x%X:%s' % (a, a in store_addrs) for a in KNOWN_STORES))

    # ---- Profiles and strict bodies ----
    W('')
    W('=== ITEM 2 STRICT BODIES AND PROFILES ===')
    profiles = {}
    details = {}
    for site in sorted(active):
        st = active[site]
        key, det = profile_body(st['body'])
        profiles.setdefault(key, []).append(site)
        details[site] = (key, det, st)
        W('')
        W('SITE 0x%X PRECEDING_RET %s FOLLOWING_RET %s CAPPED %s BODY_COUNT %d' % (
            site,
            ('0x%X' % st['pre_ret']) if st['pre_ret'] is not None else 'NONE',
            ('0x%X' % st['end']) if st['end'] is not None else 'NONE',
            int(st['capped']), len(st['body'])))
        W('PROFILE scales=%s offsets=%s call_use=%d zero_cmp=%d' % (
            ','.join(str(x) for x in det['scales']) or 'NONE',
            ','.join('0x%x' % x for x in det['offsets']) or 'NONE',
            int(det['call_use']), int(det['zero_cmp'])))
        W('PROFILE_DETAIL slot_loads=%s table_disp=%s' % (
            ','.join('0x%X' % a for a in det['slot_loads']) or 'NONE',
            ','.join('0x%x' % x for x in det['table_disp']) or 'NONE'))
        W('PROFILE_EVIDENCE scale=%s' % (';'.join(det['scale_examples']) or 'NONE'))
        W('PROFILE_EVIDENCE field=%s' % (';'.join(det['field_examples']) or 'NONE'))
        W('PROFILE_EVIDENCE call=%s' % (';'.join(det['call_examples']) or 'NONE'))
        W('PROFILE_EVIDENCE zero=%s' % (';'.join(det['zero_examples']) or 'NONE'))
        W('BODY_BEGIN')
        for i, r in enumerate(st['body'], 1):
            marks = []
            if r['addr'] == site:
                marks.append('SITE')
            if 'b78bc4' in re.sub(r'\s+', '', r['ops']).lower():
                marks.append('GLOBAL')
            W('B %03d line=%d addr=0x%X bytes=%s mn=%s ops=%s%s' % (
                i, r['ln'], r['addr'], r['bytes'], r['mn'], r['ops'],
                (' MARK=' + ','.join(marks)) if marks else ''))
        W('BODY_END')

    W('')
    W('=== ITEM 2B PROFILE HISTOGRAM ===')
    hist = sorted(profiles.items(), key=lambda kv: (-len(kv[1]), kv[0]))
    for key, sites in hist:
        W('PROFILE_GROUP n=%d scales=%s offsets=%s call_use=%d zero_cmp=%d sites=%s' % (
            len(sites),
            ','.join(str(x) for x in key[0]) or 'NONE',
            ','.join('0x%x' % x for x in key[1]) or 'NONE',
            int(key[2]), int(key[3]),
            ','.join('0x%X' % a for a in sites)))
    offset_freq = {}
    for key, sites in hist:
        for off in key[1]:
            offset_freq[off] = offset_freq.get(off, 0) + len(sites)
    W('OFFSET_FREQUENCY %s' % (
        ','.join('0x%x:%d' % (o, offset_freq[o]) for o in sorted(offset_freq)) or 'NONE'))
    largest_n = len(hist[0][1]) if hist else 0
    dominant_offsets_nonempty = bool(hist and hist[0][0][1])
    W('DOMINANT_GROUP_SIZE %d OF %d DOMINANT_OFFSETS_NONEMPTY %d' % (
        largest_n, len(active), int(dominant_offsets_nonempty)))
    verdict = 'H1' if (largest_n * 2 > len(active) and dominant_offsets_nonempty) else 'H2'
    W('VERDICT_RULE largest_group*2>site_count AND dominant_offsets_nonempty')
    W('VERDICT %s' % verdict)

    # ---- PE byte anchors ----
    W('')
    W('=== ITEM 3 PE BYTE ANCHORS ===')
    with open(PE, 'rb') as pf:
        for site in sorted(active):
            name, off, delta = va_to_file(site, sections)
            if off is None:
                W('ANCHOR 0x%X section=%s UNMAPPED' % (site, name))
                continue
            pf.seek(off)
            chunk = pf.read(ANCHOR_LEN)
            hx = chunk.hex()
            tsv_bts = next(h['bytes'] for h in hits if h['addr'] == site)
            opmatch = tsv_bts.lower().startswith(hx[:10])
            opcode = 'UNKNOWN'
            if tsv_bts.lower().startswith('a1c48bb700'):
                opcode = 'a1'
            elif tsv_bts.lower().startswith('8b0dc48bb700'):
                opcode = '8b0d'
            elif tsv_bts.lower().startswith('8b15c48bb700'):
                opcode = '8b15'
            W('ANCHOR VA=0x%X section=%s file_off=0x%X delta=0x%X bytes24=%s tsv_prefix=%s opcode=%s pe_matches_tsv=%s' % (
                site, name, off, delta, hx, tsv_bts[:24], opcode, opmatch))

    W('')
    W('=== ITEM 4 SYMBOLS OBJ RANGE ===')
    W('SYMBOL_OBJ_ADDRESS_MATCHES count=%d' % len(sym_hits))
    W('SYMBOL_VTABLE_VALUES_NEAR_OBJ none_expected=%d' % int(not any(
        OBJ_BASE <= v < OBJ_BASE + OBJ_STRIDE * OBJ_COUNT for v in vtable_vals)))

    W('')
    W('=== ITEM 5 CONTROLS ===')
    W('CONTROL_TSV_HASH %s' % (tsv_sha == EXPECT_TSV))
    W('CONTROL_PE_HASH %s' % (pe_sha == EXPECT_PE))
    W('CONTROL_SYM_HASH %s' % (sym_sha == EXPECT_SYM))
    W('CONTROL_ROWS %s' % (rows == 1392706))
    W('CONTROL_HITS19 %s' % (len(hits) == 19))
    W('CONTROL_LOADS17 %s' % (len(loads) == 17))
    W('CONTROL_WRITERS %s' % (KNOWN_STORES[0] in store_addrs and KNOWN_STORES[1] in store_addrs))
    W('CONTROL_FAKE_ZERO %s' % (fake_rows == 0))
    W('CONTROL_SYMBOLS_PARSED %s' % bool(classes))

    text = '\n'.join(out) + '\n'
    cr_count = text.count('\r')
    bt_count = text.count(chr(96))
    W('RESULT_CR_COUNT %d' % cr_count)
    W('RESULT_BACKTICK_COUNT %d' % bt_count)
    W('RESULT_LINE_COUNT %d' % (len(out) + 2))
    final = '\n'.join(out) + '\n'
    with open(RESULT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(final)
    print('WROTE %s lines=%d verdict=%s loads=%d stores=%d fake=%d' % (
        RESULT, len(out), verdict, len(loads), len(stores), fake_rows))


if __name__ == '__main__':
    main()
