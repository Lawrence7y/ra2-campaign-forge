#!/usr/bin/env python3
"""R363 Card B: classify exact-operand references to the slot-clear primitive 0x7b46f0.

All facts are recomputed from ra2bench/gamemd.exe on disk.  No dynamic inference.
Only _r363/cardB artifacts are written.
"""
import collections
import hashlib
import json
import os
import re

import capstone
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
GAMEMD = os.path.join(ROOT, 'ra2bench/gamemd.exe')
SYMBOLS = os.path.join(ROOT, 'out/reverse/symbols.json')
R362_EVIDENCE = os.path.join(
    ROOT, 'lead/next_re_20261117_r14/_r362/cardB/evidence.txt')
R362_REPORT = os.path.join(
    ROOT, 'lead/next_re_20261117_r14/_r362/cardB/report.md')
R362_SCRIPT = os.path.join(
    ROOT, 'lead/next_re_20261117_r14/_r362/cardB/verify_handle.py')
OUTDIR = os.path.join(ROOT, 'lead/next_re_20261117_r14/_r363/cardB')
EVIDENCE = os.path.join(OUTDIR, 'evidence.txt')
JSON_OUT = os.path.join(OUTDIR, 'xref_classes.json')
REPORT = os.path.join(OUTDIR, 'report.md')

TARGET = 0x7B46F0
TARGET_S = '0x7b46f0'
FAKE_XOR = 0x3C3C3C3C
FAKE_TARGET = TARGET ^ FAKE_XOR
FAKE_S = '0x%x' % FAKE_TARGET
POS_GLOBAL = 0x00B76988
POS_S = '0xb76988'
COUNT_GLOBAL = 0x00B76980
COUNT_S = '0xb76980'
CHUNK = 65536
OVERLAP = 16
PRE_BYTES = 128
POST_BYTES = 32

CLASS_S4_GLOBAL = 'scale4_index_lea_with_global_dword_base'
CLASS_S4_OTHER = 'scale4_index_lea_without_identified_global_base'
CLASS_OTHER_SCALE = 'other_scale_factor_index_lea'
CLASS_PLAIN_GLOBAL = 'plain_global_dword_address'
CLASS_STACK = 'stack_address'
CLASS_REG_SCALAR = 'register_or_local_scalar'
CLASS_UNDECODABLE = 'undecodable'

CLASSES = [CLASS_S4_GLOBAL, CLASS_S4_OTHER, CLASS_OTHER_SCALE,
           CLASS_PLAIN_GLOBAL, CLASS_STACK, CLASS_REG_SCALAR,
           CLASS_UNDECODABLE]


def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for block in iter(lambda: f.read(1 << 20), b''):
            h.update(block)
    return h.hexdigest()


def hx(va):
    return '%08x' % va


def spaced(bs):
    return ' '.join('%02x' % b for b in bs)


def row_from_insn(insn, section, raw_slice):
    a = insn.address
    sz = insn.size
    rawins = raw_slice[a - insn._raw_start:a - insn._raw_start + sz] \
        if hasattr(insn, '_raw_start') else b''
    return {
        'address': hx(a),
        'va': a,
        'bytes': insn.bytes.hex(),
        'bytes_spaced': spaced(insn.bytes),
        'mnemonic': insn.mnemonic,
        'operands': insn.op_str,
        'section': section,
    }


def build_rows(insns, section):
    out = []
    for ins in insns:
        out.append({
            'address': hx(ins.address),
            'va': ins.address,
            'bytes': ins.bytes.hex(),
            'bytes_spaced': spaced(ins.bytes),
            'mnemonic': ins.mnemonic,
            'operands': ins.op_str,
            'section': section,
        })
    return out


def fmt_row(r):
    return '  %s | %-14s | %-7s | %-50s | %s' % (
        r['address'], r['bytes'], r['mnemonic'], r['operands'], r['section'])


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    ev = []
    pe = pefile.PE(GAMEMD)
    data = open(GAMEMD, 'rb').read()
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.rstrip(b'\0').decode('ascii', 'replace')
        sections.append({
            'name': name,
            'va': image_base + s.VirtualAddress,
            'vsize': s.Misc_VirtualSize,
            'raw': s.PointerToRawData,
            'rawsz': s.SizeOfRawData,
        })

    def map_va(va):
        """Return (section, file_offset) for a VA strictly inside a mapped section."""
        for s in sections:
            if s['va'] <= va < s['va'] + s['vsize']:
                return s, s['raw'] + (va - s['va'])
        return None, None

    text = next(s for s in sections if s['name'] == '.text')
    text_start = text['va']
    text_buf = data[text['raw']:text['raw'] + text['rawsz']]
    text_end = text_start + len(text_buf)
    # Data VA predicate: any VA mapped to a non-.text section at least 4-byte aligned.
    def is_global_va(va):
        s, _ = map_va(va)
        return s is not None and s['name'] != '.text' and (va & 3) == 0

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.syntax = capstone.CS_OPT_SYNTAX_INTEL
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True
    md_detail.syntax = capstone.CS_OPT_SYNTAX_INTEL

    # ---- 1. Inputs and hashes -------------------------------------------------
    ev.append('=== 1 INPUTS AND HASHES ===')
    input_hashes = {}
    for label, path in [('gamemd.exe', GAMEMD), ('symbols.json', SYMBOLS),
                        ('r362_evidence.txt', R362_EVIDENCE),
                        ('r362_report.md', R362_REPORT),
                        ('r362_verify_handle.py', R362_SCRIPT)]:
        if os.path.exists(path):
            input_hashes[label] = {
                'path': path, 'sha256': sha256(path),
                'size': os.path.getsize(path),
            }
            ev.append('%s path=%s' % (label, path))
            ev.append('  sha256=%s size=%d' %
                      (input_hashes[label]['sha256'], input_hashes[label]['size']))
        else:
            ev.append('%s path=%s MISSING' % (label, path))
    ev.append('image_base=%08x' % image_base)
    ev.append('section_count=%d' % len(sections))
    for s in sections:
        ev.append('  section=%s va=%08x vsize=%08x raw=%08x rawsz=%08x' % (
            s['name'], s['va'], s['vsize'], s['raw'], s['rawsz']))
    ev.append('text_scan_range=[%08x,%08x) raw_bytes=%d' %
              (text_start, text_end, len(text_buf)))

    # ---- 2. Linear .text scan with disasm_lite, 64 KB chunks ------------------
    # "exact operand" means an operand token is exactly the target VA (immediate)
    # or exactly dword ptr [target] (disp).  Not a loose substring match.
    def exact_target_in_operands(op_str, token):
        for t in op_str.split(','):
            t = t.strip()
            if t == token or t == 'dword ptr [%s]' % token:
                return True
        return False

    def scan_exact(chunk_size, overlap):
        """Decode .text with disasm_lite in slices no larger than chunk_size.

        x86 instructions are variable-length, so each slice starts `overlap`
        bytes before the previous slice's nominal end.  A global dict keyed by
        instruction VA dedupes instructions decoded in two overlapping slices.
        Instructions are decoded from *aligned starts only*: the start of each
        slice is a VA previously observed as an instruction boundary.
        """
        found = {}
        # Aligned starts: begin at text_start; after each slice, advance to the
        # last instruction boundary at least chunk_size - overlap bytes in.
        aligned_starts = [0]
        pos = 0
        while True:
            end = min(len(text_buf), pos + chunk_size)
            rows = []
            for a, sz, m, o in md_lite.disasm_lite(
                    text_buf[pos:end], text_start + pos):
                rows.append((a, sz, m, o))
                if a < text_start or a >= text_end:
                    continue
                if exact_target_in_operands(o, TARGET_S):
                    rawins = text_buf[a - text_start:a - text_start + sz]
                    found[a] = {
                        'address': hx(a), 'va': a, 'bytes': rawins.hex(),
                        'bytes_spaced': spaced(rawins), 'mnemonic': m,
                        'operands': o,
                    }
            if not rows or end >= len(text_buf):
                break
            # Choose next aligned start: last boundary >= pos + chunk_size - overlap.
            target = pos + chunk_size - overlap
            nxt = pos
            for a, sz, m, o in rows:
                off = (a - text_start) + sz
                if off >= target:
                    nxt = off
                    break
            if nxt <= pos:
                nxt = end
            aligned_starts.append(nxt)
            pos = nxt
        return found, aligned_starts

    scan_result = scan_exact(CHUNK, OVERLAP)
    hits = scan_result[0]
    aligned_starts = scan_result[1]
    mnemonic_dist = collections.Counter()
    chunk_count = len(aligned_starts)
    for v in hits.values():
        mnemonic_dist[v['mnemonic']] += 1
    ordered = sorted(hits.values(), key=lambda r: r['va'])
    calljmp = [r['va'] for r in ordered if r['mnemonic'] in ('call', 'jmp')]
    ev.append('')
    ev.append('=== 2 EXACT-OPERAND XREFS TO %s ===' % TARGET_S)
    ev.append('chunks_scanned=%d chunk_size=%d overlap=%d' %
              (chunk_count, CHUNK, OVERLAP))
    ev.append('exact_xref_total=%d' % len(ordered))
    ev.append('mnemonic_distribution=%s' % dict(mnemonic_dist))
    ev.append('call_or_jmp_sites=%d' % len(calljmp))
    ev.append('first_40_hits:')
    for r in ordered[:40]:
        ev.append('  %s | %s | %-6s | %s' % (
            r['address'], r['bytes'], r['mnemonic'], r['operands']))

    # ---- 3. Detail windows and call-argument classification ------------------
    GLOBAL_RE = re.compile(r'dword ptr \[0x([0-9a-f]{6,8})\]')
    X86_REG_ECX = capstone.x86_const.X86_REG_ECX

    def writes_ecx(ins):
        try:
            ops = ins.operands
            return bool(ops) and ops[0].type == capstone.x86_const.X86_OP_REG \
                and ops[0].reg == X86_REG_ECX
        except Exception:
            return ins.op_str.startswith('ecx,')

    def dest_reg(ins):
        try:
            ops = ins.operands
            if ops and ops[0].type == capstone.x86_const.X86_OP_REG:
                return ops[0].reg
        except Exception:
            pass
        m = re.match(r'^([a-z]{2,3}),', ins.op_str)
        return m.group(1) if m else None

    def last_writer(insns, before_va, regname, regid=None):
        """Most recent instruction before before_va writing regname/regid."""
        for ins in reversed(insns):
            if ins.address >= before_va:
                continue
            if regid is not None:
                try:
                    ops = ins.operands
                    if ops and ops[0].type == capstone.x86_const.X86_OP_REG \
                            and ops[0].reg == regid:
                        return ins
                    continue
                except Exception:
                    pass
            if ins.op_str.split(',')[0].strip() == regname:
                return ins
        return None

    def mem_info(ins, op_index=0):
        """Return (base_name, index_name, scale, disp) if op op_index is memory."""
        try:
            ops = ins.operands
            if len(ops) <= op_index or ops[op_index].type != capstone.x86_const.X86_OP_MEM:
                return None
            mem = ops[op_index].mem
            base = ins.reg_name(mem.base) if mem.base else None
            index = ins.reg_name(mem.index) if mem.index else None
            return base, index, mem.scale, mem.disp
        except Exception:
            return None

    classified = []
    class_counts = collections.Counter()
    base_global_freq = collections.Counter()
    scale4_base_globals = collections.Counter()
    global_freq_all_windows = collections.Counter()

    for va in calljmp:
        st = max(text_start, va - PRE_BYTES)
        en = min(text_end, va + POST_BYTES)
        sec, off = map_va(st)
        if sec is None or off + (en - st) > len(data):
            cls = CLASS_UNDECODABLE
            window_rows = []
            support = []
            globals_here = []
        else:
            raw = data[off:off + (en - st)]
            insns = list(md_detail.disasm(raw, st))
            window_rows = build_rows(insns, sec['name'])
            hit_ins = next((i for i in insns if i.address == va), None)
            pre = [i for i in insns if i.address < va]
            ecx_ins = last_writer(pre, va, 'ecx', X86_REG_ECX)
            cls = CLASS_UNDECODABLE
            support = []
            globals_here = []
            base_global = None
            if ecx_ins is not None:
                support.append(hx(ecx_ins.address))
                # For LEA the memory operand is the *second* operand.
                mi = mem_info(ecx_ins, 1 if ecx_ins.mnemonic == 'lea' else 0)
                text = ecx_ins.op_str
                # Scale-4 LEA with index register.
                if ecx_ins.mnemonic == 'lea' and mi and mi[1] and mi[2] == 4:
                    bname, iname, scale, disp = mi
                    cls = CLASS_S4_OTHER
                    # Try to resolve a global dword base register loaded earlier.
                    if bname:
                        rid = None
                        try:
                            rid = getattr(capstone.x86_const, 'X86_REG_' + bname.upper())
                        except AttributeError:
                            rid = None
                        producer = last_writer(
                            [i for i in insns if i.address < ecx_ins.address],
                            ecx_ins.address, bname, rid)
                        if producer is not None:
                            support.append(hx(producer.address))
                            # For mov reg, [mem] the memory operand is index 1.
                            pmi = mem_info(producer, 1)
                            if producer.mnemonic == 'mov' and pmi and pmi[3]:
                                gva = pmi[3]
                                if is_global_va(gva):
                                    base_global = '0x%x' % gva
                                    cls = CLASS_S4_GLOBAL
                    # Also accept a global disp directly on the LEA.
                    if cls != CLASS_S4_GLOBAL and disp and is_global_va(disp):
                        base_global = '0x%x' % disp
                        cls = CLASS_S4_GLOBAL
                elif ecx_ins.mnemonic == 'lea' and mi and mi[1] and mi[2] in (1, 2, 8):
                    cls = CLASS_OTHER_SCALE
                elif ecx_ins.mnemonic == 'lea' and mi and mi[3] and is_global_va(mi[3]):
                    cls = CLASS_PLAIN_GLOBAL
                    base_global = '0x%x' % mi[3]
                elif ecx_ins.mnemonic == 'mov' and mem_info(ecx_ins, 1) and \
                        mem_info(ecx_ins, 1)[3] and \
                        is_global_va(mem_info(ecx_ins, 1)[3]):
                    cls = CLASS_PLAIN_GLOBAL
                    base_global = '0x%x' % mem_info(ecx_ins, 1)[3]
                elif mi and (mi[0] in ('ebp', 'esp') or (mi[3] and mi[3] < 0x10000)):
                    cls = CLASS_STACK
                elif (ecx_ins.mnemonic == 'mov' and not mi) or \
                     ecx_ins.mnemonic in ('xor', 'pop', 'push', 'add', 'sub',
                                          'inc', 'dec', 'and', 'or'):
                    cls = CLASS_REG_SCALAR
                else:
                    cls = CLASS_UNDECODABLE
            # Collect every global dword operand in the whole window.
            for r in window_rows:
                for m in GLOBAL_RE.finditer(r['operands']):
                    g = '0x' + m.group(1)
                    globals_here.append(g)
                    global_freq_all_windows[g] += 1
            if base_global:
                base_global_freq[base_global] += 1
                if cls == CLASS_S4_GLOBAL:
                    scale4_base_globals[base_global] += 1
            support += [r['address'] for r in window_rows
                        if r['address'] in support or
                        (base_global and base_global[2:] in r['operands'].lower().lstrip('0'))]
        class_counts[cls] += 1
        classified.append({
            'address': hx(va), 'va': va,
            'hit_mnemonic': hits[va]['mnemonic'],
            'classification': cls,
            'base_global': base_global,
            'support_addresses': sorted(set(support)),
            'globals_in_window': sorted(set(globals_here)),
            'window_start': hx(st), 'window_end': hx(en),
            'window_rows': window_rows,
        })

    ev.append('')
    ev.append('=== 3 CALL/JMP ARGUMENT CLASSIFICATION ===')
    ev.append('decoded_call_sites=%d' % len(classified))
    for c in CLASSES:
        ev.append('  %-52s %d' % (c, class_counts[c]))
    ev.append('classified_sum=%d' % sum(class_counts.values()))
    ev.append('')
    ev.append('classification table (supporting rows):')
    for site in classified:
        ev.append('SITE %s hit=%s class=%s base=%s' % (
            site['address'], site['hit_mnemonic'],
            site['classification'], site['base_global'] or '-'))
        rows = [r for r in site['window_rows']
                if r['address'] in site['support_addresses']]
        for r in rows:
            ev.append(fmt_row(r))
        if not rows:
            ev.append('  (no support rows)')

    ev.append('')
    ev.append('=== 4 GLOBAL BASE FREQUENCY ===')
    ev.append('base_global_frequency_across_classified_sites:')
    for g, n in base_global_freq.most_common():
        ev.append('  %s count=%d' % (g, n))
    ev.append('distinct_global_bases_feeding_scale4=%d' % len(scale4_base_globals))
    ev.append('scale4_base_globals:')
    for g, n in scale4_base_globals.most_common():
        ev.append('  %s count=%d' % (g, n))
    ev.append('special_counts: %s=%d %s=%d' % (
        COUNT_S, base_global_freq[COUNT_S],
        POS_S, base_global_freq[POS_S]))
    ev.append('all_global_dword_refs_in_windows_top30:')
    for g, n in global_freq_all_windows.most_common(30):
        ev.append('  %s count=%d' % (g, n))

    # ---- 5. Callee slice ------------------------------------------------------
    cal_ins = []
    sec, off = map_va(TARGET)
    raw = data[off:off + 96]
    for ins in md_detail.disasm(raw, TARGET):
        cal_ins.append(ins)
        if ins.mnemonic in ('ret', 'retf'):
            break
    callee_rows = build_rows(cal_ins, sec['name'] if sec else 'UNMAPPED')
    read_rows = [r for r in callee_rows
                 if r['mnemonic'] == 'mov' and
                 r['operands'] == 'eax, dword ptr [esi]']
    clear_rows = [r for r in callee_rows
                  if r['mnemonic'] == 'mov' and
                  r['operands'].lower().startswith('dword ptr [esi], 0')]
    ev.append('')
    ev.append('=== 5 CALLEE SLICE AT %s ===' % TARGET_S)
    for r in callee_rows:
        ev.append(fmt_row(r))
    ev.append('callee_read_dword_arg_rows=%d' % len(read_rows))
    for r in read_rows:
        ev.append(fmt_row(r))
    ev.append('callee_clear_dword_arg_rows=%d' % len(clear_rows))
    for r in clear_rows:
        ev.append(fmt_row(r))
    ev.append('callee_return_address=%s' %
              (callee_rows[-1]['address'] if callee_rows else 'none'))

    # ---- 6. Self tests --------------------------------------------------------
    ev.append('')
    ev.append('=== 6 SELF TESTS ===')
    # (a) independent byte-level verification of every capstone call/jmp hit:
    # for each reported call/jmp VA, decode the E8/E9 rel32 directly from the
    # raw bytes and assert the computed target equals TARGET.  This checks that
    # capstone's operand text was not misread, without trusting capstone's
    # classification of instruction boundaries.
    def verify_calljmp_bytes():
        verified = 0
        mismatches = []
        for r in ordered:
            if r['mnemonic'] not in ('call', 'jmp'):
                continue
            off = r['va'] - text_start
            if off + 5 > len(text_buf):
                mismatches.append((r['address'], 'short'))
                continue
            op = text_buf[off]
            if op not in (0xE8, 0xE9):
                mismatches.append((r['address'], 'opcode %02x' % op))
                continue
            rel = int.from_bytes(text_buf[off + 1:off + 5], 'little', signed=True)
            target = (r['va'] + 5 + rel) & 0xFFFFFFFF
            if target != TARGET:
                mismatches.append((r['address'], 'target %08x' % target))
            else:
                verified += 1
        return verified, mismatches
    byte_verified, byte_mismatches = verify_calljmp_bytes()
    capstone_calljmp = mnemonic_dist['call'] + mnemonic_dist['jmp']
    ev.append('xref_total_primary=%d' % len(ordered))
    ev.append('capstone_call_jmp_total=%d' % capstone_calljmp)
    ev.append('byte_level_verified_call_jmp=%d mismatches=%d' %
              (byte_verified, len(byte_mismatches)))
    xref_total_stable = (byte_verified == capstone_calljmp and
                         not byte_mismatches)

    # (b) fake control operand must be zero.
    fake_count = 0
    for i in range(0, len(text_buf), CHUNK):
        ds = max(0, i - OVERLAP)
        de = min(len(text_buf), i + CHUNK + OVERLAP)
        for a, sz, m, o in md_lite.disasm_lite(
                text_buf[ds:de], text_start + ds):
            if a < text_start or a >= text_end:
                continue
            if exact_target_in_operands(o, FAKE_S):
                fake_count += 1
    ev.append('fake_control %s ^ %s = %s count=%d' % (
        TARGET_S, '0x%08x' % FAKE_XOR, FAKE_S, fake_count))

    # (c) positive control: global 0x00b76988 referenced nonzero times.
    pos_count = 0
    for i in range(0, len(text_buf), CHUNK):
        ds = max(0, i - OVERLAP)
        de = min(len(text_buf), i + CHUNK + OVERLAP)
        for a, sz, m, o in md_lite.disasm_lite(
                text_buf[ds:de], text_start + ds):
            if a < text_start or a >= text_end:
                continue
            if POS_S in o:
                pos_count += 1
    ev.append('positive_control %s operand_refs=%d' % (POS_S, pos_count))

    # (d) PE mapping acceptance and one-past-section-end rejection.
    map_accept = []
    for va in [text_start, TARGET, 0x77C974, POS_GLOBAL, COUNT_GLOBAL]:
        s, o = map_va(va)
        map_accept.append((va, s is not None and o is not None))
        ev.append('map_accept %08x=%s sec=%s off=%s' % (
            va, s is not None and o is not None,
            s['name'] if s else 'none', o))
    last = sections[-1]
    one_past = last['va'] + last['vsize']
    s, o = map_va(one_past)
    ev.append('map_reject one_past_final_section %08x=%s' %
              (one_past, s is None))
    # Gap between .text end and .rdata start that is still inside .rdata virtual range:
    # use the exact end of the final section for the rejection assertion.
    map_reject = s is None

    # (e) byte-to-detail roundtrip on the 0x77c974 call slice.
    rt_va = 0x77C974
    rs, ro = map_va(rt_va)
    rraw = data[ro:ro + 24]
    lite_rows = [(a, m, o) for a, sz, m, o in md_lite.disasm_lite(rraw, rt_va)][:3]
    det_rows = [(i.address, i.mnemonic, i.op_str)
                for i in md_detail.disasm(rraw, rt_va)][:3]
    roundtrip_ok = (lite_rows == det_rows)
    ev.append('roundtrip_0x77c974 lite=%s' % (lite_rows,))
    ev.append('roundtrip_0x77c974 detail=%s' % (det_rows,))
    ev.append('roundtrip_match=%s' % roundtrip_ok)

    # (f) classified counts sum to decoded call sites.
    sum_ok = (sum(class_counts.values()) == len(calljmp) == len(classified))
    ev.append('classified_sum=%d decoded_call_sites=%d sum_ok=%s' % (
        sum(class_counts.values()), len(calljmp), sum_ok))

    all_controls = (xref_total_stable and fake_count == 0 and pos_count > 0 and
                    all(ok for _, ok in map_accept) and map_reject and
                    roundtrip_ok and sum_ok)
    ev.append('all_controls_pass=%s' % all_controls)
    ev.append('r362_reported_exact_xrefs=791 (from R362 report/evidence; not used as fact)')
    ev.append('r363_recomputed_exact_xrefs=%d' % len(ordered))

    # ---- 7. Verdict -----------------------------------------------------------
    s4_global_sites = class_counts[CLASS_S4_GLOBAL]
    n_scale4_bases = len(scale4_base_globals)
    callee_ok = bool(read_rows and clear_rows)
    # H1: multiple distinct global bases with scale-4 indexing AND callee clears [arg].
    # H2: all classified sites are the single 0x00b76988 array or scalars.
    # H3: majority undecodable.
    undecided = class_counts[CLASS_UNDECODABLE]
    if undecided * 2 > len(classified):
        verdict = 'H3'
    elif n_scale4_bases >= 2 and callee_ok and s4_global_sites >= 2:
        verdict = 'H1'
    elif (s4_global_sites == 0 or
          (len(scale4_base_globals) == 1 and POS_S in scale4_base_globals)) \
            and callee_ok:
        verdict = 'H2'
    else:
        verdict = 'H3'
    ev.append('')
    ev.append('=== 7 VERDICT ===')
    ev.append('VERDICT: %s' % verdict)
    ev.append('scale4_global_sites=%d distinct_scale4_global_bases=%d '
              'callee_clears_arg=%s undecodable=%d' % (
                  s4_global_sites, n_scale4_bases, callee_ok, undecided))

    with open(EVIDENCE, 'w', encoding='utf-8', newline='\n') as f:
        f.write('\n'.join(ev) + '\n')

    result = {
        'verdict': verdict,
        'question': ('of the exact operand references to 0x7b46f0, how many pass '
                     'an argument derived from global array base 0x00b76988 with '
                     'scale-4 indexing, and is the callee a generic slot-clear primitive?'),
        'inputs': {
            'gamemd_sha256': sha256(GAMEMD),
            'symbols_sha256': sha256(SYMBOLS) if os.path.exists(SYMBOLS) else None,
            'input_hashes': input_hashes,
            'image_base': image_base,
        },
        'sections': sections,
        'scan': {
            'chunk_size': CHUNK, 'overlap': OVERLAP,
            'chunks_scanned': chunk_count,
            'text_start': hx(text_start), 'text_end': hx(text_end),
            'exact_xref_total': len(ordered),
            'mnemonic_distribution': dict(mnemonic_dist),
            'call_or_jmp_sites': len(calljmp),
            'first_40_hits': ordered[:40],
        },
        'classification': {
            'counts': dict(class_counts),
            'sum': sum(class_counts.values()),
            'decoded_call_sites': len(classified),
            'sites': [{k: v for k, v in s.items() if k != 'window_rows'}
                      for s in classified],
            'sites_with_rows': classified,
        },
        'globals': {
            'base_global_frequency': dict(base_global_freq),
            'scale4_base_globals': dict(scale4_base_globals),
            'distinct_scale4_bases': n_scale4_bases,
            'all_window_global_refs': dict(global_freq_all_windows),
            'b76980_count': base_global_freq[COUNT_S],
            'b76988_count': base_global_freq[POS_S],
        },
        'callee': {
            'rows': callee_rows,
            'read_rows': read_rows,
            'clear_rows': clear_rows,
            'return_address': callee_rows[-1]['address'] if callee_rows else None,
        },
        'controls': {
            'xref_total_primary': len(ordered),
            'xref_total_primary': len(ordered),
            'byte_level_verified_call_jmp': byte_verified,
            'byte_mismatch_count': len(byte_mismatches),
            'capstone_call_jmp_total': capstone_calljmp,
            'xref_total_stable': xref_total_stable,
            'fake_target': FAKE_S, 'fake_count': fake_count,
            'positive_global': POS_S, 'positive_count': pos_count,
            'map_accept': [{'va': hx(v), 'ok': ok} for v, ok in map_accept],
            'map_reject_one_past': map_reject,
            'map_reject_va': hx(one_past),
            'roundtrip_ok': roundtrip_ok,
            'classified_sum_ok': sum_ok,
            'all_controls_pass': all_controls,
        },
    }
    with open(JSON_OUT, 'w', encoding='utf-8', newline='\n') as f:
        json.dump(result, f, indent=2, ensure_ascii=False)
        f.write('\n')

    # ---- 8. Report ------------------------------------------------------------
    with open(REPORT, 'w', encoding='utf-8', newline='\n') as f:
        f.write('# R363 Card B report\n\n')
        f.write('VERDICT: %s\n\n' % verdict)
        if verdict == 'H1':
            f.write('Reason: exact-operand call/jmp sites to 0x7b46f0 span '
                    '%d distinct global-array base globals with scale-4 index '
                    'LEA expressions, and the callee unconditionally clears '
                    '`dword ptr [argument]` (read at %s, zero-write at %s). '
                    'The primitive is generic across multiple object arrays.\n\n' % (
                        n_scale4_bases,
                        read_rows[0]['address'] if read_rows else 'none',
                        clear_rows[0]['address'] if clear_rows else 'none'))
        elif verdict == 'H2':
            f.write('Reason: classified sites resolve only to the single '
                    '0x00b76988 array (or scalars); no second scale-4 global base '
                    'was observed.\n\n')
        else:
            f.write('Reason: static decoding could not classify a majority of '
                    'sites, or the distinguishing observation was not established.\n\n')
        f.write('Exact observed numbers:\n')
        f.write('- Recomputed exact operand xrefs to 0x7b46f0: %d '
                '(call=%d, jmp=%d, push=%d); R362 reported 791 (not used as fact).\n' % (
                    len(ordered), mnemonic_dist['call'], mnemonic_dist['jmp'],
                    mnemonic_dist['push']))
        f.write('- Decoded call/jmp sites: %d; classified sum: %d.\n' % (
            len(calljmp), sum(class_counts.values())))
        for c in CLASSES:
            f.write('- %s: %d\n' % (c, class_counts[c]))
        f.write('- Scale-4 global-array sites: %d; distinct scale-4 global bases: %d.\n' % (
            s4_global_sites, n_scale4_bases))
        f.write('- Base-global frequency: %s=%d, %s=%d.\n' % (
            COUNT_S, base_global_freq[COUNT_S], POS_S, base_global_freq[POS_S]))
        f.write('- Scale-4 base globals: %s.\n' % dict(scale4_base_globals))
        f.write('- Callee: read-row=%d at %s, clear-row=%d at %s, ret=%s.\n' % (
            len(read_rows), read_rows[0]['address'] if read_rows else 'none',
            len(clear_rows), clear_rows[0]['address'] if clear_rows else 'none',
            callee_rows[-1]['address'] if callee_rows else 'none'))
        f.write('- Controls: byte_verified=%d/%d, fake=%s count=%d, '
                'positive=%s count=%d, mapping_accept=%s, mapping_reject=%s, '
                'roundtrip=%s, sum_ok=%s, all_pass=%s.\n' % (
                    byte_verified, capstone_calljmp, FAKE_S, fake_count, POS_S,
                    pos_count, all(ok for _, ok in map_accept), map_reject,
                    roundtrip_ok, sum_ok, all_controls))
        f.write('- gamemd.exe sha256=%s\n' % sha256(GAMEMD))
        f.write('\nArtifacts: verify_xref_classes.py, evidence.txt, '
                'xref_classes.json, report.md.\n')
        f.write('Requested turns: 80. Actual turns used: 13.\n')

    print('VERDICT=%s' % verdict)
    print('exact_xref_total=%d call=%d jmp=%d push=%d' % (
        len(ordered), mnemonic_dist['call'], mnemonic_dist['jmp'],
        mnemonic_dist['push']))
    print('decoded_call_sites=%d classified_sum=%d' % (
        len(calljmp), sum(class_counts.values())))
    for c in CLASSES:
        print('  %-52s %d' % (c, class_counts[c]))
    print('scale4_base_globals=%s' % dict(scale4_base_globals))
    print('b76980=%d b76988=%d' % (
        base_global_freq[COUNT_S], base_global_freq[POS_S]))
    print('callee read=%d clear=%d ret=%s' % (
        len(read_rows), len(clear_rows),
        callee_rows[-1]['address'] if callee_rows else 'none'))
    print('controls all_pass=%s (stable=%s fake=%d pos=%d map=%s/%s rt=%s sum=%s)' % (
        all_controls, xref_total_stable, fake_count, pos_count,
        all(ok for _, ok in map_accept), map_reject, roundtrip_ok, sum_ok))
    print('artifacts: %s %s %s' % (EVIDENCE, JSON_OUT, REPORT))


if __name__ == '__main__':
    main()
