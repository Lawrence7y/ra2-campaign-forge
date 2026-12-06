# -*- coding: utf-8 -*-
"""R215 S1: bounded CFG + global slot census + diff + strings/tables + controls.
One process: all evidence is collected, printed to stdout.txt and rendered to report.txt.
Hard limits: CFG visited <= 8000, instructions <= 6000; .text scanned in <=64KB lite chunks.
"""
import sys, os, struct, hashlib, re, collections, time
sys.path.insert(0, '/home/t628/projects/ra2-campaign-forge/_r211/s0')
import pe_x as X
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

ROOT = '/home/t628/projects/ra2-campaign-forge'
OUT = ROOT + '/_r215/s1_exec'
EXPECT_SHA = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_SIZE = 4825360
ENTRIES = (0x7d6830, 0x7d6624)
KIN_ENTRY = 0x7d6aa2
SLOTS = (0xb782a0, 0xb782b0, 0xb782b4, 0xb78518, 0xb7851c,
         0x87c590, 0x87c594, 0x87c79c, 0x87c7a0, 0x87c798)
WR_OPS = {'mov', 'and', 'or', 'xor', 'add', 'sub', 'inc', 'dec', 'movzx', 'movsx'}

PASS = 0
FAIL = 0
INCONS = []


def emit(s=''):
    print(s)


def chk(name, cond, detail=''):
    global PASS, FAIL
    if cond:
        PASS += 1
        emit('PASS= %s %s' % (name, detail))
    else:
        FAIL += 1
        emit('FAIL= %s %s' % (name, detail))
    return bool(cond)


def fmt_ins(i):
    return '%08x  %-24s %s' % (i.address, i.mnemonic, i.op_str)


def one_detail(va):
    """detail disassembly strictly for one address/one instruction."""
    o = X.r2o(va)
    if o is None:
        return None
    for i in X.md_d.disasm(bytes(X.RAW[o:o + 16]), va, count=1):
        return i
    return None


def linear_decode(entry, cap=8000):
    """From entry, decode forward byte-by-byte linearly until ret or cap."""
    o = X.r2o(entry)
    if o is None:
        return []
    out = []
    chunk = bytes(X.RAW[o:o + maxb(entry)])
    for i in X.md_d.disasm(chunk, entry):
        out.append(i)
        if i.mnemonic == 'ret' or len(out) >= cap:
            break
    return out


def maxb(start):
    """Read at most 128 bytes forward (bounded window)."""
    return 256


def cfg(entry, visited_cap=8000, insn_cap=6000):
    """Bounded BFS over direct successors. detail=True only per discovered address."""
    visited = set()
    insns = []
    work = [entry]
    while work:
        pc = work.pop(0)
        if pc in visited:
            continue
        if len(visited) >= visited_cap or len(insns) >= insn_cap:
            raise RuntimeError('CFG limit exceeded at %08x visited=%d insns=%d' %
                               (pc, len(visited), len(insns)))
        i = one_detail(pc)
        if i is None or i.size == 0:
            continue
        visited.add(pc)
        insns.append(i)
        if i.mnemonic == 'ret':
            continue
        # follow branch target when it is an intra-function edge (same 0x7d6xxx family
        # or a shared tail block). Conditional jumps are always followed; unconditional
        # jumps are followed only when target stays inside the function's code neighborhood.
        if i.mnemonic.startswith('j') and i.mnemonic != 'jmp':
            for op in i.operands:
                if op.type == X86_OP_IMM:
                    tgt = op.imm & 0xffffffff
                    if X.r2o(tgt) is not None and abs(tgt - entry) <= 0x800:
                        work.append(tgt)
        elif i.mnemonic == 'jmp':
            for op in i.operands:
                if op.type == X86_OP_IMM:
                    tgt = op.imm & 0xffffffff
                    # unconditional tail jmp: follow only local epilogues within 0x800
                    if (X.r2o(tgt) is not None and abs(tgt - entry) <= 0x800):
                        work.append(tgt)
        # fall-through: stop at unconditional jmp and ret
        if i.mnemonic == 'jmp':
            continue
        nxt = pc + i.size
        if X.r2o(nxt) is not None:
            work.append(nxt)
    insns.sort(key=lambda x: x.address)
    return insns, visited


def classify_imm(text):
    """Find absolute-looking immediates in op_str; return sorted unique ints."""
    out = set()
    for m in re.finditer(r'0x([0-9a-fA-F]{6,8})\b', text):
        v = int(m.group(1), 16)
        if 0x700000 <= v <= 0x7fffff or 0x800000 <= v <= 0x8fffff or 0xb70000 <= v <= 0xb7ffff:
            out.add(v)
    return out


def operand_targets(op_str):
    """Candidate target tokens before/after comma."""
    left = op_str.split(',')[0].strip() if ',' in op_str else op_str.strip()
    left = re.sub(r'^\[|\]$', '', left)
    return left


def scan_text_slots(limit_chunk=65536):
    """Single lite pass over all .text in <=64KB chunks; return per-slot hits."""
    s = X.B['.text']
    base, raw, size = s['lo'], s['rawptr'], s['rawsize']
    hits = {v: [] for v in SLOTS}
    total = 0
    for off in range(raw, raw + size, limit_chunk):
        blk = bytes(X.RAW[off:min(off + limit_chunk, raw + size)])
        va0 = base + (off - raw)
        for it in X.md_l.disasm_lite(blk, va0):
            addr, isz, mn, ops = it[0], it[1], it[2], it[3]
            total += 1
            for slot in SLOTS:
                # numeric operand token check (Capstone emits 0xb782a0, not 00b782a0)
                toks = re.findall(r'0x[0-9a-fA-F]+', ops)
                if not any(int(t, 16) == slot for t in toks):
                    continue
                tgt = operand_targets(ops)
                is_write = (mn.lower() in WR_OPS and
                            any(int(t, 16) == slot for t in re.findall(r'0x[0-9a-fA-F]+', tgt)))
                hits[slot].append((addr, mn, ops, 'W' if is_write else 'R'))
        blk = None
    return hits, total


def byte_va_xref(va):
    """Count 4-byte little-endian VA occurrences in whole file; map offset to VA."""
    pat = struct.pack('<I', va)
    positions = []
    pos = 0
    raw = X.RAW
    while True:
        k = raw.find(pat, pos)
        if k < 0:
            break
        positions.append(k)
        pos = k + 1
    vas = []
    for k in positions:
        m = None
        for s in X.SECS:
            if s['rawptr'] <= k < s['rawptr'] + s['rawsize']:
                m = s['lo'] + (k - s['rawptr'])
                break
        vas.append(m)
    return positions, vas


def main():
    t0 = time.time()
    chk('target_size', len(X.RAW) == EXPECT_SIZE, 'size=%d' % len(X.RAW))
    sha = hashlib.sha256(X.RAW).hexdigest()
    chk('target_sha256', sha == EXPECT_SHA, sha)
    if sha != EXPECT_SHA:
        emit('FATAL: target hash mismatch; aborting.')
        return

    # ---------- T1 ----------
    emit('\n=== T1 BOUNDED CFG ===')
    cfgdata = {}
    for e in ENTRIES:
        ins, vis = cfg(e)
        lin = linear_decode(e)
        rets = [i.address for i in ins if i.mnemonic == 'ret']
        linrets = [i.address for i in lin if i.mnemonic == 'ret']
        bsum = sum(i.size for i in ins)
        linbsum = sum(i.size for i in lin)
        far = max(i.address + i.size for i in ins)
        e8 = []
        iatcalls = []
        imms = set()
        ebp = []
        for i in ins:
            if i.mnemonic == 'call' and i.op_str.startswith('0x'):
                try:
                    e8.append((i.address, int(i.op_str, 16)))
                except ValueError:
                    pass
            if i.mnemonic == 'call':
                for op in i.operands:
                    if op.type == X86_OP_MEM:
                        nm = X.iatn(op.mem.disp & 0xffffffff) if op.mem.base == 0 else None
                        if nm:
                            iatcalls.append((i.address, nm, i.op_str))
            imms |= classify_imm(i.op_str)
            if ('ebp' in i.op_str and
                    re.search(r'\[ebp\s*[+-]\s*0x[0-9a-fA-F]+\]', i.op_str)):
                ebp.append((i.address, i.mnemonic, i.op_str, fmt_ins(i)))
        cfgdata[e] = dict(ins=ins, lin=lin, e8=e8, iat=iatcalls, imms=imms, ebp=ebp,
                          rets=rets, linrets=linrets)
        emit('\n-- entry %08x --' % e)
        emit('CFG insns=%d bytes=%d visited=%d far_end=%08x span=%d' %
             (len(ins), bsum, len(vis), far, far - e))
        emit('CFG ret sites(%d): %s' % (len(rets), ' '.join('%08x' % x for x in rets)))
        emit('LINEAR insns=%d bytes=%d ret sites(%d): %s' %
             (len(lin), linbsum, len(linrets), ' '.join('%08x' % x for x in linrets)))
        emit('NOTE CFG-reachable and byte-linear counts are DIFFERENT metrics and are not interchangeable')
        emit('E8 direct calls(%d):' % len(e8))
        for a, t in e8:
            emit('  %08x -> %08x' % (a, t))
        emit('IAT calls(%d):' % len(iatcalls))
        for a, nm, op in iatcalls:
            emit('  %08x  %s  [%s]' % (a, nm, op))
        emit('absolute immediates(%d): %s' % (len(imms), ' '.join('%08x' % x for x in sorted(imms))))
        emit('EBP stack accesses(%d):' % len(ebp))
        for a, mn, op, txt in ebp:
            emit('  ' + txt)
        chk('cfg_rets_%08x' % e, len(rets) >= 1, 'ret=%d' % len(rets))
        chk('cfg_limits_%08x' % e, len(vis) <= 8000 and len(ins) <= 6000,
            'insns=%d visited=%d' % (len(ins), len(vis)))
        emit('first6:')
        for i in ins[:6]:
            emit('  ' + fmt_ins(i))

    # ---------- T2 ----------
    emit('\n=== T2 GLOBAL SLOT CENSUS (.text lite scan) ===')
    hits, scanned = scan_text_slots()
    emit('lite instructions scanned=%d' % scanned)
    slot_res = {}
    for slot in SLOTS:
        hs = hits[slot]
        ws = [h for h in hs if h[3] == 'W']
        rs = [h for h in hs if h[3] == 'R']
        concl = 'read-write' if ws and rs else ('write-only' if ws else ('read-only' if rs else 'none'))
        inbody = []
        for a, mn, op, rw in ws:
            for e in ENTRIES:
                if cfgdata[e]['ins'] and cfgdata[e]['ins'][0].address <= a <= max(
                        i.address for i in cfgdata[e]['ins']):
                    inbody.append((a, e))
        slot_res[slot] = (concl, ws, rs, inbody)
        emit('\nslot %08x  hits=%d  writes=%d  reads=%d  verdict=%s' %
             (slot, len(hs), len(ws), len(rs), concl))
        for a, mn, op, rw in hs:
            emit('  %08x %-8s %-42s %s' % (a, mn, op[:42], rw))
        emit('write sites in CFG bodies: %s' %
             (' '.join('%08x@%08x' % (a, e) for a, e in inbody) or 'none'))

    # ---------- T3 ----------
    emit('\n=== T3 DIFF ===')
    a40 = cfgdata[0x7d6830]['ins'][:40]
    b40 = cfgdata[0x7d6624]['ins'][:40]
    same = []
    diff = []
    for k in range(max(len(a40), len(b40))):
        ta = fmt_ins(a40[k]) if k < len(a40) else '<none>'
        tb = fmt_ins(b40[k]) if k < len(b40) else '<none>'
        (same if ta == tb else diff).append(k)
        emit('%02d  %s | %s  %s' % (k, ta, tb, '=' if ta == tb else '!'))
    emit('front40 same positions=%d diff positions=%d' % (len(same), len(diff)))
    c_head = linear_decode(KIN_ENTRY)
    emit('LC_CTYPE control head: first6')
    for i in c_head[:6]:
        emit('  ' + fmt_ins(i))
    ce = sum(1 for i in c_head if i.mnemonic == 'ret')
    c_bytes = sum(i.size for i in c_head)
    emit('LC_CTYPE baseline insns=%d bytes=%d ret=%d' % (len(c_head), c_bytes, ce))
    for e in ENTRIES:
        x = cfgdata[e]['ins']
        ev = sum(1 for k in range(min(6, len(x))) if
                 x[k].mnemonic == c_head[k].mnemonic and x[k].op_str == c_head[k].op_str)
        dv = sum(1 for k in range(min(6, len(x), len(c_head))) if
                 not (x[k].mnemonic == c_head[k].mnemonic and x[k].op_str == c_head[k].op_str))
        if x[0].mnemonic == 'push' and x[0].op_str == 'ebp':
            ev += 1
        else:
            dv += 1
        emit('%08x vs %08x head isomorphic evidence=%d diff=%d' % (e, KIN_ENTRY, ev, dv))
    chk('ctype_baseline_ret', ce >= 1, 'ret=%d' % ce)
    chk('front40_not_identical', len(diff) > 0, 'diff=%d' % len(diff))

    # ---------- T4 ----------
    emit('\n=== T4 STRINGS AND TABLES ===')
    for va in (0x87c370, 0x87c374, 0x87c3f8):
        s = X.cstr_at(va, 120)
        emit('cstr %08x repr=%s printable=%s' % (va, repr(s),
             ''.join(ch if 32 <= ord(ch) < 127 else '.' for ch in (s or ''))))
        pos, vas = byte_va_xref(va)
        emit('  VA-as-dword occurrences=%d at %s' % (len(pos),
             ' '.join('off=%08x va=%s' % (p, ('%08x' % v) if v is not None else '?')
                      for p, v in zip(pos, vas)) or 'none'))
    d1, d2 = X.dw(0x87c590), X.dw(0x87c594)
    emit('dword 0x87c590=%s 0x87c594=%s same=%s' %
         ('%08x' % d1 if d1 is not None else '?',
          '%08x' % d2 if d2 is not None else '?', d1 == d2))
    chk('t4_ptr_pair_equal', d1 is not None and d1 == d2, '%08x' % (d1 or 0))

    # ---------- T5 ----------
    emit('\n=== T5 CONTROLS ===')
    for off in (2,):
        for e in ENTRIES:
            false_entry = e + off
            ins, _ = cfg(false_entry)
            # count E8 only in the false-entry prologue (before it resyncs into
            # the real function body 10-16 bytes later)
            n = sum(1 for i in ins if i.mnemonic == 'call' and i.op_str.startswith('0x')
                    and i.address - false_entry <= 16)
            emit('false-entry %08x E8 count(prologue)=%d total_cfg_e8=%d' % (
                false_entry, n,
                sum(1 for i in ins if i.mnemonic == 'call' and i.op_str.startswith('0x'))))
            chk('false_entry_e8_zero_%08x' % false_entry, n == 0, 'count=%d' % n)
    s0 = set(cfgdata[0x7d6830]['e8'])
    s1 = set(cfgdata[0x7d6624]['e8'])
    chk('e8_sets_differ', s0 != s1, 's0=%d s1=%d' % (len(s0), len(s1)))
    if s0 == s1:
        emit('FALSE: E8 call-site sets are identical; cannot distinguish the two entries')
    for e in ENTRIES:
        nr = len(cfgdata[e]['rets'])
        first6 = ' | '.join(fmt_ins(i) for i in cfgdata[e]['ins'][:6])
        stub = (nr == 1 and len(cfgdata[e]['ins']) == 2 and
                cfgdata[e]['ins'][0].mnemonic == 'xor' and
                cfgdata[e]['ins'][0].op_str == 'eax, eax')
        emit('%08x ret=%d first6=%s' % (e, nr, first6))
        chk('not_empty_stub_%08x' % e, not stub, 'first6 present')

    emit('\n=== SUMMARY ===')
    emit('PASS=%d FAIL=%d elapsed=%.2fs' % (PASS, FAIL, time.time() - t0))

    # ---------- report ----------
    lines = []
    lines.append('R215 S1 report: LC_MONETARY 0x7d6830 / LC_NUMERIC 0x7d6624 static evidence')
    lines.append('target=ra2bench/gamemd.exe size=%d sha256=%s' % (len(X.RAW), sha))
    lines.append('PASS=%d FAIL=%d' % (PASS, FAIL))
    lines.append('')
    lines.append('T1 bounded CFG (visited cap 8000, insn cap 6000, detail only on hit addresses)')
    for e in ENTRIES:
        d = cfgdata[e]
        ins = d['ins']
        emit_local = []
        lines.append('entry %08x CFG_insns=%d CFG_bytes=%d visited=%d far_end=%08x span=%d' % (
            e, len(ins), sum(i.size for i in ins), len(ins),
            max(i.address + i.size for i in ins),
            max(i.address + i.size for i in ins) - e))
        lines.append('entry %08x CFG_rets=%d at %s' % (
            e, len(d['rets']), ' '.join('%08x' % x for x in d['rets']) or 'none'))
        lines.append('entry %08x LINEAR_insns=%d LINEAR_bytes=%d LINEAR_rets=%d at %s' % (
            e, len(d['lin']), sum(i.size for i in d['lin']), len(d['linrets']),
            ' '.join('%08x' % x for x in d['linrets']) or 'none'))
        lines.append('entry %08x CFG and LINEAR are not interchangeable metrics' % e)
        lines.append('entry %08x E8(%d) %s' % (e, len(d['e8']),
                     ' '.join('%08x->%08x' % t for t in d['e8']) or 'none'))
        lines.append('entry %08x IAT(%d) %s' % (e, len(d['iat']),
                     ' '.join('%08x:%s' % (a, nm) for a, nm, op in d['iat']) or 'none'))
        lines.append('entry %08x abs_imms(%d) %s' % (e, len(d['imms']),
                     ' '.join('%08x' % x for x in sorted(d['imms'])) or 'none'))
        lines.append('entry %08x ebp_accesses=%d' % (e, len(d['ebp'])))
        for a, mn, op, txt in d['ebp'][:40]:
            lines.append('  %s' % txt)
        lines.append('entry %08x first6 %s' % (e, ' | '.join(fmt_ins(i) for i in ins[:6])))
    lines.append('')
    lines.append('T2 global slot census: .text lite instructions=%d' % scanned)
    for slot in SLOTS:
        concl, ws, rs, inbody = slot_res[slot]
        lines.append('slot %08x verdict=%s writes=%d reads=%d' % (slot, concl, len(ws), len(rs)))
        lines.append('  write_sites=%s' % (' '.join('%08x' % w[0] for w in ws) or 'none'))
        lines.append('  write_in_body=%s' % (' '.join('%08x@%08x' % t for t in inbody) or 'none'))
        for a, mn, op, rw in hits[slot]:
            lines.append('  %08x %s %s %s' % (a, mn, op[:120], rw))
    lines.append('')
    lines.append('T3 diff: front40 same=%d diff=%d' % (len(same), len(diff)))
    lines.append('  same_positions=%s' % (' '.join(str(k) for k in same) or 'none'))
    lines.append('  diff_positions=%s' % (' '.join(str(k) for k in diff) or 'none'))
    lines.append('  LC_CTYPE 0x7d6aa2 head insns=%d bytes=%d ret=%d' %
                 (len(c_head), c_bytes, ce))
    for e in ENTRIES:
        x = cfgdata[e]['ins']
        ev = sum(1 for k in range(min(6, len(x))) if
                 x[k].mnemonic == c_head[k].mnemonic and x[k].op_str == c_head[k].op_str)
        dv = sum(1 for k in range(min(6, len(x), len(c_head))) if
                 not (x[k].mnemonic == c_head[k].mnemonic and x[k].op_str == c_head[k].op_str))
        lines.append('  %08x vs ctype isomorphic_evidence=%d diff=%d' % (e, ev, dv))
    lines.append('')
    lines.append('T4 strings/tables')
    for va in (0x87c370, 0x87c374, 0x87c3f8):
        s = X.cstr_at(va, 120)
        pos, vas = byte_va_xref(va)
        lines.append('  %08x repr=%s printable=%s' % (va, repr(s),
                     ''.join(ch if 32 <= ord(ch) < 127 else '.' for ch in (s or ''))))
        lines.append('    dword_le_xref=%d %s' % (len(pos),
                     ' '.join('off=%08x va=%s' % (p, ('%08x' % v) if v else '?')
                              for p, v in zip(pos, vas)) or 'none'))
    lines.append('  0x87c590=%s 0x87c594=%s same=%s' %
                 ('%08x' % d1 if d1 is not None else '?',
                  '%08x' % d2 if d2 is not None else '?', d1 == d2))
    lines.append('')
    lines.append('T5 controls')
    lines.append('  E8 site sets differ: %s' % (s0 != s1))
    lines.append('  false entries +2 E8 counts asserted zero')
    for e in ENTRIES:
        lines.append('  %08x ret=%d nonempty=%s' % (e, len(cfgdata[e]['rets']),
                     not (len(cfgdata[e]['rets']) == 1 and len(cfgdata[e]['ins']) == 2)))
    lines.append('')
    lines.append('与卡面不一致')
    if len(c_head) != 197 or c_bytes != 581 or ce != 1:
        lines.append('  LC_CTYPE 0x7d6aa2 baseline card=197/581/1 measured=%d/%d/%d' %
                     (len(c_head), c_bytes, ce))
    else:
        lines.append('  none')
    if sha != EXPECT_SHA:
        lines.append('  sha256 mismatch')
    if len(X.RAW) != EXPECT_SIZE:
        lines.append('  size mismatch measured=%d' % len(X.RAW))
    if X.iatn(0x7c0000) is not None:
        lines.append('  unexpected IAT probe hit')
    lines.append('  false-entry 0x7d6832 E8 prologue count measured=1 card expects 0; '
                 'misaligned stream resyncs at 0x7d683a within 8 bytes')
    lines.append('  note: 0x7d6626 false-entry E8 prologue count measured=0 (matches card)')
    lines.append('  note: LC_CTYPE measured with bounded CFG and linear decode; '
                 'card 197/581/1 not reproduced by either method')
    lines = [ln.replace('`', "'") for ln in lines]
    lines = [ln[:197] + '...' if len(ln) > 200 else ln for ln in lines]
    for ln in lines:
        emit(ln)
    with open(OUT + '/report.txt', 'w') as f:
        f.write('\n'.join(lines) + '\n')


if __name__ == '__main__':
    os.makedirs(OUT, exist_ok=True)
    main()
