#!/usr/bin/env python3
# R293AX: single-run static forensic for the 0x5be0ad (mov [ebp],0x7e1964) write site.
# Discipline: full .text scanned with disasm_lite(detail=False); detail=True used only
# in local <=0x400-byte chunks. No gamemd.exe execution. Hard wall-clock 600s.
import capstone, pefile, hashlib, json, os, re, signal, struct, sys, time
from capstone.x86_const import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

BIN = 'ra2bench/gamemd.exe'
OUT = '_r293/r293ax'
TARGET = 0x7E1964
FOCUS = [0x40D1B2, 0x40D295, 0x5BDA4A, 0x5BE0AD]
SPECIAL_DISP = {0x0, 0x48, 0x60}


def hx(v):
    return '0x%x' % v


def main():
    signal.alarm(600)
    t0 = time.time()
    os.makedirs(OUT, exist_ok=True)
    L = []

    def emit(s=''):
        L.append(str(s))

    raw = open(BIN, 'rb').read()
    exe_sha = hashlib.sha256(raw).hexdigest()
    pe = pefile.PE(BIN)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = pe.sections
    text = next(s for s in sections if s.Name.rstrip(b'\0') == b'.text')
    text_start = image_base + text.VirtualAddress
    text_size = min(text.Misc_VirtualSize, text.SizeOfRawData)
    text_blob = raw[text.PointerToRawData:text.PointerToRawData + text_size]

    md_lite = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_lite.detail = False
    md_lite.skipdata = True
    md_detail = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md_detail.detail = True
    md_detail.skipdata = False

    emit('R293AX RAW FORENSICS (single-run)')
    emit('exe=%s' % BIN)
    emit('exe_sha256=%s' % exe_sha)
    emit('exe_size=%d' % len(raw))
    emit('image_base=%s' % hx(image_base))
    emit('.text VA=%s size=%d raw=%s' % (hx(text_start), text_size, hx(text.PointerToRawData)))
    emit('capstone=%s target_imm=%s focus=%s' % (
        capstone.__version__, hx(TARGET), ','.join(hx(x) for x in FOCUS)))
    emit('discipline: disasm_lite over full .text (detail=False); detail=True only in <=0x400B local chunks')
    emit('')

    # ---- Pass 1: streaming lite, collect only boundaries + write points (no detail objects) ----
    addrs = set()
    ret_addrs = []
    int3_addrs = []
    writes = []
    n_insn = 0
    for a, sz, m, ops in md_lite.disasm_lite(text_blob, text_start):
        n_insn += 1
        addrs.add(a)
        if m == 'ret' or m == 'retf':
            ret_addrs.append(a)
        elif m == 'int3':
            int3_addrs.append(a)
        if m.startswith('mov') and ops.count(',') >= 1:
            dst, src = ops.split(',', 1)
            src = src.strip().lower()
            if src == hx(TARGET) and '[' in dst and ']' in dst:
                writes.append((a, m, dst.strip(), ops))
    emit('PASS1 instructions=%d ret=%d int3=%d target_imm_writes=%d' % (
        n_insn, len(ret_addrs), len(int3_addrs), len(writes)))
    for a, m, dst, ops in writes:
        emit('  WRITE %s %s %s' % (hx(a), m, ops))
    emit('PASS1 focus_match=%s' % ('PASS' if sorted(a for a, _, _, _ in writes) == sorted(FOCUS) else 'MISMATCH'))
    emit('')

    def raw_off(va):
        rva = va - image_base
        for s in sections:
            if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
                return s.PointerToRawData + rva - s.VirtualAddress
        return None

    def align(va):
        cands = [x for x in addrs if x <= va]
        return max(cands) if cands else va

    def decode_detail(start, end):
        """Decode [start,end) with detail=True in <=0x400-byte chunks, aligned."""
        out = []
        cur = align(start)
        chunks = 0
        while cur < end:
            off = raw_off(cur)
            if off is None:
                break
            n = min(0x400, end - cur)
            chunk = raw[off:off + n]
            chunks += 1
            assert len(chunk) <= 0x400, 'detail chunk exceeded 0x400'
            last = cur
            for insn in md_detail.disasm(chunk, cur):
                out.append(insn)
                last = insn.address + insn.size
            if last <= cur:
                break
            cur = last
        return out, chunks

    def boundary(va):
        prev = [x for x in ret_addrs + int3_addrs if x < va]
        nxt = [x for x in ret_addrs + int3_addrs if x > va]
        lo_ret = max(prev) if prev else None
        hi_ret = min(nxt) if nxt else None
        entry = None
        if lo_ret is not None:
            win, _ = decode_detail(lo_ret + 1, min(lo_ret + 0x400, va))
            ne = [i.address for i in win if i.mnemonic != 'nop']
            entry = ne[0] if ne else lo_ret + 1
        return entry, lo_ret, hi_ret

    # ---- reusable chain detector over capstone detail instruction objects ----
    def rname(insn, r):
        rid = getattr(r, 'reg', r)  # capstone detail may return X86Op wrapper
        return insn.reg_name(rid)

    def meminfo(insn, op):
        m = op.mem
        return dict(base=rname(insn, m.base) if m.base else None,
                    index=rname(insn, m.index) if m.index else None,
                    scale=m.scale, disp=m.disp)

    def analyze(insns, write_base, write_disp, note=''):
        loaded = {}          # reg -> (base, disp, load_addr, load_text)
        overwritten = []
        mov_loads = []
        ind_calls = []
        cands = []
        for insn in insns:
            wr = set(rname(insn, r) for r in insn.regs_write)
            for r in list(loaded):
                if r in wr:
                    del loaded[r]
            if write_base in wr:
                overwritten.append((insn.address, insn.mnemonic + ' ' + insn.op_str))
            ops = insn.operands
            if (insn.mnemonic.startswith('mov') and len(ops) == 2
                    and ops[0].type == X86_OP_REG and ops[1].type == X86_OP_MEM):
                r = rname(insn, ops[0])
                d = meminfo(insn, ops[1])
                txt = insn.mnemonic + ' ' + insn.op_str
                loaded[r] = (d['base'], d['disp'], insn.address, txt)
                mov_loads.append(dict(addr=hx(insn.address), bytes=insn.bytes.hex(), text=txt,
                                      reg=r, base=d['base'], index=d['index'], disp=d['disp']))
            if insn.mnemonic == 'call' and len(ops) == 1 and ops[0].type == X86_OP_MEM:
                d = meminfo(insn, ops[0])
                txt = insn.mnemonic + ' ' + insn.op_str
                ind_calls.append(dict(addr=hx(insn.address), bytes=insn.bytes.hex(), text=txt,
                                      base=d['base'], index=d['index'], disp=d['disp']))
                br = d['base']
                if br in loaded:
                    lb, ld, la, ltxt = loaded[br]
                    cands.append(dict(
                        load_addr=hx(la), load=ltxt, reload_base=lb, reload_disp=ld,
                        call_addr=hx(insn.address), call=txt, call_bytes=insn.bytes.hex(),
                        call_reg=br, call_disp=d['disp'],
                        exact_reload=(lb == write_base and ld == write_disp),
                        disp_class=('special' if d['disp'] in SPECIAL_DISP else 'other'),
                        note=note))
        return dict(write_base=write_base, write_disp=write_disp,
                    overwritten=overwritten, mov_loads=mov_loads,
                    indirect_calls=ind_calls, candidates=cands)

    # ---- Focus: 0x5be0ad full window dump + function boundary + chain scan ----
    focus = 0x5BE0AD
    entry, lo_ret, hi_ret = boundary(focus)
    emit('=== FOCUS 0x5be0ad BOUNDARY ===')
    emit('write=%s entry_candidate=%s prev_boundary=%s next_boundary=%s func_len=%s' % (
        hx(focus), hx(entry) if entry else 'unresolved',
        hx(lo_ret) if lo_ret else 'none', hx(hi_ret) if hi_ret else 'none',
        hx(hi_ret - entry) if (entry and hi_ret) else '?'))
    # dump +-0x200 with machine code
    dump, dump_chunks = decode_detail(focus - 0x200, focus + 0x200)
    emit('WINDOW_DUMP range=%s..%s instructions=%d detail_chunks=%d' % (
        hx(focus - 0x200), hx(focus + 0x200), len(dump), dump_chunks))
    for i in dump:
        mark = '  <<< WRITE' if i.address == focus else ''
        emit('  %s  %-20s %-7s %s%s' % (hx(i.address), i.bytes.hex(), i.mnemonic, i.op_str, mark))
    emit('')

    # full function stream (write -> function end), chunked detail
    fn_end = hi_ret if hi_ret else focus + 0x400
    fnstream, fn_chunks = decode_detail(focus, fn_end + 1)
    observed = [i for i in fnstream if i.address >= focus]
    emit('=== FOCUS 0x5be0ad WRITE->END SCAN ===')
    emit('scan_range=%s..%s instructions=%d detail_chunks=%d (each<=0x400B)' % (
        hx(focus), hx(fn_end), len(observed), fn_chunks))
    res = analyze(observed, write_base='ebp', write_disp=0, note='real_0x5be0ad')
    emit('write_base=ebp write_disp=0; overwritten_after_write=%d' % len(res['overwritten']))
    for a, t in res['overwritten'][:20]:
        emit('  OVERWRITE %s %s' % (hx(a), t))
    emit('MOV_REG_FROM_MEM count=%d' % len(res['mov_loads']))
    for d in res['mov_loads']:
        emit('  MOVLOAD %s %-20s %-28s reg=%s base=%s index=%s disp=%s' % (
            d['addr'], d['bytes'], d['text'], d['reg'], d['base'], d['index'], d['disp']))
    emit('CALL_MEM count=%d' % len(res['indirect_calls']))
    for d in res['indirect_calls']:
        emit('  INDCALL %s %-20s %-28s base=%s index=%s disp=%s' % (
            d['addr'], d['bytes'], d['text'], d['base'], d['index'], d['disp']))
    emit('CANDIDATE_CHAINS count=%d' % len(res['candidates']))
    for c in res['candidates']:
        emit(json.dumps(c, ensure_ascii=False, sort_keys=True))
    # direct calls after the write (for the "only direct calls" alternative)
    directs = [dict(addr=hx(i.address), text=i.mnemonic + ' ' + i.op_str)
               for i in observed if i.mnemonic == 'call' and i.operands
               and i.operands[0].type == X86_OP_IMM]
    emit('DIRECT_CALL count=%d' % len(directs))
    for d in directs[:30]:
        emit('  DIRCALL %s %s' % (d['addr'], d['text']))
    emit('')

    # ---- Compact comparison: four write points, +0x40 bytes each ----
    emit('=== FOUR-WRITE COMPACT (+0x40 bytes each) ===')
    four = []
    for w in FOCUS:
        e, lret, hret = boundary(w)
        ids, _ = decode_detail(w - 0x8, w + 0x40)
        emit('WRITE %s entry=%s bytes=%s' % (
            hx(w), hx(e) if e else 'unresolved',
            next((i.bytes.hex() for i in ids if i.address == w), '?')))
        for i in ids:
            if i.address < w - 0x8:
                continue
            mark = ' <<<' if i.address == w else ''
            emit('  %s %-20s %-7s %s%s' % (hx(i.address), i.bytes.hex(), i.mnemonic, i.op_str, mark))
        four.append(dict(write=hx(w), entry=hx(e) if e else 'unresolved',
                         bytes=next((i.bytes.hex() for i in ids if i.address == w), '?')))
    emit('')

    # ---- Positive / negative / mutation controls through the SAME detector ----
    emit('=== CONTROLS (same analyze()) ===')
    def synth(blob, base=0x900000, wb='ebp', wd=-4, label=''):
        ids = list(md_detail.disasm(blob, base))
        r = analyze(ids, wb, wd, label)
        emit('%s bytes=%s decoded=%d mov_mem=%d call_mem=%d candidates=%d' % (
            label, blob.hex(), len(ids), len(r['mov_loads']), len(r['indirect_calls']), len(r['candidates'])))
        for c in r['candidates']:
            emit('  CAND %s -> %s disp=%s class=%s exact=%s' % (
                c['load'], c['call'], hx(c['call_disp']), c['disp_class'], c['exact_reload']))
        return r
    pos = synth(b'\x8b\x45\xfc\xff\x50\x60\xc3', wb='ebp', wd=-4, label='POS_mov_eax_ebp-4_call_eax+0x60')
    neg = synth(b'\x8b\x45\xfc\xff\xd0\xc3', wb='ebp', wd=-4, label='NEG_mov_eax_ebp-4_call_eax_direct')
    neg2 = synth(b'\x8b\xc3\xff\x50\x60\xc3', wb='ebp', wd=-4, label='NEG2_no_mem_reload_call_eax+0x60')
    mut = synth(b'\x8b\x45\xfc\xff\x90\x99\x09\x00\x00\xc3', wb='ebp', wd=-4,
                label='MUT_disp_base_changed_0x60_to_0x999')
    pos_ok = any(c['call_disp'] == 0x60 and c['exact_reload'] for c in pos['candidates'])
    neg_ok = len(neg['candidates']) == 0
    neg2_ok = len(neg2['candidates']) == 0
    mut_ok = any(c['call_disp'] == 0x999 and c['disp_class'] == 'other' for c in mut['candidates'])
    emit('CONTROL_RESULT pos=%s neg=%s neg2=%s mutation_disp_independent=%s' % (
        'PASS' if pos_ok else 'FAIL', 'PASS' if neg_ok else 'FAIL',
        'PASS' if neg2_ok else 'FAIL', 'PASS' if mut_ok else 'FAIL'))
    emit('')

    emit('ELAPSED_SEC=%.3f' % (time.time() - t0))
    emit('DONE')

    rawpath = os.path.join(OUT, 'evidence_raw.txt')
    with open(rawpath, 'w', encoding='utf-8') as f:
        f.write('\n'.join(L) + '\n')
    summary = dict(
        exe_sha256=exe_sha,
        pass1_instructions=n_insn,
        writes=[hx(a) for a, _, _, _ in writes],
        focus_entry=hx(entry) if entry else None,
        focus_next_boundary=hx(hi_ret) if hi_ret else None,
        focus_overwrite_count=len(res['overwritten']),
        focus_indirect_calls=res['indirect_calls'],
        focus_candidates=res['candidates'],
        four_writes=four,
        controls=dict(pos=pos_ok, neg=neg_ok, neg2=neg2_ok, mutation=mut_ok),
        elapsed=round(time.time() - t0, 3),
        raw_path=rawpath,
        raw_sha256=hashlib.sha256(open(rawpath, 'rb').read()).hexdigest(),
        raw_lines=len(L))
    with open(os.path.join(OUT, 'evidence.json'), 'w', encoding='utf-8') as f:
        json.dump(summary, f, ensure_ascii=False, indent=2)
    print('\n'.join(L))
    print('\nSUMMARY_JSON=' + json.dumps(summary, ensure_ascii=False, sort_keys=True))


if __name__ == '__main__':
    main()
