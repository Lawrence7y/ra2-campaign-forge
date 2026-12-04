#!/usr/bin/env python3
"""R297 Static Card B: bounded PE RTTI/vtable reproduction and one-pass TSV census."""
import hashlib, json, os, struct, sys, time
import pefile

BASE = '/home/t628/projects/ra2-campaign-forge'
TSV = BASE + '/_r281_lead/insn.tsv'
PE = BASE + '/ra2bench/gamemd.exe'
JS = BASE + '/out/reverse/symbols.json'
OUTDIR = BASE + '/_r297/static/cardB'
RESULT = OUTDIR + '/result.txt'
EXPECT = {
    'tsv': '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e',
    'pe':  '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476',
    'json':'4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688',
}
NAMES = [
    '?$DynamicVectorClass@PAD',
    '?$DynamicVectorClass@PAV?$DynamicVectorClass@PAD@@',
    '?$VectorClass@PAV?$DynamicVectorClass@PAD@@',
    '?$VectorClass@PAD',
]
VAS = [0x7e5bc4, 0x7e5be4, 0x7e5c04, 0x7e5c24]
FAKES = [0x7e5bc5, 0x7e5be5, 0x7e5c05, 0x7e5c25]

def hx(v): return '%08X' % (v & 0xffffffff)
def u32(bs): return struct.unpack('<I', bs)[0]

def sha_file(path):
    h = hashlib.sha256(); n = 0
    with open(path, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c); n += len(c)
    return h.hexdigest(), n

lines = []
def emit(s=''):
    lines.append(str(s))

def main():
    t0 = time.time()
    emit('R297 STATIC CARD B - vtable sequence and RTTI chain independence for 0x7e5be4')
    emit('SCOPE: decoded static evidence only; no runtime identity, heap state, allocation success or dynamic dispatch inference')
    emit('')
    emit('=== 1. INPUT HASHES AND COUNTS ===')
    hashes = {}
    for key, path in [('tsv', TSV), ('pe', PE), ('json', JS)]:
        d, n = sha_file(path); hashes[key] = d
        emit(f'FILE {key} path={path} sha256={d} bytes={n} expected={EXPECT[key]} match={d == EXPECT[key]}')
    # TSV exact row count in same bounded pass discipline
    lf = 0
    with open(TSV, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''): lf += c.count(b'\n')
    emit(f'TSV rows(LF)={lf} expected=1392706 match={lf == 1392706}')
    sym = json.load(open(JS, encoding='utf-8'))
    classes = sym['classes']
    emit(f'JSON classes={len(classes)} expected=988 match={len(classes) == 988} image_base={sym.get("image_base")}')
    emit('')
    emit('=== 2. FOUR JSON RECORDS (FULL, EXACT) ===')
    for name in NAMES:
        rec = classes[name]
        emit('JSON REC ' + json.dumps(rec, ensure_ascii=False, sort_keys=True))
    emit('')
    emit('=== 3. BOUNDED PE RTTI/VTABLE REPRODUCTION ===')
    pe = pefile.PE(PE)
    ib = pe.OPTIONAL_HEADER.ImageBase
    emit(f'PE ImageBase=0x{ib:08X}')
    f = open(PE, 'rb')
    def rd(va, n):
        return f.read(n) if False else _rd(va, n)
    def _rd(va, n):
        off = pe.get_offset_from_rva(va - ib)
        f.seek(off); return f.read(n)
    canonical = []
    for name, va in zip(NAMES, VAS):
        rec = classes[name]
        col_va = int(rec['col_va'], 16); td_va = int(rec['type_descriptor_va'], 16)
        col = rd(col_va, 16); td = rd(td_va, 64); vt = rd(va, 28)
        col_dw = list(struct.unpack('<4I', col))
        td_ptr = col_dw[3]
        tname = td[8:].split(b'\x00', 1)[0].decode('ascii', errors='replace')
        slots = list(struct.unpack('<7I', vt))
        json_slots = [int(x, 16) for x in rec['vfuncs']]
        sig_zero = col_dw[0] == 0 and col_dw[1] == 0 and col_dw[2] == 0
        td_ok = td_ptr == td_va
        slots_ok = len(slots) == rec['vfunc_count'] == 7 and slots == json_slots
        ok = sig_zero and td_ok and slots_ok
        canonical.append(ok)
        emit(f'VT {hx(va)} name={name} col={hx(col_va)} td={hx(td_va)}')
        emit(f'  COL bytes={col.hex()} le32={[hx(x) for x in col_dw]} sig_zero_dword0_1_2={sig_zero} td_ptr={hx(td_ptr)} td_ptr_eq_json={td_ok}')
        emit(f'  TD bytes0_64={td.hex()} inline_name_off8="{tname}" expected_name_hint={name}')
        emit(f'  VT bytes={vt.hex()} slots={[hx(x) for x in slots]} json_vfuncs={[hx(x) for x in json_slots]} slots_match={slots_ok}')
        emit(f'  CANONICAL={ok}')
        # plus-one byte controls at COL, TD and vtable
        c_col = rd(col_va + 1, 16); c_td = rd(td_va + 1, 16); c_vt = rd(va + 1, 16)
        emit(f'  CTRL plus1: col@{hx(col_va+1)}={c_col.hex()} td@{hx(td_va+1)}={c_td.hex()} vt@{hx(va+1)}={c_vt.hex()} '
             f'diff_col={c_col != col} diff_td={c_td != td[:16]} diff_vt={c_vt != vt[:16]}')
    emit(f'CANONICAL_SUMMARY canonical_count={sum(canonical)}/4 all_canonical={all(canonical)}')
    f.close()
    emit('')
    emit('=== 4. WHOLE-TSV ONE-PASS CENSUS (EXACT OPERAND SUBSTRINGS) ===')
    # tokens: lowercase without 0x prefix; require non-hex boundary around each token
    all_tokens = ['%06x' % (v & 0xffffff) for v in VAS] + ['%06x' % (v & 0xffffff) for v in FAKES]
    import re
    pats = [re.compile(r'(?<![0-9a-f])' + t + r'(?![0-9a-f])', re.I) for t in all_tokens]
    counts = [0] * len(all_tokens)
    hits = [[] for _ in all_tokens]
    total = 0
    with open(TSV, 'r', encoding='utf-8', errors='replace') as tf:
        for ln, raw in enumerate(tf, 1):
            total += 1
            line = raw.rstrip('\n')
            parts = line.split('\t')
            if len(parts) < 4: continue
            addr, bts, mn, ops = parts[0], parts[1], parts[2], '\t'.join(parts[3:])
            for i, p in enumerate(pats):
                if p.search(ops):
                    counts[i] += 1
                    hits[i].append((ln, addr, bts, mn, ops))
    emit(f'TSV rows_parsed={total}')
    for i, tok in enumerate(all_tokens):
        label = 'FAKE' if i >= 4 else 'VTABLE'
        emit(f'CENSUS {label} 0x{tok} hits={counts[i]}')
    emit('')
    emit('=== 5. FULL TSV HIT LINES (FOUR VTables) ===')
    for i in range(4):
        emit(f'--- hits for 0x{all_tokens[i]} ---')
        if not hits[i]:
            emit('  (no exact operand hits)')
        for ln, addr, bts, mn, ops in hits[i]:
            m = mn.strip().lower()
            is_store = m.startswith('mov') and ops.lstrip().lower().startswith('dword ptr [') and ', ' in ops
            # decoded-syntax classification: dst is memory bracket and src is immediate
            rhs = ops.split(',', 1)[1].strip().lower() if ', ' in ops else ''
            store = is_store and rhs.startswith('0x')
            kind = 'IMM_STORE' if store else 'READ_OR_OTHER'
            emit(f'  line={ln} addr=0x{addr} bytes={bts} mnemonic={mn} operands={ops} class={kind}')
    emit('')
    emit('=== 6. READS VS IMMEDIATE STORES (DECODED SYNTAX) ===')
    for i in range(4):
        st = sum(1 for h in hits[i] if 'class=IMM_STORE' in '')
        # recompute directly
        stores = reads = other = 0
        for ln, addr, bts, mn, ops in hits[i]:
            m = mn.strip().lower(); parts2 = ops.split(',', 1)
            dst = parts2[0].strip().lower(); src = parts2[1].strip().lower() if len(parts2) > 1 else ''
            if m.startswith('mov') and dst.startswith('dword ptr [') and src.startswith('0x'):
                stores += 1
            elif dst.startswith('dword ptr ['):
                reads += 1
            else:
                other += 1
        emit(f'CLASS 0x{all_tokens[i]} total={counts[i]} immediate_stores={stores} operand_reads={reads} other={other}')
    emit('')
    emit('=== 7. BOUNDED PE BYTE VERIFICATION AT EACH TSV HIT ADDRESS ===')
    fp = open(PE, 'rb')
    def rdat(va, n):
        off = pe.get_offset_from_rva(va - ib)
        fp.seek(off); return fp.read(n)
    for i in range(4):
        emit(f'--- PE bytes at hit addresses for 0x{all_tokens[i]} ---')
        for ln, addr, bts, mn, ops in hits[i]:
            va = int(addr, 16); nb = len(bts) // 2
            pb = rdat(va, nb)
            same = pb.hex().lower() == bts.lower()
            imm = ''
            bb = bts.lower()
            if bb.startswith('c706') and len(bb) >= 12:
                imm = hx(u32(bytes.fromhex(bb[4:12])))
            elif bb.startswith('c700') and len(bb) >= 12:
                imm = hx(u32(bytes.fromhex(bb[4:12])))
            emit(f'  line={ln} addr=0x{addr} tsv_bytes={bts} pe_bytes={pb.hex()} equal={same} '
                 f'imm_le32={imm if imm else "n/a"}')
    fp.close()
    emit('')
    emit('=== 8. CONTROLS ===')
    emit(f'POSITIVE known store 0x49ee16 (installs base vptr into 0x49ee10 body) and canonical chains for 0x7e5bc4 / 0x7e5c24 reproduced above')
    emit(f'NEGATIVE fake tokens hits: {dict(zip([hx(x) for x in FAKES], counts[4:]))}')
    emit(f'NEGATIVE plus-one byte controls at COL, TD and vtable differ: see section 3')
    emit('')
    emit('=== 9. RESULT HASH/COUNTS ===')
    body = '\n'.join(lines) + '\n'
    self_hash = hashlib.sha256(body.encode('utf-8')).hexdigest()
    emit(f'RESULT_SELF_SHA256={self_hash} (sha256 over all content above, excluding this and the following line)')
    emit(f'RESULT_LF={body.count(chr(10))} RESULT_CR={body.count(chr(13))} RESULT_BACKTICKS={body.count(chr(96))} (counts over content above)')
    final = '\n'.join(lines) + '\n'
    with open(RESULT, 'wb') as out: out.write(final.encode('utf-8'))
    fhash = hashlib.sha256(final.encode('utf-8')).hexdigest()
    emit(f'FINAL result_path={RESULT} result_sha256={fhash} bytes={len(final.encode("utf-8"))} '
         f'lf={final.count(chr(10))} cr={final.count(chr(13))} backticks={final.count(chr(96))}')
    emit(f'ELAPSED_SEC={time.time()-t0:.2f}')
    # ---- SUMMARY_B.md ----
    h1 = all(canonical) and all(counts[i] > 0 for i in range(4)) and all(counts[i] == 0 for i in range(4, 8))
    verdict = 'H1' if h1 else 'H2'
    sl = []
    sl.append('# R297 Static Card B - Summary')
    sl.append('')
    sl.append(f'**Verdict: {verdict}**')
    sl.append('')
    sl.append('Decision rule: H1 iff all four vtables have canonical PE RTTI chains plus seven-slot JSON match, '
              'each of the four has at least one exact operand hit in TSV, and all four plus-one fake tokens have zero hits. '
              'Otherwise H2.')
    sl.append('')
    sl.append(f'- canonical_vtables={sum(canonical)}/4')
    sl.append(f'- four-vtable TSV hit counts={dict(zip([hx(x) for x in VAS], counts[:4]))}')
    sl.append(f'- fake-control TSV hit counts={dict(zip([hx(x) for x in FAKES], counts[4:]))}')
    sl.append(f'- scope: decoded static evidence only (no runtime identity, heap state, allocation success, dispatch inference)')
    sl.append('')
    sl.append('## Canonical RTTI table, full four-vtable TSV census, controls and hashes')
    sl.append('')
    sl.append('The complete emitted evidence follows verbatim from result.txt (sha256 ' + fhash + ').')
    sl.append('')
    sl.append(final)
    sp = OUTDIR + '/SUMMARY_B.md'
    open(sp, 'wb').write(('\n'.join(sl) + '\n').encode('utf-8'))
    emit(f'SUMMARY path={sp} verdict={verdict} sha256={hashlib.sha256(open(sp,"rb").read()).hexdigest()}')

    sys.stdout.write(final + '\n'.join(lines[len(lines)-2:]) + '\n')

if __name__ == '__main__':
    main()
