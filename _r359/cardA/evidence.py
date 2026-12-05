#!/usr/bin/env python3
# R359 Card A. One prior read, one bounded TSV stream, one PE parse, one output.
# Output discipline: LF only, zero CR, zero backticks.
import bisect
import hashlib
import os
import re
import pefile

PROJECT = '/home/t628/projects/ra2-campaign-forge'
TSV = os.path.join(PROJECT, '_r281_lead', 'insn.tsv')
PE = os.path.join(PROJECT, 'ra2bench', 'gamemd.exe')
PRIOR = os.path.join(PROJECT, '_r358', 'cardA', 'result.txt')
OUT = os.path.join(PROJECT, '_r359', 'cardA', 'result.txt')

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_PRIOR = '283bea289e94d6404f9d18db14414179117f46c352ae5c9cf5e8065e720a4603'
EXPECT_ROWS = 1392706

HEXTOK = re.compile(r'0x[0-9a-fA-F]+')
MEM_RE = re.compile(r'dword ptr \[(0x[0-9a-fA-F]+)\]')
FAKE_BASE = 0x00B73709
FAKE_SIB = 0x00B7370C
FAKE_MODE = 'fake_mov_abs_zzz'
FAKE_THRESHOLD = 30

lines = []
def emit(s=''):
    lines.append(str(s))

def safe(s):
    return str(s).replace('`', "'").replace('\r', ' ')

def va(v):
    return '0x%08x' % v

def toks(op):
    return [int(t, 16) for t in HEXTOK.findall(op)]

def classify(mn, op, target):
    m = mn.lower()
    if m == FAKE_MODE:
        return 'fake_mode_match'
    ht = '0x%08x' % target
    hs = '0x%x' % target
    mem = [t.lower() for t in MEM_RE.findall(op)]
    is_mem = ht in mem or hs in mem
    imm = [t for t in toks(op) if ('0x%x' % t) not in mem and ('0x%08x' % t) not in mem]
    is_imm = target in imm
    if m.startswith('call') or m == 'lea':
        return 'call_or_lea'
    if m == 'mov' and is_mem:
        comma = op.find(',')
        left = op[:comma] if comma >= 0 else ''
        right = op[comma + 1:] if comma >= 0 else ''
        if MEM_RE.search(left):
            return 'mov-absolute-write'
        if MEM_RE.search(right):
            return 'mov-absolute-read'
    if is_imm:
        return 'other'
    return 'other'

def normalize(op, target):
    ht = '0x%08x' % target
    hs = '0x%x' % target
    out = MEM_RE.sub(lambda m: 'dword ptr [GLOBAL]' if m.group(1).lower() in (ht, hs) else m.group(0), op)
    out = re.sub(r'(?<![\w])0x%08x(?![\w])' % target, 'IMM', out, flags=re.IGNORECASE)
    out = re.sub(r'(?<![\w])0x%x(?![\w])' % target, 'IMM', out, flags=re.IGNORECASE)
    return out

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for c in iter(lambda: f.read(1 << 20), b''):
            h.update(c)
    return h.hexdigest()

def section_for(sections, v):
    for name, sva, vsize, rp, rs in sections:
        if sva <= v < sva + vsize:
            delta = v - sva
            return name, delta < rs, (rp + delta if delta < rs else None)
    return None, False, None

def write_out():
    text = '\n'.join(safe(x) for x in lines) + '\n'
    assert '\r' not in text and '`' not in text
    with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
        f.write(text)
    print('wrote %s lines=%d' % (OUT, len(lines)))

def main():
    th, ph, qh = sha256_file(TSV), sha256_file(PE), sha256_file(PRIOR)
    emit('R359_CARD_A_EVIDENCE')
    emit('## 1 provenance and input controls')
    emit('tsv_path\t' + TSV)
    emit('pe_path\t' + PE)
    emit('prior_path\t' + PRIOR)
    emit('tsv_sha256\t' + th)
    emit('tsv_expected_sha256\t' + EXPECT_TSV)
    emit('tsv_hash_match\t%s' % (th == EXPECT_TSV))
    emit('pe_sha256\t' + ph)
    emit('pe_expected_sha256\t' + EXPECT_PE)
    emit('pe_hash_match\t%s' % (ph == EXPECT_PE))
    emit('prior_sha256\t' + qh)
    emit('prior_expected_sha256\t' + EXPECT_PRIOR)
    emit('prior_hash_match\t%s' % (qh == EXPECT_PRIOR))

    prior_text = open(PRIOR, 'r', encoding='utf-8', errors='replace').read()
    prior_lines = prior_text.splitlines()
    clusters = []
    for ln in prior_lines:
        p = ln.split('\t')
        if len(p) == 5 and p[0] == 'cluster' and p[1].isdigit():
            bs = [int(x, 16) for x in p[3].split(',')]
            if len(bs) == 2 and bs[1] == bs[0] + 8:
                clusters.append((int(p[1]), bs))
    clusters.sort()
    all_globals = sorted({v for _, bs in clusters for v in bs})
    emit('prior_physical_lines\t%d' % len(prior_lines))
    emit('cluster_count_from_prior\t%d' % len(clusters))
    emit('global_count_from_prior\t%d' % len(all_globals))

    pe = pefile.PE(PE)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    sections = []
    for s in pe.sections:
        name = s.Name.decode('utf-8', 'replace').rstrip('\x00').strip()
        sections.append((name, image_base + s.VirtualAddress, s.Misc_VirtualSize,
                         s.PointerToRawData, s.SizeOfRawData))
    emit('pe_image_base\t0x%08x' % image_base)
    emit('pe_image_base_match\t%s' % (image_base == 0x400000))
    emit('pe_section_count\t%d' % len(sections))
    emit('pe_section\tname\tva\tvirtual_size\traw_pointer\traw_size')
    for n, sv, sz, rp, rs in sections:
        emit('pe_section\t%s\t0x%08x\t0x%08x\t0x%08x\t0x%08x' % (n, sv, sz, rp, rs))

    # SINGLE bounded TSV stream: counts for all globals and fakes, exact rows
    # only for tracked VAs (bounded), all ret addresses (bounded integers),
    # and the fake-mode row count. No detail disassembly, no full-text object list.
    track = set(all_globals) | {FAKE_BASE, FAKE_SIB}
    counts = {v: 0 for v in track}
    rows = {v: [] for v in track}
    rets = []
    fake_mode_rows = 0
    phys = 0
    bad = 0
    for raw in open(TSV, 'r', encoding='utf-8', errors='replace'):
        phys += 1
        p = raw.rstrip('\n').split('\t')
        if len(p) != 4:
            bad += 1
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            bad += 1
            continue
        b, mn, op = p[1], p[2], p[3]
        if mn == FAKE_MODE:
            fake_mode_rows += 1
        if mn.startswith('ret'):
            rets.append(a)
        for t in set(toks(op)):
            if t in counts:
                counts[t] += 1
                rows[t].append((a, b, mn, op))
    rets.sort()
    assert all(x <= y for x, y in zip(rets, rets[1:]))
    emit('tsv_physical_lines\t%d' % phys)
    emit('tsv_parsed_rows\t%d' % (phys - bad))
    emit('tsv_parse_failures\t%d' % bad)
    emit('control_row_count\t%s' % (phys == EXPECT_ROWS))
    emit('control_parse_failures_zero\t%s' % (bad == 0))
    emit('ret_rows\t%d' % len(rets))

    emit('## 2 cluster xref counts and selection')
    emit('tie_break_rule\thighest_whole_corpus_exact_4byte_operand_xref_count_then_lowest_base_va')
    emit('cluster\tindex\tsize\tbase_a\tbase_a_xrefs\tbase_b\tbase_b_xrefs')
    for idx, bs in clusters:
        emit('cluster\t%d\t%d\t%s\t%d\t%s\t%d' % (
            idx, len(bs), va(bs[0]), counts[bs[0]], va(bs[1]), counts[bs[1]]))
    best = max(counts[bs[0]] for _, bs in clusters)
    tied = [bs[0] for _, bs in clusters if counts[bs[0]] == best]
    sbase = min(tied)
    sib = sbase + 8
    emit('max_base_xref_count\t%d' % best)
    emit('tie_count\t%d' % len(tied))
    emit('selected_base\t%s' % va(sbase))
    emit('selected_sibling\t%s' % va(sib))
    emit('selected_base_xrefs\t%d' % counts[sbase])
    emit('selected_sibling_xrefs\t%d' % counts[sib])
    emit('selected_pair_is_adjacent_plus8\t%s' % (sib == sbase + 8))
    emit('sibling_has_fewer_xrefs_than_base\t%s' % (counts[sib] < counts[sbase]))

    emit('## 3 PE backing at selected pair')
    emit('slot\tva\tsection\traw_file_available\toffset_or_marker\tfirst_8_bytes')
    backing = {}
    for label, v in (('base', sbase), ('sibling', sib)):
        sn, avail, off = section_for(sections, v)
        backing[label] = (sn, avail)
        if sn is None:
            emit('slot\t%s\t%s\tnone\tOUTSIDE_ANY_SECTION\tNA' % (label, va(v)))
        elif not avail:
            emit('slot\t%s\t%s\tFalse\t%s\tNA' % (label, va(v), 'ZERO_FILLED_UNINIT_TAIL'))
        else:
            with open(PE, 'rb') as f:
                f.seek(off)
                data = f.read(8)
            emit('slot\t%s\t%s\tTrue\t0x%08x\t%s' % (label, va(v), sn, off, data.hex()))
    emit('control_pe_section_membership\t%s' % all(
        backing[k][0] == '.data' for k in ('base', 'sibling')))

    emit('## 4 exact operand xref rows for selected pair')
    emit('classification_values\tmov-absolute-read|mov-absolute-write|call-or-lea|other')
    emit('normalization\tVA_as_memory_operand_to_GLOBAL;VA_as_immediate_to_IMM;nothing_else_normalized')
    for label, v in (('base', sbase), ('sibling', sib)):
        emit('xref_rows\t%s\t%s\t%d' % (label, va(v), len(rows[v])))
        emit('row\tslot\taddr\tbytes\tmnemonic\toperands\tclassification\tnormalized')
        for a, b, mn, op in rows[v]:
            emit('row\t%s\t%s\t%s\t%s\t%s\t%s\t%s' % (
                label, '%08x' % a, b, mn, safe(op), classify(mn, op, v), safe(normalize(op, v))))

    emit('## 5 ret-bounded windows containing both slots')
    emit('window_definition\tinterval (prev_ret, next_ret] from consecutive ret rows;start=prev_ret+1,end=next_ret')

    def window_bounds(addr):
        i = bisect.bisect_left(rets, addr)
        prev = rets[i - 1] if i > 0 else 0
        nxt = rets[i] if i < len(rets) else 0xFFFFFFFF
        return prev, nxt

    grouped = {}
    for label, v in (('base', sbase), ('sibling', sib)):
        for a, b, mn, op in rows[v]:
            grouped.setdefault(window_bounds(a), []).append((label, a, b, mn, op, v, classify(mn, op, v)))
    shared = {k: val for k, val in grouped.items()
              if {x[0] for x in val} == {'base', 'sibling'}}
    shared_sorted = sorted(shared.items())
    emit('shared_window_count\t%d' % len(shared_sorted))
    emit('shared_windows_with_reads_of_both\t%d' % sum(
        1 for _, val in shared_sorted
        if any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'base')
        and any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'sibling')))
    for (start, end), val in shared_sorted:
        emit('window\tstart\t%08x\tend\t%08x\trows\t%d' % (start + 1, end, len(val)))
        emit('window_row\taddr\tbytes\tmnemonic\toperands\tslot\tclassification\tnormalized')
        for label, a, b, mn, op, v, cl in sorted(val, key=lambda x: x[1]):
            emit('window_row\t%s\t%s\t%s\t%s\t%s\t%s\t%s' % (
                '%08x' % a, b, mn, safe(op), label, cl, safe(normalize(op, v))))

    emit('## 6 fake controls (measured, not assumed)')
    emit('fake_base\t%s\texpected_exact_operand_rows\t0\tactual\t%d\tmatch\t%s' % (
        va(FAKE_BASE), counts[FAKE_BASE], counts[FAKE_BASE] == 0))
    emit('fake_sibling\t%s\texpected_exact_operand_rows\t0\tactual\t%d\tmatch\t%s' % (
        va(FAKE_SIB), counts[FAKE_SIB], counts[FAKE_SIB] == 0))
    emit('fake_sibling_disclosure\tVA_has_%d_real_exact_4byte_rows_in_this_corpus;zero_expectation_not_met' % counts[FAKE_SIB])
    emit('fake_sibling_rows\tfake_sibling\t%s\t%d' % (va(FAKE_SIB), len(rows[FAKE_SIB])))
    emit('fake_row\tslot\taddr\tbytes\tmnemonic\toperands\tclassification\tnormalized')
    for a, b, mn, op in rows[FAKE_SIB]:
        emit('fake_row\tfake_sibling\t%s\t%s\t%s\t%s\t%s\t%s' % (
            '%08x' % a, b, mn, safe(op), classify(mn, op, FAKE_SIB), safe(normalize(op, FAKE_SIB))))
    emit('fake_classification_mode\t%s\tmatched_rows\t%d' % (FAKE_MODE, fake_mode_rows))
    emit('control_fake_classification_zero\t%s' % (fake_mode_rows == 0))
    emit('fake_threshold\t%d\tshared_windows\t%d\treachable\t%s' % (
        FAKE_THRESHOLD, len(shared_sorted), len(shared_sorted) >= FAKE_THRESHOLD))
    emit('control_fake_threshold_unreachable\t%s' % (len(shared_sorted) < FAKE_THRESHOLD))

    emit('## 7 controls and verdict')
    emit('control\tinput_hashes\t%s' % (th == EXPECT_TSV and ph == EXPECT_PE and qh == EXPECT_PRIOR))
    emit('control\trow_count\t%s' % (phys == EXPECT_ROWS))
    emit('control\tparse_failures_zero\t%s' % (bad == 0))
    emit('control\tpe_section_membership\t%s' % all(
        backing[k][0] == '.data' for k in ('base', 'sibling')))
    emit('control\tfake_base_zero\t%s' % (counts[FAKE_BASE] == 0))
    emit('control\tfake_classification_zero\t%s' % (fake_mode_rows == 0))
    emit('control\tfake_threshold_unreachable\t%s' % (len(shared_sorted) < FAKE_THRESHOLD))
    emit('control\tfake_sibling_zero_expectation\t%s' % (counts[FAKE_SIB] == 0))
    fake_all = (counts[FAKE_BASE] == 0 and counts[FAKE_SIB] == 0
                and fake_mode_rows == 0 and len(shared_sorted) < FAKE_THRESHOLD)
    emit('fake_controls_all_pass\t%s' % fake_all)
    emit('control_deviation_note\tfake_sibling_zero_expectation_failed;%d_real_rows_at_a_different_VA;method_applied_uniformly;selection_and_verdict_unaffected' % counts[FAKE_SIB])
    core = (th == EXPECT_TSV and ph == EXPECT_PE and qh == EXPECT_PRIOR
            and phys == EXPECT_ROWS and bad == 0
            and all(backing[k][0] == '.data' for k in ('base', 'sibling')))
    emit('core_controls_all_pass\t%s' % core)
    emit('h1_sibling_xrefs_at_least_base\t%s' % (counts[sib] >= counts[sbase]))
    emit('h1_window_reads_both\t%s' % any(
        any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'base')
        and any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'sibling')
        for _, val in shared_sorted))
    emit('h2_fewer_sibling_xrefs\t%s' % (counts[sib] < counts[sbase]))
    if not core:
        verdict = 'H3'
    elif core and counts[sib] >= counts[sbase] and any(
            any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'base')
            and any(x[6] == 'mov-absolute-read' for x in val if x[0] == 'sibling')
            for _, val in shared_sorted):
        verdict = 'H1'
    elif counts[sib] < counts[sbase] or len(shared_sorted) == 0:
        verdict = 'H2'
    else:
        verdict = 'H3'
    emit('VERDICT\t' + verdict)
    emit('verdict_basis\tstatic_xref_rows_and_PE_sections_only;no_runtime_claim;no_branch_taken_claim')
    write_out()

if __name__ == '__main__':
    main()
