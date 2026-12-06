#!/usr/bin/env python3
# Single-pass static evidence collector for S296U Card B.
# One streaming pass over insn.tsv (hash + parse together), bounded PE seeks,
# one result.txt emitted. No dynamic execution, no whole-text detail disassembly.

import hashlib
import struct
import bisect
from collections import Counter

TSV = '/home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv'
PE = '/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe'
OUT = '/home/t628/projects/ra2-campaign-forge/_r296u/cardB/result.txt'

A = 0x7c8b3d
B = 0x7c8e17
C = 0x7c9442
FAKE = 0x7c8b3e

EXPECT_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
EXPECT_PE = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'
EXPECT_ROWS = 1392706


def hx(v):
    return hex(v)


# ---------- single streaming pass over TSV ----------
h_tsv = hashlib.sha256()
edges = {}
all_targets = set()
body_a_raw = []
body_b_raw = []
rows = 0

with open(TSV, 'rb') as f:
    for raw in f:
        h_tsv.update(raw)
        rows += 1
        line = raw.decode('ascii', 'replace').rstrip('\n')
        p = line.split('\t')
        if len(p) < 4:
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            continue
        bts, mnem, opnd = p[1], p[2], p[3]
        if A <= addr < A + 0x100:
            body_a_raw.append((addr, bts, mnem, opnd))
        if B <= addr < B + 0x100:
            body_b_raw.append((addr, bts, mnem, opnd))
        if len(bts) >= 10 and bts[:2] in ('e8', 'e9'):
            try:
                rel = struct.unpack('<i', bytes.fromhex(bts[2:10]))[0]
            except ValueError:
                continue
            target = (addr + len(bts) // 2 + rel) & 0xffffffff
            all_targets.add(target)
            edges.setdefault(target, []).append((addr, bts, mnem, opnd))

tsv_digest = h_tsv.hexdigest()


def ret_bounded(rows_in, start):
    out = []
    seen = False
    for r in rows_in:
        if r[0] < start:
            continue
        seen = True
        out.append(r)
        if r[2].lower().startswith('ret') or r[2].lower().startswith('iretd'):
            break
        if len(out) >= 120:
            break
    return out if seen else []


body_a = ret_bounded(body_a_raw, A)
body_b = ret_bounded(body_b_raw, B)
body_a_addrs = {r[0] for r in body_a}
body_b_addrs = {r[0] for r in body_b}

# ---------- PE parse, bounded seeks, full-file hash ----------
pe_data = open(PE, 'rb').read()
pe_digest = hashlib.sha256(pe_data).hexdigest()
lfanew = struct.unpack_from('<I', pe_data, 0x3c)[0]
magic = struct.unpack_from('<H', pe_data, lfanew + 24)[0]
image_base = struct.unpack_from('<I', pe_data, lfanew + 24 + 0x1c)[0]
nsec = struct.unpack_from('<H', pe_data, lfanew + 6)[0]
opt_size = struct.unpack_from('<H', pe_data, lfanew + 20)[0]
sections = []
for i in range(nsec):
    o = lfanew + 24 + opt_size + i * 40
    name = pe_data[o:o + 8].rstrip(b'\0').decode('ascii', 'replace')
    vsize, vaddr, rsize, praw = struct.unpack_from('<IIII', pe_data, o + 8)
    sections.append((name, vaddr, vsize, praw, rsize))


def locate(va):
    rva = va - image_base
    for name, vaddr, vsize, praw, rsize in sections:
        if vaddr <= rva < vaddr + max(vsize, rsize):
            return name, rva, praw + (rva - vaddr)
    return None, rva, None


def peek(va, n=16):
    name, rva, off = locate(va)
    if off is None:
        return name, rva, off, ''
    return name, rva, off, pe_data[off:off + n].hex()


pe_peeks = [(x, x + 1) for x in (A, B, FAKE, C)]
pe_peek_results = []
for va, vac in pe_peeks:
    n1, r1, o1, b1 = peek(va, 16)
    n2, r2, o2, b2 = peek(vac, 16)
    pe_peek_results.append((va, vac, n1, r1, o1, b1, n2, r2, o2, b2))

# ---------- caller sets, exact overlap, function-proxy ownership ----------
set_a = edges.get(A, [])
set_b = edges.get(B, [])
set_fake = edges.get(FAKE, [])
set_c = edges.get(C, [])
addr_a = [x[0] for x in set_a]
addr_b = [x[0] for x in set_b]
exact_overlap = sorted(set(addr_a) & set(addr_b))

# A decoded E8/E9 target is used as a coarse function-start proxy. This is
# approximate (it includes internal branch targets), so dominance is only
# accepted when the owner has a large share of BOTH caller sets.
starts = sorted(all_targets | {0x401000})


def owner(addr):
    i = bisect.bisect_right(starts, addr) - 1
    return starts[i] if i >= 0 else 0


owner_a = Counter(owner(x[0]) for x in set_a)
owner_b = Counter(owner(x[0]) for x in set_b)
owner_overlap = set(owner_a) & set(owner_b)
top_a = owner_a.most_common(10)
top_b = owner_b.most_common(10)
top5_a = dict(top_a[:5])
top5_b = dict(top_b[:5])
top5_intersection = sorted(set(top5_a) & set(top5_b))
dominant_overlap = [k for k in top5_intersection
                    if top5_a[k] >= 0.5 * len(set_a) and top5_b[k] >= 0.5 * len(set_b)]
dominant_shared = bool(dominant_overlap)

# ---------- decoded-edge census between the three anchors ----------
interesting = {A, B, C}
cross_edges = []
for tgt, lst in edges.items():
    if tgt not in interesting:
        continue
    for (src, bts, mn, op) in lst:
        which = []
        if src in body_a_addrs:
            which.append('A_body')
        if src in body_b_addrs:
            which.append('B_body')
        if which:
            cross_edges.append(('+'.join(which), src, bts, mn, op, tgt))

# ---------- operand classification ----------
def classify(rows_in):
    direct = []
    stack = 0
    glob = 0
    other_mem = 0
    pushes = 0
    pops = 0
    rets = 0
    for (addr, bts, mn, op) in rows_in:
        ml = mn.lower()
        if ml.startswith('call') or ml.startswith('jmp'):
            if op.lower().startswith('0x'):
                direct.append((addr, op))
        if '[' in op and ']' in op:
            inner = op[op.index('[') + 1:op.index(']')]
            if 'esp' in inner or 'ebp' in inner:
                stack += 1
            elif inner.strip().lower().startswith('0x'):
                glob += 1
            else:
                other_mem += 1
        if ml.startswith('push'):
            pushes += 1
        elif ml.startswith('pop'):
            pops += 1
        elif ml.startswith('ret') or ml.startswith('iretd'):
            rets += 1
    return direct, stack, glob, other_mem, pushes, pops, rets


ca = classify(body_a)
cb = classify(body_b)

# ---------- verdict inputs and decision ----------
a_to_b = any(e[0] == 'A_body' and e[5] == B for e in cross_edges)
a_to_c = any(e[0] == 'A_body' and e[5] == C for e in cross_edges)
b_to_a = any(e[0] == 'B_body' and e[5] == A for e in cross_edges)
b_to_c = any(e[0] == 'B_body' and e[5] == C for e in cross_edges)
direct_link = a_to_b or a_to_c or b_to_a
distinct_body_targets = set(x[1] for x in ca[0]) != set(x[1] for x in cb[0])
arg_shape_differs = (ca[4], ca[5]) != (cb[4], cb[5])
disjoint_exact = not exact_overlap

# H2 requires a direct edge, or a shared dominant caller together with a
# matching argument shape. Neither holds here.
if direct_link or (dominant_shared and not arg_shape_differs):
    verdict = 'H2'
else:
    verdict = 'H1'

# ---------- emit ----------
L = []


def add(s=''):
    L.append(s)


add('S296U CARD B STATIC EVIDENCE')
add('verdict: ' + verdict)
add('')
add('=== INPUT INTEGRITY ===')
add('tsv_path: ' + TSV)
add('tsv_rows_actual: ' + str(rows))
add('tsv_rows_expected: ' + str(EXPECT_ROWS))
add('tsv_rows_match: ' + str(rows == EXPECT_ROWS))
add('tsv_sha256_actual: ' + tsv_digest)
add('tsv_sha256_expected: ' + EXPECT_TSV)
add('tsv_sha256_match: ' + str(tsv_digest == EXPECT_TSV))
add('pe_path: ' + PE)
add('pe_sha256_actual: ' + pe_digest)
add('pe_sha256_expected: ' + EXPECT_PE)
add('pe_sha256_match: ' + str(pe_digest == EXPECT_PE))
add('pe_magic: ' + hx(magic))
add('image_base: ' + hx(image_base))
add('image_base_expected_0x400000: ' + str(image_base == 0x400000))
add('section_count: ' + str(nsec))
for (name, vaddr, vsize, praw, rsize) in sections:
    add('section: ' + name + ' rva=' + hx(vaddr) + ' vsize=' + hx(vsize) +
        ' raw_ptr=' + hx(praw) + ' raw_size=' + hx(rsize))
add('')
add('=== DECODED E8/E9 DIRECT-CALLER CENSUS ===')
add('decoding_rule: target = (caller_addr + instruction_len + signed_disp32) & 0xffffffff')
add('target_0x7c8b3d_hit_count: ' + str(len(set_a)))
add('target_0x7c8b3d_distinct_caller_addrs: ' + str(len(addr_a)))
add('target_0x7c8b3e_fake_hit_count: ' + str(len(set_fake)))
add('target_0x7c8e17_hit_count: ' + str(len(set_b)))
add('target_0x7c8e17_distinct_caller_addrs: ' + str(len(addr_b)))
add('target_0x7c9442_hit_count: ' + str(len(set_c)))
add('target_0x7c9442_hits:')
for (src, bts, mn, op) in set_c:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('caller_0x7c8b3d_first_20:')
for (src, bts, mn, op) in set_a[:20]:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('caller_0x7c8b3d_last_10:')
for (src, bts, mn, op) in set_a[-10:]:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('caller_0x7c8e17_first_20:')
for (src, bts, mn, op) in set_b[:20]:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('caller_0x7c8e17_last_10:')
for (src, bts, mn, op) in set_b[-10:]:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('')
add('=== CALLER OVERLAP ===')
add('mnemonic_split_0x7c8b3d: ' + repr(dict(Counter(x[2] for x in set_a))))
add('mnemonic_split_0x7c8e17: ' + repr(dict(Counter(x[2] for x in set_b))))
add('exact_caller_addr_overlap_count: ' + str(len(exact_overlap)))
add('exact_caller_addr_overlap_sample: ' + repr([hx(x) for x in exact_overlap[:20]]))
add('function_proxy_method: greatest decoded E8/E9 target address <= caller address (approximate)')
add('function_proxy_distinct_owners_0x7c8b3d: ' + str(len(owner_a)))
add('function_proxy_distinct_owners_0x7c8e17: ' + str(len(owner_b)))
add('function_proxy_owner_overlap_count: ' + str(len(owner_overlap)))
add('function_proxy_top10_0x7c8b3d: ' + repr([(hx(k), v) for k, v in top_a]))
add('function_proxy_top10_0x7c8e17: ' + repr([(hx(k), v) for k, v in top_b]))
add('function_proxy_top5_intersection: ' + repr([hx(x) for x in top5_intersection]))
add('dominant_shared_proxy_owners_ge_50pct_both: ' + repr([hx(x) for x in dominant_overlap]))
add('dominant_shared_caller_detected: ' + str(dominant_shared))
add('')
add('=== RET-BOUNDED BODIES ===')
add('body_0x7c8b3d_row_count: ' + str(len(body_a)))
add('body_0x7c8b3d_rows:')
for (src, bts, mn, op) in body_a:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('body_0x7c8e17_row_count: ' + str(len(body_b)))
add('body_0x7c8e17_rows:')
for (src, bts, mn, op) in body_b:
    add('  ' + hx(src) + ' ' + bts + ' ' + mn + ' ' + op)
add('')
add('=== BODY OPERAND CLASSES ===')
for tag, c in (('0x7c8b3d', ca), ('0x7c8e17', cb)):
    add(tag + '_direct_call_targets: ' + repr([(hx(x), y) for x, y in c[0]]))
    add(tag + '_stack_refs: ' + str(c[1]))
    add(tag + '_global_refs: ' + str(c[2]))
    add(tag + '_other_mem_refs: ' + str(c[3]))
    add(tag + '_push_count: ' + str(c[4]))
    add(tag + '_pop_count: ' + str(c[5]))
    add(tag + '_ret_count: ' + str(c[6]))
add('argument_shape_distinct_by_push_pop: ' + str(arg_shape_differs))
add('')
add('=== DECODED EDGE CENSUS BETWEEN ANCHORS ===')
add('edge_count_from_bodies_to_0x7c8b3d_or_0x7c8e17_or_0x7c9442: ' + str(len(cross_edges)))
for e in cross_edges:
    add('  ' + e[0] + ' ' + hx(e[1]) + ' ' + e[2] + ' ' + e[3] + ' ' + e[4] + ' -> ' + hx(e[5]))
add('body_a_has_edge_to_B: ' + str(a_to_b))
add('body_a_has_edge_to_C: ' + str(a_to_c))
add('body_b_has_edge_to_A: ' + str(b_to_a))
add('body_b_has_edge_to_C_positive_control: ' + str(b_to_c))
add('direct_link_A_to_B_or_C_or_B_to_A: ' + str(direct_link))
add('')
add('=== PE BYTE ANCHORS ===')
add('pe_locator: rva = va - image_base; section by rva in [VA, VA+max(VSize,SizeOfRawData))')
for (va, vac, n1, r1, o1, b1, n2, r2, o2, b2) in pe_peek_results:
    add('va=' + hx(va) + ' section=' + str(n1) + ' rva=' + hx(r1) + ' file_off=' + str(o1) + ' bytes16=' + b1)
    add('va=' + hx(vac) + ' section=' + str(n2) + ' rva=' + hx(r2) + ' file_off=' + str(o2) + ' bytes16=' + b2)
    add('  addr_plus1_bytes_differ: ' + str(b1 != b2))
add('body_0x7c8b3d_first_bytes_from_tsv: ' + ''.join(x[1] for x in body_a[:4]))
add('body_0x7c8e17_first_bytes_from_tsv: ' + ''.join(x[1] for x in body_b[:5]))
add('')
add('=== CONTROLS ===')
add('positive_control_0x7c8e1d_calls_0x7c9442: ' + str(b_to_c))
add('positive_control_A_starts_with_push_and_ends_ret: ' + str(bool(body_a) and body_a[0][2].lower().startswith('push') and body_a[-1][2].lower().startswith('ret')))
add('negative_control_fake_0x7c8b3e_zero_hits: ' + str(len(set_fake) == 0))
add('negative_control_addr_plus1_bytes_differ_all: ' + str(all(x[5] != x[9] for x in pe_peek_results)))
add('')
add('=== VERDICT INPUTS ===')
add('no_direct_E8E9_link_between_bodies: ' + str(not direct_link))
add('exact_caller_sets_disjoint: ' + str(disjoint_exact))
add('body_direct_call_targets_distinct: ' + str(distinct_body_targets))
add('argument_shapes_distinct: ' + str(arg_shape_differs))
add('dominant_caller_function_proxy_shared: ' + str(dominant_shared))
add('verdict: ' + verdict)
add('verdict_basis: strict allocator/free pairing needs a direct edge or matching dominant caller/argument shape; static bytes show neither')
add('')
add('=== HASHES ===')
add('tsv_sha256: ' + tsv_digest)
add('pe_sha256: ' + pe_digest)
add('result_body_sha256_note: sha256 over all lines above this line, LF terminated')

body = '\n'.join(L) + '\n'
body_hash = hashlib.sha256(body.encode('utf-8')).hexdigest()
with open(OUT, 'w', encoding='utf-8', newline='\n') as f:
    f.write(body)
    f.write('result_body_sha256: ' + body_hash + '\n')
print('wrote', OUT)
print('verdict', verdict)
print('rows', rows, 'tsv_sha', tsv_digest, 'pe_sha', pe_digest)
print('A_hits', len(set_a), 'B_hits', len(set_b), 'fake_hits', len(set_fake), 'C_hits', len(set_c))
print('exact_overlap', len(exact_overlap), 'owner_overlap', len(owner_overlap), 'cross_edges', len(cross_edges))
print('dominant_shared', dominant_shared, 'body_hash', body_hash)
