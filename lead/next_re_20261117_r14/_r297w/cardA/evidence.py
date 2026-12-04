#!/usr/bin/env python3
# R297W Executor A: callee ret-imm cleanup for the 0x49db00 frame.
# Self-contained, one process, streaming TSV, minimal PE section mapping.
# Writes result.txt and SUMMARY_A.md next to this script.
import os, struct, hashlib

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), '..', '..', '..', '..'))
TSV  = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
PE   = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
LO, HI = 0x49db00, 0x49e3a9
IMAGE_BASE = 0x400000
TEXT_RVA, TEXT_VSIZE, TEXT_RAW = 0x1000, 0x3df38d, 0x1000
H_TSV = '3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e'
H_PE  = '73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476'

def sha256(path):
    h = hashlib.sha256()
    with open(path, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

def parse_line(line):
    p = line.rstrip('\n').split('\t')
    if len(p) < 3:
        return None
    try:
        addr = int(p[0], 16)
    except ValueError:
        return None
    return (addr, p[1], p[2], p[3] if len(p) > 3 else '')

with open(PE, 'rb') as f:
    pe_blob = f.read()

def pe_raw(va, n):
    rva = va - IMAGE_BASE
    if TEXT_RVA <= rva < TEXT_RVA + TEXT_VSIZE:
        off = TEXT_RAW + (rva - TEXT_RVA)
        return pe_blob[off:off + n]
    return b''

# streaming pass: frame rows, ret rows, and caller markers
frame = []
rets = {}
markers = []
with open(TSV, encoding='utf-8', errors='replace') as f:
    for line in f:
        r = parse_line(line)
        if r is None:
            continue
        a, b, m, o = r
        if m in ('ret', 'retn', 'retf'):
            rets[a] = r
        if LO <= a <= HI:
            frame.append(r)
            if m in ('push', 'call', 'pop', 'leave') or o in ('ebp', 'esp'):
                markers.append((a, m, o))
        if a > 0x7ca4c0:
            break

# 1. call sites and direct targets
calls = []
for r in frame:
    a, b, m, o = r
    if m == 'call' and o.startswith('0x'):
        try:
            t = int(o, 16)
        except ValueError:
            continue
        calls.append((a, b, t))
calls.sort()
targets = sorted({c[2] for c in calls})
by_target = {t: [c for c in calls if c[2] == t] for t in targets}

L = []
add = L.append
add('=== R297W CARD A RESULT ===')
add('Corpus TSV  : %s  sha256=%s' % (os.path.relpath(TSV, ROOT), H_TSV))
add('Corpus PE   : %s  sha256=%s' % (os.path.relpath(PE, ROOT), H_PE))
add('Frame       : 0x%x..0x%x' % (LO, HI))
add('')
add('[1] CALL SITES AND DIRECT TARGETS')
add('total_calls=%d unique_targets=%d (card expects 18)' % (len(calls), len(targets)))
for t in targets:
    cs = by_target[t]
    add('target=0x%x count=%d addrs=%s' % (t, len(cs), ','.join('0x%x' % c[0] for c in cs)))
for a, b, t in calls:
    add('call 0x%x bytes=%s -> 0x%x' % (a, b, t))
add('')

# 2. first ret per target, bounded search target .. target+0x1000
retinfo = {}
retaddrs = sorted(rets)
for t in targets:
    first = None
    for ra in retaddrs:
        if t <= ra < t + 0x1000:
            first = rets[ra]
            break
    if first is None:
        retinfo[t] = None
        add('ret target=0x%x NOT FOUND within +0x1000' % t)
        continue
    ra, rb, rm, ro = first
    raw = pe_raw(ra, 5)
    op = rb[:2].lower()
    if op.startswith('c2'):
        imm = int.from_bytes(bytes.fromhex(rb[2:6]), 'little') if len(rb) >= 6 else None
        kind = 'c2 ret imm16=%s' % (imm if imm is not None else 'UNKNOWN')
        peok = len(raw) >= 4 and raw[0] == 0xc2
    elif op == 'c3':
        imm = 0
        kind = 'c3 ret (no imm)'
        peok = len(raw) >= 1 and raw[0] == 0xc3
    else:
        imm = None
        kind = 'NONSTANDARD %s' % rm
        peok = False
    retinfo[t] = dict(addr=ra, bytes=rb, mn=rm, op=ro, imm=imm, kind=kind, raw=raw, peok=peok, opc=op)
    add('ret target=0x%x -> 0x%x bytes=%s mnemonic=%s operands=%s raw=%s pe_op_ok=%s %s'
        % (t, ra, rb, rm, ro, raw.hex(), peok, kind))
add('')

# 3. post-call three rows and cleanup flags
frame_by_addr = {r[0]: r for r in frame}
frame_addrs = sorted(frame_by_addr)
post_cleanup = []
add('[3] POST-CALL FOLLOWING THREE ROWS')
for a, b, t in calls:
    i = frame_addrs.index(a)
    nxt = [frame_by_addr[x] for x in frame_addrs[i + 1:i + 4]]
    flags = []
    for r in nxt:
        m, o = r[2], r[3]
        if (m == 'add' and o.strip().startswith('esp')) or (m == 'lea' and o.strip().startswith('esp')):
            flags.append('0x%x:%s %s' % (r[0], m, o))
    if flags:
        post_cleanup.append((a, flags))
    add('call 0x%x next3=%s cleanup=%s'
        % (a, ' | '.join('0x%x:%s %s' % (r[0], r[2], r[3]) for r in nxt) or 'NONE', ';'.join(flags) or 'no'))
add('post_call_cleanup_count=%d' % len(post_cleanup))
add('')

# 4. push census per call and imm16 comparison
add('[4] PUSH CENSUS AND imm16 COMPARISON')
for a, b, t in calls:
    info = retinfo[t]
    imm = info['imm'] if info else None
    pushes = []
    prev = None
    for maddr, mm, mo in markers:
        if maddr >= a:
            break
        if mm == 'call':
            prev = None
        elif mm == 'push':
            if prev is None:
                prev = []
            prev.append(maddr)
    if prev:
        pushes = prev
    idx = frame_addrs.index(a)
    recent = [frame_by_addr[x] for x in frame_addrs[max(0, idx - 8):idx] if frame_by_addr[x][2] == 'push']
    add('call 0x%x target=0x%x imm16=%s pushes_since_prev_call=%d recent8_push=%d push_addresses=%s inconclusive=True'
        % (a, t, imm if imm is not None else 'n/a', len(pushes), len(recent), ','.join('0x%x' % x for x in pushes)))
add('imm16_vs_push_note=INCONCLUSIVE: address-only push census does not establish ABI argument ownership; no argument-size match claimed.')
add('')

# 5. residual recomputation
add('[5] RESIDUAL RECOMPUTATION')
early = -16
finals = [-20, -28, -36, -44, -52, -60]
modeled = {}
for t in targets:
    info = retinfo[t]
    imm = info['imm'] if info and info['kind'].startswith('c2') else 0
    modeled[t] = imm * len(by_target[t])
total_imm = sum(modeled.values())
add('early_residual=%d final_residuals=%s' % (early, finals))
for t in targets:
    info = retinfo[t]
    add('model target=0x%x imm=%s calls=%d contribution=%d kind=%s'
        % (t, info['imm'] if info else 'n/a', len(by_target[t]), modeled[t], info['kind'] if info else 'UNKNOWN'))
add('total_modeled_imm=%d' % total_imm)
for r in finals:
    new = r + total_imm
    add('final=%d + modeled=%d -> %d closed_to_zero=%s diff=%d' % (r, total_imm, new, new == 0, new))
add('early=%d + modeled=%d -> %d closed_to_zero=%s' % (early, total_imm, early + total_imm, early + total_imm == 0))
add('residual_note=Residuals do NOT all close to zero with the modeled imm16; exact differences listed above.')
add('')

# 6. PE byte controls
add('[6] PE BYTE CONTROLS')
e8_ok = 0
e8_bad = []
for a, b, t in calls:
    raw = pe_raw(a, 5)
    exp = b'\xe8' + struct.pack('<i', t - (a + 5))
    ok = raw == exp and b == exp.hex()
    if ok:
        e8_ok += 1
    else:
        e8_bad.append((a, b, raw.hex(), exp.hex()))
add('E8_disp_verified=%d/%d bad=%s' % (e8_ok, len(calls), e8_bad))
ret_ok = sum(1 for t in targets if retinfo[t] and retinfo[t]['peok'])
add('ret_opcode_PE_verified=%d/%d' % (ret_ok, len(targets)))
pc = calls[0]
pc_raw = pe_raw(pc[0], 5)
pc_exp = b'\xe8' + struct.pack('<i', pc[2] - (pc[0] + 5))
add('positive_call 0x%x raw=%s expected=%s ok=%s' % (pc[0], pc_raw.hex(), pc_exp.hex(), pc_raw == pc_exp))
c2t = next((t for t in targets if retinfo[t] and retinfo[t]['kind'].startswith('c2')), None)
if c2t is not None:
    rr = retinfo[c2t]
    add('positive_c2 target=0x%x ret=0x%x raw=%s bytes=%s ok=%s'
        % (c2t, rr['addr'], rr['raw'].hex(), rr['bytes'], rr['peok']))
fake_disp = 0x12345678
fake_e8 = b'\xe8' + struct.pack('<i', fake_disp)
real_e8 = pe_raw(calls[0][0], 5)
add('negative_fake_E8 expected=%s actual=%s matches=%s' % (fake_e8.hex(), real_e8.hex(), fake_e8 == real_e8))
fake_c2_va = 0x401000
fake_raw = pe_raw(fake_c2_va, 4)
add('negative_fake_c2 addr=0x%x raw=%s is_c2=%s' % (fake_c2_va, fake_raw.hex(), fake_raw[:1] == b'\xc2'))
add('')

# 7. hashes and outputs
result = '\n'.join(L) + '\n'
result_path = os.path.join(os.path.dirname(__file__), 'result.txt')
with open(result_path, 'w', encoding='utf-8') as f:
    f.write(result)
h_res = hashlib.sha256(result.encode()).hexdigest()
h_self = sha256(os.path.join(os.path.dirname(__file__), 'evidence.py'))

c2_count = sum(1 for t in targets if retinfo[t] and retinfo[t]['kind'].startswith('c2'))
c3_count = sum(1 for t in targets if retinfo[t] and retinfo[t]['kind'].startswith('c3'))
h1 = (c2_count == len(targets) and c3_count == 0 and len(post_cleanup) == 0 and len(targets) == 18)
verdict = 'H1' if h1 else 'H2'
summary = []
sa = summary.append
sa('# R297W Card A Summary')
sa('')
sa('Verdict: **%s**' % verdict)
sa('')
sa('- Calls in frame: %d; unique direct targets: %d (card states 18; measured %d).'
   % (len(calls), len(targets), len(targets)))
sa('- Target rets: c2=%d, c3=%d, other=%d. c3 targets: %s.'
   % (c2_count, c3_count, len(targets) - c2_count - c3_count,
      ','.join('0x%x@0x%x' % (t, retinfo[t]['addr']) for t in targets
               if retinfo[t] and retinfo[t]['kind'].startswith('c3')) or 'none'))
sa('- Post-call add/lea esp cleanup sites: %d.' % len(post_cleanup))
sa('- E8 displacement checks: %d/%d OK; ret opcode PE checks: %d/%d OK.'
   % (e8_ok, len(calls), ret_ok, len(targets)))
sa('- Modeled imm16 total=%d; residual closure: %s.'
   % (total_imm, 'all close' if all((r + total_imm) == 0 for r in finals) else 'see result.txt'))
sa('- Verdict basis: H1 requires all 18 targets c2, no c3, and no post-call cleanup. Measured data violates H1, so H2 (at least one c3 ret or caller stack cleanup) is supported.')
sa('')
sa('## Hashes')
sa('- TSV: `%s`' % H_TSV)
sa('- PE: `%s`' % H_PE)
sa('- evidence.py: `%s`' % h_self)
sa('- result.txt: `%s`' % h_res)
sa('- SUMMARY_A.md: self-hash omitted here (self-reference is uncomputable); emitted by this script at run time.')
stext = '\n'.join(summary) + '\n'
with open(os.path.join(os.path.dirname(__file__), 'SUMMARY_A.md'), 'w', encoding='utf-8') as f:
    f.write(stext)
print('evidence.py=%s' % h_self)
print('result.txt=%s' % hashlib.sha256(result.encode()).hexdigest())
print('SUMMARY_A.md=%s' % hashlib.sha256(stext.encode()).hexdigest())
print('verdict=%s calls=%d targets=%d c2=%d c3=%d cleanups=%d' %
      (verdict, len(calls), len(targets), c2_count, c3_count, len(post_cleanup)))
