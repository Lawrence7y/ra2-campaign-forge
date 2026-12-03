#!/usr/bin/env python3
"""R295B single-run static evidence collector (t628, read-only PE, no gamemd.exe)."""
import sys, os, re, json, time, hashlib, random

T0 = time.time()
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, os.path.join(ROOT, '_r293'))
import lib293
import pefile

EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.join(ROOT, '_r295', 'r295lead')
os.makedirs(OUTDIR, exist_ok=True)

def sha(p):
    h = hashlib.sha256()
    with open(p, 'rb') as f:
        for chunk in iter(lambda: f.read(1 << 20), b''):
            h.update(chunk)
    return h.hexdigest()

exe_sha, tsv_sha = sha(EXE), sha(TSV)
c = lib293.Corpus(TSV)
st = lib293.Strings(EXE)
img = st.img
raw = st.data

def H(a): return f'{a:08x}'

# ---- insn normalizer: fbody -> (a, bs, mn, op) 4-tuples ----
def FB(entry):
    return lib293.fbody(c, entry)

def rows4(insns):
    return [(a, c.at(a)[1] if c.at(a) else '', mn, op) for a, bs, mn, op in insns]

def P(s=''):
    lines.append(s)
    print(s)

lines = []

# ===== 1. CFG body of 0x5d7ce0 =====
ENTRY, END = 0x5d7ce0, 0x5d7e49
fb0 = FB(ENTRY)
fb0_4 = rows4(fb0)
fb_addrs = [a for a, bs, mn, op in fb0]
lin_4 = [(a, c.at(a)[1], mn, op) for a, mn, op in c.dump(ENTRY, END)]
lin_addrs = [a for a, bs, mn, op in lin_4]
union = sorted(set(fb_addrs) | set(lin_addrs))
fb_set, lin_set = set(fb_addrs), set(lin_addrs)
diff_fb_only = sorted(fb_set - lin_set)
diff_lin_only = sorted(lin_set - fb_set)
consistency = (fb_addrs == lin_addrs and not diff_fb_only and not diff_lin_only)
P('===== R295B STATIC EVIDENCE =====')
P(f'exe_sha256={exe_sha}')
P(f'tsv_sha256={tsv_sha}')
P(f'image_base={img:#x} corpus_insns={c.N}')
P('')
P('--- 1. FUNC BODY 0x5d7ce0 ---')
P(f'cfg_count={len(fb0_4)} cfg_first={H(fb_addrs[0])} cfg_last={H(fb_addrs[-1])}')
P(f'linear_count={len(lin_4)} linear_first={H(lin_addrs[0])} linear_last={H(lin_addrs[-1])}')
P(f'cfg_eq_linear={consistency} union_count={len(union)} '
  f'fb_only={[H(x) for x in diff_fb_only]} lin_only={[H(x) for x in diff_lin_only]}')
P(f'last_ret={H(fb0_4[-1][0])} bytes={fb0_4[-1][1]} mn={fb0_4[-1][2]}')
for a, bs, mn, op in fb0_4:
    P(f'  {H(a)}\t{bs}\t{mn}\t{op}')

# ===== 2. six vptr stores + push labels + branch-6 context =====
STORE_EXPECTED = [0x5d7d45, 0x5d7d6c, 0x5d7d98, 0x5d7dc4, 0x5d7df0, 0x5d7e1c]
stores = []
for sa in STORE_EXPECTED:
    r = c.at(sa)
    m = re.match(r'^dword ptr \[esp \+ (0x[0-9a-f]+)\], (0x[0-9a-f]+)$', r[3].strip())
    assert r and m and r[2] == 'mov', (sa, r)
    slot, va = m.group(1), int(m.group(2), 16)
    stores.append(dict(addr=H(sa), bytes=r[1], slot=slot, va=H(va), cstr=st.cstr(va)))

# For each branch, find a push imm32 between this vptr store and the NEXT vptr store
# (the push label belongs to the same branch). Branch 6 (last) window: store..next vptr
# store (which is actually the loop-back store at 0x5d7d45); to avoid wrap, cap at func end.
stores_sorted = STORE_EXPECTED
branch_bounds = []
for idx, sa in enumerate(stores_sorted):
    lo = sa
    hi = stores_sorted[idx + 1] if idx + 1 < len(stores_sorted) else END + 1
    branch_bounds.append((lo, hi))

def push_labels(lo, hi):
    out = []
    for a, bs, mn, op in fb0_4:
        if lo < a < hi and mn == 'push':
            m = re.match(r'^0x([0-9a-f]+)$', op.strip())
            if m:
                va = int(m.group(1), 16)
                out.append(dict(addr=H(a), bytes=bs, va=H(va),
                                cstr=st.cstr(va, minlen=1, maxlen=256)))
    return out

for s, (lo, hi) in zip(stores, branch_bounds):
    # "corresponding push" = last push imm32 BEFORE this store within this branch.
    # Branch-1 has push 0x830c00 at 0x5d7d3c; branch-6 has push 0x830bcc at 0x5d7e24.
    s['push_labels'] = push_labels(lo - 8, lo) if s['addr'] == '005d7d45' else push_labels(lo, hi)
    s['push_label'] = s['push_labels'][-1] if s['push_labels'] else None
    # canonical push label for the store: walk backward from store to nearest push
    nearest = None
    for a, bs, mn, op in reversed(fb0_4):
        ai = int(s['addr'], 16)
        if a >= ai: continue
        if mn == 'push':
            m = re.match(r'^0x([0-9a-f]+)$', op.strip())
            if m:
                va = int(m.group(1), 16)
                nearest = dict(addr=H(a), bytes=bs, va=H(va), cstr=st.cstr(va))
                break
        if mn in ('call', 'ret') or (mn == 'mov' and 'esp' in op):
            break
    s['nearest_push_before'] = nearest

P('')
P('--- 2. VPTR STORES ---')
for i, s in enumerate(stores, 1):
    P(f'branch={i} store={s["addr"]} bytes={s["bytes"]} va={s["va"]} slot={s["slot"]} '
      f'cstr={s["cstr"]!r} push_labels={s["push_labels"]} '
      f'push_label={s["push_label"]} nearest_push_before={s["nearest_push_before"]}')

# branch-6 context: 8 insns before/after 0x5d7e1c
b6i = fb_addrs.index(0x5d7e1c)
ctx = fb0_4[max(0, b6i - 8): b6i + 9]
P('')
P('--- 2b. BRANCH 6 CONTEXT (8 before + 8 after store) ---')
for a, bs, mn, op in ctx:
    mark = ' <<< STORE' if a == 0x5d7e1c else ''
    P(f'  {H(a)}\t{bs}\t{mn}\t{op}{mark}')

# ===== 3. per-branch call sequence table =====
def window(lo, hi):
    return [(a, bs, mn, op) for a, bs, mn, op in fb0_4 if lo <= a <= hi]

def imm(op):
    m = re.match(r'^0x([0-9a-f]+)$', op.strip())
    return int(m.group(1), 16) if m else None

def describe_arg(seq, call_target):
    """Collect lea/mov ecx/edx instructions in the 8 insns immediately before call."""
    ci = next(i for i, x in enumerate(seq) if x[2] == 'call' and imm(x[3]) == call_target)
    pre = seq[max(0, ci - 6):ci]
    out = []
    for a, bs, mn, op in pre:
        if mn in ('lea', 'mov') and re.match(r'^(ecx|edx),', op.strip()):
            out.append(dict(addr=H(a), bytes=bs, ins=f'{mn} {op.strip()}'))
    return out, ci

def post_uses(seq, ci):
    post = seq[ci + 1:]
    uses = []
    for a, bs, mn, op in post:
        if mn in ('mov', 'test', 'cmp', 'push', 'add', 'sub', 'lea', 'inc', 'dec') and \
           re.search(r'\b(eax|ecx)\b', op):
            uses.append(dict(addr=H(a), ins=f'{mn} {op.strip()}'))
    return uses[:4]

branch_rows = []
for i, (s, (lo, hi)) in enumerate(zip(stores, branch_bounds), 1):
    seq = window(lo, min(hi, END))
    calls = [(H(a), H(imm(op)), mn, op) for a, bs, mn, op in seq if mn == 'call']
    a4630, i4630 = describe_arg(seq, 0x7b4630)
    a7590, i7590 = describe_arg(seq, 0x5d7590)
    a46f0, i46f0 = describe_arg(seq, 0x7b46f0)
    after_4630 = post_uses(seq, i4630)
    after_7590 = post_uses(seq, i7590)
    after_46f0 = post_uses(seq, i46f0)
    # static arg pattern = (ecx source for 0x7b4630, edx source, 0x5d7590 ecx/edx, 0x7b46f0 ecx)
    pat = (
        tuple(x['ins'] for x in a4630 if x['ins'].startswith('lea ecx')),
        tuple(x['ins'] for x in a4630 if x['ins'].startswith('lea edx')),
        tuple(x['ins'] for x in a7590),
        tuple(x['ins'] for x in a46f0 if x['ins'].startswith('lea ecx')),
    )
    branch_rows.append(dict(
        branch=i, vptr_store=s['addr'], vptr_va=s['va'], vptr_slot=s['slot'],
        push_label=(s['push_label']['va'] if s['push_label'] else None),
        push_label_cstr=(s['push_label']['cstr'] if s['push_label'] else None),
        arg_7b4630=a4630, arg_5d7590=a7590, arg_7b46f0=a46f0,
        after_7b4630=after_4630, after_5d7590=after_7590, after_7b46f0=after_46f0,
        call_seq=calls, pattern=pat))
    P('')
    P(f'--- 3.{i} BRANCH {i} {s["addr"]} ---')
    P(f'  calls={calls}')
    P(f'  arg_7b4630={a4630}')
    P(f'  arg_5d7590={a7590}')
    P(f'  arg_7b46f0={a46f0}')
    P(f'  post_7b4630={after_4630} post_5d7590={after_7590} post_7b46f0={after_46f0}')
    P(f'  pattern={pat}')

# 6-row summary table
P('')
P('--- 3.7 SIX-BRANCH TABLE ---')
P('br | vptr_store | push_label | 7b4630 ecx/edx | 5d7590 ecx/edx | 7b46f0 ecx | uses')
for r in branch_rows:
    def fmt(x): return ';'.join(y['ins'] for y in x)
    P(f'{r["branch"]} | {r["vptr_store"]} | {r["push_label"]} | '
      f'{fmt(r["arg_7b4630"])} | {fmt(r["arg_5d7590"])} | {fmt(r["arg_7b46f0"])} | '
      f'{r["after_7b4630"][:1]} {r["after_7b46f0"][:1]}')

pat0 = branch_rows[0]['pattern']
def canon(pat):
    """Normalize stack slot X in 'lea edx,[esp+0xX]' to SLOT; keep ecx sources literal."""
    out = []
    for grp in pat:
        out.append(tuple(re.sub(r'\[esp \+ 0x(?:c|10|14|18|1c|20)\]',
                                '[esp + SLOT]', x) for x in grp))
    return tuple(out)
canon0 = canon(pat0)
all_isomorphic = all(canon(r['pattern']) == canon0 for r in branch_rows)
P(f'ALL_SIX_PATTERN_EQUAL_RAW={all(r["pattern"] == pat0 for r in branch_rows)}')
P(f'ALL_SIX_PATTERN_EQUAL_CANONICAL={all_isomorphic}')
P(f'PATTERN_0={pat0}')
P(f'PATTERN_CANON={canon0}')

# ===== 4. function bodies of 0x7b4630 / 0x7b46f0 =====
helper_meta = {}
for ent in (0x7b4630, 0x7b46f0):
    body = rows4(FB(ent))
    addrs = [a for a, bs, mn, op in body]
    calls_ind = [(H(a), bs, op.strip()) for a, bs, mn, op in body
                 if mn == 'call' and not re.match(r'^0x[0-9a-f]+$', op.strip())]
    calls_dir = [(H(a), bs, op.strip()) for a, bs, mn, op in body
                 if mn == 'call' and re.match(r'^0x[0-9a-f]+$', op.strip())]
    writes_ecx_edx = [(H(a), f'{mn} {op.strip()}') for a, bs, mn, op in body
                      if mn == 'mov' and re.match(r'^dword ptr \[(ecx|edx)\],', op.strip())]
    reads_ptr0 = [(H(a), f'{mn} {op.strip()}') for a, bs, mn, op in body
                  if re.search(r'\[(ecx|edx)( \+ 0x0)?\]', op.strip()) and
                  mn in ('mov', 'cmp', 'test') and
                  re.search(r'^eax, dword ptr \[(ecx|edx)\]', op.strip())]
    rets = [(H(a), bs, op.strip()) for a, bs, mn, op in body if mn.startswith('ret')]
    prologue = [(H(a), f'{mn} {op.strip()}') for a, bs, mn, op in body[:4]]
    epilogue = [(H(a), f'{mn} {op.strip()}') for a, bs, mn, op in body[-4:]]
    helper_meta[H(ent)] = dict(
        entry=H(ent), start=H(addrs[0]), end=H(addrs[-1]), insn_count=len(body),
        prologue=prologue, epilogue=epilogue, rets=rets,
        direct_calls=calls_dir, indirect_calls=calls_ind,
        writes_to_ecx_edx=writes_ecx_edx, reads_ecx_edx_plus0=reads_ptr0,
        callers=len(c.callers(ent)))

P('')
P('--- 4. HELPER FUNCTION BODIES ---')
for ent, meta in helper_meta.items():
    P(f'--- {ent} ---')
    for k, v in meta.items(): P(f'  {k}={v}')
    P('  body:')
    for a, bs, mn, op in rows4(FB(int(ent, 16))):
        P(f'    {H(a)}\t{bs}\t{mn}\t{op}')

# role decision from static text
h4630 = helper_meta['007b4630']
h46f0 = helper_meta['007b46f0']
# role decision from static text (explicit measured booleans)
bodies = {ent: rows4(FB(ent)) for ent in (0x7b4630, 0x7b46f0)}
def has(ent, mn, op):
    return any(m == mn and o.strip() == op for a, bs, m, o in bodies[ent])
ctor_flags = dict(
    ret4=('007b468b', 'c20400', '4') in h4630['rets'],
    zero_init=has(0x7b4630, 'mov', 'dword ptr [ebx], 0'),
    alloc_ret=has(0x7b4630, 'mov', 'dword ptr [ebx], eax'),
    call_alloc=any(x[2] == '0x7c8e17' for x in h4630['direct_calls']),
    copy_dwords=has(0x7b4630, 'rep movsd', 'dword ptr es:[edi], dword ptr [esi]'),
    copy_bytes=has(0x7b4630, 'rep movsb', 'byte ptr es:[edi], byte ptr [esi]'),
    returns_ecx=has(0x7b4630, 'mov', 'eax, ebx'),
)
dtor_flags = dict(
    ret='007b4709' in [x[0] for x in h46f0['rets']],
    free_call=any(x[2] == '0x7c8b3d' for x in h46f0['direct_calls']),
    reads_ptr=has(0x7b46f0, 'mov', 'eax, dword ptr [esi]'),
    zero_write=has(0x7b46f0, 'mov', 'dword ptr [esi], 0'),
    thin=(h46f0['insn_count'] <= 16),
)
role_4630 = ('stack/heap-string constructor thin helper'
             if all(ctor_flags.values()) else 'UNDETERMINED')
role_46f0 = ('destructor thin helper' if all(dtor_flags.values())
             else 'UNDETERMINED')
P(f'CTOR_FLAGS={ctor_flags}')
P(f'ROLE_7b4630={role_4630}')
P(f'DTOR_FLAGS={dtor_flags}')
P(f'ROLE_7b46f0={role_46f0}')

# ===== 5. control: 20 other call sites each =====
random.seed(0x295B)
def sample_sites(target, n=20, exclude=()):
    sites = sorted(set(c.callers(target)))
    others = [x for x in sites if x not in exclude]
    pick = random.sample(others, min(n, len(others))) if len(others) > n else others[:]
    return sorted(pick), len(sites), len(others)

main_calls_4630 = sorted({int(r['call_seq'][i][0], 16) for r in branch_rows for i in range(len(r['call_seq']))
                          if r['call_seq'][i][1] == '007b4630'})
main_calls_46f0 = sorted({int(r['call_seq'][i][0], 16) for r in branch_rows for i in range(len(r['call_seq']))
                          if r['call_seq'][i][1] == '007b46f0'})

ctrl = {}
for target, main in ((0x7b4630, main_calls_4630), (0x7b46f0, main_calls_46f0)):
    picks, total, others = sample_sites(target, 20, tuple(main))
    sites = []
    for a in picks:
        i = c.a2i[a]
        pre = c.ins[max(0, i - 8):i + 1]
        args = []
        for aa, bs, mn, op in pre:
            if mn in ('lea', 'mov') and re.match(r'^(ecx|edx),', op.strip()):
                args.append(f'{H(aa)}:{mn} {op.strip()}')
        sites.append(dict(addr=H(a), bytes=c.at(a)[1], args=args[-3:]))
    pattern_kind = 'lea ecx,[esp+X]' if any('lea ecx, [esp' in x for s in sites for x in s['args']) else 'other'
    ctrl[H(target)] = dict(total_callers=total, excluded_main=len(main),
                           other_count=others, sample_count=len(sites),
                           sites=sites, dominant_arg_form=pattern_kind)
    P('')
    P(f'--- 5. CONTROL {H(target)} total={total} main_excluded={len(main)} '
      f'other={others} sampled={len(sites)} ---')
    for s in sites:
        P(f'  {s["addr"]}\t{s["bytes"]}\t{s["args"]}')

# control comparison: main branches use lea ecx,[esp+8]; lea edx,[esp+X]
main_forms = sorted({x['ins'] for r in branch_rows for k in ('arg_7b4630', 'arg_7b46f0')
                     for x in r[k]})
ctrl_forms = sorted({x for k in ctrl for s in ctrl[k]['sites'] for x in s['args']})
ctrl_same = sorted(set(main_forms) & set(x.split(':', 1)[1] for x in ctrl_forms))
P('')
P(f'MAIN_ARG_FORMS={main_forms}')
P(f'CTRL_ARG_FORM_OVERLAP={ctrl_same}')
P(f'CTRL_SAME_CLASS={"PASS" if ctrl_same else "FAIL"}')

# ===== 6. verdict =====
h1 = all_isomorphic and role_4630.startswith('stack') and role_46f0.startswith('destructor')
verdict = 'H1' if h1 else 'H2'
P('')
P('--- 6. VERDICT ---')
P(f'H1_conditions=all_six_pattern_equal:{all_isomorphic}, '
  f'7b4630_ctor:{role_4630.startswith("stack")}, '
  f'7b46f0_dtor:{role_46f0.startswith("destructor")}')
P(f'VERDICT={verdict}')

P('')
P(f'===== ELAPSED {time.time()-T0:.3f}s =====')
P('DONE')

# ===== 7. outputs =====
report = '\n'.join(lines) + '\n'
report_path = os.path.join(OUTDIR, 'R295B_REPORT.md')
open(report_path, 'w', encoding='utf-8').write(report)

result = dict(
    round=None, role='exec', family='hy4', provider='magpie-anthropic',
    model='work/cn:hy4flash-free',
    exe_sha256=exe_sha, tsv_sha256=tsv_sha,
    image_base=img, corpus_insns=c.N,
    func_5d7ce0=dict(entry=H(ENTRY), cfg_count=len(fb0_4),
                     linear_count=len(lin_4), cfg_eq_linear=consistency,
                     union_count=len(union), last_ret=H(END),
                     fb_only=[H(x) for x in diff_fb_only],
                     lin_only=[H(x) for x in diff_lin_only],
                     instructions=[dict(addr=H(a), bytes=bs, mn=mn, op=op)
                                   for a, bs, mn, op in fb0_4]),
    vptr_stores=stores,
    branch_6_context=[dict(addr=H(a), bytes=bs, mn=mn, op=op)
                      for a, bs, mn, op in ctx],
    branches=branch_rows,
    all_six_pattern_equal=all_isomorphic, pattern_0=[list(x) for x in pat0],
    all_six_pattern_equal_raw=all(r['pattern'] == pat0 for r in branch_rows),
    helpers=helper_meta,
    roles=dict(h_7b4630=role_4630, h_7b46f0=role_46f0),
    ctor_flags=ctor_flags, dtor_flags=dtor_flags,
    controls=ctrl,
    control_same_class=('PASS' if ctrl_same else 'FAIL'),
    control_overlap=ctrl_same,
    verdict=verdict,
    elapsed_sec=round(time.time() - T0, 3),
    report_path=report_path,
)
json_path = os.path.join(OUTDIR, 'R295B_result.json')
json.dump(result, open(json_path, 'w', encoding='utf-8'), ensure_ascii=False, indent=2)
print('WROTE', report_path, json_path)
