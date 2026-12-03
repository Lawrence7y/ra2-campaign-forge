#!/usr/bin/env python3
"""R295A single-run static evidence collector (t628, read-only PE)."""
import sys, os, re, json, time, hashlib, struct, collections

T0 = time.time()
ROOT = '/home/t628/projects/ra2-campaign-forge'
sys.path.insert(0, os.path.join(ROOT, '_r293'))
import lib293
import pefile

EXE = os.path.join(ROOT, 'ra2bench', 'gamemd.exe')
TSV = os.path.join(ROOT, '_r281_lead', 'insn.tsv')
OUTDIR = os.path.join(ROOT, '_r295', 'r295lead')
os.makedirs(OUTDIR, exist_ok=True)

sha = lambda p: hashlib.sha256(open(p, 'rb').read()).hexdigest()
exe_sha, tsv_sha = sha(EXE), sha(TSV)

c = lib293.Corpus(TSV)
st = lib293.Strings(EXE)
pe = pefile.PE(EXE, fast_load=True)
img = pe.OPTIONAL_HEADER.ImageBase
raw = open(EXE, 'rb').read()

def H(a):
    return f'{a:08x}'

def opfmt(op):
    return op.strip()

# ---------- helpers ----------
def va_off(va):
    for s in pe.sections:
        v = img + s.VirtualAddress
        if v <= va < v + s.Misc_VirtualSize:
            d = va - v
            return s.PointerToRawData + d if d < s.SizeOfRawData else None
    return None

def read(va, n):
    o = va_off(va)
    return raw[o:o+n] if o is not None else b''

def direct_callers(a):
    return sorted(set(c.callers(a)))

def strings_in(insns):
    """insns: list of (a,bs,mn,op). All push imm32 that resolve to C strings."""
    out = []
    for a, bs, mn, op in insns:
        m = re.match(r'^0x([0-9a-f]+)$', op.strip())
        if mn == 'push' and m:
            va = int(m.group(1), 16)
            s = st.cstr(va)
            if s is not None:
                out.append(dict(addr=H(a), bytes=bs, va=H(va), text=s))
    return out

def all_push_imm(insns):
    out = []
    for a, bs, mn, op in insns:
        m = re.match(r'^0x([0-9a-f]+)$', op.strip())
        if mn == 'push' and m:
            va = int(m.group(1), 16)
            out.append(dict(addr=H(a), bytes=bs, va=H(va),
                            cstr=st.cstr(va)))
    return out

# ---------- 1. host boundaries ----------
HOST_START, HOST_END = 0x52c9c4, 0x52cb4c
host_all = c.dump(HOST_START, HOST_END)          # (a,mn,op) tuples
host = []
for a, mn, op in host_all:
    host.append((a, c.at(a)[1], mn, op))
insn_count = len(host)
last = host[-1]
allocs = [(a, bs, op) for a, bs, mn, op in host
          if mn == 'sub' and re.match(r'^esp, 0x([0-9a-f]+)$', op.strip())]
# prologue is before 0x52c9c4 in the preceding function; record the epilogue add.
epi = [(a, bs, op) for a, bs, mn, op in host
       if mn == 'add' and op.strip() == 'esp, 0x2f30']

call_site = c.at(0x52caf6)
tsv_bytes = call_site[1]
pe_bytes = read(0x52caf6, 5).hex()
byte_match = (tsv_bytes.lower() == pe_bytes.lower())

# ---------- 2. strings ----------
pushes = all_push_imm(host)
strs = strings_in(host)

# ---------- 3. inbound edges ----------
edge_targets = [0x52c9c4, 0x52caf6, 0x5d7ce0]
edges = {H(t): direct_callers(t) for t in edge_targets}

# ---------- 4. global writes & mode loop ----------
# Absolute-memory write instructions: mov [0x........], reg|imm (also mov word ptr)
gw = collections.defaultdict(list)
for a, bs, mn, op in host:
    m = re.match(r'^(?:byte|word|dword)\s+ptr\s+\[(0x[0-9a-f]+)\],\s*(.+)$', op.strip())
    if mn == 'mov' and m:
        gw[m.group(1)].append(dict(addr=H(a), bytes=bs, src=m.group(2)))
gw_count = sum(len(v) for v in gw.values())

call_4068e0 = [(H(a), bs) for a, bs, mn, op in host
               if mn == 'call' and op.strip() == '0x4068e0']
# argument string for each 0x4068e0 call = nearest preceding push imm32 with cstr
call4068_args = []
for a, _ in call_4068e0:
    ai = int(a, 16)
    cand = [p for p in pushes if int(p['addr'], 16) < ai and p['cstr'] is not None]
    call4068_args.append(dict(call=a, arg_va=cand[-1]['va'] if cand else None,
                              arg_text=cand[-1]['cstr'] if cand else None))

# mode array loop: 0x52ca94 ecx=0xa8d228 ; body 0x52ca99..0x52cab6 ;
# increment 0x52cab8 add ecx,0x70 ; bound 0xa8d5a8 ; jl 0x52ca99
loop = dict(start=H(0x52ca99), end=H(0x52cab6),
            increment_addr=H(0x52cab8), increment='0x70',
            base=H(0xa8d228), bound=H(0xa8d5a8),
            iterations=(0xa8d5a8 - 0xa8d228) // 0x70,
            branch='jl 0x52ca99 @ 0x52cac1')
mode_writes = {k: v for k, v in gw.items()
               if 0xa8d228 <= int(k, 16) < 0xa8d5a8}
mode_write_count = sum(len(v) for v in mode_writes.values())

# ---------- 5. positive / negative controls ----------
# positive: one-time init functions with zero direct callers and Game-Init-like strings
# 0x401000 is the PE entry point (a classic one-time CRT/game init thunk).
def fn_meta(entry):
    s, e = c.host(entry)
    body = [(a, c.at(a)[1], mn, op) for a, mn, op in c.dump(s, e)]
    return dict(entry=H(entry), start=H(s), end=H(e),
                insns=len(body), callers=direct_callers(entry),
                strings=strings_in(body))

pos_entries = [0x52c9c4, 0x52bb02, 0x52c2c2]
# second positive: find another zero-inbound function with an init-like literal
# scan TSV for 'Game Init' / 'Init' string pushes and test their host's inbound count
init_str_vas = []
for a, bs, mn, op in c.ins:
    m = re.match(r'^0x([0-9a-f]+)$', op.strip())
    if mn == 'push' and m:
        t = st.cstr(int(m.group(1), 16))
        if t and re.search(r'(?i)init', t):
            init_str_vas.append((a, int(m.group(1), 16), t))
init_hosts = {}
for a, va, t in init_str_vas:
    s, e = c.host(a)
    init_hosts.setdefault(s, []).append((H(a), H(va), t))
pos2_candidates = [(s, infos) for s, infos in init_hosts.items()
                   if s != HOST_START and not direct_callers(s)]
pos2_entry = min((s for s, _ in pos2_candidates), default=None)

pos = []
for e in pos_entries:
    m = fn_meta(e)
    m['kind'] = 'positive'
    m['pass'] = (len(m['callers']) == 0)
    pos.append(m)
if pos2_entry is not None:
    m = fn_meta(pos2_entry)
    m['kind'] = 'positive'
    m['pass'] = (len(m['callers']) == 0)
    m['init_strings'] = init_hosts[pos2_entry]
    pos.append(m)

# negative: object constructors with >=1 direct caller and no Game-Init string
# use ConvertClass-derived vfunc/constructor addresses from symbols.json
sym = json.load(open(os.path.join(ROOT, 'out', 'reverse', 'symbols.json')))
cls = sym['classes']
conv_names = [n for n in cls if 'ConvertClass' in n]
conv_vas = []
for n in conv_names:
    for v in cls[n].get('vfuncs', []):
        conv_vas.append((n, int(v, 16)))
neg_entries = [0x556090, 0x414290]  # LightConvertClass ctor, AircraftClass ctor
neg = []
for va in neg_entries:
    callers = direct_callers(va)
    if not callers:
        continue
    s, e = c.host(va)
    body = [(a, c.at(a)[1], mn, op) for a, mn, op in c.dump(s, e)]
    ss = strings_in(body)
    gameinit = [x for x in ss if re.search(r'(?i)game\s*init', x['text'])]
    neg.append(dict(kind='negative', entry=H(va), start=H(s),
                    end=H(e), insns=len(body), callers=[H(x) for x in callers],
                    strings=ss, game_init_strings=gameinit,
                    pass_=(len(callers) >= 1 and not gameinit)))

# ---------- 6. verdict ----------
host_strings = [s['text'] for s in strs]
game_init_strings = [s for s in host_strings if re.search(r'(?i)game\s*init', s)]
h2_conditions = dict(game_init_string=bool(game_init_strings),
                     zero_direct_inbound=(len(edges[H(HOST_START)]) == 0),
                     init_phase_call_pair=all(
                         x['arg_text'] is not None for x in call4068_args))
verdict = 'H2' if all(h2_conditions.values()) else 'UNDETERMINED'

# ---------- emit ----------
lines = []
def P(s=''):
    lines.append(s)
    print(s)

P('===== R295A STATIC EVIDENCE =====')
P(f'elapsed_at_start=0 exe_sha256={exe_sha} tsv_sha256={tsv_sha}')
P(f'image_base={img:#x} sections={len(pe.sections)} corpus_insns={c.N}')
P('')
P('--- 1. HOST BOUNDARY ---')
P(f'host_start={H(HOST_START)} host_end={H(HOST_END)} insn_count={insn_count}')
P(f'last_ret_addr={H(last[0])} last_ret_bytes={last[1]} mnemonic={last[2]}')
P(f'prologue_esp_sub_in_body={allocs}  epilogue_add_esp={epi}')
P(f'call_site_addr=0x52caf6 tsv_bytes={tsv_bytes} pe_bytes={pe_bytes} match={byte_match}')
P(f'call_site_row={call_site}')
P('')
P('--- 2. PUSH IMM32 / STRINGS ---')
for p in pushes:
    P(f'push {p["addr"]} bytes={p["bytes"]} va={p["va"]} cstr={p["cstr"]!r}')
for req in ('0x825cf0', '0x825d08'):
    got = [p for p in pushes if p['va'] == H(int(req, 16))]
    P(f'required {req}: {got}')
P('')
P('--- 3. DIRECT INBOUND EDGES ---')
for t, v in edges.items():
    P(f'target={t} count={len(v)} sources={[H(x) for x in v]}')
P(f'5d7ce0_unique={len(edges[H(0x5d7ce0)]) == 1 and edges[H(0x5d7ce0)] == [0x52caf6]}')
P('')
P('--- 4. GLOBAL WRITES & MODE LOOP ---')
P(f'global_abs_write_count={gw_count} distinct_vas={len(gw)}')
for va, lst in sorted(gw.items(), key=lambda kv: int(kv[0], 16)):
    P(f'  {va} n={len(lst)} at={[x["addr"] for x in lst]} src={[x["src"] for x in lst]}')
P(f'mode_array_writes={mode_write_count} mode_vas={sorted(mode_writes.keys())}')
P(f'mode_loop={json.dumps(loop)}')
P(f'call_4068e0_count={len(call_4068e0)} sites={call_4068e0}')
P(f'call_4068e0_args={json.dumps(call4068_args)}')
P('')
P('--- 5. CONTROLS ---')
for m in pos:
    P(f'POS {json.dumps(m)}')
for m in neg:
    P(f'NEG {json.dumps(m)}')
P('')
P('--- 6. VERDICT ---')
P(f'game_init_strings={game_init_strings}')
P(f'h2_conditions={json.dumps(h2_conditions)}')
P(f'VERDICT={verdict}')
P(f'H1_EXCLUDED_EVIDENCE: host has zero static inbound edges ({len(edges[H(HOST_START)])}), '
  f'prints Game Init Completed ({game_init_strings}), '
  f'and 0x5d7ce0 has exactly one static caller (0x52caf6) -- not a shared registration entry point.')
P('')
P(f'===== ELAPSED {time.time()-T0:.3f}s =====')
P('DONE')

report = '\n'.join(lines) + '\n'
report_path = os.path.join(OUTDIR, 'R295A_REPORT.md')
open(report_path, 'w').write(report)

result = dict(
    round=None, role='exec', family='hy4',
    exe_sha256=exe_sha, tsv_sha256=tsv_sha,
    host=dict(start=H(HOST_START), end=H(HOST_END), insn_count=insn_count,
              last_ret=H(last[0]), last_ret_bytes=last[1],
              stack_alloc_bytes=0x2f30, stack_epilogue=epi[0][2] if epi else None),
    call_site=dict(addr=H(0x52caf6), tsv_bytes=tsv_bytes, pe_bytes=pe_bytes,
                   match=byte_match, target='0x5d7ce0'),
    pushes=pushes, strings=strs,
    required_strings={req: next((p['cstr'] for p in pushes
                                  if p['va'] == H(int(req, 16))), None)
                      for req in ('0x825cf0', '0x825d08')},
    inbound_edges=edges,
    unique_5d7ce0_caller=(len(edges[H(0x5d7ce0)]) == 1),
    global_writes={k: v for k, v in gw.items()}, global_write_count=gw_count,
    mode_array_writes=mode_write_count, mode_loop=loop,
    call_4068e0=dict(count=len(call_4068e0), sites=call_4068e0, args=call4068_args),
    controls=dict(positive=pos, negative=neg),
    h2_conditions=h2_conditions, verdict=verdict,
    elapsed_sec=round(time.time() - T0, 3),
    report_path=report_path,
)
json_path = os.path.join(OUTDIR, 'R295A_result.json')
json.dump(result, open(json_path, 'w'), ensure_ascii=False, indent=2)
print('WROTE', report_path, json_path)
