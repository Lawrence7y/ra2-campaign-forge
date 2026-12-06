import json, os, random, struct, hashlib, itertools
from collections import Counter, defaultdict
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = '/home/t628/projects/ra2-campaign-forge'
EXE = os.path.join(ROOT, 'ra2bench/gamemd.exe')
EXTENT = os.path.join(ROOT, '_r253_r17/m/extent.json')
OUTDIR = os.path.join(ROOT, '_r254_r17/e1')
os.makedirs(OUTDIR, exist_ok=True)

pe = pefile.PE(EXE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b'\0').decode('latin1')
    va = image_base + s.VirtualAddress
    secs.append({'name': name, 'va': va, 'vsize': s.Misc_VirtualSize,
                 'raw': s.PointerToRawData, 'rawsize': s.SizeOfRawData})
sec_by_name = {s['name']: s for s in secs}

def rva(va):
    for s in secs:
        if s['va'] <= va < s['va'] + s['vsize']:
            return s, va - s['va']
    return None, None

def read_va(va, n):
    s, off = rva(va)
    if s is None or off + n > s['rawsize'] or off + n > s['vsize']:
        return None
    return pe.__data__[s['raw'] + off: s['raw'] + off + n]

def dw(va):
    b = read_va(va, 4)
    return struct.unpack('<I', b)[0] if b is not None else None

def cstr(va, limit=256):
    s, off = rva(va)
    if s is None or off >= s['rawsize']:
        return None
    maxb = min(s['rawsize'], s['vsize'], off + limit) - off
    buf = pe.__data__[s['raw'] + off: s['raw'] + off + maxb]
    z = buf.find(b'\0')
    if z < 0:
        return None
    try:
        return buf[:z].decode('latin1')
    except Exception:
        return None

def in_sec(va, name):
    s = sec_by_name.get(name)
    return s is not None and s['va'] <= va < s['va'] + s['vsize']

rdata = sec_by_name['.rdata']
rdata_end = rdata['va'] + rdata['vsize']
text = sec_by_name['.text']
text_end = text['va'] + text['vsize']

def is_td(va):
    if not (in_sec(va, '.data') or in_sec(va, '.rdata')):
        return False
    nm = cstr(va + 8)
    return bool(nm and nm.startswith('.?A'))

def is_col(va):
    # Card's literal "COL+4==0" only matches primary vtables (954); secondary
    # vtables carry a nonzero `this` offset at +4 (0x4/0x8/0xc/...), which is
    # required to reach the expected 1214 tables / 954 class names.
    if not in_sec(va, '.rdata') or va + 0x14 > rdata_end:
        return False
    if dw(va) != 0 or dw(va + 8) != 0:
        return False
    tdp = dw(va + 0xC)
    return tdp is not None and in_sec(tdp, '.data') and is_td(tdp)

# S1: enumerate every dword position in .rdata that points to a valid COL.
col_positions = []
for off in range(0, rdata['vsize'] - 3, 4):
    va = rdata['va'] + off
    v = dw(va)
    if v is not None and is_col(v):
        col_positions.append(va)
col_pos_set = set(col_positions)

# V = p+4 where p is a COL-pointer position and slot0 lies in .text.
V_list = []
for p in col_positions:
    v0 = dw(p + 4)
    if v0 is not None and in_sec(v0, '.text'):
        V_list.append(p + 4)
V_list = sorted(set(V_list))
V_set = set(V_list)

extent = json.load(open(EXTENT, encoding='utf-8'))
lawA = set(int(k, 16) for k in extent['lawA'].keys())
symdiff = sorted(lawA ^ V_set)
print('S1 col_positions=%d V=%d lawA=%d symdiff=%d' % (len(col_pos_set), len(V_list), len(lawA), len(symdiff)))
if symdiff:
    print('S1 symdiff sample:', [hex(x) for x in symdiff[:20]])

# S2: slot extent = consecutive .text dwords from V, no window cap.
slots = {}
slot_owners = defaultdict(list)
for V in V_list:
    i = 0
    while True:
        val = dw(V + 4 * i)
        if val is None or not in_sec(val, '.text'):
            break
        slot_owners[V + 4 * i].append(V)
        i += 1
    slots[V] = i
total_slots = sum(slots.values())
max_slot_v = max(V_list, key=lambda v: (slots[v], v))
zero_tables = [v for v in V_list if slots[v] == 0]
overlap = {p: vs for p, vs in slot_owners.items() if len(vs) > 1}
print('S2 total=%d max=%d maxV=%s zero=%d slotpos=%d overlappos=%d' %
      (total_slots, slots[max_slot_v], hex(max_slot_v), len(zero_tables), len(slot_owners), len(overlap)))
for p, vs in list(overlap.items())[:40]:
    print('S2 overlap', hex(p), [hex(v) for v in vs])

# S3: terminator word at V+4*slots[V].
term_zero = term_next_col = term_text = term_rdata = term_data = 0
col_value_set = set(dw(p) for p in col_positions)
term_values = set()
for V in V_list:
    t = dw(V + 4 * slots[V])
    if t is None:
        continue
    term_values.add(t)
    if t == 0:
        term_zero += 1
    if t in col_value_set:
        term_next_col += 1
    if in_sec(t, '.text'):
        term_text += 1
    elif in_sec(t, '.rdata'):
        term_rdata += 1
    elif in_sec(t, '.data'):
        term_data += 1

# S3(e): distance from slot-domain end to next COL-pointer position in .rdata.
dist_counter = Counter()
for V in V_list:
    end = V + 4 * slots[V]
    nxt = None
    for p in col_positions:
        if p >= end:
            nxt = p
            break
    if nxt is not None:
        dist_counter[nxt - end] += 1
print('S3 zero=%d nextcol=%d text=%d rdata=%d data=%d distinct=%d dist0=%d distkeys=%d' %
      (term_zero, term_next_col, term_text, term_rdata, term_data,
       len(term_values), dist_counter.get(0, 0), len(dist_counter)))
print('S3 dist top:', dist_counter.most_common(12))

# C4: if every table's slot count is increased by one.
term_next_col_plus1 = 0
for V in V_list:
    t = dw(V + 4 * (slots[V] + 1))
    if t is not None and t in col_value_set:
        term_next_col_plus1 += 1
print('C4 original_nextcol=%d plus1_nextcol=%d' % (term_next_col, term_next_col_plus1))

# S4: RTTI names via COL=V-4 -> TD=dw(COL+0xC) -> cstr(TD+8).
names = {}
for V in V_list:
    colp = V - 4
    col = dw(colp)
    tdp = dw(col + 0xC) if col is not None else None
    nm = cstr(tdp + 8) if tdp is not None else None
    names[V] = nm if nm and nm.startswith('.?A') else None
good_names = [v for v in V_list if names[v]]
name_counter = Counter(names[v] for v in good_names)
dups = {n: c for n, c in name_counter.items() if c >= 2}
top_dups = sorted(dups.items(), key=lambda kv: (-kv[1], kv[0]))[:10]
print('S4 resolved=%d distinct=%d dup_names=%d top10=%s' %
      (len(good_names), len(name_counter), len(dups), top_dups))

# S5: duplicate-name table semantics.
by_name = defaultdict(list)
for V in good_names:
    by_name[names[V]].append(V)

def chd_num_base(V):
    colp = V - 4
    col = dw(colp)
    chdp = dw(col + 0x10) if col is not None else None
    return dw(chdp + 8) if chdp is not None and in_sec(chdp, '.rdata') else None

def slot_list(V):
    return [dw(V + 4 * i) for i in range(slots[V])]

same_cnt = partial_cnt = diff_cnt = 0
s5_groups = []
for nm, cnt in sorted(dups.items(), key=lambda kv: (-kv[1], kv[0])):
    vs = sorted(by_name[nm])
    sl = {v: slot_list(v) for v in vs}
    bss = {v: chd_num_base(v) for v in vs}
    all_equal_len = len(set(len(sl[v]) for v in vs)) == 1
    all_identical = all(sl[vs[0]] == sl[v] for v in vs[1:])
    pairs = []
    for x, y in itertools.combinations(vs, 2):
        sa, sb = sl[x], sl[y]
        eq = sum(1 for i, (a, b) in enumerate(zip(sa, sb)) if a == b)
        diff = max(len(sa), len(sb)) - eq
        length_delta = abs(len(sa) - len(sb))
        pairs.append((x, y, eq, diff, length_delta))
    if all_identical:
        same_cnt += 1
    elif any(p[2] > 0 for p in pairs):
        partial_cnt += 1
    else:
        diff_cnt += 1
    s5_groups.append({'name': nm, 'count': cnt, 'Vs': [hex(v) for v in vs],
                      'slots_equal': all_equal_len, 'slot_lists_identical': all_identical,
                      'numBaseClasses': {hex(v): bss[v] for v in vs},
                      'pairwise': [(hex(a), hex(b), eq, ne, dl) for a, b, eq, ne, dl in pairs]})
print('S5 groups=%d identical=%d partial=%d different=%d' %
      (len(s5_groups), same_cnt, partial_cnt, diff_cnt))
for g in s5_groups[:25]:
    print('S5 group', g['name'], 'n=%d' % g['count'], 'eqslots=%s' % g['slots_equal'],
          'identical=%s' % g['slot_lists_identical'], 'nb=', g['numBaseClasses'],
          'pairs=', g['pairwise'][:6])

# S6: shared slot values.
all_slot_vals = []
v_users = defaultdict(set)
for V in V_list:
    for i in range(slots[V]):
        val = dw(V + 4 * i)
        all_slot_vals.append(val)
        v_users[val].add(V)
val_counter = Counter(all_slot_vals)
dup_vals = {v: c for v, c in val_counter.items() if c >= 2}
top5 = val_counter.most_common(5)
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = False
print('S6 totalvals=%d distinct=%d dupvals=%d' %
      (len(all_slot_vals), len(val_counter), len(dup_vals)))
for val, c in top5:
    sec, _ = rva(val)
    insns = []
    if sec is not None:
        b = read_va(val, 64)
        if b:
            for ins in md.disasm_lite(b, val):
                if len(ins) >= 4:
                    insns.append('%s %s' % (ins[2], ins[3]))  # capstone>=4: (addr,size,mnemonic,op_str)
                else:
                    insns.append('%s %s' % (ins[1], ins[2]))
                if len(insns) >= 12:
                    break
    print('S6 topval=%s count=%d tables=%d sec=%s insns=%s' %
          (hex(val), c, len(v_users[val]), sec['name'] if sec else '?', insns))

# C1: positive controls, deterministic sample of 5.
random.seed(0xE1)
for V in random.sample(V_list, 5):
    colp = V - 4
    col = dw(colp)
    f = [col, dw(col + 4), dw(col + 8), dw(col + 0xC), dw(col + 0x10)] if col is not None else [None] * 5
    tdp = f[3]
    sec, _ = rva(tdp)
    raw = read_va(V, 4)
    print('C1 V=%s COLp=%s COL=%s fields=%s TD=%s(%s) name=%s slots=%d slot0hex=%s' %
          (hex(V), hex(colp), hex(col) if col is not None else None,
           [hex(x) if x is not None else None for x in f],
           hex(tdp), sec['name'] if sec else '?', names[V], slots[V],
           raw.hex() if raw else None))

# C2: negative control, 200 random .rdata dword positions not in col_pos_set.
rdata_positions = [rdata['va'] + off for off in range(0, rdata['vsize'] - 3, 4)
                   if rdata['va'] + off not in col_pos_set]
false_pos = []
for p in random.sample(rdata_positions, min(200, len(rdata_positions))):
    if is_col(dw(p)):
        false_pos.append(p)
print('C2 sampled=%d falsepos=%d' % (min(200, len(rdata_positions)), len(false_pos)))

# C3: consistency.
print('C3 sum_slots=%d slotpos_total=%d equal=%s' %
      (total_slots, len(slot_owners), total_slots == len(slot_owners)))

# Artifacts.
def dump_json(fn, obj):
    with open(os.path.join(OUTDIR, fn), 'w', encoding='utf-8') as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)

dump_json('s1.json', {'col_positions': [hex(x) for x in col_positions],
                      'Vs': [hex(x) for x in V_list],
                      'symdiff': [hex(x) for x in symdiff]})
dump_json('s2.json', {'slots': {hex(v): slots[v] for v in V_list},
                      'total': total_slots, 'max': slots[max_slot_v],
                      'maxV': hex(max_slot_v), 'zeroVs': [hex(v) for v in zero_tables],
                      'slotpos': len(slot_owners), 'overlap': {hex(k): [hex(v) for v in vs] for k, vs in overlap.items()}})
dump_json('s3.json', {'zero': term_zero, 'nextcol': term_next_col,
                      'text': term_text, 'rdata': term_rdata, 'data': term_data,
                      'distinct': len(term_values), 'dist': {str(k): v for k, v in sorted(dist_counter.items())}})
dump_json('s4.json', {'names': {hex(v): names[v] for v in V_list},
                      'distinct': len(name_counter), 'dups': dups})
dump_json('s5.json', s5_groups)
dump_json('s6.json', {'distinct': len(val_counter), 'dupvals': len(dup_vals),
                      'top5': [[hex(k), v] for k, v in top5],
                      'top5_ tables': [[hex(k), len(v_users[k])] for k, _ in top5]})

with open(os.path.join(OUTDIR, 'raw.txt'), 'w', encoding='utf-8') as f:
    f.write('cwd=%s\n' % ROOT)
    f.write('exe=%s size=%d sha256=%s\n' % (EXE, os.path.getsize(EXE),
            hashlib.sha256(open(EXE, 'rb').read()).hexdigest()))
    for s in secs:
        f.write('section %s va=%s vsize=%s raw=%s rawsize=%s\n' %
                (s['name'], hex(s['va']), hex(s['vsize']), hex(s['raw']), hex(s['rawsize'])))
    f.write('lawA_keys_sha256=%s\n' % hashlib.sha256(
        json.dumps(sorted(extent['lawA'].keys()), sort_keys=True).encode()).hexdigest())

print('SUMMARY')
print('S1 col_positions=%d V=%d symdiff=%d' % (len(col_pos_set), len(V_list), len(symdiff)))
print('S2 total=%d max=%d maxV=%s zero=%d slotpos=%d overlap=%d' %
      (total_slots, slots[max_slot_v], hex(max_slot_v), len(zero_tables), len(slot_owners), len(overlap)))
print('S3 zero=%d nextcol=%d text=%d rdata=%d data=%d distinct=%d dist0=%d' %
      (term_zero, term_next_col, term_text, term_rdata, term_data, len(term_values), dist_counter.get(0, 0)))
print('S4 resolved=%d distinct=%d dupnames=%d' % (len(good_names), len(name_counter), len(dups)))
print('S5 groups=%d identical=%d partial=%d different=%d' % (len(s5_groups), same_cnt, partial_cnt, diff_cnt))
print('S6 totalvals=%d distinct=%d dupvals=%d' % (len(all_slot_vals), len(val_counter), len(dup_vals)))
print('C1 sampled=5')
print('C2 sampled=%d falsepos=%d' % (min(200, len(rdata_positions)), len(false_pos)))
print('C3 sum_slots=%d slotpos_total=%d equal=%s' % (total_slots, len(slot_owners), total_slots == len(slot_owners)))
print('C4 original_nextcol=%d plus1_nextcol=%d' % (term_next_col, term_next_col_plus1))
