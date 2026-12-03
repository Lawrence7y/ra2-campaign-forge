import os, sys, struct, hashlib, json, itertools
import pefile

ROOT = '/home/t628/projects/ra2-campaign-forge'
BIN = ROOT + '/ra2bench/gamemd.exe'
SYM = ROOT + '/out/reverse/symbols.json'
TSV = ROOT + '/_r281_lead/insn.tsv'
OUTDIR = ROOT + '/_r293/r293dc_cardA'
OUT = OUTDIR + '/cardA.txt'
os.makedirs(OUTDIR, exist_ok=True)

L = []
def P(s=''): L.append(str(s))
def fmt(x): return 'None' if x is None else ('0x%08X' % x)

NAMES = [
 'InitializerBase@MultiplayerGameMode','FreeForAll','MPCooperative',
 'MultiplayerBattle','MultiplayerManBattle','MultiplayerSiege','UnholyAlliance',
]
EXPECT = {
 'InitializerBase@MultiplayerGameMode': (0x007EEE74, 0x008309C0, 0x00807068, [0x005D7FD0, 0x004C9150]),
 'FreeForAll': (0x007EEE8C, 0x00830A28, 0x008070B8, [0x005D8070, 0x005D8270]),
 'MPCooperative': (0x007EEE80, 0x00830B88, 0x00807248, [0x005D8090, 0x005D82B0]),
 'MultiplayerBattle': (0x007EEEBC, 0x00830B40, 0x008071F8, [0x005D7FF0, 0x005D8170]),
 'MultiplayerManBattle': (0x007EEEB0, 0x00830AF8, 0x008071A8, [0x005D8010, 0x005D81B0]),
 'MultiplayerSiege': (0x007EEEA4, 0x00830AB0, 0x00807158, [0x005D8030, 0x005D81F0]),
 'UnholyAlliance': (0x007EEE98, 0x00830A68, 0x00807108, [0x005D8050, 0x005D8230]),
}
def symkey(name):
    if '@' in name: return name
    return '?$Initializer@V' + name + '@@@MultiplayerGameMode'

def parse_int(x):
    if isinstance(x, bool): return None
    if isinstance(x, int): return x
    if isinstance(x, str):
        s = x.strip().lower()
        if s.startswith('0x'): s = s[2:]
        if not s: return None
        try: return int(s, 16)
        except ValueError:
            try: return int(s, 10)
            except ValueError: return None
    return None

P('R293DC CARD A STATIC EVIDENCE (corrected exact-name lookup)')
P('binary=' + BIN)
P('symbols=' + SYM)
P('corpus=' + TSV)

with open(SYM, 'r', encoding='utf-8', errors='replace') as f:
    sy = json.load(f)
classes = sy['classes']
P('T1 symbols.json top-level keys=' + ','.join(sorted(sy.keys())))
P('T1 classes_count=' + str(len(classes)))
P('T1 image_base_in_symbols=' + fmt(parse_int(sy.get('image_base'))))

decl = {}
t1_ok = 0
for name in NAMES:
    k = symkey(name)
    d = classes.get(k)
    P('T1 name=' + name + ' exact_symbol_key=' + k + ' found=' + str(d is not None))
    if d is None:
        decl[name] = None
        continue
    vt = parse_int(d.get('vtable_va'))
    td = parse_int(d.get('type_descriptor_va'))
    col = parse_int(d.get('col_va'))
    cnt = parse_int(d.get('vfunc_count'))
    vfs = [parse_int(x) for x in d.get('vfuncs', [])]
    decl[name] = dict(vt=vt, td=td, col=col, cnt=cnt, vf=vfs, key=k)
    P('T1 declared vtable_va=' + fmt(vt) + ' type_descriptor_va=' + fmt(td) + ' col_va=' + fmt(col) + ' vfunc_count=' + str(cnt) + ' vfuncs_len=' + str(len(vfs)) + ' vfuncs=[' + ','.join(fmt(x) for x in vfs) + ']')
    P('T1 bases=' + repr(d.get('bases')) + ' kind=' + repr(d.get('kind')))
    ev, et, ec, evf = EXPECT[name]
    eq = (vt, td, col, vfs) == (ev, et, ec, evf)
    P('T1 vs-card-expected=' + ('MATCH' if eq else 'MISMATCH') + ' expected=' + fmt(ev) + ',' + fmt(et) + ',' + fmt(ec) + ',' + ','.join(fmt(x) for x in evf))
    c2 = (cnt == 2 and len(vfs) == 2)
    P('T1 vfunc_count_eq_2=' + ('PASS' if c2 else 'FAIL'))
    if eq and c2: t1_ok += 1
P('T1 total_classes=' + str(len(NAMES)) + ' fully_matching=' + str(t1_ok))
P('T1 note: simple names FreeForAll etc. also exist as full game-mode vtables with 52 funcs; card targets are the mangled Initializer template entries listed above')

pe = pefile.PE(BIN)
IMG = pe.OPTIONAL_HEADER.ImageBase
RAW = pe.__data__
SECS = []
for s in pe.sections:
    SECS.append((s.Name.rstrip(b'\0').decode('latin1'), s.VirtualAddress, s.Misc_VirtualSize, s.SizeOfRawData, s.PointerToRawData))
P('PE image_base=0x%08X sections=%d file_size=%d' % (IMG, len(SECS), len(RAW)))
P('PE sections name va vsz rsz rawptr:')
for t in SECS:
    P('  %-8s 0x%08X 0x%08X 0x%08X 0x%08X' % t)

def va2off(va):
    rva = va - IMG
    for nm, vs, vmsz, rsz, pr in SECS:
        if vs <= rva < vs + max(vmsz, rsz):
            d = rva - vs
            if d < rsz: return pr + d
    return None
def rd(va, n):
    o = va2off(va)
    if o is None or o < 0 or o + n > len(RAW): return None
    return RAW[o:o+n]
def dw(va):
    b = rd(va, 4)
    return struct.unpack('<I', b)[0] if b and len(b) == 4 else None
def cstr(va, maxn=256):
    b = rd(va, maxn)
    if not b: return ''
    z = b.find(b'\0')
    if z >= 0: b = b[:z]
    return b.decode('latin1')
def printok(s): return bool(s) and all(32 <= ord(ch) < 127 for ch in s)

t2_match = 0
pe_dwords = {}
for name in NAMES:
    d = decl[name]
    if d is None: continue
    vt = d['vt']
    b32 = rd(vt, 32)
    wh = ' '.join('%02X' % x for x in b32) if b32 else 'UNAVAILABLE'
    d0, d1, dm = dw(vt), dw(vt+4), dw(vt-4)
    pe_dwords[name] = (d0, d1, dm, b32)
    m0 = (d0 == d['vf'][0] if len(d['vf']) > 0 else False)
    m1 = (d1 == d['vf'][1] if len(d['vf']) > 1 else False)
    mm = (dm == d['col'])
    if m0 and m1 and mm: t2_match += 1
    P('T2 ' + name + ' vtable_va=' + fmt(vt) + ' file_off=' + fmt(va2off(vt)))
    P('T2 window32=' + wh)
    P('T2 dword[vt+0]=' + fmt(d0) + ' decl_vfunc0=' + fmt(d['vf'][0] if len(d['vf'])>0 else None) + ' -> ' + ('MATCH' if m0 else 'MISMATCH'))
    P('T2 dword[vt+4]=' + fmt(d1) + ' decl_vfunc1=' + fmt(d['vf'][1] if len(d['vf'])>1 else None) + ' -> ' + ('MATCH' if m1 else 'MISMATCH'))
    P('T2 dword[vt-4]=' + fmt(dm) + ' decl_col=' + fmt(d['col']) + ' -> ' + ('MATCH' if mm else 'MISMATCH'))

t3_match = 0
t3_td_match = 0
for name in NAMES:
    d = decl[name]
    if d is None: continue
    cp = dw(d['vt'] - 4)
    tdp = dw(cp + 0xc) if cp is not None else None
    cands = []
    if tdp is not None:
        cands = [tdp]
        if tdp < IMG: cands.append(tdp + IMG)
        if d['td'] not in cands: cands.insert(0, d['td'])
        cands = list(dict.fromkeys(cands))
    P('T3 ' + name + ' colptr@vt-4=' + fmt(cp) + ' dword[col+0xc]=' + fmt(tdp) + ' decl_td=' + fmt(d['td']) + ' td_chain_check=' + ('MATCH' if tdp == d['td'] else 'MISMATCH'))
    td_used = None
    nptr = None
    nva = None
    nstr = ''
    for tc in cands:
        p = dw(tc + 8)
        s = cstr(tc + 8)
        P('T3 cand_td=' + fmt(tc) + ' dword[td+8]=' + fmt(p) + ' embedded_name_at_td+8=' + repr(s) + ' printable=' + str(printok(s)))
        if printok(s) and td_used is None:
            td_used, nva, nstr, nptr = tc, tc + 8, s, p
    tok = name.split('@')[0]
    nchk = tok in nstr
    cchk = (cp == d['col'])
    tchk = (tdp == d['td'])
    if tchk: t3_td_match += 1
    if nchk and cchk and tchk: t3_match += 1
    P('T3 chosen_td=' + fmt(td_used) + ' name_ptr=' + fmt(nva) + ' name=' + repr(nstr) + ' token=' + tok + ' name_check=' + ('MATCH' if nchk else 'MISMATCH') + ' col_check=' + ('MATCH' if cchk else 'MISMATCH'))
    if name == 'FreeForAll':
        P('T3 POSITIVE_CONTROL FreeForAll name contains Initializer and FreeForAll=' + str('Initializer' in nstr and 'FreeForAll' in nstr))

vas = [decl[n]['vt'] for n in NAMES if decl[n] is not None]
pairs = [(pe_dwords[n][0], pe_dwords[n][1]) for n in NAMES if n in pe_dwords]
uniq_va, uniq_pairs = len(set(vas)), len(set(pairs))
coll_va = sorted(v for v in set(vas) if vas.count(v) > 1)
coll_pairs = [p for p in set(pairs) if pairs.count(p) > 1]
P('T4 vtable_va count=' + str(len(vas)) + ' unique=' + str(uniq_va))
P('T4 dword_pair count=' + str(len(pairs)) + ' unique=' + str(uniq_pairs))
P('T4 va_collisions=' + repr(coll_va) + ' pair_collisions=' + repr(coll_pairs))
region8 = {n: (rd(decl[n]['vt'], 8) or b'\0'*8) for n in NAMES if decl[n] is not None}
hams = []
ks = list(region8.keys())
for i in range(len(ks)):
    for j in range(i+1, len(ks)):
        hams.append((ks[i], ks[j], sum(1 for a,b in zip(region8[ks[i]], region8[ks[j]]) if a != b)))
P('T4 pairwise_hamming8 count=' + str(len(hams)))
P('T4 pairwise_hamming8=' + ','.join(a+'|'+b+'='+str(h) for a,b,h in hams))
zero = [(a,b) for a,b,h in hams if h == 0]
P('T4 byte_identical_pairs=' + repr(zero))
P('T4 any_two_byte_identical=' + str(len(zero) > 0))

h2 = (uniq_va < len(vas)) or (uniq_pairs < len(pairs))
h3 = (t2_match < len(NAMES))
verdict = 'H2' if h2 else ('H3' if h3 else ('H1' if t1_ok == len(NAMES) and t3_match == len(NAMES) else 'AMBIGUOUS'))
P('T5 verdict=' + verdict)
P('T5 byte_backed_classes=' + ','.join(n for n in NAMES if n in pe_dwords and pe_dwords[n][0]==decl[n]['vf'][0] and pe_dwords[n][1]==decl[n]['vf'][1] and pe_dwords[n][2]==decl[n]['col']))
P('T5 mismatch_classes=' + ','.join(n for n in NAMES if n not in pe_dwords or not (pe_dwords[n][0]==decl[n]['vf'][0] and pe_dwords[n][1]==decl[n]['vf'][1] and pe_dwords[n][2]==decl[n]['col'])))
P('T5 distinct_vtables=' + str(uniq_va == len(vas) and uniq_pairs == len(pairs) and not zero))
P('T5 exact_addresses=' + ','.join(n + ':' + fmt(decl[n]['vt']) + '/' + fmt(decl[n]['td']) + '/' + fmt(decl[n]['col']) for n in NAMES if decl[n] is not None))
P('T5 static_scope: PE bytes give one 2-slot initializer vtable per mangled class; mangled RTTI names name the template parameter. Runtime construction or gameplay role is not inferable from bytes')

try:
    import capstone
    md = capstone.Cs(capstone.CS_ARCH_X86, capstone.CS_MODE_32)
    md.detail = False
    P('CTRL capstone_version=' + str(getattr(capstone, '__version__', 'unknown')))
    seen = set()
    for n in NAMES:
        if decl[n] is None: continue
        for vf in decl[n]['vf']:
            if vf in seen: continue
            seen.add(vf)
            b = rd(vf, 64)
            if not b:
                P('CTRL disasm vf=' + fmt(vf) + ' UNAVAILABLE'); continue
            ins = list(itertools.islice(md.disasm(b, vf), 3))
            P('CTRL disasm vf=' + fmt(vf) + ' first3=' + ' | '.join(i.mnemonic+' '+i.op_str for i in ins))
except Exception as e:
    P('CTRL capstone_ERROR ' + repr(e))

vf_targets = set()
for n in NAMES:
    if decl[n] is not None: vf_targets.update(decl[n]['vf'])
vt_targets = set(decl[n]['vt'] for n in NAMES if decl[n] is not None)
td_targets = set(decl[n]['td'] for n in NAMES if decl[n] is not None)
found_vf, found_vt, found_td, found_neg = {}, {}, {}, None
rows = 0
th = hashlib.sha256()
with open(TSV, 'rb') as f:
    for line in f:
        rows += 1
        th.update(line)
        cols = line.rstrip(b'\n').split(b'\t', 3)
        if not cols: continue
        try:
            s = cols[0].strip().decode('ascii').lower()
            if s.startswith('0x'): s = s[2:]
            av = int(s, 16)
        except Exception:
            continue
        if av in vf_targets and av not in found_vf:
            found_vf[av] = cols[1].decode('ascii','replace').strip() if len(cols)>1 else ''
        if av in vt_targets and av not in found_vt: found_vt[av] = rows
        if av in td_targets and av not in found_td: found_td[av] = rows
        if av == 0xDEADBEEF: found_neg = rows
P('CTRL insn.tsv rows=' + str(rows) + ' sha256_16=' + th.hexdigest()[:16])
P('CTRL vfunc addresses found in insn.tsv=' + str(len(found_vf)) + '/' + str(len(vf_targets)))
for vf in sorted(vf_targets):
    bf = found_vf.get(vf)
    peb = rd(vf, 8)
    pehex = peb.hex() if peb else ''
    tsvhex = bf.replace(' ','').lower() if bf else ''
    P('CTRL vf=' + fmt(vf) + ' insn_bytes=' + repr(bf) + ' pe8=' + pehex + ' prefix_match=' + str(bool(tsvhex and pehex.startswith(tsvhex[:16]))))
P('CTRL vtable VAs present as instruction addresses=' + repr(sorted(found_vt)) + ' expected_none')
P('CTRL type_descriptor VAs present as instruction addresses=' + repr(sorted(found_td)) + ' expected_none')
P('CTRL negative_control 0xDEADBEEF found_row=' + repr(found_neg))

bh = hashlib.sha256()
with open(BIN, 'rb') as f:
    for chunk in iter(lambda: f.read(1<<20), b''): bh.update(chunk)
P('SELFCHECK sha256_16 insn.tsv=' + th.hexdigest()[:16])
P('SELFCHECK sha256_16 gamemd.exe=' + bh.hexdigest()[:16])
P('SELFCHECK insn.tsv expected_rows=1392706 actual=' + str(rows) + ' ' + ('PASS' if rows==1392706 else 'FAIL'))
P('SELFCHECK backtick_count=BTPLACEHOLDER CR_count=CRPLACEHOLDER')
P('SELFCHECK LINECOUNT_PLACEHOLDER')
P('SELFCHECK T1_symbol_match=' + str(t1_ok) + '/' + str(len(NAMES)) + ' ' + ('PASS' if t1_ok==len(NAMES) else 'FAIL'))
P('SELFCHECK T2_PE_match=' + str(t2_match) + '/' + str(len(NAMES)) + ' ' + ('PASS' if t2_match==len(NAMES) else 'FAIL'))
P('SELFCHECK T3_RTTI_td_chain=' + str(t3_td_match) + '/' + str(len(NAMES)) + ' name_check=' + str(t3_match) + '/' + str(len(NAMES)))
P('SELFCHECK T4_distinct va=' + str(uniq_va) + '/' + str(len(vas)) + ' pair=' + str(uniq_pairs) + '/' + str(len(pairs)) + ' ' + ('PASS' if uniq_va==len(vas) and uniq_pairs==len(pairs) else 'FAIL'))

tmp = '\n'.join(L) + '\n'
bt = chr(96)
bc, cc, total = tmp.count(bt), tmp.count(chr(13)), len(L)
L = [x.replace('BTPLACEHOLDER', str(bc)).replace('CRPLACEHOLDER', str(cc)).replace('LINECOUNT_PLACEHOLDER', 'output_line_count='+str(total)) for x in L]
out = '\n'.join(L) + '\n'
assert chr(96) not in out and chr(13) not in out
with open(OUT, 'w', encoding='utf-8', newline='\n') as f: f.write(out)
sys.stdout.write(out)
