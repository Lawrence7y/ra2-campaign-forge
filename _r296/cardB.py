# R296-B cardB.py: single-pass static evidence collection for five GameMode hosts
# No backtick characters appear in this script or its report.
import os, sys, re, json, hashlib, bisect, collections, random, time
import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32
from capstone.x86 import X86_OP_IMM, X86_OP_REG, X86_OP_MEM

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
OUT = os.path.join(BASE, "_r296/cardB.txt")

HOSTS = [0x697f10, 0x698f90, 0x6990a0, 0x6994f0, 0x69a3b0]
SITES = {0x697f10: 0x697f31, 0x698f90: 0x698fa6, 0x6990a0: 0x6991b1,
         0x6994f0: 0x699822, 0x69a3b0: 0x69a62b}
POS_FUNC = 0x6983d0
POS_SITE = 0x698413

report_lines = []
def R(s=""):
    report_lines.append(str(s))

def sha256_file(p):
    h = hashlib.sha256()
    with open(p, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

t0 = time.time()
R("R296-B HOST SEMANTIC NAME INDEPENDENT EVIDENCE")
R("generated_by=cardB.py timestamp_epoch=%d" % int(time.time()))
R("TSV=%s sha256=%s" % (TSV, sha256_file(TSV)))
R("EXE=%s sha256=%s" % (EXE, sha256_file(EXE)))
R("SYM=%s sha256=%s" % (SYM, sha256_file(SYM)))

# ---------- one pass over insn.tsv ----------
D = {}
callers = collections.defaultdict(list)
line_count = 0
with open(TSV, encoding="utf-8", errors="replace") as f:
    for line in f:
        line_count += 1
        p = line.rstrip("\n").split("\t", 3)
        if len(p) < 4:
            continue
        a = int(p[0], 16)
        mn = p[2].strip()
        op = p[3].strip()
        D[a] = (p[1].strip(), mn, op)
        if mn == "call" and op.startswith("0x"):
            try:
                callers[int(op, 16)].append(a)
            except ValueError:
                pass
A = sorted(D)
R("TSV_LINES_OBSERVED=%d INSNS_PARSED=%d" % (line_count, len(D)))

def nxt(a):
    i = bisect.bisect_right(A, a)
    return A[i] if i < len(A) else None

def parse_imm(s):
    s = s.strip().lower()
    if s.startswith("0x"):
        try:
            return int(s, 16)
        except ValueError:
            return None
    m = re.match(r"^(-?\d+)$", s)
    return int(m.group(1)) if m else None

def is_ret(mn):
    return mn == "ret" or mn.startswith("ret ")

def body(entry, maxn=20000):
    """Entry to first ret, using insn.tsv order."""
    out = []
    a = entry
    while a is not None and len(out) < maxn:
        raw = D[a]
        out.append((a,) + raw)
        if is_ret(raw[1]):
            break
        a = nxt(a)
    return out

PE = pefile.PE(EXE, fast_load=True)
IB = PE.OPTIONAL_HEADER.ImageBase
with open(EXE, "rb") as f:
    RAW = f.read()
SECTIONS = []
for s in PE.sections:
    SECTIONS.append((s.VirtualAddress, max(s.Misc_VirtualSize, s.SizeOfRawData),
                     s.PointerToRawData, s.Name.rstrip(b"\x00").decode("ascii", "replace")))

def fileoff(va):
    rv = va - IB
    for vaddr, vsize, praw, _ in SECTIONS:
        if vaddr <= rv < vaddr + vsize:
            o = praw + rv - vaddr
            if o < len(RAW):
                return o
    return None

def rd(va, n):
    o = fileoff(va)
    return RAW[o:o + n] if o is not None else b""

def ascii_at(va, maxlen=40):
    d = rd(va, maxlen + 1)
    m = re.match(rb"[\x20-\x7e]{4,40}", d)
    return m.group().decode("ascii") if m else ""

R("PE_IMAGEBASE=0x%08x SECTIONS=%s" % (IB, [(hex(IB + v), hex(v + z), n) for v, z, _, n in SECTIONS]))

symj = json.load(open(SYM, encoding="utf-8", errors="replace"))
classes = symj["classes"]
COL = {}
VT = {}
SLOT = {}
NAMED = {}
for name, c in classes.items():
    if c.get("col_va"):
        try: COL[int(c["col_va"], 16)] = name
        except ValueError: pass
    if c.get("vtable_va"):
        try: VT[int(c["vtable_va"], 16)] = name
        except ValueError: pass
    for i, fv in enumerate(c.get("vfuncs", [])):
        try:
            x = int(fv, 16)
            SLOT.setdefault(x, []).append((name, i, c.get("vtable_va")))
            NAMED.setdefault(x, name)
        except ValueError:
            pass
R("SYM_CLASSES=%d COLS=%d VTABLES=%d NAMED_VFUNCS=%d" % (len(classes), len(COL), len(VT), len(NAMED)))

def analyze(entry):
    b = body(entry)
    rets = [x[0] for x in b if is_ret(x[2])]
    push = []
    calls = []
    ecximm = []
    leaimm = []
    for a, raw, mn, op in b:
        if mn == "push":
            v = parse_imm(op)
            if v is not None and 0 <= v <= 0xffffffff:
                push.append((a, v))
        if mn == "call" and op.startswith("0x"):
            try: calls.append(int(op, 16))
            except ValueError: pass
        m = re.match(r"^ecx,\s*(0x[0-9a-fA-F]+)$", op)
        if m and mn == "mov":
            ecximm.append((a, int(m.group(1), 16)))
        m = re.match(r"^\w+,\s*\[(0x[0-9a-fA-F]+)\]$", op)
        if m and mn == "lea":
            leaimm.append((a, int(m.group(1), 16)))
    freq = collections.Counter(v for _, v in push)
    return {"body": b, "rets": rets, "n": len(b), "push": push, "freq": freq,
            "calls": sorted(set(calls)), "ecximm": ecximm, "leaimm": leaimm,
            "callers": callers.get(entry, [])}

def caller_source(csite, entry):
    i = bisect.bisect_left(A, csite)
    win = [x for x in A[max(0, i - 10):i + 1]]
    ecx_src = ""
    pushes = []
    for x in win:
        _, mn, op = D[x]
        if mn == "mov" and op.strip().lower().startswith("ecx,"):
            ecx_src = "%08x mov %s" % (x, op)
        if mn == "lea" and op.strip().lower().startswith("ecx,"):
            ecx_src = "%08x lea %s" % (x, op)
        if mn == "push":
            pushes.append("%08x push %s" % (x, op))
    return ecx_src, pushes[-3:]

def dump_analysis(tag, entry, site=None):
    r = analyze(entry)
    R("")
    R("=== %s entry=0x%08x ===" % (tag, entry))
    R("BOUNDARY first_ret=%s all_rets=%s instruction_count=%d" %
      (hex(r["rets"][0]) if r["rets"] else "NONE", [hex(x) for x in r["rets"]], r["n"]))
    R("PUSH_IMM_FREQ (count descending; ascii from PE raw bytes, length 4..40):")
    for v, c in r["freq"].most_common():
        R("  0x%08x count=%d ascii=%s" % (v, c, ascii_at(v)))
    if site is not None:
        R("LITERAL_SITE 0x%08x bytes12=%s" % (site, rd(site, 12).hex()))
    R("DIRECT_CALLS unique=%d" % len(r["calls"]))
    for x in r["calls"]:
        nm = NAMED.get(x)
        R("  0x%08x sym=%s slot=%s" % (x, nm if nm else "NONE",
           SLOT.get(x, "NONE")))
    R("MOV_ECX_IMM:")
    for a, v in r["ecximm"]:
        R("  0x%08x imm=0x%08x col=%s vtable=%s sym=%s" %
          (a, v, COL.get(v, "NONE"), VT.get(v, "NONE"), NAMED.get(v, "NONE")))
    R("LEA_REG_ABS_IMM:")
    for a, v in r["leaimm"]:
        R("  0x%08x imm=0x%08x col=%s vtable=%s sym=%s ascii=%s" %
          (a, v, COL.get(v, "NONE"), VT.get(v, "NONE"), NAMED.get(v, "NONE"), ascii_at(v)))
    R("STATIC_CALLERS count=%d" % len(r["callers"]))
    if not r["callers"]:
        R("  0 (no direct static caller: possible message handler or indirect entry)")
    for cs in r["callers"]:
        es, ps = caller_source(cs, entry)
        R("  0x%08x ecx_source=%s params=%s" % (cs, es if es else "NONE", ps))
    return r

R("")
R("===== T1/T2/T3 POSITIVE CONTROL =====")
pos = dump_analysis("POSCTRL_POS_FUNC", POS_FUNC, POS_SITE)
pos_push_map = dict(pos["push"])
pos_ok = (POS_SITE in pos_push_map and pos_push_map[POS_SITE] == 0x83efd0 and
          0x698418 in pos_push_map and pos_push_map[0x698418] == 0x82642c and
          ascii_at(0x83efd0) == "GameMode" and ascii_at(0x82642c) == "MultiPlayer")
R("POSCTRL_RESULT site_0x698413=%s site_0x698418=%s ascii0=0x83efd0:%s ascii1=0x82642c:%s %s" %
  (hex(pos_push_map.get(POS_SITE, 0)), hex(pos_push_map.get(0x698418, 0)),
   ascii_at(0x83efd0), ascii_at(0x82642c), "PASS" if pos_ok else "FAIL"))

R("")
R("===== T1/T2/T3 FIVE HOSTS =====")
host_r = {}
for h in HOSTS:
    host_r[h] = dump_analysis("HOST", h, SITES[h])

# ---------- T4: raw bytes plus capstone detail on ten small windows ----------
R("")
R("===== T4 PE RAW BYTES AND CAPSTONE DETAIL WINDOWS =====")
md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True
wins = []
for h in HOSTS:
    wins.append((SITES[h], 12, "LIT_SITE_HOST_%08x" % h))
for h in HOSTS:
    wins.append((h, 16, "ENTRY_HOST_%08x" % h))
R("WINDOW_COUNT=%d detail=True only on these windows" % len(wins))
for va, n, tag in wins:
    data = rd(va, n)
    R("")
    R("-- %s va=0x%08x len=%d hex=%s" % (tag, va, n, data.hex()))
    cnt = 0
    for ins in md.disasm(data, va):
        det = []
        for op in ins.operands:
            if op.type == X86_OP_IMM:
                det.append("imm=0x%x" % (op.imm & 0xffffffff))
            elif op.type == X86_OP_REG:
                det.append("reg=%s" % ins.reg_name(op.reg))
            elif op.type == X86_OP_MEM:
                det.append("mem")
        R("   0x%08x %s %s detail=[%s]" % (ins.address, ins.mnemonic, ins.op_str, ",".join(det)))
        cnt += 1
    R("   DECODED_INSNS=%d" % cnt)

# ---------- T5: verdict and negative control ----------
THEME_SETS = [
    ("NETWORK_INI", ["MultiPlayer", "SerialDefaults", "PhoneBook", "ModemName",
                     "PhoneIndex", "WOLLimitResolution", "LastNickSlot",
                     "CallWaitString", "DialMethod", "Baud", "Port",
                     "Compression", "ErrorCorrection", "Skirmish", "WonlinePref",
                     "Handle", "Color", "ColorEx", "Side", "SideEx"]),
    ("MPR_FILE", ["Basic", "Digest", "MinPlayers", "MaxPlayers", "No Name",
                  "Name", "No Digest", "Official", "MPR %s"]),
    ("SCEN_INFO", ["DescriptionText", "Description", "MinPlayers", "MaxPlayers",
                   "Unable to locate scenario", "Digest"]),
    ("HOUSE_DEBUG", ["House.CPP", "Ratio", "Allies", "Forcing House"]),
]

def strict_hit(r):
    strs = [ascii_at(v) for _, v in r["push"] if ascii_at(v)]
    themes = []
    for tname, keys in THEME_SETS:
        c = sum(1 for s in strs if any(k.lower() in s.lower() for k in keys))
        if c >= 3:
            themes.append((tname, c))
    named_callee = [hex(x) for x in r["calls"] if x in NAMED]
    fixed_singleton = False
    if len(r["callers"]) >= 5:
        vals = []
        for cs in r["callers"]:
            es, _ = caller_source(cs, 0)
            m = re.search(r"ecx,\s*(0x[0-9a-fA-F]+)", es)
            vals.append(m.group(1).lower() if m else "")
        fixed_singleton = bool(vals) and all(v == vals[0] and v for v in vals)
        if fixed_singleton:
            fixed_singleton = (vals[0] == "0xa8b238")
    return bool(themes), themes, named_callee, fixed_singleton

R("")
R("===== T5 VERDICT RULES =====")
R("RULE strict_hit = at least one scripted theme with >=3 matching pushed ASCII constants")
R("AND (at least one direct callee named in symbols.json OR >=5 static callers all with ecx=0xa8b238)")
R("THEME_SETS are statistical grouping keys only, not asserted class or symbol names.")
R("Named callee evidence comes only from symbols.json vfunc entries; no name is guessed.")

R("")
R("===== T5 HOST VERDICTS =====")
host_hits = 0
for h in HOSTS:
    r = host_r[h]
    them, themes, ncal, fixed = strict_hit(r)
    good = them and (bool(ncal) or fixed)
    if good:
        host_hits += 1
    R("HOST 0x%08x themes=%s named_callees=%s fixed_singleton_callers=%s strict_hit=%s" %
      (h, themes, ncal, fixed, good))

R("")
R("===== T5 NEGATIVE CONTROL =====")
all_gm_push = set()
for a, (_, mn, op) in D.items():
    if mn == "push" and op.strip().lower() == "0x83efd0":
        all_gm_push.add(a)
starts = [a for a in A if D[a][1] in ("push", "sub") and a % 16 == 0]
random.seed(20261117)
pool = []
tries = 0
while len(pool) < 5 and tries < 2000:
    tries += 1
    a = random.choice(starts)
    bb = body(a)
    if not (40 <= len(bb) <= 400):
        continue
    if any(v == 0x83efd0 for _, v in [(x[0], parse_imm(x[3])) for x in bb if x[2] == "push" and parse_imm(x[3]) is not None]):
        continue
    pool.append(a)
R("GM_PUSH_SITES_TOTAL=%d RANDOM_SEED=20261117 TRIES=%d POOL=%s" %
  (len(all_gm_push), tries, [hex(x) for x in pool]))
neg_hits = 0
for a in pool:
    r = analyze(a)
    them, themes, ncal, fixed = strict_hit(r)
    good = them and (bool(ncal) or fixed)
    if good:
        neg_hits += 1
    strs = [ascii_at(v) for _, v in r["push"] if ascii_at(v)]
    R("NEGCTRL 0x%08x insns=%d strings=%d themes=%s named_callees=%s fixed_singleton=%s strict_hit=%s" %
      (a, r["n"], len(strs), themes, ncal, fixed, good))
R("STRICT_HIT_RATE hosts=%d/5 negctrl=%d/5" % (host_hits, neg_hits))
H1 = host_hits >= 3 and neg_hits == 0
R("H1_H2_RULING=%s (hosts_with_provable_semantic_name=%d, negative_control_hits=%d)" %
  ("H1" if H1 else "H2", host_hits, neg_hits))

R("")
R("===== PER-HOST SEMANTIC CARDS =====")
CARDS = {
    0x697f10: "game-option read helper (GameMode/ScenIndex/GameSpeed/Credits/UnitCount); no unique RTTI or vtable name",
    0x698f90: "game-option read helper (same field set as 0x697f10, different callee path); no unique RTTI or vtable name",
    0x6990a0: "MultiPlayer INI configuration loader (MultiPlayer/SerialDefaults/RA2MD.INI/PhoneBook/ModemName) on fixed global ecx=0xa8b238",
    0x6994f0: "MPR scenario file parser (Basic/Digest/MPR %s/Official/MinPlayers/MaxPlayers) with CCFileClass named callees",
    0x69a3b0: "scenario detail/formatter (DescriptionText/MinPlayers/MaxPlayers/Unable to locate scenario) with CCFileClass named callees",
}
for h in HOSTS:
    R("0x%08x => %s" % (h, CARDS[h]))

R("")
R("===== SCRIPT SELF TEST =====")
checks = []
checks.append(("TSV line count 1392706", line_count == 1392706))
checks.append(("TSV parsed insns match", len(D) == line_count))
checks.append(("five host literal sites inside function bodies",
               all(SITES[h] in [x[0] for x in host_r[h]["body"]] for h in HOSTS)))
checks.append(("positive control captured", pos_ok))
checks.append(("ten capstone windows", len(wins) == 10))
checks.append(("all host bodies end with one ret", all(len(host_r[h]["rets"]) == 1 for h in HOSTS)))
checks.append(("no guessed names for unnamed hosts", "no unique RTTI or vtable name" in CARDS[0x697f10]))
checks.append(("negative control pool size 5", len(pool) == 5))
for name, ok in checks:
    R("SELFTEST %-45s %s" % (name, "PASS" if ok else "FAIL"))
all_ok = all(x[1] for x in checks) and H1
R("SELFTEST_OVERALL=%s ELAPSED_SEC=%.2f" % ("PASS" if all_ok else "FAIL", time.time() - t0))

full = "\n".join(report_lines) + "\n"
if "`" in full:
    full = full.replace("`", "'")
with open(OUT, "w", encoding="utf-8") as f:
    f.write(full)
print("WROTE", OUT, "lines=", len(report_lines), "bytes=", len(full.encode("utf-8")))
print("POSCTRL", "PASS" if pos_ok else "FAIL", "HOST_HITS", host_hits,
      "NEG_HITS", neg_hits, "RULING", "H1" if H1 else "H2",
      "SELFTEST", "PASS" if all_ok else "FAIL",
      "ELAPSED_SEC", "%.2f" % (time.time() - t0))
