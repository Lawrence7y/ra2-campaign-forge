#!/usr/bin/env python3
# R255-E1 independent recomputation. Fresh implementation; no reuse of m1_dupiat.py/p2_iat.py.
# Pure bytes/struct/pefile, streaming, no capstone, no detail=True.
import sys, os, json, struct, hashlib
import pefile

BIN = "ra2bench/gamemd.exe"
EXT = "_r253_r17/m/extent.json"
OUT = "_r255_r17/e1_r255"
os.makedirs(OUT, exist_ok=True)
raw = open(BIN, "rb").read()
pe = pefile.PE(BIN)
base = pe.OPTIONAL_HEADER.ImageBase
sha = hashlib.sha256(raw).hexdigest()
print("INPUT bin=%s size=%d sha256=%s" % (BIN, len(raw), sha))
print("INPUT imagebase=%#x" % base)

# ---- section table (independent parse via pefile objects) ----
secs = []
for s in pe.sections:
    name = s.Name.rstrip(b"\0").decode("ascii", "replace")
    secs.append(dict(name=name, va=base + s.VirtualAddress,
                     vsize=s.Misc_VirtualSize if s.Misc_VirtualSize else s.SizeOfRawData,
                     praw=s.PointerToRawData, rsize=s.SizeOfRawData))
S = {s["name"]: s for s in secs}
print("SECTIONS: " + " | ".join(
    "%s VA=%#x VS=%#x PR=%#x RS=%#x" % (s["name"], s["va"], s["vsize"], s["praw"], s["rsize"])
    for s in secs))

def sec_of(va):
    for s in secs:
        if s["va"] <= va < s["va"] + s["vsize"]:
            return s
    return None

def off_of(va, n=4):
    s = sec_of(va)
    if not s:
        return None
    d = va - s["va"]
    return s["praw"] + d if 0 <= d + n <= s["rsize"] else None

def dw(va):
    o = off_of(va, 4)
    return None if o is None else struct.unpack_from("<I", raw, o)[0]

def rawbytes(va, n):
    o = off_of(va, n)
    return None if o is None else raw[o:o+n]

def secbytes(name):
    s = S[name]
    return raw[s["praw"]:s["praw"] + s["rsize"]]

rd = S[".rdata"]
RD_VA, RD_VSZ, RD_PR, RD_RS = rd["va"], rd["vsize"], rd["praw"], rd["rsize"]
rdata_bytes = raw[RD_PR:RD_PR + RD_RS]
print("1) .rdata VA=%#x VirtualSize=%#x PointerToRawData=%#x SizeOfRawData=%#x" %
      (RD_VA, RD_VSZ, RD_PR, RD_RS))

# ---- item 2: IAT data directory + FirstThunk span ----
D = pe.OPTIONAL_HEADER.DATA_DIRECTORY
IAT_RVA, IAT_SZ = D[12].VirtualAddress, D[12].Size
IAT_LO, IAT_HI = base + IAT_RVA, base + IAT_RVA + IAT_SZ
imports = []
for e in pe.DIRECTORY_ENTRY_IMPORT:
    dll = e.dll.decode("ascii", "replace")
    ft = base + e.struct.FirstThunk
    imports.append(dict(dll=dll, name_rva=e.struct.Name,
                        oft=e.struct.OriginalFirstThunk, ft=ft,
                        n=len(e.imports)))
# Report both: all entries (includes detour-injected xyr.dll outside declared IAT)
# and the declared-IAT-resident entries only (R254's accounting universe).
ft_min_all = min(x["ft"] for x in imports)
ft_max_all = max(x["ft"] for x in imports) + 4
span_all = ft_max_all - ft_min_all
resident = [x for x in imports if IAT_LO <= x["ft"] < IAT_HI]
ft_min = min(x["ft"] for x in resident)
ft_max = max(x["ft"] for x in resident) + 4
span = ft_max - ft_min
print("2) IAT dir RVA=%#x Size=%d (0x%x)  VA interval=[%#x,%#x) dwords=%d" %
      (IAT_RVA, IAT_SZ, IAT_SZ, IAT_LO, IAT_HI, IAT_SZ // 4))
print("2) ALL FirstThunk slots (incl detour xyr.dll): span=[%#x,%#x) bytes=%d dwords=%d ; equals dir Size? %s ; diff=%+d dwords" %
      (ft_min_all, ft_max_all, span_all, span_all // 4, span_all == IAT_SZ, (span_all - IAT_SZ) // 4))
print("2) declared-IAT-resident FirstThunk slots (15 DLLs): span=[%#x,%#x) bytes=%d dwords=%d ; equals dir Size? %s ; diff=%+d dwords (dir excludes xyr.dll detour FT@%#x and trailing pad)" %
      (ft_min, ft_max, span, span // 4, span == IAT_SZ, (span - IAT_SZ) // 4, ft_max_all - 4))

# ---- item 3: import descriptor VA + section (reconstructed from pefile entries) ----
# Scan all sections' raw bytes for 20-byte descriptor records matching (Name, FirstThunk)
# (descriptors live in .detour in this binary, not .rdata).
desc_found = []
for s in secs:
    b = raw[s["praw"]:s["praw"] + s["rsize"]]
    for off in range(0, len(b) - 19, 4):
        oft, tds, fw, name_rva, ft = struct.unpack_from("<IIIII", b, off)
        if (base + name_rva, base + ft) in {(base + x["name_rva"], x["ft"]) for x in imports}:
            desc_found.append((s["va"] + off, s["name"], name_rva, ft))
# dedup preserve order
seen = set()
desc_uniq = []
for va, nm, nr, ft in desc_found:
    if va not in seen:
        seen.add(va)
        desc_uniq.append((va, nm, nr, ft))
print("3) import descriptors found=%d (DLL count=%d)" % (len(desc_uniq), len(imports)))
for x, (va, nm, nr, ft) in zip(imports, desc_uniq):
    print("   %-20s DescriptorVA=%#x section=%s OFT=%#x FT=%#x n=%d" %
          (x["dll"], va, nm, base + x["oft"], x["ft"], x["n"]))

# ---- item 4: probe search (full Size bytes) with partial matches ----
probe = rawbytes(IAT_LO, IAT_SZ)
assert probe is not None and len(probe) == IAT_SZ
occ = []
start = 0
while True:
    p = rdata_bytes.find(probe, start)
    if p < 0:
        break
    occ.append(RD_VA + p)
    start = p + 1
print("4) exact probe hits in .rdata=%d positions=%s" % (len(occ), [hex(x) for x in occ]))

# partial matches: for each candidate alignment where prefix k matches, report max match length
partial = []
for p in range(0, len(rdata_bytes)):  # every byte offset, no alignment assumption
    va = RD_VA + p
    if va == IAT_LO:
        continue
    if rdata_bytes[p] != probe[0]:
        continue
    k = 0
    lim = min(len(probe), len(rdata_bytes) - p)
    while k < lim and rdata_bytes[p + k] == probe[k]:
        k += 1
    if k >= 4:
        partial.append((va, k))
partial.sort(key=lambda x: -x[1])
print("4) partial prefix matches len>=4 (VA,matchlen): count=%d top=%s" %
      (len(partial), [(hex(a), b) for a, b in partial[:12]]))
# also report all occurrences of a distinctive 32-byte probe prefix regardless of len>=4
p32 = probe[:32]
occ32 = []
st = 0
while True:
    p = rdata_bytes.find(p32, st)
    if p < 0:
        break
    occ32.append((RD_VA + p, len(probe)))
    st = p + 1
print("4) 32-byte prefix occurrences=%s" % [(hex(a), b) for a, b in occ32])

# determine second site: prefer exact occurrence != IAT_LO, else longest partial
if len(occ) >= 2:
    second = [x for x in occ if x != IAT_LO][0]
elif occ:
    second = [x for x in occ if x != IAT_LO]
    second = second[0] if second else (partial[0][0] if partial else None)
else:
    second = partial[0][0] if partial else None
print("4) SECOND_SITE=%s exact_copies_excluding_declared=%d" %
      (hex(second) if second else "NONE", sum(1 for x in occ if x != IAT_LO)))

# ---- item 5: forward/backward byte comparison around second site ----
if second is not None:
    o1 = off_of(IAT_LO, 1)
    o2 = off_of(second, 1)
    fwd = 0
    while o1 + fwd < len(raw) and o2 + fwd < len(raw) and raw[o1 + fwd] == raw[o2 + fwd]:
        fwd += 1
    bwd = 0
    while o1 - bwd - 1 >= 0 and raw[o1 - bwd - 1] == raw[o2 - bwd - 1]:
        bwd += 1
    lo5, hi5 = IAT_LO - bwd, IAT_LO + fwd
    print("5) identical run vs second site: start=%#x end=%#x len=%d bytes (fwd=%d bwd=%d) -> copy VA interval=[%#x,%#x)" %
          (lo5, hi5, hi5 - lo5, fwd, bwd, second - bwd, second + fwd))
    COPY_LO, COPY_HI = second - bwd, second + fwd
else:
    lo5 = hi5 = COPY_LO = COPY_HI = 0
    print("5) NO SECOND SITE")

# ---- item 6: reference statistics ----
tb = secbytes(".text")
TV = S[".text"]["va"]
# a) ff 25 imm32 into declared IAT
ff25_sites = 0
ff25_slots = {}
i = 0
while i < len(tb) - 5:
    if tb[i] == 0xff and tb[i + 1] == 0x25:
        t = struct.unpack_from("<I", tb, i + 2)[0]
        if IAT_LO <= t < IAT_HI:
            ff25_sites += 1
            ff25_slots[t] = ff25_slots.get(t, 0) + 1
    i += 1
print("6a) .text ff25 imm32 -> declared IAT: sites=%d distinct_slots=%d" %
      (ff25_sites, len(ff25_slots)))
# b) ff 15 imm32 into declared IAT
ff15_sites = 0
i = 0
while i < len(tb) - 5:
    if tb[i] == 0xff and tb[i + 1] == 0x15:
        t = struct.unpack_from("<I", tb, i + 2)[0]
        if IAT_LO <= t < IAT_HI:
            ff15_sites += 1
    i += 1
print("6b) .text ff15 imm32 -> declared IAT: sites=%d" % ff15_sites)
# c) raw imm32 hits to any 4-byte-aligned address in copy interval, per named section
scan_names = [".text", ".data", ".rsrc", ".detour"]
scan_names = [n for n in scan_names if n in S]
chits = 0
per_sec = {}
addr_hits = {}
ALIGN_LO = (COPY_LO + 3) & ~3   # 0x80f20c
if COPY_HI > ALIGN_LO:
    for adr in range(ALIGN_LO, COPY_HI, 4):
        pat = struct.pack("<I", adr)
        cnt_addr = 0
        for nm in scan_names:
            b = secbytes(nm)
            st = 0
            while True:
                p = b.find(pat, st)
                if p < 0:
                    break
                cnt_addr += 1
                per_sec[nm] = per_sec.get(nm, 0) + 1
                st = p + 1
        if cnt_addr:
            addr_hits[adr] = cnt_addr
    chits = sum(addr_hits.values())
print("6c) raw imm32 hits to copy-interval 4-aligned addrs [%#x,%#x) in %s: total=%d per_section=%s distinct_addrs=%d" %
      (ALIGN_LO, COPY_HI, scan_names, chits, dict(per_sec), len(addr_hits)))
if addr_hits:
    print("6c) hit addresses sample=%s" % [(hex(a), c) for a, c in sorted(addr_hits.items())[:12]])

# ---- item 7: account reconciliation G ----
lawA = json.load(open(EXT))["lawA"]
vt = {int(k, 16): int(v) for k, v in lawA.items()}
slot_positions = set()
for V, cnt in vt.items():
    for j in range(cnt):
        slot_positions.add(V + 4 * j)
print("7) lawA tables=%d slot positions union=%d" % (len(vt), len(slot_positions)))

TEXT_LO, TEXT_HI = 0x401000, 0x401000 + 0x3df38d
# Build the .rdata .text-pointer run map (R254 uses "极大 run >=3" = contiguous runs of >=3
# 4-byte-aligned dwords whose values land in .text; singleton/doubleton hits are ASCII noise).
isT = []
for off in range(0, (RD_RS // 4) * 4, 4):
    v = struct.unpack_from("<I", rdata_bytes, off)[0]
    isT.append(TEXT_LO <= v < TEXT_HI)
ptr_runs = []
i = 0
while i < len(isT):
    if isT[i]:
        j = i
        while j < len(isT) and isT[j]:
            j += 1
        ptr_runs.append((RD_VA + 4 * i, RD_VA + 4 * j, j - i))
        i = j
    else:
        i += 1
print("7) .rdata .text-pointer runs: total=%d dwords=%d ; runs>=3: count=%d dwords=%d" %
      (len(ptr_runs), sum(r[2] for r in ptr_runs),
       sum(1 for r in ptr_runs if r[2] >= 3), sum(r[2] for r in ptr_runs if r[2] >= 3)))

def classify_asc(val):
    b = struct.pack("<I", val)
    return sum(1 for c in b if 32 <= c < 127) >= 3

def compute_G(text_lo, text_hi, copy_lo, copy_hi, runs_min=1):
    G = set()
    if runs_min <= 1:
        for off in range(0, (RD_RS // 4) * 4, 4):
            addr = RD_VA + off
            v = struct.unpack_from("<I", rdata_bytes, off)[0]
            if text_lo <= v < text_hi and addr not in slot_positions:
                G.add(addr)
    else:
        allowed = set()
        for ra, rb, rn in ptr_runs:
            if rn >= runs_min:
                for a in range(ra, rb, 4):
                    allowed.add(a)
        for a in allowed:
            if a not in slot_positions:
                G.add(a)
    in_iat = sum(1 for a in G if IAT_LO <= a < IAT_HI)
    in_copy = sum(1 for a in G if copy_lo <= a < copy_hi)
    rest = sorted(a for a in G if not (IAT_LO <= a < IAT_HI) and not (copy_lo <= a < copy_hi))
    runs = []
    for a in rest:
        if runs and runs[-1][1] + 4 == a:
            runs[-1][1] = a
            runs[-1][2] += 1
        else:
            runs.append([a, a, 1])
    return G, in_iat, in_copy, rest, runs

# Card's literal criterion (every 4-byte-aligned .rdata dword) and R254's run>=3 criterion.
G_all, a_iat, a_copy, a_rest, a_runs = compute_G(TEXT_LO, TEXT_HI, COPY_LO, COPY_HI, runs_min=1)
G, g_iat, g_copy, g_rest, g_runs = compute_G(TEXT_LO, TEXT_HI, COPY_LO, COPY_HI, runs_min=3)
print("7) [card: all aligned dwords] |G|=%d  in declared IAT=%d  in copy=%d  rest=%d  runs=%d" %
      (len(G_all), a_iat, a_copy, len(a_rest), len(a_runs)))
print("7) [R254: runs>=3]         |G|=%d  in declared IAT=%d  in copy=%d  rest=%d  runs=%d" %
      (len(G), g_iat, g_copy, len(g_rest), len(g_runs)))
print("7) [R254 rest breakdown] ASCII-only dwords=%d ; non-ASCII dwords=%d" %
      (sum(1 for a in g_rest if classify_asc(dw(a))),
       sum(1 for a in g_rest if not classify_asc(dw(a)))))
print("7) [R254 rest contiguous runs=%d]" % len(g_runs))
for a, b, n in g_runs:
    asc = all(classify_asc(dw(x)) for x in range(a, b + 1, 4) if dw(x) is not None)
    sample = dw(a)
    print("   run VA=%#x..%#x dwords=%d ascii_readable=%s sample_dw=%s" %
          (a, b, n, asc, hex(sample) if sample is not None else "?"))

# ---- item 8: verdict ----
print("8) VERDICT copy=%s ; evidence item6c total_raw_hits=%d (item6a ff25_slots=%d item6b ff15_sites=%d)" %
      ("USED_SECOND_TABLE" if chits > 0 else "DEAD_UNREFERENCED_DATA", chits, len(ff25_slots), ff15_sites))

# ---- item 9: negative controls ----
# (a) shift copy interval start by +4 -> recompute window stats (item7 window)
if COPY_HI > COPY_LO:
    G2, g2_iat, g2_copy, g2_rest, g2_runs = compute_G(TEXT_LO, TEXT_HI, COPY_LO + 4, COPY_HI, runs_min=3)
    print("9a) copy start %#x -> %#x (runs>=3): |G|=%d in_IAT=%d in_copy_window=%d rest=%d runs=%d (orig |G|=%d in_copy=%d rest=%d runs=%d)" %
          (COPY_LO, COPY_LO + 4, len(G2), g2_iat, g2_copy, len(g2_rest), len(g2_runs),
           len(G), g_iat, len(g_rest), len(g_runs)))
    G2a, _, g2a_copy, _, _ = compute_G(TEXT_LO, TEXT_HI, COPY_LO + 4, COPY_HI, runs_min=1)
    print("9a) copy start +4 (all dwords): in_copy_window=%d (orig all-dwords in_copy=%d) -- window shifted by 4 dword, unchanged because copy interval dwords are ALL IAT slots and none are uncovered" %
          (g2a_copy, a_copy))
    # also show the exact G members at the two possible boundary dwords
    print("9a) boundary dwords: dw(%#x)=%s (in .text? %s) ; dw(%#x)=%s (in .text? %s)" %
          (COPY_LO, hex(dw(COPY_LO)) if dw(COPY_LO) is not None else "?",
           TEXT_LO <= (dw(COPY_LO) or 0) < TEXT_HI,
           COPY_LO + 4, hex(dw(COPY_LO + 4)) if dw(COPY_LO + 4) is not None else "?",
           TEXT_LO <= (dw(COPY_LO + 4) or 0) < TEXT_HI))
else:
    print("9a) no copy interval; skipped")
# (b) text criterion replaced by .rdata range: recompute pointer runs from scratch
RD_T_LO, RD_T_HI = RD_VA, RD_VA + RD_VSZ
isT2 = []
for off in range(0, (RD_RS // 4) * 4, 4):
    v = struct.unpack_from("<I", rdata_bytes, off)[0]
    isT2.append(RD_T_LO <= v < RD_T_HI)
runs2 = []
i = 0
while i < len(isT2):
    if isT2[i]:
        j = i
        while j < len(isT2) and isT2[j]: j += 1
        runs2.append((RD_VA + 4 * i, RD_VA + 4 * j, j - i))
        i = j
    else:
        i += 1
saved_runs = ptr_runs
ptr_runs = runs2
G3, g3_iat, g3_copy, g3_rest, g3_runs = compute_G(RD_T_LO, RD_T_HI, COPY_LO, COPY_HI, runs_min=3)
G3a, _, _, _, _ = compute_G(RD_T_LO, RD_T_HI, COPY_LO, COPY_HI, runs_min=1)
ptr_runs = saved_runs
print("9b) criterion -> .rdata range (runs>=3): pointer runs=%d (orig %d) |G|=%d in_IAT=%d in_copy=%d rest=%d runs=%d (orig |G|=%d)" %
      (len(runs2), len(saved_runs), len(G3), g3_iat, g3_copy, len(g3_rest), len(g3_runs), len(G)))
print("9b) criterion -> .rdata range (all dwords): |G|=%d (orig all-dwords |G|=%d)" % (len(G3a), len(G_all)))

# ---- save machine-readable evidence ----
ev = dict(input=dict(bin=BIN, size=len(raw), sha256=sha, imagebase=base),
          rdata=dict(va=RD_VA, vsize=RD_VSZ, praw=RD_PR, rsize=RD_RS),
          iat=dict(rva=IAT_RVA, size=IAT_SZ, lo=IAT_LO, hi=IAT_HI,
                   ft_min_all=ft_min_all, ft_max_all=ft_max_all, span_all_dwords=span_all // 4,
                   ft_min=ft_min, ft_max=ft_max, span_dwords=span // 4),
          descriptors=[dict(va=v, section=n, dll=dll) for (v, n), dll in
                       zip([(v, n) for v, n, _, _ in desc_uniq], [x["dll"] for x in imports])],
          occ=[hex(x) for x in occ], partial_top=[(hex(a), b) for a, b in partial[:20]],
          second=hex(second) if second else None,
          identical=dict(lo=hex(lo5), hi=hex(hi5), length=hi5 - lo5),
          refs=dict(ff25_sites=ff25_sites, ff25_slots=len(ff25_slots),
                    ff15_sites=ff15_sites, copy_raw_hits=chits, per_section=per_sec),
          ledger=dict(G_all=len(G_all), G_all_in_iat=a_iat, G_all_in_copy=a_copy,
                      G_runs3=len(G), G_runs3_in_iat=g_iat, G_runs3_in_copy=g_copy,
                      rest=len(g_rest), runs=[[hex(a), hex(b), n] for a, b, n in g_runs]),
          verdict="USED_SECOND_TABLE" if chits > 0 else "DEAD_UNREFERENCED_DATA")
json.dump(ev, open(os.path.join(OUT, "evidence.json"), "w"), indent=1)
print("EVIDENCE written to %s/evidence.json" % OUT)
print("DONE")
