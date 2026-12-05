#!/usr/bin/env python3
# R323X Card B evidence: absolute indirect dispatch cells in band 0x7e1100-0x7e1400
# Single-pass TSV stream, bounded PE reads, symbols.json static mapping only.
import os, re, sys, json, struct, hashlib, collections
import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PEF = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r323/cardX_B/result.txt")
LO, HI = 0x7e1100, 0x7e1400
TARGETS = [0x665fe8, 0x66607d, 0x477be0, 0x477db0]
FAKES   = [0x665fe9, 0x66607e, 0x477be1, 0x477db1]
TSET, FSET = set(TARGETS), set(FAKES)

def h6(v): return "0x%06x" % v

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for c in iter(lambda: f.read(1 << 20), b""):
            h.update(c)
    return h.hexdigest()

abs_re = re.compile(r"^dword\s+ptr\s*\[\s*(0x[0-9a-fA-F]+)\s*\]$")
mem_re = re.compile(r"dword\s+ptr\s*\[")
reg_re = re.compile(r"^(eax|ebx|ecx|edx|esi|edi|ebp|esp|eip|ax|bx|cx|dx)$", re.I)

lines = []
def emit(s=""):
    lines.append(str(s))

# ---- hashes ----
h_tsv, h_pe, h_sym = sha256(TSV), sha256(PEF), sha256(SYM)

# ---- PE ----
pe = pefile.PE(PEF, fast_load=True)
IB = pe.OPTIONAL_HEADER.ImageBase

def read_va(va, n):
    rva = va - IB
    if rva < 0:
        return b"", None
    for s in pe.sections:
        if s.VirtualAddress <= rva < s.VirtualAddress + s.Misc_VirtualSize:
            off = s.PointerToRawData + (rva - s.VirtualAddress)
            data = pe.get_data(rva, n)
            return data if data else b"", off
    return b"", None

# ---- single TSV stream ----
total_rows = 0
addr_band_rows = 0            # instruction address in band
addr_band_cls = collections.Counter()
addr_band_samples = []
cell_sites = 0                # indirect call/jmp reading absolute cell in band
cell_rows = []                # per-site records
cells = collections.Counter()
mnemonic_counts = collections.Counter()

with open(TSV, "r", errors="replace") as f:
    for line in f:
        total_rows += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        addr_s, bts, mn, op = parts[0], parts[1], parts[2], parts[3]
        try:
            addr = int(addr_s, 16)
        except ValueError:
            continue
        is_indirect = (mn in ("call", "jmp"))
        if not is_indirect:
            continue
        mnemonic_counts[mn] += 1
        # item 1: instruction address in band
        if LO <= addr <= HI:
            addr_band_rows += 1
            m = abs_re.match(op)
            if m:
                cls = "absolute_dword_ptr"
            elif mem_re.search(op):
                cls = "register_based_memory"
            elif reg_re.match(op.strip()):
                cls = "bare_register"
            else:
                cls = "other"
            addr_band_cls[cls] += 1
            if len(addr_band_samples) < 10:
                addr_band_samples.append((addr_s, bts, mn, op, cls))
        # item 2: absolute dword-ptr operand whose cell VA is in band
        m = abs_re.match(op)
        if m:
            cva = int(m.group(1), 16)
            if LO <= cva <= HI:
                cell_sites += 1
                cells[cva] += 1
                raw, off = read_va(cva, 4)
                le32 = int.from_bytes(raw, "little") if len(raw) == 4 else None
                cell_rows.append((addr_s, bts, mn, op, cva, off, raw.hex(), le32))

# equality aggregation
target_hits, fake_hits = [], []
for rec in cell_rows:
    le32 = rec[7]
    if le32 is None:
        continue
    for t in TARGETS:
        if le32 == t:
            target_hits.append((rec[0], h6(rec[4]), h6(t)))
    for t in FAKES:
        if le32 == t:
            fake_hits.append((rec[0], h6(rec[4]), h6(t)))

# ---- output ----
emit("R323X CARD B EVIDENCE")
emit("band = " + h6(LO) + ".." + h6(HI))
emit("")
emit("=== CONTROLS: CORPUS HASHES AND ROW COUNT ===")
emit("insn.tsv  sha256 = " + h_tsv + "  expected = 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e  match = " + str(h_tsv == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"))
emit("gamemd.exe sha256 = " + h_pe + "  expected = 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476  match = " + str(h_pe == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"))
emit("symbols.json sha256 = " + h_sym + "  expected = 4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688  match = " + str(h_sym == "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"))
emit("total TSV rows = " + str(total_rows) + "  expected = 1392706  match = " + str(total_rows == 1392706))
emit("image_base = " + h6(IB))
emit("")
emit("=== ITEM 1: INDIRECT CALL/JMP WITH INSTRUCTION ADDRESS IN BAND ===")
emit("count = " + str(addr_band_rows))
emit("classification counts: " + repr(dict(addr_band_cls)))
for s in addr_band_samples:
    emit("  addr=" + s[0] + " bytes=" + s[1] + " mn=" + s[2] + " op=" + s[3] + " cls=" + s[4])
emit("note: band lies in PE .rdata (non-executable); zero instruction addresses expected")
emit("")
emit("=== ITEM 2: ABSOLUTE DWORD PTR INDIRECT SITES READING CELL IN BAND ===")
emit("total call/jmp rows in corpus = " + str(sum(mnemonic_counts.values())) + " " + repr(dict(mnemonic_counts)))
emit("absolute band-cell indirect sites = " + str(cell_sites))
emit("distinct absolute cell VAs = " + str(len(cells)))
emit("columns: instr_addr bytes mnemonic operands cell_va file_off raw4_le32 le32_value")
for rec in cell_rows:
    a, b, mn, op, cva, off, rh, le32 = rec
    emit("  " + a + " " + b + " " + mn + " " + op + " cell=" + h6(cva) +
         " off=" + (h6(off) if off else "NA") + " raw4=" + rh +
         " le32=" + (h6(le32) if le32 is not None else "NA"))
emit("")
emit("=== ITEM 2b: EQUALITY AGAINST TARGETS AND FAKE CONTROLS ===")
emit("targets = " + ",".join(h6(x) for x in TARGETS))
emit("fakes   = " + ",".join(h6(x) for x in FAKES))
emit("target equalities = " + str(len(target_hits)) + " " + repr(target_hits))
emit("fake equalities   = " + str(len(fake_hits)) + " " + repr(fake_hits))
emit("negative control (fake equalities must be zero): " + ("PASS" if len(fake_hits) == 0 else "FAIL"))
emit("")
emit("=== ITEM 3: 32-BYTE PE ANCHORS PER DISTINCT CELL VA ===")
any_anchor_hit = []
for cva in sorted(cells):
    raw, off = read_va(cva, 32)
    dwords = [int.from_bytes(raw[i:i+4], "little") for i in range(0, 32, 4)] if len(raw) >= 32 else []
    hits = [h6(d) for d in dwords if d in TSET]
    fhit = [h6(d) for d in dwords if d in FSET]
    if hits or fhit:
        any_anchor_hit.append((h6(cva), hits, fhit))
    emit("  " + h6(cva) + " off=" + (h6(off) if off else "NA") +
         " bytes=" + raw.hex() +
         " dwords=" + ",".join(h6(d) for d in dwords) +
         " read_count=" + str(cells[cva]) +
         " target_hits=" + repr(hits) + " fake_hits=" + repr(fhit))
emit("anchors with any target/fake dword = " + str(len(any_anchor_hit)) + " " + repr(any_anchor_hit))
emit("")
emit("=== ITEM 4: SYMBOLS.JSON STATIC MAPPING OVERLAP WITH OBSERVED CELLS ===")
sym = json.load(open(SYM, "r"))
classes = sym.get("classes", {})
cellset = set(cells)

def pv(s):
    if not isinstance(s, str):
        return None
    try:
        return int(s, 16)
    except ValueError:
        return None

overlaps = []
for name, v in classes.items():
    vfcount = v.get("vfunc_count", 0)
    matched = []
    for fld in ("vtable_va", "col_va", "type_descriptor_va"):
        va = pv(v.get(fld))
        if va is not None and va in cellset:
            matched.append(fld + "=" + h6(va))
    vtable = pv(v.get("vtable_va"))
    if vtable is not None:
        for i in range(int(vfcount or 0)):
            slot = vtable + 4 * i
            if slot in cellset:
                matched.append("vtable_slot" + str(i) + "=" + h6(slot))
    for u in v.get("vfuncs", []):
        va = pv(u)
        if va is not None and va in cellset:
            matched.append("vfunc=" + h6(va))
    if matched:
        overlaps.append((name, vfcount, matched))
emit("classes total = " + str(len(classes)))
emit("classes overlapping observed cells = " + str(len(overlaps)))
for name, vfcount, matched in overlaps:
    emit("  class=" + name + " vfunc_count=" + str(vfcount) + " matched=" + repr(matched))
emit("no runtime identity claim; symbols mapping only")
emit("")
emit("=== VERDICT ===")
if addr_band_rows > 0:
    emit("instruction-address-band rows present: " + str(addr_band_rows))
if cell_sites == 0:
    emit("VERDICT = H3")
    emit("reason: no absolute dword-ptr indirect sites read a cell in the band")
elif len(target_hits) == 0 and len(any_anchor_hit) == 0 and len(overlaps) == 0:
    emit("VERDICT = H2")
    emit("reason: " + str(cell_sites) + " absolute band-cell dispatch sites across " + str(len(cells)) +
         " distinct cells; zero raw LE32 target equalities, zero 32-byte-anchor target/fake dwords, zero symbols class/vfunc overlaps")
elif len(target_hits) > 0 or len(any_anchor_hit) > 0 or len(overlaps) > 0:
    emit("VERDICT = H1")
    emit("reason: target equality or symbols binding observed")
else:
    emit("VERDICT = UNRESOLVED")
emit("")
emit("=== POSITIVE / NEGATIVE CONTROLS ===")
emit("positive control: corpus hashes and row count all match expected = " +
     str(all([h_tsv == "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
              h_pe == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
              h_sym == "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688",
              total_rows == 1392706])))
emit("negative control: fake equalities = " + str(len(fake_hits)) + " (must be 0)")
emit("negative control: instruction-address-band rows = " + str(addr_band_rows) + " (data section)")

text = "\n".join(lines) + "\n"
# enforce LF only, zero CR and zero backtick in all emitted output
text = text.replace("\r", "").replace(chr(96), "")
with open(OUT, "w", newline="\n") as f:
    f.write(text)
print("wrote", OUT, "bytes", len(text.encode("utf-8")), "lines", len(lines))
print("VERDICT:", [l for l in lines if l.startswith("VERDICT =")])
print("cell_sites", cell_sites, "distinct", len(cells), "target_hits", len(target_hits),
      "fake_hits", len(fake_hits), "anchor_hits", len(any_anchor_hit), "sym_overlaps", len(overlaps))
