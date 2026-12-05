#!/usr/bin/env python3
import os, io, json, hashlib, struct, re
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r323/cardA_slot/result.txt"
IMAGE_BASE = 0x400000
VTAS = (0x7E4E78, 0x7E4DB8)
DISPATCH_SITES = ((0x59AAAF, 8), (0x59AC02, 8), (0x7096E4, 8), (0x70975D, 0x3C8))
STORE_SITES = (0x59AA1F, 0x70960D)
FAKE = 0x7EAFD
EXPECT_TSV_HASH = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_PE_HASH = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_SYM_HASH = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
EXPECT_ROWS = 1392706
EXPECT_SYMBOLS = 988

out = []
def emit(s=""):
    out.append(str(s))

def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def pe_to_offset(rva, sections):
    for s in sections:
        va, vsize, praw, rsize = s[1], s[2], s[3], s[4]
        if va <= rva < va + max(vsize, rsize):
            delta = rva - va
            if delta < rsize:
                return praw + delta
    return None

def pe_sections(data):
    peoff = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, peoff + 6)[0]
    optsize = struct.unpack_from("<H", data, peoff + 20)[0]
    secoff = peoff + 24 + optsize
    secs = []
    for i in range(nsec):
        o = secoff + 40 * i
        name = data[o:o+8].rstrip(b"\0").decode("ascii", "replace")
        vsize, va, rsize, praw = struct.unpack_from("<IIII", data, o + 8)
        secs.append((name, va, vsize, praw, rsize))
    return secs

def read_dwords(data, off, limit):
    vals = []
    for i in range(0, limit, 4):
        if off + i + 4 > len(data):
            break
        v = struct.unpack_from("<I", data, off + i)[0]
        if v == 0:
            break
        vals.append(v)
    return vals

def parse_va(v):
    if isinstance(v, int):
        return v
    return int(str(v), 16)

def class_matches(c, vta):
    try:
        return parse_va(c.get("vtable_va", -1)) == vta
    except Exception:
        return False

# --- corpus reads; TSV is streamed exactly once ---
tsv_hash = sha256(TSV)
pe_hash = sha256(PE)
sym_hash = sha256(SYM)
symbols = json.load(open(SYM, "r", encoding="utf-8"))
classes = symbols["classes"]
pe_data = open(PE, "rb").read()
peoff = struct.unpack_from("<I", pe_data, 0x3C)[0]
pe_ib = struct.unpack_from("<I", pe_data, peoff + 24 + 28)[0]
sections = pe_sections(pe_data)

entry_addrs = set()
entry_rows = {}
fake_hits = 0
fake_re = re.compile(r"(?:^|[\s,;\[\]()])" + format(FAKE, "x") + r"(?:$|[\s,;\[\]()])", re.I)
row_count = 0
with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for line in f:
        row_count += 1
        parts = line.rstrip("\n").split("\t")
        if len(parts) < 4:
            continue
        try:
            addr = int(parts[0], 16)
        except ValueError:
            continue
        if addr not in entry_rows:
            entry_rows[addr] = (parts[1], parts[2], "\t".join(parts[3:]))
        if addr in (0x59AAAF, 0x59AC02, 0x7096E4, 0x70975D, 0x59AA1F, 0x70960D):
            entry_addrs.add(addr)
        if fake_re.search(line):
            fake_hits += 1

md = Cs(CS_ARCH_X86, CS_MODE_32)
md.detail = True

def decode8(addr):
    if addr not in entry_rows:
        return "NO_ENTRY"
    hexb = entry_rows[addr][0]
    code = bytes.fromhex(hexb)
    lines = []
    for ins in md.disasm(code, addr, count=8):
        writes_ecx = any(op.type == 1 and op.reg == 8 for op in ins.operands_write) if hasattr(ins, "operands_write") else False
        try:
            regs_write = ins.regs_write
            from capstone.x86_const import X86_REG_ECX
            writes_ecx = X86_REG_ECX in regs_write
        except Exception:
            pass
        mark = " WRITES_ECX" if writes_ecx else ""
        if ins.mnemonic.startswith("ret"):
            mark += " RET"
        lines.append("    %08x  %-20s %-8s %s%s" % (ins.address, ins.bytes.hex(), ins.mnemonic, ins.op_str, mark))
    return "\n".join(lines)

emit("R323 CARD A VTABLE SLOT IDENTITY - STATIC EVIDENCE")
emit("Corpus: %s" % TSV)
emit("Corpus: %s" % PE)
emit("Corpus: %s" % SYM)
emit("No runtime execution, no object identity claim; RTTI class identity is static metadata only.")
emit()
emit("=== CORPUS CONTROLS ===")
emit("TSV sha256 %s expected %s pass=%s" % (tsv_hash, EXPECT_TSV_HASH, tsv_hash == EXPECT_TSV_HASH))
emit("TSV rows %d expected %d pass=%s" % (row_count, EXPECT_ROWS, row_count == EXPECT_ROWS))
emit("PE sha256 %s expected %s pass=%s" % (pe_hash, EXPECT_PE_HASH, pe_hash == EXPECT_PE_HASH))
emit("SYM sha256 %s expected %s pass=%s" % (sym_hash, EXPECT_SYM_HASH, sym_hash == EXPECT_SYM_HASH))
emit("SYM symbol count %d expected %d pass=%s" % (len(classes), EXPECT_SYMBOLS, len(classes) == EXPECT_SYMBOLS))
emit("IMAGEBASE %s expected 0x400000 pass=%s" % (hex(pe_ib), pe_ib == IMAGE_BASE))
emit("FAKE address 0x%x exact-token TSV hits %d expected 0 pass=%s" % (FAKE, fake_hits, fake_hits == 0))
emit("Dispatch-site TSV rows:")
for site, off in list(DISPATCH_SITES) + [(s, 0) for s in STORE_SITES]:
    if site in entry_rows:
        b, m, a = entry_rows[site]
        emit("  0x%x bytes=%s mnemonic=%s assembly=%s" % (site, b, m, a))
    else:
        emit("  0x%x NO_ENTRY" % site)
emit()

emit("=== VTABLE PE BYTES AND SLOT ENUMERATION ===")
vtab = {}
for vta in VTAS:
    rva = vta - IMAGE_BASE
    off = pe_to_offset(rva, sections)
    raw = pe_data[off:off+64]
    slots = read_dwords(pe_data, off, 256)
    vtab[vta] = {"offset": off, "raw": raw, "slots": slots}
    emit("VA 0x%x RVA 0x%x FILE_OFFSET 0x%x" % (vta, rva, off))
    emit("RAW64 %s" % raw.hex())
    emit("SLOT_COUNT %d FIRST_ZERO_BYTE_OFFSET 0x%x" % (len(slots), len(slots) * 4))
    for i, v in enumerate(slots):
        emit("  slot[%d] byte_offset=0x%x value=0x%x tsv_entry=%s" % (i, i * 4, v, v in entry_rows))
    for byteoff, label in ((8, "+8"), (0x3C8, "+0x3c8")):
        if off + byteoff + 4 <= len(pe_data):
            val = struct.unpack_from("<I", pe_data, off + byteoff)[0]
            if byteoff < len(slots) * 4:
                emit("  %s byte_offset=0x%x value=0x%x PRESENT slot_index=%d tsv_entry=%s" % (label, byteoff, val, byteoff // 4, val in entry_rows))
            else:
                emit("  %s byte_offset=0x%x value_at_bytes=0x%x OUT_OF_RANGE slot_count=%d" % (label, byteoff, val, len(slots)))
        else:
            emit("  %s byte_offset=0x%x OUT_OF_FILE" % (label, byteoff))
    emit()

emit("=== SYMBOLS.JSON CLASS MATCHES AND EXACT SLOT COMPARISON ===")
class_by_vta = {}
for name, c in classes.items():
    if not isinstance(c, dict):
        continue
    for vta in VTAS:
        if class_matches(c, vta):
            class_by_vta.setdefault(vta, []).append((name, c))
            vf = [parse_va(x) for x in c.get("vfuncs", [])]
            pe_slots = vtab[vta]["slots"]
            emit("VA 0x%x class=%s" % (vta, name))
            emit("  name=%s" % c.get("name"))
            emit("  vtable_va=%s" % c.get("vtable_va"))
            emit("  type_descriptor_va=%s" % c.get("type_descriptor_va"))
            emit("  col_va=%s" % c.get("col_va"))
            emit("  vfunc_count=%s" % c.get("vfunc_count"))
            emit("  bases=%s" % json.dumps(c.get("bases", [])))
            emit("  vfuncs=%s" % json.dumps([hex(x) for x in vf]))
            emit("  pe_slots=%s" % json.dumps([hex(x) for x in pe_slots]))
            emit("  exact_list_equal=%s" % (vf == pe_slots))
emit("PE anchor 0x7e4e78 first dword 0x%x expected 0x477b10 pass=%s" % (vtab[0x7E4E78]["slots"][0], vtab[0x7E4E78]["slots"][0] == 0x477B10))
emit("PE anchor 0x7e4db8 first dword 0x%x expected 0x478630 pass=%s" % (vtab[0x7E4DB8]["slots"][0], vtab[0x7E4DB8]["slots"][0] == 0x478630))
emit()

emit("=== UNIQUE PE DWORD TARGETS: TSV ENTRY AND FIRST-EIGHT-INSTRUCTION DECODE ===")
all_targets = sorted(set(vtab[0x7E4E78]["slots"]) | set(vtab[0x7E4DB8]["slots"]))
for target in all_targets:
    present = target in entry_rows
    emit("TARGET 0x%x TSV_ENTRY=%s" % (target, present))
    if present:
        b, m, a = entry_rows[target]
        emit("  FIRST_ROW bytes=%s mnemonic=%s assembly=%s" % (b, m, a))
        emit("  DECODE_FIRST_8 detail=True:")
        emit(decode8(target))
emit()

emit("=== DISPATCH SITE RESOLUTION ===")
for site, off in DISPATCH_SITES:
    hits = []
    for vta in VTAS:
        if off < len(vtab[vta]["slots"]) * 4:
            tgt = vtab[vta]["slots"][off // 4]
        else:
            tgt = None
        hits.append((vta, tgt))
    emit("SITE 0x%x operand_byte_offset=0x%x" % (site, off))
    for vta, tgt in hits:
        if tgt is None:
            emit("  vtable 0x%x OUT_OF_RANGE" % vta)
            continue
        names = [n for n, c in class_by_vta.get(vta, []) if any(parse_va(x) == tgt for x in c.get("vfuncs", []))]
        vfunc_names = []
        for n, c in class_by_vta.get(vta, []):
            for i, x in enumerate(c.get("vfuncs", [])):
                if parse_va(x) == tgt:
                    vfunc_names.append("class=%s index=%d" % (n, i))
        emit("  vtable 0x%x target=0x%x tsv_entry=%s named_classes=%s named_vfuncs=%s" % (vta, tgt, tgt in entry_rows, json.dumps(names), json.dumps(vfunc_names)))
    emit()

n78 = len(class_by_vta.get(0x7E4E78, []))
match78 = any([parse_va(x) for x in c.get("vfuncs", [])] == vtab[0x7E4E78]["slots"] for _, c in class_by_vta.get(0x7E4E78, []))
p8_targets = []
for site, off in DISPATCH_SITES:
    if off == 8:
        p8_targets.append(vtab[0x7E4E78]["slots"][off // 4])
p8_ok = all(t in entry_rows for t in p8_targets)
h1 = match78 and p8_ok
v78_3c8 = 0x3C8 >= len(vtab[0x7E4E78]["slots"]) * 4
vdb8_3c8 = 0x3C8 >= len(vtab[0x7E4DB8]["slots"]) * 4
emit("=== VERDICT ===")
emit("FINAL %s" % ("H1" if h1 else "H2"))
emit("BASIS symbols_7e4e78_count=%d exact_pe_symbols_match=%s plus8_targets=%s plus8_all_tsv_entries=%s" % (n78, match78, json.dumps([hex(x) for x in p8_targets]), p8_ok))
emit("PLUS_0X3C8_CLASSIFICATION 0x7e4e78=%s 0x7e4db8=%s" % ("OUT_OF_RANGE" if v78_3c8 else "IN_RANGE", "OUT_OF_RANGE" if vdb8_3c8 else "IN_RANGE"))
if not h1:
    emit("H2_REASON PE/symbols mismatch or missing TSV entry for +8 target; see exact checks above.")

text = "\n".join(out) + "\n"
assert "\r" not in text and chr(96) not in text
open(OUT, "w", encoding="utf-8", newline="\n").write(text)
print("WROTE", OUT, "BYTES", len(text.encode("utf-8")), "LINES", text.count("\n"))
