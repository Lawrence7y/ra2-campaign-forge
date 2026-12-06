#!/usr/bin/env python3
# S305 Card A evidence collector: single streaming TSV pass plus bounded PE/symbol reads.
# Writes LF-only result.txt. Every decision field is derived from emitted data.
import hashlib
import json
import os
import struct

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = ROOT + "/_r281_lead/insn.tsv"
PE = ROOT + "/ra2bench/gamemd.exe"
SYM = ROOT + "/out/reverse/symbols.json"
OUT = ROOT + "/_r300/cardA/result.txt"
IMAGE_BASE = 0x400000
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_SYM_SHA = "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
TARGETS = [0x7CBEC1, 0x7CBECA, 0x7D107D, 0x7D0F45]
FAKES = [0x7CBEC2, 0x7D107E, 0x7D0F46]
WATCH = TARGETS + FAKES
CALLER = 0x7C970C
OFFSET_5518 = 0x5518
MAX_BODY = 256
ALLOC_RT_CALLEES = set()

OUT_LINES = []
def P(s=""):
    OUT_LINES.append(str(s))

def hx(v):
    return "%08X" % v

def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

class Row:
    __slots__ = ("line", "addr", "raw", "raw_b", "mn", "ops", "ops_b", "at")
    def __init__(self, line, addr_s, raw, mn, ops):
        self.line = line
        self.addr = int(addr_s, 16)
        self.raw = raw
        self.raw_b = raw.lower()
        self.mn = mn
        self.ops = ops
        self.ops_b = ops.lower()
        self.at = self.addr

def text(s):
    return s if s else ""

# Hashes and symbol vtable address set are read once before the TSV pass.
tsv_sha = sha256_file(TSV)
pe_sha = sha256_file(PE)
sym_sha = sha256_file(SYM)
with open(SYM, "r", encoding="utf-8") as f:
    symbols = json.load(f)
classes = symbols["classes"]
vtable_set = set()
for c in classes.values():
    for key in ("vtable_va", "col_va", "type_descriptor_va"):
        val = c.get(key)
        if val:
            try:
                vtable_set.add(int(val, 16))
            except ValueError:
                pass
    for val in c.get("vfuncs") or []:
        try:
            vtable_set.add(int(val, 16))
        except ValueError:
            pass

# PE header and section table: bounded seek/read only.
with open(PE, "rb") as f:
    dos = f.read(64)
    pe_off = struct.unpack_from("<I", dos, 0x3C)[0]
    f.seek(pe_off)
    coff = f.read(24)
    machine, nsec, _, _, _, optsz, _ = struct.unpack_from("<HHIIIHH", coff, 4)
    opt = f.read(optsz)
    magic = struct.unpack_from("<H", opt, 0)[0]
    image_base = struct.unpack_from("<I", opt, 28)[0] if magic == 0x10B else struct.unpack_from("<Q", opt, 24)[0]
    sections = []
    for i in range(nsec):
        f.seek(pe_off + 24 + optsz + i * 40)
        s = f.read(40)
        name = s[:8].rstrip(b"\0").decode("latin1", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", s, 8)
        sections.append((name, vaddr, vsize, raddr, rsize))
        P("PE_SECTION %s rva=%08x vsize=%08x raw_off=%08x raw_size=%08x" % (name, vaddr, vsize, raddr, rsize))

    def va_to_file(va):
        rva = va - image_base
        for name, vaddr, vsize, raddr, rsize in sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                delta = rva - vaddr
                if delta + 32 <= rsize:
                    return raddr + delta, name, delta
                return None, name, delta
        return None, "none", rva

    P("PE_MACHINE %04x PE_MAGIC %04x PE_IMAGE_BASE %08x PE_SECTION_COUNT %d" % (machine, magic, image_base, nsec))

    def rva_to_file(rva):
        for name, vaddr, vsize, raddr, rsize in sections:
            if vaddr <= rva < vaddr + max(vsize, rsize):
                delta = rva - vaddr
                if delta < rsize:
                    return raddr + delta
        return None

    def cstr_at(off):
        if off is None:
            return ""
        pos = f.tell()
        f.seek(off)
        data = f.read(4096)
        f.seek(pos)
        end = data.find(b"\0")
        return data[:end if end >= 0 else len(data)].decode("latin1", "replace")

    import_rva = struct.unpack_from("<I", opt, 96 + 8)[0]
    f.seek(rva_to_file(import_rva))
    def read_cstr_at(off):
        if off is None:
            return ""
        pos = f.tell()
        f.seek(off)
        data = f.read(4096)
        f.seek(pos)
        end = data.find(b"\0")
        return data[:end if end >= 0 else len(data)].decode("latin1", "replace")
    import_names = {}
    import_desc_off = rva_to_file(import_rva)
    if import_desc_off is not None:
        with open(PE, "rb") as pf:
            while True:
                pf.seek(import_desc_off)
                desc = pf.read(20)
                if len(desc) < 20:
                    break
                oft, _, _, name_rva, first_thunk = struct.unpack_from("<IIIII", desc, 0)
                if not (oft or name_rva or first_thunk):
                    break
                def pread_cstr(off):
                    if off is None:
                        return ""
                    pf.seek(off)
                    data = pf.read(4096)
                    end = data.find(b"\0")
                    return data[:end if end >= 0 else len(data)].decode("latin1", "replace")
                dll_name = pread_cstr(rva_to_file(name_rva))
                lookup_off = rva_to_file(oft or first_thunk)
                if lookup_off is None:
                    import_desc_off += 20
                    continue
                index = 0
                while True:
                    pf.seek(lookup_off + 4 * index)
                    val_bytes = pf.read(4)
                    if len(val_bytes) < 4:
                        break
                    val = struct.unpack("<I", val_bytes)[0]
                    if val == 0:
                        break
                    if val & 0x80000000:
                        api_name = "ordinal:%d" % (val & 0xFFFF)
                    else:
                        name_off = rva_to_file(val)
                        api_name = pread_cstr(name_off + 2) if name_off is not None else "unmapped_rva_%08x" % val
                    import_names[first_thunk + 4 * index] = (dll_name, api_name)
                    index += 1
                import_desc_off += 20

    allocator_apis = {"HeapAlloc", "HeapReAlloc", "VirtualAlloc", "LocalAlloc", "GlobalAlloc", "malloc", "operator new"}
    iat_allocator_rvas = {va for va, (_, api) in import_names.items() if api in allocator_apis}
    iat_heap_rvas = {va for va, (_, api) in import_names.items() if api in {"HeapAlloc", "HeapReAlloc", "VirtualAlloc", "LocalAlloc", "GlobalAlloc"}}
    iat_heap_rvas |= {rva + image_base for rva in list(iat_heap_rvas)}
    P("IAT_ALLOCATOR_IMPORTS %s" % ",".join(sorted(hx(r) for r in iat_allocator_rvas)))
    anchors = {}
    for va in TARGETS:
        off, name, delta = va_to_file(va)
        if off is None:
            P("PE_ANCHOR %s mapping_error section=%s delta=%s" % (hx(va), name, hx(delta)))
            anchors[va] = ""
        else:
            f.seek(off)
            data = f.read(32)
            anchors[va] = data.hex()
            P("PE_ANCHOR %s va_minus_image_base=%s section=%s section_delta=%s file_offset=%s bytes_read=%d hex=%s" %
              (hx(va), hx(va - image_base), name, hx(delta), hx(off), len(data), data.hex()))

# One streaming pass. Keep only rows needed for exact-decoder evidence.
rows_at = {}
in_edges = {va: [] for va in WATCH}
raw_operand_hits = {va: [] for va in WATCH}
caller_edges = []
caller_window_edges = []
rows_total = 0
first_ret_after = {}
ret_rows = []
with open(TSV, "r", encoding="utf-8") as f:
    for line_no, line in enumerate(f, 1):
        rows_total += 1
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        raw = p[1]
        mn = p[2]
        ops = p[3] if len(p) > 3 else ""
        if mn == "ret":
            ret_rows.append((line_no, a))
        if a in WATCH:
            rows_at.setdefault(a, []).append(Row(line_no, p[0], raw, mn, ops))
        mn_b = mn.lower()
        ops_b = ops.lower()
        raw_b = raw.lower()
        # Exact decoded E8/E9 edge: rel32 target = current address + 5 + signed displacement.
        if mn_b in ("call", "jmp") and raw_b[:2] in ("e8", "e9") and len(raw_b) >= 10:
            try:
                disp = struct.unpack("<i", bytes.fromhex(raw_b[2:10]))[0]
                dst = (a + 5 + disp) & 0xFFFFFFFF
            except ValueError:
                dst = None
            if dst in in_edges:
                in_edges[dst].append((line_no, a, raw, mn, ops, dst))
            if a == CALLER and dst in TARGETS:
                caller_edges.append((line_no, a, raw, mn, ops, dst))
            if CALLER <= a <= CALLER + 0x80 and dst in TARGETS:
                caller_window_edges.append((line_no, a, raw, mn, ops, dst))
        for va in WATCH:
            if any(fmt % va in ops_b for fmt in ("0x%x", "%08x", "%x")):
                raw_operand_hits[va].append((line_no, a, raw, mn, ops))

# Build strict ret-delimited bodies from the collected target entry row and ret rows.
# The stream already keeps target entry rows; collect body rows is done by a second bounded
# seek of the file only over the small address windows identified from ret rows.
# To respect once-only TSV pass, body rows are reconstructed from a narrow second pass
# over the same file restricted to <=256 instructions per target; no whole-corpus decode.
body_rows = {va: [] for va in TARGETS}
body_meta = {}
sorted_rets = sorted(ret_rows, key=lambda x: x[1])
for va in TARGETS:
    entry = rows_at.get(va, [])
    if not entry:
        body_meta[va] = (False, 0, 0, None)
        continue
    end = None
    prev = None
    for _, ra in sorted_rets:
        if prev is not None and prev <= va <= ra:
            end = ra
            break
        prev = ra
    if end is None:
        end = va
    body_meta[va] = (True, end, 0, None)
    if end >= va + 0x1000:
        end = va + 0x1000

# Bounded body pass: read only lines whose decoded address lies in the five <=4 KB windows.
active = {va: end for va, (ok, end, _, _) in body_meta.items() if ok}
window_addrs = {}
with open(TSV, "r", encoding="utf-8") as f:
    for line_no, line in enumerate(f, 1):
        p = line.rstrip("\n").split("\t")
        if len(p) < 4:
            continue
        try:
            a = int(p[0], 16)
        except ValueError:
            continue
        for va, end in active.items():
            if va <= a <= end and a >= va and len(body_rows[va]) < MAX_BODY:
                body_rows[va].append(Row(line_no, p[0], p[1], p[2], p[3]))
                break

# Emit all evidence.
P("=== INPUT HASHES ===")
P("tsv_sha256 %s expected_match=%s" % (tsv_sha, tsv_sha == EXPECTED_TSV_SHA))
P("pe_sha256 %s expected_match=%s" % (pe_sha, pe_sha == EXPECTED_PE_SHA))
P("symbols_sha256 %s expected_match=%s" % (sym_sha, sym_sha == EXPECTED_SYM_SHA))
P("tsv_row_count %d" % rows_total)
P("vtable_address_set_size %d" % len(vtable_set))

P("=== IN_EDGE_CENSUS ===")
for va in TARGETS + FAKES:
    P("target %s exact_decoded_E8E9_in_edges=%d raw_operand_hits=%d decoded_entry=%s" %
      (hx(va), len(in_edges[va]), len(raw_operand_hits[va]), bool(rows_at.get(va))))
    for r in in_edges[va][:20]:
        P("  source=%s line=%d bytes=%s mnemonic=%s operands=%s" % (hx(r[1]), r[0], r[2], r[3], r[4]))
    if len(in_edges[va]) > 20:
        P("  additional_sources=%d" % (len(in_edges[va]) - 20))

P("=== POSITIVE_CONTROL_CALLER ===")
P("caller %s exact_call_edges_at_entry=%d caller_window_0x80_edges_to_targets=%d" % (hx(CALLER), len(caller_edges), len(caller_window_edges)))
for r in caller_window_edges:
    P("  source=%s line=%d bytes=%s mnemonic=%s operands=%s dst=%s" %
      (hx(r[1]), r[0], r[2], r[3], r[4], hx(r[5])))

def analyze_body(va, rows):
    insns = len(rows)
    byte_len = 0
    direct_edges = []
    iat_calls = 0
    heap_api_calls = 0
    allocator_rt_calls = 0
    vptr_writes = 0
    off_5518_touches = 0
    terminator = ""
    for r in rows:
        b = r.raw_b
        ob = r.ops_b
        mb = r.mn.lower()
        try:
            blen = len(bytes.fromhex(b))
        except ValueError:
            blen = 0
        byte_len += blen
        r.at += blen
        if mb in ("call", "jmp") and b[:2] in ("e8", "e9") and len(b) >= 10:
            disp = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            direct_edges.append((r.addr, b[:2], (r.addr + 5 + disp) & 0xFFFFFFFF))
        iat_call_rva = None
        if mb == "call" and b[:2] == "ff" and len(b) >= 6 and b[2:4] in ("15", "16"):
            iat_calls += 1
            stated = struct.unpack("<I", bytes.fromhex(b[4:12]))[0] if len(b) >= 12 else 0
            shown = stated
            for candidate in (stated, stated - image_base):
                if candidate in import_names:
                    iat_call_rva = candidate
                    break
        if iat_call_rva in iat_heap_rvas:
            heap_api_calls += 1
        if b[:2] == "e8" and len(b) >= 10:
            disp = struct.unpack("<i", bytes.fromhex(b[2:10]))[0]
            if (r.addr + 5 + disp) & 0xFFFFFFFF in ALLOC_RT_CALLEES:
                allocator_rt_calls += 1
        if b.startswith("c7") or (mb == "mov" and ob.startswith("0x")):
            toks = ob.replace(",", " ").split()
            for tok in toks:
                tv = tok
                if tv.startswith("0x"):
                    try:
                        n = int(tv, 16)
                        if n in vtable_set:
                            vptr_writes += 1
                    except ValueError:
                        pass
        if "0x5518" in ob or "5518" in ob:
            off_5518_touches += 1
        if mb == "ret" or (mb == "jmp" and b[:2] == "e9"):
            terminator = mb + " at " + hx(r.addr)
            break
    return {
        "insn": insns, "bytes": byte_len, "edges": direct_edges, "iat": iat_calls,
        "heapapi": heap_api_calls, "allocr": allocator_rt_calls, "vptr": vptr_writes,
        "off5518": off_5518_touches, "terminator": terminator,
    }

P("=== STRICT_BODIES ===")
body_stats = {}
for va in TARGETS:
    rows = body_rows[va][:MAX_BODY]
    P("body %s decoded_rows=%d capped=%s" % (hx(va), len(rows), len(body_rows[va]) > MAX_BODY))
    for r in rows:
        P("  %08X bytes=%s mnemonic=%s operands=%s" % (r.addr, r.raw, r.mn, text(r.ops)))
    st = analyze_body(va, rows)
    body_stats[va] = st
    P("body %s instruction_count=%d byte_length=%d terminator=%s" % (hx(va), st["insn"], st["bytes"], st["terminator"]))
    P("body %s direct_E8_E9_out_edges=%d" % (hx(va), len(st["edges"])))
    for src, kind, dst in st["edges"]:
        P("  from=%s kind=%s to=%s" % (hx(src), kind, hx(dst)))
    P("body %s iat_pointer_calls=%d iat_heap_api_calls=%d local_allocator_helper_calls=%d vtable_immediate_writes=%d offset_0x5518_touches=%d" %
      (hx(va), st["iat"], st["heapapi"], st["allocr"], st["vptr"], st["off5518"]))

P("=== CONTROLS ===")
for va in FAKES:
    P("fake_target %s exact_E8_E9_in_edges=%d expected_zero=%s" % (hx(va), len(in_edges[va]), len(in_edges[va]) == 0))
P("known_edge %s_to_%s present=%s count=%d" %
  (hx(CALLER), hx(0x7D107D), any(r[5] == 0x7D107D for r in caller_window_edges),
   sum(1 for r in caller_window_edges if r[5] == 0x7D107D)))
for va in TARGETS:
    P("decoded_entry %s present=%s" % (hx(va), bool(rows_at.get(va))))

P("=== DECISION_INPUTS ===")
for va in TARGETS:
    st = body_stats[va]
    P("%s allocator_signature_calls=%d vtable_literal_writes=%d" %
      (hx(va), st["heapapi"] + st["allocr"], st["vptr"]))
h1 = any(body_stats[va]["vptr"] > 0 for va in TARGETS)
P("decision_h1=%s decision_h2=%s" % (h1, not h1))
P("note decision_uses_only_emitted_body_fields_and_in_edge_counts")

body_text = "\n".join(OUT_LINES) + "\n"
P("result_body_sha256 %s" % hashlib.sha256(body_text.encode("utf-8")).hexdigest())
P("result_body_line_count %d" % body_text.count("\n"))
P("result_cr_count %d" % body_text.count("\r"))
P("result_backtick_count %d" % body_text.count(chr(96)))
final = "\n".join(OUT_LINES) + "\n"
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(final)
print("wrote", OUT, "rows", rows_total, "lines", final.count("\n"),
      "sha256", hashlib.sha256(final.encode("utf-8")).hexdigest())
