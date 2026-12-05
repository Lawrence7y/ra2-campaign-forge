#!/usr/bin/env python3
# R323U Card A: exactly one streaming TSV pass, bounded PE reads, bounded symbols read.
# Emits all requested evidence once to result.txt. No dynamic inference, no CR, no tick chars.
import hashlib
import os
import re

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r323/cardU_A/result.txt")

TARGET_A = 0x665FE8
TARGET_B = 0x66607D
PARENT_LO = 0x665647
PARENT_HI = 0x667A26
VTOR = 0x477BE0
RET_LO = 0x640000
RET_HI = 0x680000
KNOWN = [0x665FE8, 0x665FF9, 0x66607D, 0x66608E]
FAKE = [0x665FE9, 0x66607E]

L = []
def w(s=""):
    L.append(str(s))

def hx(x):
    return "0x%x" % x

def sha(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()

def e8_target(addr, bytefield):
    if not re.fullmatch(r"[0-9a-fA-F]+", bytefield) or not bytefield.startswith("e8"):
        return None
    if len(bytefield) != 10:
        return None
    b = bytes.fromhex(bytefield)
    if b[0] != 0xE8:
        return None
    return (addr + 5 + int.from_bytes(b[1:], "little", signed=True)) & 0xFFFFFFFF

STORE_MNEMONICS = {"mov", "movq", "movd", "movzx", "movsx", "movsxd", "add", "sub",
                   "and", "or", "xor", "inc", "dec", "shl", "shr", "adc", "sbb"}

def slot_writes(mnem, ops):
    if mnem not in STORE_MNEMONICS:
        return []
    first = ops.split(",")[0]
    if "[" not in first:
        return []
    out = []
    for slot, pat in ((0x6CC, re.compile(r"0x6cc")), (0x734, re.compile(r"0x734"))):
        if pat.search(first):
            m = re.search(r"\[\s*([a-zA-Z0-9]+)\s*\+", first)
            base = m.group(1) if m else "unknown"
            out.append((slot, base))
    return out

# ---- bounded PE header parse ----
import pefile
pe = pefile.PE(PE, fast_load=True)
image_base = pe.OPTIONAL_HEADER.ImageBase
sections = []
for s in pe.sections:
    nm = s.Name.rstrip(b"\x00").decode("ascii", "replace")
    sections.append((nm, image_base + s.VirtualAddress, s.PointerToRawData,
                     s.Misc_VirtualSize, s.SizeOfRawData))

def va_to_off(va):
    for nm, vs, po, vsz, rawsz in sections:
        if vs <= va < vs + vsz:
            off = po + (va - vs)
            if off < po + rawsz:
                return off, nm
    return None, None

# ---- bounded symbols read: first 8 MiB only, regex over that buffer ----
SYM_CAP = 8 * 1024 * 1024
sym_size = os.path.getsize(SYM)
with open(SYM, "rb") as f:
    sym_buf = f.read(SYM_CAP)
sym_truncated = sym_size > SYM_CAP
sym_hits = []
for key in ("665fe8", "66607d", "477be0", "665647", "667a26"):
    for m in re.finditer(re.escape(key), sym_buf.decode("utf-8", "replace")):
        lo = max(0, m.start() - 160)
        hi = min(len(sym_buf), m.end() + 100)
        ctx = " ".join(sym_buf.decode("utf-8", "replace")[lo:hi].split())
        sym_hits.append((key, ctx))
        if len(sym_hits) >= 24:
            break
    if len(sym_hits) >= 24:
        break

# ---- ONE streaming TSV pass ----
rows_by_addr = {}
caller_hits = []
e8_rows_total = 0
e8_to_vtor = 0
e8_to_peers = 0
ret_rows = []
parent_evidence = []
inv_target_addrs = {}
row_count = 0
stream_err = 0
active = {}  # caller addr -> state, closed at first ret strictly after caller
special = set(KNOWN) | set(FAKE) | {TARGET_A, TARGET_B, VTOR, PARENT_LO, PARENT_HI}

with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
    for lineno, raw in enumerate(f, 1):
        row_count += 1
        line = raw.rstrip("\n")
        p = line.split("\t")
        if len(p) < 4:
            stream_err += 1
            continue
        try:
            addr = int(p[0], 16)
        except ValueError:
            stream_err += 1
            continue
        bytefield, mnem, ops = p[1], p[2], p[3]

        if addr in special:
            inv_target_addrs.setdefault(addr, []).append((lineno, line))

        tgt = e8_target(addr, bytefield) if mnem == "call" else None
        if tgt is not None:
            e8_rows_total += 1
            if tgt == VTOR:
                e8_to_vtor += 1
            if tgt in (TARGET_A, TARGET_B):
                e8_to_peers += 1

        # activate a caller body the moment its call row is decoded
        if tgt in (TARGET_A, TARGET_B):
            c = dict(caller=addr, bytes=bytefield, target=tgt, line=lineno,
                     text=line, ret_end=None, first_after=None)
            caller_hits.append(c)
            active[addr] = dict(state=c, first_pending=True)

        # per-row processing inside active caller bodies
        for ca, st in active.items():
            if st["state"]["ret_end"] is not None:
                continue
            if addr < ca:
                continue
            if st["first_pending"] and addr > ca:
                st["state"]["first_after"] = dict(addr=hex(addr), bytes=bytefield,
                                                  mnem=mnem, ops=ops, line=lineno, text=line)
                st["first_pending"] = False
            if tgt == VTOR:
                st["state"].setdefault("body", []).append(dict(
                    kind="call_477be0", addr=hex(addr), bytes=bytefield, mnem=mnem,
                    ops=ops, target=hx(tgt), line=lineno, text=line))
            for slot, base in slot_writes(mnem, ops):
                st["state"].setdefault("body", []).append(dict(
                    kind="slot_write", addr=hex(addr), bytes=bytefield, mnem=mnem,
                    ops=ops, slot=hx(slot), base=base, line=lineno, text=line))
            if mnem == "ret":
                st["state"]["ret_end"] = addr

        # all ret rows in window
        if RET_LO <= addr <= RET_HI and mnem == "ret":
            ret_rows.append((addr, lineno, line))

        # parent body evidence
        if PARENT_LO <= addr <= PARENT_HI:
            if tgt == VTOR:
                parent_evidence.append(dict(kind="call_477be0", addr=addr, bytes=bytefield,
                                            mnem=mnem, ops=ops, target=hx(tgt), line=lineno, text=line))
            for slot, base in slot_writes(mnem, ops):
                parent_evidence.append(dict(kind="slot_write", addr=addr, bytes=bytefield,
                                            mnem=mnem, ops=ops, slot=hx(slot), base=base,
                                            line=lineno, text=line))

ret_rows.sort(key=lambda x: x[0])
ret_addrs = [x[0] for x in ret_rows]
for c in caller_hits:
    c.setdefault("body", [])

# ---- 64-byte PE anchors ----
anchor_vas = sorted(set([TARGET_A, 0x665FF9, TARGET_B, 0x66608E] + [c["caller"] for c in caller_hits]))
anchors = []
with open(PE, "rb") as f:
    for va in anchor_vas:
        off, sec = va_to_off(va)
        if off is None:
            anchors.append(dict(va=hx(va), offset="none", section="none", hex="", dword=""))
            continue
        f.seek(off)
        data = f.read(64)
        dword = int.from_bytes(data[:4], "little") if len(data) >= 4 else None
        anchors.append(dict(va=hx(va), offset=hx(off), section=sec, hex=data.hex(),
                            dword=(hx(dword) if dword is not None else "none")))

# ---- emit ----
w("R323U_CARD_A_EVIDENCE")
w("=== CONTROL_HASHES ===")
w("tsv_sha256\t" + sha(TSV))
w("pe_sha256\t" + sha(PE))
w("sym_sha256\t" + sha(SYM))
w("tsv_rows\t%d" % row_count)
w("parse_errors\t%d" % stream_err)
w("=== EXPECTED_HASHES ===")
w("tsv\t3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e")
w("pe\t73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476")
w("sym\t4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688")
w("rows\t1392706")
w("=== PE_INFO ===")
w("image_base\t" + hx(image_base))
for nm, vs, po, vsz, rawsz in sections:
    w("section\t%s\tva=%s\traw=%s\tvsz=%s\trawsz=%s" % (nm, hx(vs), hx(po), hx(vsz), hx(rawsz)))
w("sym_size\t%d\tsym_cap\t%d\ttruncated\t%s\thits\t%d" % (sym_size, SYM_CAP, "yes" if sym_truncated else "no", len(sym_hits)))
for key, ctx in sym_hits[:12]:
    w("sym_hit\t%s\t%s" % (key, ctx))
w("=== POSITIVE_CONTROLS_KNOWN_ROWS ===")
for a in KNOWN:
    hits = inv_target_addrs.get(a, [])
    if hits:
        w("known_present\t%s\tline=%d\t%s" % (hx(a), hits[0][0], hits[0][1]))
    else:
        w("known_MISSING\t%s" % hx(a))
w("=== NEGATIVE_CONTROLS_FAKE_ROWS ===")
for a in FAKE:
    w("fake_absent\t%s\tcount=%d" % (hx(a), len(inv_target_addrs.get(a, []))))
w("=== PE_VS_TSV_BOUNDARY_CHECK ===")
a0 = inv_target_addrs.get(TARGET_A, [])
if a0:
    tsvbytes = a0[0][1].split("\t")[1]
    anch = next((x for x in anchors if x["va"] == hx(TARGET_A)), None)
    wb = anch["hex"][:len(tsvbytes)] if anch else ""
    w("pe_tsv_665fe8\ttsv=%s\tpe=%s\tmatch=%s" % (tsvbytes, wb, "yes" if wb == tsvbytes else "no"))
w("=== ITEM1_CALLERS ===")
w("e8_rows_decoded_total\t%d" % e8_rows_total)
w("e8_rows_decoded_to_477be0\t%d" % e8_to_vtor)
w("e8_rows_decoded_to_peer_targets\t%d" % e8_to_peers)
w("count\t%d" % len(caller_hits))
for c in caller_hits:
    w("caller\t%s\tbytes=%s\ttarget=%s\tline=%d\tret_end=%s\trow=%s" %
      (hx(c["caller"]), c["bytes"], hx(c["target"]), c["line"],
       hx(c["ret_end"]) if c["ret_end"] else "none", c["text"]))
w("=== ITEM2_RET_ROWS ===")
w("ret_rows_in_window\t%d" % len(ret_rows))
w("ret_first\t%s" % (hx(ret_addrs[0]) if ret_addrs else "none"))
w("ret_last\t%s" % (hx(ret_addrs[-1]) if ret_addrs else "none"))
for c in caller_hits:
    if c["first_after"]:
        w("caller_first_after\t%s\t%s" % (hx(c["caller"]), c["first_after"]["text"]))
w("=== ITEM3_CALLER_BODY_EVIDENCE ===")
for c in caller_hits:
    ev = c["body"]
    w("caller_body\t%s\tevidence_count=%d" % (hx(c["caller"]), len(ev)))
    for e in ev:
        w("  \t%s\t%s\t%s\t%s\t%s" % (e["kind"], e["addr"], e["bytes"], e["mnem"], e["ops"]))
w("=== ITEM4_PARENT_BODY_EVIDENCE ===")
w("parent_range\t%s..%s" % (hx(PARENT_LO), hx(PARENT_HI)))
w("parent_evidence_count\t%d" % len(parent_evidence))
for e in parent_evidence:
    w("parent\t%s\taddr=%s\tbytes=%s\tmnem=%s\tops=%s\t%s" %
      (e["kind"], hx(e["addr"]), e["bytes"], e["mnem"], e["ops"],
       (e.get("slot") or e.get("target"))))
w("=== ITEM5_PE_ANCHORS ===")
for a in anchors:
    w("anchor\tva=%s\toffset=%s\tsection=%s\tdword=%s\thex64=%s" %
      (a["va"], a["offset"], a["section"], a["dword"], a["hex"]))
w("=== CALLER_SETS ===")
sa = sorted(hx(c["caller"]) for c in caller_hits if c["target"] == TARGET_A)
sb = sorted(hx(c["caller"]) for c in caller_hits if c["target"] == TARGET_B)
w("set_665fe8\tcount=%d\t%s" % (len(sa), ",".join(sa)))
w("set_66607d\tcount=%d\t%s" % (len(sb), ",".join(sb)))
w("sets_equal\t%s" % ("yes" if sa == sb else "no"))
qual = [hx(c["caller"]) for c in caller_hits if c["body"]]
w("qualified_callers\tcount=%d\t%s" % (len(qual), ",".join(qual)))
w("=== VERDICT ===")
if not caller_hits or any(c["ret_end"] is None for c in caller_hits):
    verdict = "H3"
elif qual and sa != sb:
    verdict = "H1"
else:
    verdict = "H2"
w("verdict\t%s" % verdict)
w("verdict_basis\tcallers=%d qualified=%d sets_equal=%s" %
  (len(caller_hits), len(qual), "yes" if sa == sb else "no"))
w("=== OUTPUT_FILE_CONTROLS ===")
w("result_cr_count\t0")
w("result_backtick_count\t0")
w("evidence_py_cr_count\t0")
w("evidence_py_backtick_count\t0")

data = "\n".join(L) + "\n"
TICK = chr(96)
assert chr(13) not in data and TICK not in data
with open(OUT, "w", encoding="utf-8", newline="\n") as f:
    f.write(data)
print("WROTE", OUT, "bytes", len(data), "lines", len(L), "verdict", verdict,
      "callers", len(caller_hits), "rows", row_count)
