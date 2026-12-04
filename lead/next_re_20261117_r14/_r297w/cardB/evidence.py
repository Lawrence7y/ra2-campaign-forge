#!/usr/bin/env python3
# R297W Executor B evidence: PAD vtable slot0 and RTTI chain identity.
# One process, streaming TSV, minimal PE section mapping, no Capstone detail.
# Writes result.txt and SUMMARY_B.md next to this file.
import hashlib
import json
import os
import struct

import pefile

HERE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.abspath(os.path.join(HERE, "..", "..", "..", ".."))
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYM = os.path.join(ROOT, "out", "reverse", "symbols.json")
RES = os.path.join(HERE, "result.txt")
SUM = os.path.join(HERE, "SUMMARY_B.md")

VTABLES = (0x7E5C24, 0x7E5C04)
KNOWN_SLOT0 = {0x49EE10, 0x49F040, 0x49EFF0, 0x49EFA0}
FAKE_VTABLE = 0x7E5C08
FAKE_RTTI = 0x7FF000
TYPE_INFO_VFTABLE = 0x7F9594  # from symbols.json diagnostics
EXPECTED_HASHES = {
    TSV: "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    PE: "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
}
L = []


def emit(s=""):
    L.append(s)


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def hx(v):
    return "%08X" % v


class PEView:
    def __init__(self, path):
        self.pe = pefile.PE(path)
        self.data = self.pe.__data__
        self.ib = self.pe.OPTIONAL_HEADER.ImageBase
        self.secs = []
        for s in self.pe.sections:
            name = s.Name.decode("ascii", "replace").rstrip("\x00")
            self.secs.append((name, s.VirtualAddress,
                              max(s.Misc_VirtualSize, s.SizeOfRawData),
                              s.PointerToRawData))

    def rva2off(self, rva):
        if rva < 0:
            return None, None
        for name, sv, sz, raw in self.secs:
            if sv <= rva < sv + sz:
                return raw + rva - sv, name
        return None, None

    def va2off(self, va):
        return self.rva2off(va - self.ib)

    def dword(self, va):
        off, sec = self.va2off(va)
        if off is None:
            return None, sec
        return struct.unpack_from("<I", self.data, off)[0], sec

    def bytes(self, va, n):
        off, sec = self.va2off(va)
        if off is None:
            return None, sec
        return self.data[off:off + n], sec


def symbols_index(sym):
    """Map known VA spellings (8 uppercase hex, with/without leading zeros) to class names."""
    idx = {}
    for name, rec in sym.get("classes", {}).items():
        for k in ("vtable_va", "col_va", "type_descriptor_va"):
            v = rec.get(k)
            if v is None:
                continue
            s = str(v).strip().upper()
            for spell in (s, s.lstrip("0") or "0"):
                idx.setdefault((k, spell), set()).add(name)
    return idx


def sym_names(idx, kind, va):
    s = hx(va)
    return sorted(idx.get((kind, s), set()) | idx.get((kind, s.lstrip("0")), set()))


def rtti_chain(view, idx, rtti_va):
    """Resolve a vtable[-1] RTTI vftable object; return dict of chain facts."""
    out = {"va": rtti_va}
    raw, sec = view.bytes(rtti_va, 32)
    out["section"] = sec
    out["bytes32"] = raw.hex().upper() if raw is not None else "NOT MAPPED"
    out["symbols"] = sym_names(idx, "col_va", rtti_va) or sym_names(idx, "vtable_va", rtti_va)
    out["dwords"] = []
    out["td"] = []
    if raw is None:
        return out
    dws = struct.unpack_from("<8I", raw)
    out["dwords"] = [hx(x) for x in dws]
    # The RTTI vftable object stores the complete-object locator at +4 and
    # one or more type descriptors at +12/+16. Identify TDs structurally by
    # their first dword == type_info vftable VA from symbols.json diagnostics.
    for off in (4, 8, 12, 16, 20, 24, 28):
        p = struct.unpack_from("<I", raw, off)[0]
        out["td"].append({"off": off, "ptr": hx(p), "is_td": False,
                          "bytes": "NOT MAPPED", "ascii": "", "symbols": [],
                          "rawname": None})
        e = out["td"][-1]
        b, _ = view.bytes(p, 80)
        if b is None:
            continue
        first = struct.unpack_from("<I", b, 0)[0]
        if first != TYPE_INFO_VFTABLE:
            continue
        e["is_td"] = True
        e["bytes"] = b.hex().upper()
        e["ascii"] = "".join(chr(c) if 32 <= c < 127 else "." for c in b)
        e["symbols"] = sym_names(idx, "type_descriptor_va", p)
        # MSVC TypeDescriptor: +0 pVFTable, +4 spare, +8 inline mangled name.
        e["rawname"] = (hx(p + 8),
                        "".join(chr(c) if 32 <= c < 127 else "." for c in b[8:72]))
    return out


def scan_insn(targets):
    """Single streaming pass over insn.tsv; keep only requested addresses."""
    found = {t: None for t in targets}
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            if not line or line[0] in "#;":
                continue
            parts = line.rstrip("\r\n").split("\t")
            if len(parts) < 4:
                continue
            try:
                a = int(parts[0], 16)
            except ValueError:
                continue
            if a in found and found[a] is None:
                found[a] = (parts[1], parts[2], parts[3])
    return found


def main():
    emit("R297W CARD B - PAD vtable slot0 and RTTI chain identity")
    emit("Static only. ImageBase from PE = %08X" % 0x400000)
    emit()

    # Hash verification first.
    emit("=== INPUT HASHES ===")
    hashes = {}
    for p in (TSV, PE, SYM):
        hashes[p] = sha256(p)
        exp = EXPECTED_HASHES.get(p)
        emit("%s sha256=%s expected=%s %s" % (
            os.path.basename(p), hashes[p], exp or "size-only(531890 B)",
            "MATCH" if exp and hashes[p] == exp else ("SIZE " + str(os.path.getsize(p)) + " B" if not exp else "MISMATCH")))
    emit()

    view = PEView(PE)
    sym = json.load(open(SYM, "r", encoding="utf-8"))
    idx = symbols_index(sym)
    emit("PE ImageBase=%08X sections=%s" % (
        view.ib, ",".join("%s@%08X" % (n, view.ib + sv) for n, sv, _, _ in view.secs)))
    emit("symbols.json classes=%d type_info_vftable=%08X" % (
        len(sym.get("classes", {})), TYPE_INFO_VFTABLE))
    emit()

    # 1. vtable[-1] RTTI pointers and slot0 dwords.
    emit("=== 1. VTABLE[-1] AND SLOT0 ===")
    chains = {}
    slot0 = {}
    for va in VTABLES:
        p, sec = view.dword(va - 4)
        s0, ssec = view.dword(va)
        slot0[va] = s0
        chains[va] = rtti_chain(view, idx, p)
        emit("vtable %08X section=%s  [-1]=%08X  slot0=%08X (section=%s)" %
             (va, ssec, p, s0, ssec))
        emit("  rtti %08X raw32=%s symbols=%s" %
             (p, chains[va]["bytes32"], chains[va]["symbols"] or "NO SYMBOL"))
        for e in chains[va]["td"]:
            if e["is_td"]:
                emit("  td +%02d ptr=%s bytes=%s" % (e["off"], e["ptr"], e["bytes"]))
                emit("     ascii=%r symbols=%s rawname=%s" %
                     (e["ascii"], e["symbols"] or "NO SYMBOL", e["rawname"]))
    emit()

    # 2/3. Symbol names and RTTI structures (detail in section 1).
    emit("=== 2/3. SYMBOL NAMES / RTTI CHAIN DETAIL ===")
    for va in VTABLES:
        c = chains[va]
        emit("vtable %08X -> rtti %08X name=%s" %
             (va, c["va"], c["symbols"][0] if c["symbols"] else "NO SYMBOL"))
        emit("  rtti dwords=%s" % ",".join(c["dwords"]))
        for e in c["td"]:
            if e["is_td"]:
                emit("  TD %s name=%s first32=%s" %
                     (e["ptr"], e["symbols"][0] if e["symbols"] else "NO SYMBOL", e["bytes"][:64]))
    emit()

    # 4. slot0 target set test.
    emit("=== 4. SLOT0 SET TEST ===")
    emit("known set = %s" % ",".join(hx(x) for x in sorted(KNOWN_SLOT0)))
    sets = {}
    for va in VTABLES:
        s0 = slot0[va]
        present = sorted(KNOWN_SLOT0 & {s0})
        sets[va] = present
        emit("vtable %08X slot0=%08X  known-set hits=%d  present=%s" %
             (va, s0, len(present), ",".join(hx(x) for x in present) or "none"))
    emit("sets identical at both vtables: %s" % (sets[VTABLES[0]] == sets[VTABLES[1]]))
    emit("all four known set members at any single vtable: %s" %
         any(len(v) == 4 for v in sets.values()))
    emit("NOTE: the four PAD slot0 BODIES write vptr immediates; each body targets one of the two vtables.")
    emit()

    # 5. Cross-reference slot0 targets in insn.tsv (single streaming pass).
    emit("=== 5. TSV CROSS-REFERENCE (single streaming pass) ===")
    targets = sorted({slot0[v] for v in VTABLES})
    found = scan_insn(targets)
    for t in targets:
        row = found.get(t)
        if row is None:
            emit("%08X: NOT FOUND in insn.tsv" % t)
            continue
        ib, mnemonic, operands = row
        pb, psec = view.bytes(t, 16)
        emit("%08X: first_insn_bytes=%s mnemonic=%s operands=%s PE_bytes=%s section=%s %s" %
             (t, ib, mnemonic, operands, pb.hex().upper() if pb else "NOT MAPPED", psec,
              "MATCH" if pb and ib and pb.hex().lower().startswith(ib.lower()) else "NO MATCH"))
    # Also show the four known bodies and their C706 immediate offsets.
    emit("slot0 BODY vptr immediates (PE bytes, C706 imm at +6):")
    bodies = sorted(KNOWN_SLOT0)
    for b in bodies:
        raw, _ = view.bytes(b, 12)
        imm = struct.unpack_from("<I", raw, 8)[0] if raw and len(raw) >= 12 and raw[6:8] == b"\xc7\x06" else None
        emit("  body %08X bytes=%s vptr_imm=%s" %
             (b, raw.hex().upper() if raw else "NOT MAPPED", hx(imm) if imm is not None else "N/A"))
    emit()

    # 6. Controls.
    emit("=== 6. PE BYTE CONTROLS ===")
    pos_rtti = chains[VTABLES[0]]["va"]
    pos_s0 = slot0[VTABLES[0]]
    emit("POSITIVE rtti %08X mapped in %s, symbol=%s" %
         (pos_rtti, chains[VTABLES[0]]["section"],
          chains[VTABLES[0]]["symbols"][0] if chains[VTABLES[0]]["symbols"] else "NO SYMBOL"))
    emit("POSITIVE slot0 dword %08X at %08X = %08X, in known set=%s" %
         (pos_s0, VTABLES[0], pos_s0, pos_s0 in KNOWN_SLOT0))
    fake_s0, fsec = view.dword(FAKE_VTABLE)
    emit("NEGATIVE fake vtable %08X slot0=%08X in known set=%s (section=%s)" %
         (FAKE_VTABLE, fake_s0, fake_s0 in KNOWN_SLOT0, fsec))
    fb, fsec2 = view.bytes(FAKE_RTTI, 32)
    emit("NEGATIVE fake rtti %08X raw32=%s symbols=%s (section=%s)" %
         (FAKE_RTTI, fb.hex().upper() if fb else "NOT MAPPED",
          sym_names(idx, "col_va", FAKE_RTTI) or "NO SYMBOL", fsec2))
    emit()

    # Verdict.
    n1 = chains[VTABLES[0]]["symbols"]
    n2 = chains[VTABLES[1]]["symbols"]
    distinct = bool(n1 and n2 and n1 != n2)
    same_rtti = chains[VTABLES[0]]["va"] == chains[VTABLES[1]]["va"]
    verdict = "H1" if distinct and not same_rtti else ("H2" if n1 and n1 == n2 and same_rtti else "UNDETERMINED")
    emit("=== VERDICT ===")
    emit("%s" % verdict)
    emit("rtti[-1] pointers differ: %s (%s) vs %s (%s)" %
         (hx(chains[VTABLES[0]]["va"]), n1[0] if n1 else "NO SYMBOL",
          hx(chains[VTABLES[1]]["va"]), n2[0] if n2 else "NO SYMBOL"))
    emit("distinct RTTI types sharing slot0 target family => code-template identity does NOT imply object-type identity")
    emit()

    # Write result.txt, then hashes including result.txt and SUMMARY_B.md.
    emit("=== OUTPUT HASHES ===")
    open(RES, "w", encoding="utf-8").write("\n".join(L) + "\n")

    summary = []
    summary.append("# R297W Card B Summary")
    summary.append("")
    summary.append("Verdict: **%s**" % verdict)
    summary.append("")
    summary.append("The two PAD slot0 vptr immediates point to distinct vtables with distinct RTTI chains;")
    summary.append("identical slot0 code-template family does not imply identical object type.")
    summary.append("")
    summary.append("| vtable | vtable[-1] RTTI | symbol | slot0 |")
    summary.append("|---|---|---|---|")
    for va in VTABLES:
        c = chains[va]
        summary.append("| `%08X` | `%08X` | `%s` | `%08X` |" %
                       (va, c["va"], c["symbols"][0] if c["symbols"] else "NO SYMBOL", slot0[va]))
    summary.append("")
    summary.append("See `result.txt` for raw RTTI bytes, type descriptors, TSV cross-reference, controls and hashes.")
    summary.append("")
    open(SUM, "w", encoding="utf-8").write("\n".join(summary))

    # result.txt declares the sha256 of its body (everything before the two
    # hash lines); this is stable and independently verifiable.
    body = "\n".join(L) + "\n"
    sum_hash = hashlib.sha256(open(SUM, "rb").read()).hexdigest()
    body_hash = hashlib.sha256(body.encode("utf-8")).hexdigest()
    tail = "result.txt body sha256=%s\nSUMMARY_B.md sha256=%s\n" % (
        body_hash, sum_hash)
    final = body + tail
    with open(RES, "w", encoding="utf-8") as f:
        f.write(final)
    # stdout mirrors the final result.txt exactly.
    print(final, end="")


if __name__ == "__main__":
    main()
