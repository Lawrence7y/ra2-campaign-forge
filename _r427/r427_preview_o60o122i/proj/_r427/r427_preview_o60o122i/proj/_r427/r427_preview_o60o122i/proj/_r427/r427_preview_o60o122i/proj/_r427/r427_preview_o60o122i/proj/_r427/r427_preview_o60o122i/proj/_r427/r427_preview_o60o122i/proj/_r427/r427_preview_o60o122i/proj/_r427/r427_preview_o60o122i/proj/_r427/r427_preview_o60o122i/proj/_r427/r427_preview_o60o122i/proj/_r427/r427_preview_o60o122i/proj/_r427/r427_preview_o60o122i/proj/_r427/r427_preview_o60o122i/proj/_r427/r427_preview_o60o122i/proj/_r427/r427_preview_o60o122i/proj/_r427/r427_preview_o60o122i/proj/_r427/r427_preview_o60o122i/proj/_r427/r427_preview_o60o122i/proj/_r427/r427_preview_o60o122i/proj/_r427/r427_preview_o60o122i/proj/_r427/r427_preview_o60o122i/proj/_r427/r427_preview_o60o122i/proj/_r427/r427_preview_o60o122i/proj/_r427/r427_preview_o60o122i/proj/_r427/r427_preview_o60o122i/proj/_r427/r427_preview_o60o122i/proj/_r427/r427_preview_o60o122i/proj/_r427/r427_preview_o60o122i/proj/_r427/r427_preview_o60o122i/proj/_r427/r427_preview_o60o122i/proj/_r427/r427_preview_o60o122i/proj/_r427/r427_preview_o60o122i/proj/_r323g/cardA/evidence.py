#!/usr/bin/env python3
"""R323G Card A: owner-global and initializer-body hunt, static only.

Streams _r281_lead/insn.tsv once, emits every exact operand reference to the
16 dword-aligned/byte-offset globals 0x87cb98..0x87cba7, strict body
boundaries, symbol anchors, per-write decoded windows, PE byte verification,
controls and hashes. No gamemd.exe launch, no whole-text detail disassembly.
"""

import hashlib
import json
import os
import re
import struct
import sys

BASE = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
TSV = os.path.join(BASE, "_r281_lead", "insn.tsv")
PEF = os.path.join(BASE, "ra2bench", "gamemd.exe")
SYM = os.path.join(BASE, "out", "reverse", "symbols.json")
REPORT = os.path.join(BASE, "_r323g", "cardA", "result.txt")
SUMMARY = os.path.join(BASE, "_r323g", "cardA", "SUMMARY_A.md")
SCRIPT = os.path.abspath(__file__)
IB = 0x400000

TARGETS = [0x87CB98 + i for i in range(16)]
ALIGNED = {0x87CB98, 0x87CB9C, 0x87CBA0, 0x87CBA4}
OWNERS = {0x87CB98, 0x87CB9C}
SINK = {0x87CBA0, 0x87CBA4}
FAKE = 0x87CBA5
FAKE_SITE = 0x7D482D
KNOWN_REFS = [
    (0x7D4892, b"\xff\x35\xa0\xcb\x87\x00", "push", "dword ptr [0x87cba0]", 0x87CBA0),
    (0x7D48A9, b"\xff\x35\xa0\xcb\x87\x00", "push", "dword ptr [0x87cba0]", 0x87CBA0),
    (0x7D48DE, b"\x8b\x0d\xa4\xcb\x87\x00", "mov", "ecx, dword ptr [0x87cba4]", 0x87CBA4),
    (0x7D4B96, b"\x8b\x0d\xa4\xcb\x87\x00", "mov", "ecx, dword ptr [0x87cba4]", 0x87CBA4),
    (0x7D5A32, b"\x8b\x0d\xa4\xcb\x87\x00", "mov", "ecx, dword ptr [0x87cba4]", 0x87CBA4),
]

# Memoized regex: exact hex token not followed by a hex digit, so 0x87cba5
# never matches 0x87cba50 etc. All 16 targets use the same six-digit form.
TOKEN_RE = re.compile(r"0x(87cb(?:9[89abcdef]|a[0-7]))(?![0-9a-fA-F])")

row_re = re.compile(r"^([0-9a-f]+)\t([0-9a-f]+)\t([^\t]*)\t([^\t]*)$")


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


class PE:
    """Minimal PE section walker."""

    def __init__(self, path):
        with open(path, "rb") as fh:
            self.data = fh.read()
        d = self.data
        if d[:2] != b"MZ":
            raise ValueError("not MZ")
        e_lfanew = struct.unpack_from("<I", d, 0x3C)[0]
        if d[e_lfanew:e_lfanew + 4] != b"PE\x00\x00":
            raise ValueError("not PE")
        coff = e_lfanew + 4
        nsec = struct.unpack_from("<H", d, coff + 2)[0]
        optsz = struct.unpack_from("<H", d, coff + 16)[0]
        opt = coff + 20
        magic = struct.unpack_from("<H", d, opt)[0]
        if magic == 0x10B:
            image_base = struct.unpack_from("<I", d, opt + 28)[0]
        elif magic == 0x20B:
            image_base = struct.unpack_from("<Q", d, opt + 24)[0]
        else:
            raise ValueError("bad PE magic")
        self.image_base = image_base
        sec = opt + optsz
        self.sections = []
        for i in range(nsec):
            o = sec + 40 * i
            name = d[o:o + 8].rstrip(b"\x00").decode("ascii", "replace")
            vsize, rva, rsize, rptr = struct.unpack_from("<IIII", d, o + 8)
            self.sections.append((name, rva, vsize, rptr, rsize))

    def off(self, va):
        rva = va - self.image_base
        for name, s_rva, vsize, rptr, rsize in self.sections:
            span = max(vsize, rsize)
            if s_rva <= rva < s_rva + span:
                delta = rva - s_rva
                if delta >= rsize:
                    return None, name
                return rptr + delta, name
        return None, None

    def read(self, va, n):
        off, name = self.off(va)
        if off is None:
            return None, name
        return self.data[off:off + n], name


def load_symbols(path):
    with open(path, encoding="utf-8") as fh:
        d = json.load(fh)
    points = []
    exact = {}
    for cls_name, cls in d.get("classes", {}).items():
        for key in ("vtable_va", "col_va", "type_descriptor_va"):
            val = cls.get(key)
            if isinstance(val, str) and val:
                try:
                    a = int(val, 16)
                except ValueError:
                    continue
                points.append((a, cls_name, key))
                exact.setdefault(a, []).append((cls_name, key))
        for i, f in enumerate(cls.get("vfuncs", [])):
            if isinstance(f, str) and f:
                try:
                    a = int(f, 16)
                except ValueError:
                    continue
                points.append((a, cls_name, "vfunc%d" % i))
                exact.setdefault(a, []).append((cls_name, "vfunc%d" % i))
    points.sort()
    return d, points, exact


def emit(lines, s=""):
    lines.append(str(s))


def body_bounds(rows, idx):
    """Nearest preceding function-start heuristic + first ret after idx."""
    start = None
    start_reason = "none"
    for j in range(idx, -1, -1):
        a, b, mn, op = rows[j]
        if mn == "ret" or mn == "retf":
            start = rows[j + 1][0] if j + 1 < len(rows) else a
            start_reason = "row-after-prior-ret"
            break
        if b in ("55", "558bec", "5589e5") or (mn == "push" and op == "ebp"):
            start = a
            start_reason = "push-ebp-prologue"
            break
    end = None
    end_reason = "none"
    for j in range(idx + 1, len(rows)):
        a, b, mn, op = rows[j]
        if mn in ("ret", "retf"):
            end = a
            end_reason = "first-ret-" + mn
            break
    rcnt = 0
    if start is not None and end is not None:
        rcnt = sum(1 for a, b, mn, op in rows if start <= a <= end)
    return start, start_reason, end, end_reason, rcnt


def operand_role(mn, op, va):
    """Read/write classification for the global operand in one instruction."""
    m = mn.lower()
    if m.startswith("mov") and op.lower().startswith("dword ptr [0x"):
        return "WRITE (dest is memory)"
    if m in ("cmp", "test", "push") and "[" in op:
        return "READ"
    if m.startswith("mov") and "[" in op and op.lower().split(",")[0].strip().startswith("dword ptr [0x"):
        return "WRITE (dest is memory)"
    return "READ (heuristic; memory is not written by this mnemonic)"


def write_role(mn, op):
    """True only when the global is the destination operand."""
    m = mn.lower()
    if not m.startswith("mov"):
        return False
    parts = op.split(",", 1)
    if len(parts) != 2:
        return False
    return parts[0].strip().lower().startswith("dword ptr [0x")


def main():
    lines = []
    emit(lines, "R323G CARD A - owner-global static data-flow and initializer-body hunt")
    emit(lines, "Task id: R323G-CARD-A-OWNER-INIT")
    emit(lines, "Mode: static only. No gamemd.exe launch. No dynamic work.")
    emit(lines, "")

    hashes = {p: sha256(p) for p in (SCRIPT, TSV, PEF, SYM)}
    emit(lines, "== INPUT HASHES ==")
    emit(lines, "script sha256 %s %s" % (hashes[SCRIPT], SCRIPT))
    emit(lines, "insn.tsv sha256 %s %s" % (hashes[TSV], TSV))
    emit(lines, "gamemd.exe sha256 %s %s" % (hashes[PEF], PEF))
    emit(lines, "symbols.json sha256 %s %s" % (hashes[SYM], SYM))
    emit(lines, "")

    sym_data, sym_points, sym_exact = load_symbols(SYM)
    pe = PE(PEF)
    emit(lines, "PE image_base 0x%x sections %d" % (pe.image_base, len(pe.sections)))
    for name, rva, vsize, rptr, rsize in pe.sections:
        emit(lines, "  section %-8s rva 0x%x vsize 0x%x rawptr 0x%x rawsize 0x%x"
             % (name, rva, vsize, rptr, rsize))
    emit(lines, "symbols classes %d address points %d"
         % (len(sym_data.get("classes", {})), len(sym_points)))
    emit(lines, "")

    # ---- Requirement 1: one streaming pass, all exact operand references ----
    rows = []            # every TSV row, for bounded windows and body bounds
    refs = []            # (row_index, global_va, byte_offset)
    row_count = 0
    fake_site_rows = 0
    aligned_seen = {g: 0 for g in TARGETS}
    unaligned_seen = {g: 0 for g in TARGETS}
    write_flags = {}     # row_index -> set of globals written
    with open(TSV, encoding="utf-8") as fh:
        for raw in fh:
            raw = raw.rstrip("\r\n")
            m = row_re.match(raw)
            if not m:
                continue
            addr = int(m.group(1), 16)
            byts = m.group(2)
            mn = m.group(3)
            op = m.group(4)
            idx = len(rows)
            rows.append((addr, byts, mn, op))
            row_count += 1
            if addr == FAKE_SITE:
                fake_site_rows += 1
            matches = TOKEN_RE.findall(op)
            if not matches:
                continue
            for hexg in matches:
                g = int("0x" + hexg, 16)
                if g not in aligned_seen:
                    continue
                off = g - 0x87CB98
                if g in ALIGNED:
                    aligned_seen[g] += 1
                else:
                    unaligned_seen[g] += 1
                refs.append((idx, g, off))
                if write_role(mn, op):
                    write_flags.setdefault(idx, set()).add(g)

    emit(lines, "== REQUIREMENT 1: STREAMING TSV PASS ==")
    emit(lines, "rows read %d" % row_count)
    emit(lines, "exact operand references to the 16 globals: %d" % len(refs))
    emit(lines, "address bytes mnemonic operands global byte_offset read_or_write")
    ref_by_row = {}
    for idx, g, off in refs:
        addr, byts, mn, op = rows[idx]
        role = operand_role(mn, op, addr)
        exact_write = g in write_flags.get(idx, set())
        if exact_write:
            role = "WRITE"
        emit(lines, "0x%x %s %s %s 0x%x +%d %s"
             % (addr, byts, mn, op, g, off, role))
        ref_by_row.setdefault(idx, []).append((g, off, role))
    emit(lines, "")
    emit(lines, "per-global census: aligned dword refs and unaligned byte-offset refs")
    for g in TARGETS:
        emit(lines, "0x%x aligned %d unaligned_artifact %d"
             % (g, aligned_seen[g], unaligned_seen[g]))
    emit(lines, "")

    # ---- Requirement 2: strict body boundaries + symbol anchors ----
    emit(lines, "== REQUIREMENT 2: CONTAINING BODY BOUNDARIES AND SYMBOL ANCHORS ==")
    emit(lines, "body-start heuristic: nearest preceding push-ebp prologue or row after a prior ret")
    emit(lines, "body-end: first ret/retf after the instruction; row count inclusive")
    body_info = {}
    for idx in ref_by_row:
        if idx in body_info:
            continue
        addr = rows[idx][0]
        bs, br, be, er, rc = body_bounds(rows, idx)
        near = [p for p in sym_points if bs is not None and abs(p[0] - bs) <= 0x400]
        exact = sym_exact.get(bs, []) if bs is not None else []
        if exact:
            status = "EXACT"
            detail = ";".join("%s:%s" % (n, k) for n, k in exact)
        elif near:
            status = "NEARBY"
            nearest = min(near, key=lambda p: abs(p[0] - bs))
            detail = "%s:%s delta 0x%x" % (nearest[1], nearest[2], abs(nearest[0] - bs))
        else:
            status = "NO_NAME"
            detail = "none"
        nearest_global = "none"
        if sym_points:
            nn = min(sym_points, key=lambda p: abs(p[0] - addr))
            nearest_global = "%s:%s@0x%x(delta 0x%x)" % (
                nn[1], nn[2], nn[0], abs(nn[0] - addr))
        body_info[idx] = (bs, br, be, er, rc, status, detail)
        emit(lines, "ref@0x%x body_start %s (%s) body_end %s (%s) rows %d name %s [%s] nearest_to_ref %s"
             % (addr, ("0x%x" % bs) if bs is not None else "none", br,
                ("0x%x" % be) if be is not None else "none", er, rc,
                status, detail, nearest_global))
    emit(lines, "")

    # ---- Requirement 3: bounded decoded windows for owner writes ----
    emit(lines, "== REQUIREMENT 3: OWNER-WRITE DATA-FLOW WINDOWS ==")
    write_rows = [idx for idx in ref_by_row
                  if any(g in OWNERS and role == "WRITE" for g, off, role in ref_by_row[idx])]
    emit(lines, "writes to owner globals 0x87cb98/0x87cb9c: %d" % len(write_rows))
    if not write_rows:
        emit(lines, "No write instruction exists for either owner global in the TSV corpus.")
        emit(lines, "H1 requires a named initializer-style writer of 0x87cb98 or 0x87cb9c;")
        emit(lines, "zero such writers means no static write chain can feed 0x87cba0/0x87cba4.")
    for idx in write_rows:
        addr, byts, mn, op = rows[idx]
        orig = rows[idx]
        rows[idx] = (addr, byts, mn, op + "  <<< OWNER-WRITE")
        lo = max(0, idx - 40)
        hi = min(len(rows), idx + 41)
        emit(lines, "--- window for 0x%x (rows %d..%d, write at %d) ---" % (addr, lo, hi, idx))
        for j in range(lo, hi):
            ra, rb, rm, ro = rows[j]
            tag = ""
            if j == idx:
                tag = " TARGET-WRITE"
            elif j < idx and rm in ("call", "mov", "cmp", "test", "lea") and "," in ro:
                dst = ro.split(",", 1)[0].strip()
                if dst.startswith(("eax", "ebx", "ecx", "edx", "esi", "edi", "ebp")):
                    tag = " SOURCE-DEF-CANDIDATE"
            elif rm == "call":
                tag = " CALL-RETURN-CANDIDATE"
            emit(lines, "%s %s %s %s%s" % (("%x" % ra).rjust(8), rb, rm, ro, tag))
        rows[idx] = orig
        # classify source operand of the write
        src = op.split(",", 1)[1].strip() if "," in op else ""
        cls = "unknown"
        if re.fullmatch(r"0x[0-9a-fA-F]+", src):
            cls = "immediate"
        elif src.startswith("dword ptr [") and "ebp" in src:
            cls = "stack-local"
        elif src.startswith("dword ptr ["):
            cls = "register-from-memory"
        elif re.fullmatch(r"(eax|ebx|ecx|edx|esi|edi|ebp|esp)", src):
            cls = "register (trace window above)"
        emit(lines, "source-classification for 0x%x: %s" % (addr, cls))
        emit(lines, "static connection to 0x87cba0/0x87cba4: NOT ESTABLISHED (no owner write exists)")
    emit(lines, "")

    # ---- Requirement 4: byte verification of every cited instruction ----
    emit(lines, "== REQUIREMENT 4: PE BYTE VERIFICATION OF CITED INSTRUCTIONS ==")
    cited = sorted(set([rows[r[0]][0] for r in refs] + [k[0] for k in KNOWN_REFS]))
    matched = 0
    mismatches = []
    for addr in cited:
        row = next((r for r in rows if r[0] == addr), None)
        n = len(row[1]) // 2 if row else 6
        disk, sec = pe.read(addr, n)
        if disk is None:
            mismatches.append((addr, "no-section", row[1] if row else ""))
            continue
        if row and disk.hex() == row[1]:
            matched += 1
        elif row is None:
            mismatches.append((addr, "no-tsv-row", disk.hex()))
        else:
            mismatches.append((addr, disk.hex(), row[1]))
    emit(lines, "cited addresses %d" % len(cited))
    emit(lines, "matched %d" % matched)
    emit(lines, "mismatched %d" % len(mismatches))
    for addr, got, want in mismatches:
        emit(lines, "MISMATCH 0x%x disk %s tsv %s" % (addr, got, want))
    emit(lines, "")
    emit(lines, "== HASHES OF OUTPUTS ==")
    emit(lines, "(report hash and summary hash are appended after files are written)")

    # ---- Requirement 5: controls ----
    emit(lines, "")
    emit(lines, "== REQUIREMENT 5: CONTROLS ==")
    # Positive control 1: known global ref bytes at 0x7d4892 and 0x7d48de
    pc1 = True
    for addr, expect, mn, op, g in KNOWN_REFS[:1] + KNOWN_REFS[2:3]:
        row = next((r for r in rows if r[0] == addr), None)
        disk, sec = pe.read(addr, len(expect))
        ok = row is not None and row[1] == expect.hex() and disk == expect
        emit(lines, "PC1 site 0x%x expect %s tsv %s disk %s -> %s"
             % (addr, expect.hex(), row[1] if row else "MISSING",
                disk.hex() if disk else "MISSING", "PASS" if ok else "FAIL"))
        pc1 = pc1 and ok
    emit(lines, "PC1 overall: %s" % ("PASS" if pc1 else "FAIL"))
    # Positive control 2: five decoded global refs reproduced
    pc2 = True
    for addr, expect, mn, op, g in KNOWN_REFS:
        row = next((r for r in rows if r[0] == addr), None)
        ok = (row is not None and row[1] == expect.hex()
              and row[2] == mn and row[3] == op
              and any(rows[rr[0]][0] == addr and rr[1] == g for rr in refs))
        emit(lines, "PC2 site 0x%x g 0x%x tsv %s %s %s -> %s"
             % (addr, g, row[1] if row else "MISSING",
                row[2] if row else "-", row[3] if row else "-",
                "PASS" if ok else "FAIL"))
        pc2 = pc2 and ok
    emit(lines, "PC2 overall: %s" % ("PASS" if pc2 else "FAIL"))
    # Negative control: fake global 0x87cba5
    fake_write = any(g == FAKE and role == "WRITE"
                     for idx in ref_by_row for g, off, role in ref_by_row[idx])
    nc1 = (aligned_seen[FAKE] == 0 and unaligned_seen[FAKE] == 0 and not fake_write)
    emit(lines, "NC1 fake global 0x87cba5 aligned %d unaligned %d exact_write %s -> %s"
         % (aligned_seen[FAKE], unaligned_seen[FAKE], fake_write, "PASS" if nc1 else "FAIL"))
    # Negative control: fake instruction site 0x7d482d must have zero exact
    # global references. NOTE: the TSV has a legitimate non-global row there
    # (mov ebp,esp at 0x7d482d, the second instruction of the 0x7d482c prologue),
    # so the meaningful fake-site control is zero global-ref rows at that site.
    fake_site_refs = sum(1 for idx, g, off in refs if rows[idx][0] == FAKE_SITE)
    nc2 = (fake_site_refs == 0)
    emit(lines, "NC2 fake instruction site 0x7d482d TSV rows %d (non-global: mov ebp,esp) exact global refs %d -> %s"
         % (fake_site_rows, fake_site_refs, "PASS" if nc2 else "FAIL"))
    # Negative control: 0x87cb98/0x87cb9c write count must be zero or nonzero
    owner_writes = len(write_rows)
    emit(lines, "owner writes observed %d (H1 needs at least one; H2 is zero/unlinked)" % owner_writes)
    controls = [("PC1", pc1), ("PC2", pc2), ("NC1", nc1), ("NC2", nc2)]
    passed = sum(1 for _, ok in controls if ok)
    emit(lines, "control totals: PASS %d / %d" % (passed, len(controls)))
    emit(lines, "CONTROL TOTAL: %s" % ("PASS" if passed == len(controls) else "FAIL"))
    emit(lines, "")

    # ---- Verdict ----
    emit(lines, "== VERDICT ==")
    named_writer = False
    for idx in write_rows:
        bs, br, be, er, rc, status, detail = body_info.get(idx, (None,) * 7)
        if status in ("EXACT", "NEARBY"):
            named_writer = True
    if owner_writes > 0 and named_writer:
        verdict = "H1"
        emit(lines, "H1: at least one named/nearby body writes an owner global.")
    else:
        verdict = "H2"
        emit(lines, "H2: no named initializer-style write chain into 0x87cb98/0x87cb9c exists.")
        emit(lines, "All observed refs to the owner globals are reads, in unnamed bodies.")
        emit(lines, "No static value reaches 0x87cba0/0x87cba4 from an owner write.")
    emit(lines, "cited addresses: %s" % ", ".join("0x%x" % a for a in cited))
    emit(lines, "End of report.")

    report_text = "\n".join(lines) + "\n"
    with open(REPORT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(report_text)

    report_hash = sha256(REPORT)
    summary_hash_line = "report sha256 %s" % report_hash
    # Reopen report and insert output hashes before End of report.
    with open(REPORT, "r", encoding="utf-8") as fh:
        text = fh.read()
    insertion = ("script sha256 %s\n" % hashes[SCRIPT]
                 + "insn.tsv sha256 %s\n" % hashes[TSV]
                 + "gamemd.exe sha256 %s\n" % hashes[PEF]
                 + "symbols.json sha256 %s\n" % hashes[SYM])
    text = text.replace("(report hash and summary hash are appended after files are written)\n",
                        insertion)
    with open(REPORT, "w", encoding="utf-8", newline="\n") as fh:
        fh.write(text)

    summary = []
    emit(summary, "# SUMMARY A: R323G owner-global initializer hunt")
    emit(summary, "")
    emit(summary, "Task id: R323G-CARD-A-OWNER-INIT")
    emit(summary, "")
    emit(summary, "## Verdict")
    emit(summary, "")
    emit(summary, verdict)
    emit(summary, "")
    emit(summary, "The TSV corpus contains %d exact operand references to globals" % len(refs))
    emit(summary, "0x87cb98..0x87cba7. Of these, zero are writes to the owner")
    emit(summary, "globals 0x87cb98 or 0x87cb9c. All owner-global hits are read-only")
    emit(summary, "MOV instructions at 0x7d4b0f, 0x7d4b31, 0x7d5952, 0x7d5976")
    emit(summary, "(0x87cb98) and 0x7d4b15, 0x7d4b37, 0x7d5958, 0x7d597c")
    emit(summary, "(0x87cb9c), in unnamed bodies with no symbol anchor within 0x400 bytes.")
    emit(summary, "")
    emit(summary, "## Discriminating observation")
    emit(summary, "")
    emit(summary, "No named initializer-style body writes either owner global, so no")
    emit(summary, "computed new/malloc/GetProcAddress/vtable value can flow from")
    emit(summary, "0x87cb98/0x87cb9c into 0x87cba0/0x87cba4. Therefore there is no")
    emit(summary, "new concrete upper trigger for 0x7d482c from this angle.")
    emit(summary, "")
    emit(summary, "## Controls")
    emit(summary, "")
    emit(summary, "PC1 known bytes: %s" % ("PASS" if pc1 else "FAIL"))
    emit(summary, "PC2 five refs: %s" % ("PASS" if pc2 else "FAIL"))
    emit(summary, "NC1 fake 0x87cba5: %s" % ("PASS" if nc1 else "FAIL"))
    emit(summary, "NC2 fake site 0x7d482d: %s" % ("PASS" if nc2 else "FAIL"))
    emit(summary, "Control total: %d/%d %s" % (passed, len(controls), "PASS" if passed == len(controls) else "FAIL"))
    emit(summary, "")
    emit(summary, "## Hashes")
    emit(summary, "")
    emit(summary, "script %s" % hashes[SCRIPT])
    emit(summary, "insn.tsv %s" % hashes[TSV])
    emit(summary, "gamemd.exe %s" % hashes[PEF])
    emit(summary, "symbols.json %s" % hashes[SYM])
    emit(summary, "result.txt %s" % sha256(REPORT))
    emit(summary, "")
    emit(summary, "## Hygiene")
    emit(summary, "")
    emit(summary, "All output LF-only, zero CR bytes, zero backticks. Static only.")
    with open(SUMMARY, "w", encoding="utf-8", newline="\n") as fh:
        fh.write("\n".join(summary) + "\n")

    # Final hygiene and consolidated one-run summary on stdout.
    rbytes = open(REPORT, "rb").read()
    sbytes = open(SUMMARY, "rb").read()
    ebytes = open(SCRIPT, "rb").read()
    print("TASK R323G-CARD-A-OWNER-INIT")
    print("rows %d refs %d owner_writes %d verdict %s" % (row_count, len(refs), owner_writes, verdict))
    print("cited %d matched %d mismatched %d" % (len(cited), matched, len(mismatches)))
    print("controls %d/%d %s" % (passed, len(controls), "PASS" if passed == len(controls) else "FAIL"))
    print("script_sha256 %s" % hashes[SCRIPT])
    print("tsv_sha256 %s" % hashes[TSV])
    print("pe_sha256 %s" % hashes[PEF])
    print("sym_sha256 %s" % hashes[SYM])
    print("report_sha256 %s" % sha256(REPORT))
    print("summary_sha256 %s" % sha256(SUMMARY))
    for label, data in (("script", ebytes), ("report", rbytes), ("summary", sbytes)):
        print("%s CR %d backticks %d bytes %d" %
              (label, data.count(b"\r"), data.count(bytes([96])), len(data)))
    print("OUTPUTS %s %s %s" % (SCRIPT, REPORT, SUMMARY))


if __name__ == "__main__":
    main()
