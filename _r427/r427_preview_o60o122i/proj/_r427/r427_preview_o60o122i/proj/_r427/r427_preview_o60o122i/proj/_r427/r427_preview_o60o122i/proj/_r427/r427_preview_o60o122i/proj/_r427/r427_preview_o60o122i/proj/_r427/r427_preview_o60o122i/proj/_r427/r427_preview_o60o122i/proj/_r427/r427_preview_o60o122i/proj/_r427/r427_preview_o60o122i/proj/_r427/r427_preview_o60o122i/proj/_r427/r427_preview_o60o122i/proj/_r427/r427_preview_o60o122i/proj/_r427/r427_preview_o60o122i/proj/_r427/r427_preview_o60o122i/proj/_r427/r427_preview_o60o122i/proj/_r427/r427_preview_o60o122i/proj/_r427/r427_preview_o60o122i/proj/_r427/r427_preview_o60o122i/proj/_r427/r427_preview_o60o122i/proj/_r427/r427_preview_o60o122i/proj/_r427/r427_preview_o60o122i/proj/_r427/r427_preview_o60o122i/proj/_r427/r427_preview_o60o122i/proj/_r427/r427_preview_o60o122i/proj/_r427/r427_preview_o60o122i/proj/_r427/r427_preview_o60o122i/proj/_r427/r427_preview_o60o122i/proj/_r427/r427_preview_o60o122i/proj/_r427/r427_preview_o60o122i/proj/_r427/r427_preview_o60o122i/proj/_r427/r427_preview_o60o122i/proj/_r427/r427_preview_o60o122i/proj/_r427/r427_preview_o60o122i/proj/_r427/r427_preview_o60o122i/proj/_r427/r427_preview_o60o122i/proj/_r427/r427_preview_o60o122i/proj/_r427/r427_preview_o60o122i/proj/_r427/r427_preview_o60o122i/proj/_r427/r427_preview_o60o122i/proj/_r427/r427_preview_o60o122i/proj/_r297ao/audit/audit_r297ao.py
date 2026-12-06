#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R297AO audit: independent token and decoded edge census.

Reads _r281_lead/insn.tsv exactly once (streamed), decodes branch edges from
raw bytes with x86 rel8/rel32 semantics, maps PE bytes section-aware via
pefile, prints only numbers/assertions, then SHA-256s its own output.
"""
import hashlib
import os
import sys

import pefile

TSV = "_r281_lead/insn.tsv"
EXE = "ra2bench/gamemd.exe"
TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
TSV_ROWS = 1392706

TOKENS = [
    "0x7e195c", "0x7edfac", "0x7f108c",
    "0x5bda68", "0x5be0b4", "0x6922cb", "0x6d1770", "0x6d17b1",
    "0x7e195d", "0x6d1771",
]
E8_TARGETS = [0x5BDA40, 0x5BDF70, 0x692290, 0x6CFE20, 0x5BDA41]
DISPATCH_TARGETS = [0x6D1770, 0x6D17B1]
ANCHOR_VAS = [0x5BDA68, 0x5BE0B4, 0x6922CB, 0x6D1779, 0x6D17AE]


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def s32(n):
    return n - 0x100000000 if n & 0x80000000 else n


def s8(n):
    return n - 0x100 if n & 0x80 else n


def main():
    lines = []
    emit = lines.append

    tsv_sha = sha256_file(TSV)
    exe_sha = sha256_file(EXE)
    emit("sha256 insn.tsv %s expected %s match=%d" %
         (tsv_sha, TSV_SHA, tsv_sha == TSV_SHA))
    emit("sha256 gamemd.exe %s expected %s match=%d" %
         (exe_sha, EXE_SHA, exe_sha == EXE_SHA))

    tok_count = {t: 0 for t in TOKENS}
    e8_count = {t: 0 for t in E8_TARGETS}
    e8_srcs = {t: [] for t in E8_TARGETS}
    disp_count = {kind: {t: 0 for t in DISPATCH_TARGETS}
                  for kind in ("E8", "E9", "EB", "7x")}
    disp_hits = {kind: {t: [] for t in DISPATCH_TARGETS}
                 for kind in ("E8", "E9", "EB", "7x")}
    rows = 0
    bad_fields = 0
    bad_hex = 0

    # One streaming pass over insn.tsv.
    with open(TSV, "r", encoding="ascii") as f:
        for line in f:
            rows += 1
            p = line.rstrip("\n").split("\t")
            if len(p) != 4:
                bad_fields += 1
                continue
            try:
                addr = int(p[0], 16)
                code = bytes.fromhex(p[1])
            except ValueError:
                bad_hex += 1
                continue

            # Exact operand token match: split field 4 on comma, trim whitespace.
            for tok in p[3].split(","):
                tok = tok.strip()
                if tok in tok_count:
                    tok_count[tok] += 1

            # Decode direct branch from raw bytes; tables are tiny.
            op = code[0] if code else -1
            kind = None
            target = None
            if op == 0xE8 and len(code) >= 5:
                rel = int.from_bytes(code[1:5], "little")
                target = (addr + 5 + s32(rel)) & 0xFFFFFFFF
                kind = "E8"
                if target in e8_count:
                    e8_count[target] += 1
                    e8_srcs[target].append((addr, code.hex()))
            elif op == 0xE9 and len(code) >= 5:
                rel = int.from_bytes(code[1:5], "little")
                target = (addr + 5 + s32(rel)) & 0xFFFFFFFF
                kind = "E9"
            elif op == 0xEB and len(code) >= 2:
                target = (addr + 2 + s8(code[1])) & 0xFFFFFFFF
                kind = "EB"
            elif 0x70 <= op <= 0x7F and len(code) >= 2:
                target = (addr + 2 + s8(code[1])) & 0xFFFFFFFF
                kind = "7x"
            if kind is not None and target in DISPATCH_TARGETS:
                disp_count[kind][target] += 1
                disp_hits[kind][target].append((addr, code.hex()))

    emit("rows %d expected %d match=%d bad_fields %d bad_hex %d" %
         (rows, TSV_ROWS, rows == TSV_ROWS, bad_fields, bad_hex))

    emit("== token exact operand matches ==")
    for t in TOKENS:
        emit("token %s %d" % (t, tok_count[t]))

    emit("== decoded E8 rel32 edges ==")
    for t in E8_TARGETS:
        emit("E8 target %s count %d" % (hex(t), e8_count[t]))
        for src, raw in e8_srcs[t]:
            emit("E8 src %s bytes %s target %s" %
                 (hex(src), raw, hex(t)))

    emit("== decoded dispatch edges into 0x6d1770 / 0x6d17b1 ==")
    for kind in ("E8", "E9", "EB", "7x"):
        for t in DISPATCH_TARGETS:
            emit("%s target %s count %d" % (kind, hex(t), disp_count[kind][t]))
            for src, raw in disp_hits[kind][t]:
                emit("%s hit src %s bytes %s target %s" %
                     (kind, hex(src), raw, hex(t)))

    # Section-aware PE byte anchors.
    pe = pefile.PE(EXE, fast_load=True)
    base = pe.OPTIONAL_HEADER.ImageBase
    anchors = {}
    emit("== PE byte anchors (16 bytes, section-aware) ==")
    for va in ANCHOR_VAS:
        blob = None
        secname = "-"
        for s in pe.sections:
            start = base + s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if start <= va < start + span:
                delta = va - start
                if delta + 16 <= s.SizeOfRawData:
                    off = s.PointerToRawData + delta
                    blob = pe.__data__[off:off + 16]
                    secname = s.Name.decode("ascii", "replace").rstrip("\x00")
                break
        anchors[va] = blob
        emit("anchor %s section %s bytes %s nonempty %d" %
             (hex(va), secname, blob.hex() if blob else "", int(bool(blob))))

    # Assertions: print only PASS/FAIL lines.
    emit("== assertions ==")
    checks = []
    checks.append(("fake token 0x7e195d zero", tok_count["0x7e195d"] == 0))
    checks.append(("fake token 0x6d1771 zero", tok_count["0x6d1771"] == 0))
    checks.append(("fake E8 target 0x5bda41 zero", e8_count[0x5BDA41] == 0))
    checks.append(("positive control 0x692293 -> 0x6cfe20 present",
                   any(src == 0x692293 for src, _ in e8_srcs[0x6CFE20])))
    checks.append(("0x6d1779 -> 0x6d17b1 present",
                   any(src == 0x6D1779 for src, _ in disp_hits["7x"][0x6D17B1])))
    checks.append(("all PE anchors nonempty", all(anchors.values())))
    for name, ok in checks:
        emit("ASSERT %s %s" % ("PASS" if ok else "FAIL", name))
    emit("ASSERTIONS %d/%d pass" % (sum(1 for _, ok in checks if ok), len(checks)))

    result = "\n".join(lines) + "\n"
    sys.stdout.write(result)
    result_hash = hashlib.sha256(result.encode("utf-8")).hexdigest()
    sys.stdout.write("sha256 audit_out.txt %s\n" % result_hash)
    # Also expose the same digest on stderr-free sidecar for file-level checks.
    with open("_r297ao/audit/result.sha256", "w", encoding="ascii") as f:
        f.write("%s  audit_out.txt\n" % result_hash)


if __name__ == "__main__":
    main()
