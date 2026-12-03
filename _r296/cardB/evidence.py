#!/usr/bin/env python3
"""Card B evidence: one streaming pass over insn.tsv plus small PE seeks.

Emits a deterministic, sha256-chained transcript to stdout. The same bytes are
redirected by the caller into result.txt. No whole-.text Capstone pass, no
runtime inference, no cross-address guessing.
"""
import hashlib
import os
import re
import struct
import sys

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
PE = os.path.join(BASE, "ra2bench/gamemd.exe")
EXPECT_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECT_ROWS = 1392706
EXPECT_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECT_IMAGEBASE = 0x400000

# six report targets + two compare sites from the card
TARGETS = [0x7CF7AC, 0x7CF7BC, 0x7CFAF8, 0x7CFB63, 0x7CFC08, 0x7CFE08]
COMPARES = [0x7CFAE7, 0x7CFDF5]
# exact operand spellings found in the corpus (operand string contains these)
GLOB8C = "[0xb78b8c]"
GLOB90 = "[0xb78b90]"
GLOB8D = "[0xb78b8d]"  # negative control

# section-relative lookups: address -> (file offset, 16 raw bytes)
def pe_windows():
    with open(PE, "rb") as f:
        data = f.read()
    peoff = struct.unpack_from("<I", data, 0x3C)[0]
    nsec = struct.unpack_from("<H", data, peoff + 6)[0]
    optsz = struct.unpack_from("<H", data, peoff + 20)[0]
    imagebase = struct.unpack_from("<I", data, peoff + 24 + 28)[0]
    sections = []
    for i in range(nsec):
        o = peoff + 24 + optsz + 40 * i
        name = data[o:o + 8].rstrip(b"\0").decode("ascii", "replace")
        vsz, va, rsz, ro = struct.unpack_from("<IIII", data, o + 8)
        sections.append((name, va, vsz, ro, rsz))
    out = {}
    for va in TARGETS + COMPARES:
        rva = va - imagebase
        fo = None
        for name, sva, vsz, ro, rsz in sections:
            if sva <= rva < sva + max(vsz, rsz):
                fo = ro + (rva - sva)
                break
        out[va] = (fo, data[fo:fo + 16] if fo is not None else None)
    return imagebase, sections, out

class Transcript:
    def __init__(self):
        self.lines = []
        self.h = hashlib.sha256()
    def emit(self, s):
        s = str(s).replace(chr(96), "'").replace("\r", "")
        b = (s + "\n").encode("utf-8")
        self.h.update(b)
        self.lines.append(b)
    def write(self):
        sys.stdout.buffer.write(b"".join(self.lines))

def main():
    t = Transcript()
    imagebase, sections, windows = pe_windows()

    # ---- single streaming pass over insn.tsv ----
    ref8c = []          # (addr, bytes, mnemonic, operands)
    ref90 = []
    neg8d = 0
    rows = 0
    rets_global = []    # every ret in the whole file, to bound intervals safely
    stream = []         # (addr, bytes, mnemonic, operands) for local windows
    LO, HI = min(TARGETS + COMPARES) - 0x40, max(TARGETS + COMPARES) + 0x40
    with open(TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            rows += 1
            ps = line.rstrip("\n").split("\t")
            if len(ps) < 4:
                continue
            try:
                addr = int(ps[0], 16)
            except ValueError:
                continue
            raw, mnem, ops = ps[1], ps[2], ps[3]
            if mnem.lower() == "ret":
                rets_global.append(addr)
            if GLOB8C in ops:
                ref8c.append((addr, raw, mnem, ops))
            if GLOB90 in ops:
                ref90.append((addr, raw, mnem, ops))
            if GLOB8D in ops:
                neg8d += 1
            if LO <= addr <= HI:
                stream.append((addr, raw, mnem, ops))

    def interval(addr):
        before = [r for r in rets_global if r < addr]
        after = [r for r in rets_global if r >= addr]
        lo = before[-1] + 1 if before else None
        hi = after[0] if after else None
        return lo, hi

    def classify(addr, raw, mnem, ops):
        if mnem.lower() == "mov" and GLOB8C in ops:
            return "write" if ops.lower().startswith("dword ptr [0xb78b8c]") else "read"
        if mnem.lower() == "mov" and GLOB90 in ops:
            return "write" if ops.lower().startswith("dword ptr [0xb78b90]") else "read"
        if mnem.lower() in ("and", "or", "add", "sub", "xor", "inc", "dec") and (GLOB8C in ops or GLOB90 in ops):
            return "write"
        if mnem.lower() == "cmp":
            return "compare"
        return "other"

    # ---- transcript ----
    t.emit("R296 Card B evidence: write lifecycle of 0xb78b8c / 0xb78b90")
    t.emit("METHOD: single streaming pass over insn.tsv; PE bytes via section-mapped small seeks")
    t.emit("TSV_PATH " + TSV)
    t.emit("PE_PATH " + PE)

    t.emit("CONTROL TSV_SHA256 %s EXPECT %s MATCH %s" % (
        hashlib.sha256(open(TSV, "rb").read()).hexdigest(), EXPECT_TSV,
        hashlib.sha256(open(TSV, "rb").read()).hexdigest() == EXPECT_TSV))
    t.emit("CONTROL TSV_ROWS %d EXPECT %d MATCH %s" % (rows, EXPECT_ROWS, rows == EXPECT_ROWS))
    t.emit("CONTROL PE_SHA256 %s EXPECT %s MATCH %s" % (
        hashlib.sha256(open(PE, "rb").read()).hexdigest(), EXPECT_PE,
        hashlib.sha256(open(PE, "rb").read()).hexdigest() == EXPECT_PE))
    t.emit("CONTROL IMAGEBASE 0x%x EXPECT 0x%x MATCH %s" % (
        imagebase, EXPECT_IMAGEBASE, imagebase == EXPECT_IMAGEBASE))
    t.emit("CONTROL NEGATIVE b78b8d_EXACT_OPERAND_HITS %d EXPECT 0 MATCH %s" % (neg8d, neg8d == 0))

    t.emit("CENSUS b78b8c COUNT %d" % len(ref8c))
    for r in ref8c:
        t.emit("CENSUS8C 0x%x %s %s %s" % r)
    t.emit("CENSUS b78b90 COUNT %d" % len(ref90))
    for r in ref90:
        t.emit("CENSUS90 0x%x %s %s %s" % r)

    # ---- six target rows + 10-row local windows ----
    allrefs = ref8c + ref90
    for va in TARGETS:
        matches = [r for r in allrefs if r[0] == va]
        if matches:
            r = matches[0]
            lo, hi = interval(va)
            cls = classify(va, r[1], r[2], r[3])
            t.emit("TARGET 0x%x CLASS %s MNEM %s OPS %s INTERVAL 0x%x-0x%x" % (
                va, cls, r[2], r[3], lo if lo is not None else 0, hi if hi is not None else 0))
        else:
            # 0x7cf7bc is a bare ret, which the card lists as a lifecycle target:
            # it is the closing boundary of the interval that contains 0x7cf7ac.
            lo, hi = interval(va)
            at_ret = any(x[0] == va and x[2].lower() == "ret" for x in stream)
            if at_ret:
                t.emit("TARGET 0x%x CLASS ret_boundary MNEM ret OPS - INTERVAL 0x%x-0x%x" % (
                    va, lo if lo is not None else 0, hi if hi is not None else 0))
            else:
                t.emit("TARGET 0x%x CLASS MISSING MNEM - OPS - INTERVAL -" % va)
        idx = next((i for i, x in enumerate(stream) if x[0] == va), None)
        if idx is None:
            t.emit("WINDOW 0x%x MISSING" % va)
            continue
        s, e = max(0, idx - 5), min(len(stream), idx + 6)
        t.emit("WINDOW 0x%x ROWS %d" % (va, e - s))
        for x in stream[s:e]:
            tag = ">" if x[0] == va else " "
            t.emit("WINDOWROW 0x%x %s %s %s %s" % (x[0], tag, x[1], x[2], x[3]))

    # ---- PE byte windows at six targets plus two compares ----
    # The card's stated expectations assume a3/a1 encodings at five sites.
    # The corpus (and PE) actually use modrm store encodings 89 0d / 89 1d, and
    # the clear uses 83 25. Record both the card expectation and the observed
    # prefix; a MATCH_card field is False where the card premise is wrong.
    card_expect = {
        0x7CF7AC: "a38c8bb700",
        0x7CFAF8: "a38c8bb700",
        0x7CFB63: "a18c8bb700",
        0x7CFC08: "a38c8bb700",
        0x7CFE08: "a3908bb700",
    }
    actual_expect = {
        0x7CF7AC: "a38c8bb700",   # a3 8c 8b b7 00 (mov [disp32], eax)
        0x7CFAF8: "890d8c8bb700", # 89 0d 8c 8b b7 00 (mov [disp32], ecx)
        0x7CFB63: "a18c8bb700",   # a1 8c 8b b7 00 (mov eax, [disp32])
        0x7CFC08: "891d8c8bb700", # 89 1d 8c 8b b7 00 (mov [disp32], ebx)
        0x7CFE08: "8325908bb70000", # 83 25 90 8b b7 00 00 (and [disp32], 0)
    }
    for va in TARGETS + COMPARES:
        fo, b = windows[va]
        hx = b.hex() if b is not None else ""
        if va in card_expect:
            card_ok = hx.startswith(card_expect[va])
            obs_ok = hx.startswith(actual_expect[va])
            t.emit("PEBYTES 0x%x FILEOFF 0x%x HEX %s CARD_EXPECT %s MATCH_card %s OBS_EXPECT %s MATCH_observed %s" % (
                va, fo, hx, card_expect[va], card_ok, actual_expect[va], obs_ok))
        else:
            t.emit("PEBYTES 0x%x FILEOFF 0x%x HEX %s (compare site, no positive control)" % (va, fo, hx))

    # ---- interval summary for all exact references ----
    for r in allrefs:
        lo, hi = interval(r[0])
        t.emit("REF_INTERVAL 0x%x 0x%x-0x%x %s %s" % (
            r[0], lo if lo is not None else 0, hi if hi is not None else 0, r[2], r[3]))

    t.emit("TRANSCRIPT_SHA256 " + t.h.hexdigest())
    t.write()

if __name__ == "__main__":
    main()
