"""R293Z card A core readers: TSV address index plus PE raw byte authority."""
import os
import re
import bisect
import hashlib
import struct

import pefile

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__)))))
EXE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
OUT = os.path.dirname(os.path.abspath(__file__))

EXPECTED_EXE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
ALLOCATOR = 0x7C8E17
CTOR = 0x58BDC0
GRID_SLOT = 0x58C2C0
SITE_VAS = (0x578EA7, 0x57A109, 0x5856FF, 0x585D4E)

DIRECT_TARGET_RE = re.compile(r"^0x([0-9a-fA-F]+)$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as fp:
        for chunk in iter(lambda: fp.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_line(raw):
    line = raw.rstrip(b"\r\n")
    parts = line.split(b"\t", 3)
    if len(parts) < 4:
        return None
    try:
        va = int(parts[0], 16)
    except ValueError:
        return None
    return {
        "va": va,
        "bytes": parts[1].decode("ascii", "replace").lower(),
        "mn": parts[2].decode("ascii", "replace").strip(),
        "op": parts[3].decode("utf-8", "replace").strip(),
    }


class TSVIndex:
    def __init__(self, path=TSV):
        self.path = path
        self.addrs = []
        self.offsets = []
        self.allocator_calls = []
        self.ctor_calls = []
        self.allocator_text_hits = 0
        self.allocator_direct_call_count = 0
        self.allocator_body_hits = 0
        self.ctor_text_hits = 0
        offset = 0
        with open(path, "rb") as fp:
            for raw in fp:
                low = raw.lower()
                if b"7c8e17" in low:
                    self.allocator_text_hits += 1
                if b"58bdc0" in low:
                    self.ctor_text_hits += 1
                rec = parse_line(raw)
                if rec is not None:
                    self.addrs.append(rec["va"])
                    self.offsets.append(offset)
                    if rec["mn"] == "call":
                        m = DIRECT_TARGET_RE.match(rec["op"])
                        if m:
                            target = int(m.group(1), 16)
                            if target == ALLOCATOR:
                                self.allocator_calls.append(rec["va"])
                                self.allocator_direct_call_count += 1
                            elif target == CTOR:
                                self.ctor_calls.append(rec["va"])
                    elif rec["va"] == ALLOCATOR:
                        self.allocator_body_hits += 1
                offset += len(raw)
        self.n = len(self.addrs)
        self.fp = open(path, "rb")

    def close(self):
        try:
            self.fp.close()
        except Exception:
            pass

    def index_of(self, va):
        i = bisect.bisect_left(self.addrs, va)
        if i >= self.n or self.addrs[i] != va:
            raise KeyError("VA not in TSV: 0x%x" % va)
        return i

    def record(self, i):
        if i < 0 or i >= self.n:
            raise IndexError("TSV index out of range: %d" % i)
        self.fp.seek(self.offsets[i])
        rec = parse_line(self.fp.readline())
        if rec is None:
            raise ValueError("bad TSV record at index %d" % i)
        rec["i"] = i
        return rec

    def at(self, va):
        return self.record(self.index_of(va))

    def records_range(self, i0, i1):
        i0 = max(0, i0)
        i1 = min(self.n - 1, i1)
        if i1 < i0:
            return []
        return [self.record(i) for i in range(i0, i1 + 1)]

    def window(self, va, before=25, after=25):
        i = self.index_of(va)
        return self.records_range(i - before, i + after)

    def direct_target(self, rec):
        m = DIRECT_TARGET_RE.match(rec["op"])
        return int(m.group(1), 16) if m else None

    def decode_e8(self, rec):
        raw = bytes.fromhex(rec["bytes"])
        if len(raw) >= 5 and raw[0] == 0xE8:
            rel = struct.unpack("<i", raw[1:5])[0]
            return rec["va"] + 5 + rel
        return None

    def func_start(self, i):
        s = i
        while s > 0:
            prev = self.record(s - 1)
            mn = prev["mn"]
            if mn.startswith("ret") or mn == "int3":
                break
            if mn == "jmp" and self.direct_target(prev) is not None:
                break
            s -= 1
        while s < i and self.record(s)["mn"] == "nop":
            s += 1
        return s

    def func_end(self, s):
        e = s
        while e < self.n - 1:
            rec = self.record(e)
            mn = rec["mn"]
            if mn.startswith("ret") or mn == "int3":
                return e
            if mn == "jmp" and self.direct_target(rec) is not None:
                nxt = self.record(e + 1)
                if (
                    nxt["mn"] == "nop"
                    or nxt["va"] in self.addrs
                    or nxt["mn"].startswith("ret")
                    or nxt["mn"] == "int3"
                ):
                    return e
            e += 1
        return self.n - 1


class PEImage:
    def __init__(self, path=EXE):
        self.path = path
        self.pe = pefile.PE(path, fast_load=True)
        self.image_base = self.pe.OPTIONAL_HEADER.ImageBase
        sec = None
        for s in self.pe.sections:
            if s.Name.rstrip(b"\x00") == b".text":
                sec = s
                break
        if sec is None:
            raise RuntimeError("missing .text section")
        self.base = self.image_base + sec.VirtualAddress
        self.raw_ptr = sec.PointerToRawData
        self.raw_size = sec.SizeOfRawData
        self.virt_size = sec.Misc_VirtualSize
        with open(path, "rb") as fp:
            self.data = fp.read()
        self.memset_targets = set()
        try:
            self.pe.parse_data_directories(
                directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
            )
            for entry in getattr(self.pe, "DIRECTORY_ENTRY_IMPORT", []):
                for imp in entry.imports:
                    if imp.name and b"memset" in imp.name.lower():
                        self.memset_targets.add(imp.address)
        except Exception:
            pass

    def read(self, va, size):
        if va < self.base or va >= self.base + self.virt_size:
            return b""
        off = self.raw_ptr + (va - self.base)
        return self.data[off:off + size]

    def check_record(self, rec):
        want = bytes.fromhex(rec["bytes"])
        got = self.read(rec["va"], len(want))
        return {
            "va": "0x%x" % rec["va"],
            "tsv": rec["bytes"],
            "pe": got.hex(),
            "match": got == want,
        }
