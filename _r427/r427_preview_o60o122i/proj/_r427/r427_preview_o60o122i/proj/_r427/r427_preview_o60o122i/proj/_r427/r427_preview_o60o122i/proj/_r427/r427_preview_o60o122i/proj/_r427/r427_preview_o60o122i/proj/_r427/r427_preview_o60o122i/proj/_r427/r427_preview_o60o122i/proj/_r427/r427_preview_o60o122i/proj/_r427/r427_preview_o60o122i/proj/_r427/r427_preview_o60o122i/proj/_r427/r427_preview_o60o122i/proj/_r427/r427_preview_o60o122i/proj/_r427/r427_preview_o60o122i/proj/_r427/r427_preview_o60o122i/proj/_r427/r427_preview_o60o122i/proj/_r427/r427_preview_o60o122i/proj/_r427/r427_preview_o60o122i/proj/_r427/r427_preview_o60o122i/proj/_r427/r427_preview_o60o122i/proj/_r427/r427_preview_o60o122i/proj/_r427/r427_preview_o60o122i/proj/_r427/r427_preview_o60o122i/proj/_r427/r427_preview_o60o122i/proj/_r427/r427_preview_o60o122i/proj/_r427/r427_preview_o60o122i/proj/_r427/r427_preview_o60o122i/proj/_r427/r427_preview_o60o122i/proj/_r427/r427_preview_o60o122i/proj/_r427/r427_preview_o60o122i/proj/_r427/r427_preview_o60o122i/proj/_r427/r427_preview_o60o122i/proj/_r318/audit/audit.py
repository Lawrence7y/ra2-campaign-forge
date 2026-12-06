#!/usr/bin/env python3
"""R318 independent audit: one streaming corpus pass plus bounded PE/symbol reads."""
import hashlib
import json
import os
import re
import struct
import sys

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead/insn.tsv")
PE = os.path.join(ROOT, "ra2bench/gamemd.exe")
SYM = os.path.join(ROOT, "out/reverse/symbols.json")
OUT = os.path.join(ROOT, "_r318/audit/AUDIT.txt")

BODIES = [0x7C946E, 0x7D06E8, 0x7D06BE, 0x7CD9F5, 0x7CDA56]
XREFS = [0x7C946E, 0x7CD9F5, 0x7CFB13, 0x7CDA56, 0x7D06E8, 0x7D06BE]
TOKENS = [
    0x87C584, 0xB78B9C, 0x7E1278, 0xB782C8, 0x7D06E8, 0x7D06BE,
    0x87C585, 0xB78B9D, 0x7E1279, 0xB782C9, 0x7D06E9,
]
BYTE_VAS = [0x7C946E, 0x7D06E8, 0xB782C8, 0x7E1278]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1024 * 1024), b""):
            h.update(chunk)
    return h.hexdigest()


def line(s):
    return s.replace("\r", "\\r").replace("\n", "\\n").replace("'", "'")


def main():
    out = []
    w = out.append

    tsv_hash = sha256(TSV)
    pe_hash = sha256(PE)
    sym_hash = sha256(SYM)

    # Symbol file: bounded read, only the fields relevant to VA mapping.
    image_base = None
    sym_keys = []
    with open(SYM, "r", encoding="utf-8") as f:
        sym = json.load(f)
    image_base = int(str(sym.get("image_base", "0")), 16)
    sym_keys = list(sym.keys())
    w("SYMBOL_FILE keys=%s image_base=0x%08x" % (",".join(sym_keys), image_base))

    pe = pefile.PE(PE, fast_load=True)
    pe.parse_data_directories(
        directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_IMPORT"]]
    )
    pe_base = pe.OPTIONAL_HEADER.ImageBase
    w("PE ImageBase=0x%08x sections=%d" % (pe_base, len(pe.sections)))

    def va_to_off(va, need):
        rva = va - pe_base
        for s in pe.sections:
            start = s.VirtualAddress
            span = max(s.Misc_VirtualSize, s.SizeOfRawData)
            if start <= rva < start + span:
                delta = rva - start
                off = s.PointerToRawData + delta
                avail = s.SizeOfRawData - delta
                if avail < need:
                    raise ValueError(
                        "VA 0x%x rva 0x%x raw avail %d < %d" % (va, rva, avail, need)
                    )
                return off, s.Name.decode("latin1").rstrip("\x00")
        raise ValueError("VA 0x%x unmapped" % va)

    # Import resolution for IAT slot 0x7e1278 (must be in an import thunk).
    imp = None
    for desc in getattr(pe, "DIRECTORY_ENTRY_IMPORT", []):
        dll = desc.dll.decode("latin1")
        for thunk in desc.imports:
            if thunk.address == 0x7E1278:
                imp = (
                    dll,
                    thunk.name.decode("latin1") if thunk.name else "",
                    thunk.hint if thunk.hint is not None else -1,
                    thunk.ordinal,
                    getattr(thunk, "import_by_ordinal", False),
                )
                break
        if imp is not None:
            break

    pe_bytes = {}
    for va in BYTE_VAS:
        rva = va - pe_base
        sec_name = "unmapped"
        file_off = -1
        for sec in pe.sections:
            start = sec.VirtualAddress
            span = max(sec.Misc_VirtualSize, sec.SizeOfRawData)
            if start <= rva < start + span:
                sec_name = sec.Name.decode("latin1").rstrip("\x00")
                delta = rva - start
                file_off = sec.PointerToRawData + delta
                if delta >= sec.SizeOfRawData:
                    sec_name += ":virtual_only"
                    file_off = -1
                break
        raw = pe.get_data(rva, 16)
        pe_bytes[va] = (sec_name, file_off, raw.hex())

    # One streaming corpus pass. Keep only strict function bodies and counters.
    body_rows = {v: [] for v in BODIES}
    active = set()
    body_count = {v: 0 for v in BODIES}
    token_re = {}
    for t in TOKENS:
        token_re[t] = re.compile(
            r"(?<![0-9a-fA-F])0x%x(?![0-9a-fA-F])" % t, re.IGNORECASE
        )
    token_total = {t: 0 for t in TOKENS}
    token_write = {t: 0 for t in TOKENS}
    token_read = {t: 0 for t in TOKENS}
    token_sites = {t: [] for t in TOKENS}
    call_re = re.compile(r"^0x([0-9a-fA-F]+)$")
    xref_sites = {v: [] for v in XREFS}
    rows = 0
    cr_rows = 0

    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
        for rawline in f:
            rows += 1
            if "\r" in rawline:
                cr_rows += 1
            parts = rawline.rstrip("\n").rstrip("\r").split("\t")
            if len(parts) < 4:
                continue
            try:
                addr = int(parts[0], 16)
            except ValueError:
                continue
            mnemonic = parts[2]
            operands = "\t".join(parts[3:])
            text = rawline.rstrip("\n").rstrip("\r")
            for t in TOKENS:
                if token_re[t].search(operands):
                    token_total[t] += 1
                    mem_tokens = [
                        x.strip() for x in re.findall(r"\[[^\]]*\]", operands)
                    ]
                    is_write = mnemonic in (
                        "mov", "movzx", "movsx", "xchg", "add", "sub", "and",
                        "or", "xor", "inc", "dec", "neg", "not",
                    ) and any(
                        token_re[t].search(mem) and (
                            re.match(r"^\[[^\]]+,", mem)
                            or re.match(r"^,", operands[operands.index(mem) + len(mem):])
                        )
                        for mem in mem_tokens
                    )
                    if is_write:
                        token_write[t] += 1
                    else:
                        token_read[t] += 1
                    if len(token_sites[t]) < 64:
                        token_sites[t].append((addr, text))
            if mnemonic == "call":
                m = call_re.match(operands.strip())
                if m:
                    target = int(m.group(1), 16)
                    if target in xref_sites:
                        xref_sites[target].append((addr, text))
            if addr in body_rows:
                active.add(addr)
            if active:
                for start in list(active):
                    if body_count[start] < 256:
                        body_rows[start].append((addr, text))
                    body_count[start] += 1
                    if mnemonic.startswith("ret"):
                        active.discard(start)

    result = "\n".join(out)
    buf = []
    b = buf.append
    b("R318 AUDIT")
    b("TSV sha256=%s rows=%d" % (tsv_hash, rows))
    b("PE sha256=%s" % pe_hash)
    b("SYM sha256=%s" % sym_hash)
    b("RESULT_CR_COUNT=%d" % cr_rows)
    b("RESULT_BACKTICK_COUNT=%d" % result.count("'"))
    b("")
    b("=== STRICT BODIES (first ret inclusive, cap 256) ===")
    for start in BODIES:
        b("BODY 0x%08x rows=%d" % (start, body_count[start]))
        for addr, text in body_rows[start]:
            b(line(text))
        b("")
    b("=== TOKEN CENSUS (exact 0x%08x tokens, operand column) ===" % 0)
    for t in TOKENS:
        b(
            "TOKEN 0x%08x total=%d write=%d read=%d"
            % (t, token_total[t], token_write[t], token_read[t])
        )
        for addr, text in token_sites[t]:
            b("  %08x %s" % (addr, line(text)))
    b("")
    b("=== IMPORT RESOLUTION ===")
    if imp is None:
        b("IAT 0x7e1278 UNRESOLVED")
    else:
        b(
            "IAT 0x7e1278 dll=%s symbol=%s hint=%d ordinal=%s by_ordinal=%s"
            % (imp[0], imp[1], imp[2], imp[3], imp[4])
        )
    b("")
    b("=== DIRECT CALL XREFS ===")
    for t in XREFS:
        b("XREF target=0x%08x count=%d" % (t, len(xref_sites[t])))
        for addr, text in xref_sites[t]:
            b("  %08x %s" % (addr, line(text)))
    b("")
    b("=== PE BYTES (16 bytes at VA) ===")
    for va in BYTE_VAS:
        sec, off, raw = pe_bytes[va]
        b("PEBYTES VA=0x%08x section=%s file_off=%s raw_len=%d raw=%s" % (
            va, sec, ("0x%x" % off) if off >= 0 else "n/a", len(raw) // 2, raw
        ))
    b("")
    b("=== CONTROLS ===")
    body_map = {}
    for start in BODIES:
        body_map[start] = {addr: text for addr, text in body_rows[start]}
    def has_body(start, addr, needle):
        text = " ".join(body_map[start].get(addr, "").split())
        return " ".join(needle.split()).lower() in text.lower()
    controls = {
        "POS-A1": has_body(0x7C946E, 0x7C9473, "cmp esi, dword ptr [0x87c584]"),
        "POS-A2": has_body(0x7C946E, 0x7C94B3, "call dword ptr [0x7e1278]"),
        "POS-B1": has_body(0x7D06E8, 0x7D06F5, "call eax"),
        "POS-B2w": has_body(0x7D06BE, 0x7D06D2, "mov dword ptr [0xb782c8]"),
        "POS-B2r": has_body(0x7D06BE, 0x7D06CA, "mov esi, dword ptr [0xb782c8]"),
        "NEG-A1": token_total[0x87C585] == 0,
        "NEG-A2": token_total[0xB78B9D] == 0,
        "NEG-A3": token_total[0x7E1279] == 0,
        "NEG-B1": token_total[0xB782C9] == 0,
        "NEG-B2": token_total[0x7D06E9] == 0,
    }
    for k, v in controls.items():
        b("CONTROL %s %s" % (k, "PASS" if v else "FAIL"))
    b("")
    b("=== CLAIM VERDICTS ===")
    # All subclaims must be observed; any missing support makes the claim unverified.
    a_support = all(
        [
            controls["POS-A1"], controls["POS-A2"], controls["NEG-A1"],
            controls["NEG-A2"], controls["NEG-A3"],
            token_total[0x87C584] > 0, token_total[0xB78B9C] > 0,
            token_total[0x7E1278] > 0,
            imp is not None and imp[0].upper() == "KERNEL32.DLL"
            and imp[1].upper() == "HEAPALLOC",
            len(xref_sites[0x7CD9F5]) > 0,
            len(xref_sites[0x7CFB13]) > 0,
            len(xref_sites[0x7CDA56]) > 0,
        ]
    )
    b(
        "CLAIM_A %s POS-A1=%s POS-A2=%s 0x87c584=%d 0xb78b9c=%d 0x7e1278=%d "
        "import=%s!%s hint=%d xrefs(7cd9f5)=%d xrefs(7cfb13)=%d "
        "xrefs(7cda56)=%d fake(87c585/b78b9d/7e1279)=%d/%d/%d"
        % (
            "AGREE" if a_support else "UNVERIFIED",
            controls["POS-A1"], controls["POS-A2"], token_total[0x87C584],
            token_total[0xB78B9C], token_total[0x7E1278],
            imp[0] if imp else "UNRESOLVED", imp[1] if imp else "UNRESOLVED",
            imp[2] if imp else -1,
            len(xref_sites[0x7CD9F5]), len(xref_sites[0x7CFB13]),
            len(xref_sites[0x7CDA56]), token_total[0x87C585],
            token_total[0xB78B9D], token_total[0x7E1279],
        )
    )
    b_support = all(
        [
            controls["POS-B1"], controls["POS-B2w"], controls["POS-B2r"],
            controls["NEG-B1"], controls["NEG-B2"],
            token_total[0xB782C8] > 0,
            any(a == 0x7C9461 for a, _ in xref_sites[0x7D06E8]),
            any(a == 0x7D1063 for a, _ in xref_sites[0x7D06E8]),
            any(a == 0x7D33DF for a, _ in xref_sites[0x7D06E8]),
        ]
    )
    b(
        "CLAIM_B %s POS-B1=%s POS-B2=%s/%s 0xb782c8=%d "
        "xref(0x7c9461)=%s xref(0x7d1063)=%s xref(0x7d33df)=%s "
        "xrefs_total=%d fake(b782c9/7d06e9)=%d/%d"
        % (
            "AGREE" if b_support else "UNVERIFIED",
            controls["POS-B1"], controls["POS-B2w"], controls["POS-B2r"],
            token_total[0xB782C8],
            any(a == 0x7C9461 for a, _ in xref_sites[0x7D06E8]),
            any(a == 0x7D1063 for a, _ in xref_sites[0x7D06E8]),
            any(a == 0x7D33DF for a, _ in xref_sites[0x7D06E8]),
            len(xref_sites[0x7D06E8]), token_total[0xB782C9],
            token_total[0x7D06E9],
        )
    )
    final = "\n".join(buf) + "\n"
    assert "\r" not in final and "'" not in final
    with open(OUT, "w", encoding="utf-8", newline="\n") as f:
        f.write(final)
    print("WROTE", OUT, "lines", len(buf), "sha256", hashlib.sha256(final.encode()).hexdigest())
    for k in ["CLAIM_A", "CLAIM_B"]:
        for ln in buf:
            if ln.startswith(k):
                print(ln)


if __name__ == "__main__":
    main()
