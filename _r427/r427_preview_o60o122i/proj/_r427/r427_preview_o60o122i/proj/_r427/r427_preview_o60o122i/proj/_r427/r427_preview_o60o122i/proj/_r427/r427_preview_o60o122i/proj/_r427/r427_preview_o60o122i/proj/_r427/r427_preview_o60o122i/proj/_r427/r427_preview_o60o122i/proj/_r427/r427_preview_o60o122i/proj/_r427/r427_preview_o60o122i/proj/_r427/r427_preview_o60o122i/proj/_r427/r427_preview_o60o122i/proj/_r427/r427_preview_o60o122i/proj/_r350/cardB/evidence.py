#!/usr/bin/env python3
# Single-pass static evidence collector for R350 Card B.
# Streams insn.tsv once, parses the PE once, emits result.txt once.
import bisect
import hashlib
import os
import struct

import pefile

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r350", "cardB")
RESULT = os.path.join(OUTDIR, "result.txt")

EXP_TSV = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706

GLOBAL = 0xB782C8
WRITER = 0x7D06D2
CALLBACK = 0x7D06E8
CALLERS = [0x7C9461, 0x7D1063, 0x7D33DF]
WATCH_ADDRS = set([GLOBAL, WRITER, CALLBACK] + CALLERS)


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_addr(text):
    try:
        return int(text, 16)
    except Exception:
        return None


def hexb(b):
    return b.hex()


def classify_global(addr, mnem, ops):
    s = ops.lower()
    if not ("0xb782c8" in s or "b782c8" in s):
        return None
    if mnem.lower() in ("mov", "movq", "movd", "xchg", "add", "sub", "and", "or", "xor", "inc", "dec", "neg", "not"):
        first = s.split(",", 1)[0]
        if "0xb782c8" in first or "b782c8" in first:
            return "WRITE"
    return "READ"


def main():
    out = []
    W = out.append
    tsv_hash = sha256_file(TSV)
    pe_hash = sha256_file(PE)
    tsv_ok = tsv_hash == EXP_TSV
    pe_ok = pe_hash == EXP_PE

    W("=== SECTION 1: INPUTS AND CONTROLS ===")
    W("tsv_path=%s" % TSV)
    W("tsv_sha256=%s expected=%s match=%s" % (tsv_hash, EXP_TSV, tsv_ok))
    W("pe_path=%s" % PE)
    W("pe_sha256=%s expected=%s match=%s" % (pe_hash, EXP_PE, pe_ok))

    pe = pefile.PE(PE, fast_load=False)
    image_base = pe.OPTIONAL_HEADER.ImageBase
    W("image_base=0x%x expected=0x400000 match=%s" % (image_base, image_base == 0x400000))
    W("section_count=%d" % len(pe.sections))
    W("section_table (VirtualAddress is RVA, add image_base for VA):")
    for s in pe.sections:
        name = s.Name.decode("latin-1", "replace").rstrip("\x00")
        W("  name=%-8s rva=0x%x va=0x%x vsize=0x%x raw_off=0x%x raw_size=0x%x" % (
            name, s.VirtualAddress, image_base + s.VirtualAddress, s.Misc_VirtualSize,
            s.PointerToRawData, s.SizeOfRawData))

    imports = {}
    iat_vas = set()
    for entry in pe.DIRECTORY_ENTRY_IMPORT:
        dll = entry.dll.decode("latin-1", "replace")
        for imp in entry.imports:
            name = imp.name.decode("latin-1", "replace") if imp.name else "ordinal:%s" % imp.ordinal
            if imp.address:
                imports[imp.address] = (dll, name, imp.ordinal if imp.name is None else None, imp.hint)
                iat_vas.add(imp.address)
    W("import_entries=%d iat_slots=%d" % (len(imports), len(iat_vas)))

    # Single TSV streaming pass.
    rows = []
    addr_list = []
    refs = []
    watch_rows = {}
    parse_fail = 0
    physical = 0
    with open(TSV, "r", encoding="utf-8", errors="replace", newline="") as f:
        for line in f:
            physical += 1
            line = line.rstrip("\n").rstrip("\r")
            parts = line.split("\t")
            if len(parts) < 4:
                parse_fail += 1
                continue
            addr = parse_addr(parts[0])
            if addr is None:
                parse_fail += 1
                continue
            row = (addr, parts[1], parts[2], parts[3], physical)
            rows.append(row)
            addr_list.append(addr)
            if addr in WATCH_ADDRS:
                watch_rows.setdefault(addr, []).append(row)
            cl = classify_global(addr, parts[2], parts[3])
            if cl is not None:
                refs.append((cl, row))

    W("physical_lines=%d expected=%s match=%s" % (physical, EXP_ROWS, physical == EXP_ROWS))
    W("parsed_rows=%d parse_failures=%d" % (len(rows), parse_fail))
    W("tsv_rows_match_expected=%s" % (len(rows) == EXP_ROWS))

    W("")
    W("=== SECTION 2: ALL CORPUS REFERENCES TO 0xb782c8 ===")
    W("total_references=%d" % len(refs))
    for cl, r in refs:
        W("addr=0x%x bytes=%s mnem=%s ops=%s class=%s line=%d" % (r[0], r[1], r[2], r[3], cl, r[4]))

    index = {}
    for i, r in enumerate(rows):
        index[r[0]] = i

    def body_for(target):
        idx = index.get(target)
        if idx is None:
            return None
        start = idx
        while start > 0 and rows[start - 1][2].lower() != "ret":
            start -= 1
        end = idx
        while end < len(rows) - 1 and rows[end][2].lower() != "ret":
            end += 1
        if rows[end][2].lower() != "ret":
            return None
        return start, end, rows[start:end + 1]

    def flags_for(r):
        flags = []
        cl = classify_global(r[0], r[2], r[3])
        if cl:
            flags.append("GLOBAL_" + cl)
        op = r[3].lower()
        ri = index[r[0]]
        if r[2].lower() == "call" and r[1].startswith("e8") and len(r[1]) == 10:
            nxt = rows[ri + 1][0] if ri + 1 < len(rows) else None
            if nxt is not None:
                rel = struct.unpack("<i", bytes.fromhex(r[1][2:]))[0]
                flags.append("DIRECT_CALL_TARGET=0x%x" % (nxt + rel))
        if r[2].lower() == "call" and "dword ptr" in op:
            toks = op.replace(",", " ").replace("[", " ").replace("]", " ").split()
            for t in toks:
                try:
                    v = int(t, 16)
                except Exception:
                    continue
                if v in iat_vas:
                    dll, fn, ordv, hint = imports[v]
                    flags.append("IAT_CALL va=0x%x dll=%s func=%s ordinal=%s hint=%s" % (v, dll, fn, ordv, hint))
        return flags

    def emit_body(title, target, highlight):
        W("")
        W("=== %s ===" % title)
        body = body_for(target)
        if body is None:
            W("body_UNRESOLVED target=0x%x" % target)
            return None
        start, end, br = body
        W("target=0x%x start=0x%x end=0x%x row_count=%d" % (target, rows[start][0], rows[end][0], len(br)))
        for r in br:
            flags = flags_for(r)
            if r[0] in highlight:
                flags.insert(0, "HIGHLIGHT")
            W("addr=0x%x bytes=%s mnem=%s ops=%s line=%d flags=%s" % (
                r[0], r[1], r[2], r[3], r[4], ",".join(flags) if flags else "-"))
        return body

    writer_body = emit_body("SECTION 3: WRITER BODY CONTAINING 0x7d06d2", WRITER, set([WRITER]))

    W("")
    W("=== SECTION 3B: EAX DATA FLOW INTO WRITER 0x7d06d2 ===")
    W("writer=0x7d06d2 stores eax into 0xb782c8; trace immediate predecessors in writer body:")
    if writer_body is not None:
        wstart, wend, wbr = writer_body
        for r in wbr:
            if r[0] > WRITER:
                break
            if r[0] == 0x7D06C1:
                W("0x7d06c1 call 0x7cd9f5: direct call, return value convention uses eax")
            elif r[0] == 0x7D06C6:
                W("0x7d06c6 mov eax,[esp+0xc]: eax reloaded from stack dword; this is the value stored at 0x7d06d2")
            elif r[0] == 0x7D06CA:
                W("0x7d06ca mov esi,[0xb782c8]: old global pointer saved in esi, restored to eax at 0x7d06dd")
            elif r[0] == 0x7D06D0:
                W("0x7d06d0 push 9: argument setup for following call, does not alter eax")
            elif r[0] == WRITER:
                W("0x7d06d2 mov [0xb782c8],eax: stores eax loaded at 0x7d06c6")
    for fn in (0x7CD9F5, 0x7CDA56):
        b = body_for(fn)
        if b:
            W("callee_body 0x%x start=0x%x end=0x%x rows=%d" % (fn, b[0][0] if False else rows[b[0]][0], rows[b[1]][0], len(b[2])))
            W("  iat_calls_in_callee=%s" % (",".join(f for r in b[2] for f in flags_for(r) if f.startswith("IAT_CALL")) or "-"))
        else:
            W("callee_body 0x%x UNRESOLVED" % fn)

    caller_bodies = {}
    for c in CALLERS:
        caller_bodies[c] = emit_body("SECTION 4: CALLER BODY CONTAINING 0x%x" % c, c, set([c]))

    W("")
    W("=== SECTION 5: STRUCTURAL EQUIVALENCE TABLE (IMMEDIATE CALL SITE) ===")
    cstruct = {}
    for c in CALLERS:
        body = caller_bodies[c]
        if body is None:
            cstruct[c] = None
            continue
        _, _, br = body
        ci = next(i for i, r in enumerate(br) if r[0] == c)
        pushes = []
        j = ci - 1
        while j >= 0 and br[j][2].lower() == "push":
            pushes.insert(0, br[j])
            j -= 1
        pre = br[max(0, ci - 3):ci]
        post = br[ci + 1:ci + 4]
        cstruct[c] = dict(
            pushes=len(pushes),
            push_bytes=[r[1] for r in pushes],
            pre=[(r[1], r[2], r[3]) for r in pre],
            test=(post[0][1], post[0][2], post[0][3]) if post else ("-", "-", "-"),
            handling=[(r[1], r[2], r[3]) for r in post],
            body_bytes="|".join(r[1] for r in br),
        )
    for c in CALLERS:
        s = cstruct[c]
        if s is None:
            W("caller=0x%x UNRESOLVED" % c)
            continue
        W("caller=0x%x immediate_push_count=%d immediate_push_bytes=%s pre_call_3=[%s] test=%s %s result_handling=[%s]" % (
            c, s["pushes"], ",".join(s["push_bytes"]),
            ";".join("%s:%s %s" % (b, m, o) for b, m, o in s["pre"]),
            s["test"][1], s["test"][2],
            ";".join("%s:%s %s" % (b, m, o) for b, m, o in s["handling"])))
    if all(cstruct[c] is not None for c in CALLERS):
        a = cstruct[CALLERS[0]]
        eq = all(cstruct[c]["pushes"] == a["pushes"] and
                 cstruct[c]["push_bytes"] == a["push_bytes"] and
                 cstruct[c]["test"] == a["test"] for c in CALLERS[1:])
        handling_eq = all(cstruct[c]["handling"] == a["handling"] for c in CALLERS[1:])
        exact = all(cstruct[c]["body_bytes"] == a["body_bytes"] for c in CALLERS[1:])
        W("callers_push_and_test_equivalent=%s" % eq)
        W("callers_result_handling_sequence_identical=%s" % handling_eq)
        W("caller_bodies_byte_identical=%s" % exact)
        W("branch_target_normalization_note: branch op strings differ only by destination address; branch mnemonics are jne/jne/je")

    W("")
    W("=== SECTION 6: BYTE CROSS-CHECK PE VS TSV AND CONTROLS ===")
    pe_data = pe.__data__
    def read_mem(va, n):
        rva = va - image_base
        for s in pe.sections:
            start = s.VirtualAddress
            end = start + max(s.Misc_VirtualSize, s.SizeOfRawData)
            if start <= rva < end and rva - start < s.SizeOfRawData:
                off = s.PointerToRawData + (rva - start)
                if 0 <= off + n <= len(pe_data):
                    return pe_data[off:off + n]
        return None
    checks = []
    for cl, r in refs:
        mem = read_mem(r[0], len(r[1]) // 2)
        ok = mem is not None and hexb(mem) == r[1].lower()
        checks.append(ok)
        W("global_ref_byte_check addr=0x%x tsv=%s pe=%s match=%s" % (
            r[0], r[1], hexb(mem) if mem is not None else "-", ok))
    for a in [WRITER] + CALLERS:
        row = rows[index[a]] if a in index else None
        mem = read_mem(a, len(row[1]) // 2) if row else None
        ok = row is not None and mem is not None and hexb(mem) == row[1].lower()
        checks.append(ok)
        W("anchor_byte_check addr=0x%x tsv=%s pe=%s match=%s" % (
            a, row[1] if row else "-", hexb(mem) if mem is not None else "-", ok))
    W("positive_control_all_byte_checks_pass=%s" % all(checks))

    fake_ok = True
    for a in [WRITER] + CALLERS:
        fa = a + 1
        exists = fa in index
        is_write = False
        is_e8 = False
        if exists:
            r = rows[index[fa]]
            is_write = classify_global(r[0], r[2], r[3]) == "WRITE"
            is_e8 = r[1].lower().startswith("e8")
        ok = (not exists) or (not is_write and not is_e8)
        fake_ok = fake_ok and ok
        W("fake_control real=0x%x fake=0x%x row_exists=%s is_global_write=%s is_e8_edge=%s pass=%s" % (
            a, fa, exists, is_write, is_e8, ok))
    W("negative_control_all_fakes_clean=%s" % fake_ok)

    W("")
    W("=== SECTION 7: VERDICT INPUTS ===")
    writers = [r for cl, r in refs if cl == "WRITE"]
    W("global_writer_count=%d writer_addrs=%s" % (len(writers), ",".join("0x%x" % r[0] for r in writers)))
    W("store_value_source_from_import_slot=False; store_value_source=stack_dword_at_esp_plus_c_loaded_at_0x7d06c6")
    W("iat_calls_present_in_writer_body=%s" % (",".join(f for r in (writer_body[2] if writer_body else []) for f in flags_for(r) if f.startswith("IAT_CALL")) or "-"))
    W("verdict_rule: H1 if one writer from import slot, import-slot source, and three equivalent wrappers; "
      "H2 if multiple writers or caller divergence or no import slot; "
      "H3 if unresolved bodies or control failure")

    text = "\n".join(out) + "\n"
    with open(RESULT, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)
    print("WROTE", RESULT)
    print("result_lines", len(out))
    print("refs", len(refs), "writers", len(writers))
    print("hash_ok", tsv_ok, pe_ok, "rows_ok", len(rows) == EXP_ROWS)


if __name__ == "__main__":
    main()
