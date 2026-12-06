#!/usr/bin/env python3
# R296AA Card A: static provenance of the two installer vtable slots.
# Single streaming pass over insn.tsv; no whole-text detail disassembly.
import sys
import os
import re
import hashlib
import collections

ROOT = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
PE = os.path.join(ROOT, "ra2bench", "gamemd.exe")
OUTDIR = os.path.join(ROOT, "_r296aa", "cardA")
RESULT = os.path.join(OUTDIR, "result.txt")
SUMMARY = os.path.join(OUTDIR, "SUMMARY_A.md")

EXP_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXP_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXP_ROWS = 1392706
EXP_IMAGEBASE = 0x400000

TOKENS = ["0x499cc0", "0x499da0", "0x7e5b88", "0x7e5ba0"]
FAKES = ["0x499cc1", "0x499da1", "0x7e5b89", "0x7e5ba1"]

_lines = []


def emit(s):
    _lines.append(str(s))
    print(s)


def flush_result():
    data = ("\n".join(_lines) + "\n").encode("utf-8")
    with open(RESULT, "wb") as f:
        f.write(data)
    return data


def require(cond, msg):
    if not cond:
        emit("FAIL " + msg)
        flush_result()
        sys.exit(1)


def sha_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        while True:
            b = f.read(1 << 20)
            if not b:
                break
            h.update(b)
    return h.hexdigest()


def tok_re(tok):
    return re.compile(r"(?<![0-9A-Fa-f])" + re.escape(tok) + r"(?![0-9A-Fa-f])")


RES = {t: tok_re(t) for t in TOKENS + FAKES}


def classify(mn, ops, token):
    m = mn.lower()
    op_list = [o.strip() for o in ops.split(",")]
    idx = None
    for i, o in enumerate(op_list):
        if RES[token].search(o):
            idx = i
            break
    if idx is None:
        return "other"
    if (m.startswith("call") or m.startswith("j") or m.startswith("loop")
            or m.startswith("ret")):
        return "call_or_jump_target"
    if "[" in op_list[idx]:
        if idx == 0:
            return "destination_write" if m.startswith("mov") else "other"
        if "[" in op_list[0]:
            return "source_read"
        return "source_read"
    if idx >= 1 and "[" in op_list[0]:
        return "destination_write"
    if idx >= 1:
        return "source_read"
    return "other"


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    emit("R296AA_CARD_A_STATIC_PROVENANCE begin")

    # ---- 1. hashes, row count, image base -----------------------------------
    tsv_sha = sha_file(TSV)
    pe_sha = sha_file(PE)
    emit("TSV_SHA256=" + tsv_sha)
    emit("PE_SHA256=" + pe_sha)
    require(tsv_sha == EXP_TSV_SHA, "TSV sha256 mismatch")
    require(pe_sha == EXP_PE_SHA, "PE sha256 mismatch")

    import pefile
    pe = pefile.PE(PE, fast_load=True)
    imagebase = pe.OPTIONAL_HEADER.ImageBase
    emit("IMAGEBASE=0x%x" % imagebase)
    require(imagebase == EXP_IMAGEBASE, "ImageBase mismatch")

    secs = {}
    for s in pe.sections:
        name = s.Name.rstrip(b"\x00").decode("ascii", "replace")
        secs[name] = (s.VirtualAddress, s.PointerToRawData, s.SizeOfRawData)
    emit("SECTION_TEXT_VA_RAWPTR_RAWSIZE=0x%x,0x%x,0x%x" % secs[".text"])
    emit("SECTION_RDATA_VA_RAWPTR_RAWSIZE=0x%x,0x%x,0x%x" % secs[".rdata"])
    require(secs[".text"] == (0x1000, 0x1000, 0x3e0000), ".text section mismatch")
    require(secs[".rdata"] == (0x3e1000, 0x3e1000, 0x31000), ".rdata section mismatch")

    def va_to_off(va, n):
        rva = va - imagebase
        sva, rawptr, rawsize = secs[".rdata"]
        delta = rva - sva
        require(0 <= delta and delta + n <= rawsize,
                "VA 0x%x outside .rdata" % va)
        return rawptr + delta

    with open(PE, "rb") as f:
        def read_va(va, n):
            f.seek(va_to_off(va, n))
            return f.read(n)

        # ---- 5. PE template dwords and controls (read here, report later) ----
        slot_vas = [0x7e5b88, 0x7e5ba0]
        slot_vals = [int.from_bytes(read_va(v, 4), "little") for v in slot_vas]
        slot_ctx = {v: read_va(v - 16, 32).hex() for v in slot_vas}
        ctrl_vas = [0x7e5b89, 0x7e5ba1]
        ctrl_vals = [int.from_bytes(read_va(v, 4), "little") for v in ctrl_vas]

    emit("RDATA_SLOT_0x7e5b88_VALUE=0x%x" % slot_vals[0])
    emit("RDATA_SLOT_0x7e5ba0_VALUE=0x%x" % slot_vals[1])
    emit("RDATA_SLOT_0x7e5b88_CTX32=" + slot_ctx[0x7e5b88])
    emit("RDATA_SLOT_0x7e5ba0_CTX32=" + slot_ctx[0x7e5ba0])
    emit("RDATA_CTRL_0x7e5b89_VALUE=0x%x" % ctrl_vals[0])
    emit("RDATA_CTRL_0x7e5ba1_VALUE=0x%x" % ctrl_vals[1])
    require(slot_vals == [0x499cc0, 0x499da0], "rdata slot dwords mismatch")

    # ---- base relocations --------------------------------------------------
    pe.parse_data_directories(directories=[pefile.DIRECTORY_ENTRY["IMAGE_DIRECTORY_ENTRY_BASERELOC"]])
    reloc_hits = []
    reloc_total = 0
    reloc_blocks = 0
    for block in getattr(pe, "DIRECTORY_ENTRY_BASERELOC", []):
        reloc_blocks += 1
        for entry in block.entries:
            reloc_total += 1
            target = imagebase + (block.VirtualAddress + entry.rva)
            if target in (0x7e5b88, 0x7e5ba0):
                reloc_hits.append((target, entry.type))
    emit("RELOC_BLOCKS=%d" % reloc_blocks)
    emit("RELOC_ENTRIES_TOTAL=%d" % reloc_total)
    emit("RELOC_ENTRIES_SLOTS=%d" % len(reloc_hits))
    emit("BASERELOC_DIRECTORY_PRESENT=%s" % ("YES" if reloc_blocks else "NO"))
    for target, rtype in sorted(reloc_hits):
        emit("RELOC_SLOT=0x%x TYPE=%d" % (target, rtype))
    for v in slot_vas:
        types = sorted(set(t for tv, t in reloc_hits if tv == v))
        emit("RELOCATED_0x%x=%s TYPES=%s" % (v, "YES" if types else "NO", types))
    require(reloc_hits == [] or all(t in (3,) for _, t in reloc_hits),
            "unexpected relocation type on slot dwords")

    # ---- 2/3/4. one streaming pass over the TSV ----------------------------
    all_tokens = TOKENS + FAKES
    hits = {t: [] for t in all_tokens}
    hit_counts = collections.Counter()
    mn_hist = {t: collections.Counter() for t in TOKENS}
    cls_hist = {t: collections.Counter() for t in TOKENS}
    all_cls = {t: collections.Counter() for t in TOKENS}
    exact_operand_any = {t: 0 for t in TOKENS}
    exact_operand_mov_src = {t: 0 for t in TOKENS}
    c706_slot = {"0x7e5b88": 0, "0x7e5ba0": 0}
    c706_any = {"0x7e5b88": 0, "0x7e5ba0": 0}
    installer_data_write = 0
    installer_imm_store = 0
    installer_calljump = 0
    rows = 0
    tsv_hash_stream = hashlib.sha256()

    with open(TSV, "rb") as f:
        for raw in f:
            rows += 1
            tsv_hash_stream.update(raw)
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            parts = line.split("\t")
            if len(parts) < 4:
                continue
            addr, byts, mn, ops = parts[0], parts[1], parts[2], "\t".join(parts[3:])
            matched = []
            for t in all_tokens:
                if RES[t].search(ops):
                    matched.append(t)
                    hit_counts[t] += 1
                    if len(hits[t]) < 20:
                        hits[t].append((addr, byts, mn, ops))
            if not matched:
                continue
            for t in matched:
                if t in FAKES:
                    continue
                cl = classify(mn, ops, t)
                cls_hist[t][cl] += 1
                mn_hist[t][mn] += 1
                if cl == "destination_write":
                    all_cls[t]["destination_write"] += 1
                elif cl == "call_or_jump_target":
                    all_cls[t]["call_or_jump_target"] += 1
                elif cl == "source_read":
                    all_cls[t]["source_read"] += 1
                else:
                    all_cls[t]["other"] += 1
                op_list = [o.strip() for o in ops.split(",")]
                if any(o == t for o in op_list):
                    exact_operand_any[t] += 1
                    if mn.lower() == "mov" and any(o == t for o in op_list[1:]):
                        exact_operand_mov_src[t] += 1
            # installer-address data writes (strong H1 discriminator)
            for t in ("0x499cc0", "0x499da0"):
                if t not in matched:
                    continue
                cl = classify(mn, ops, t)
                if cl == "destination_write":
                    installer_data_write += 1
                    op_list = [o.strip() for o in ops.split(",")]
                    if any(o == t for o in op_list[1:]):
                        installer_imm_store += 1
                elif cl == "call_or_jump_target":
                    installer_calljump += 1
            # c706 writes of the slot table addresses to dword ptr [esi]
            if byts.lower().startswith("c706"):
                for t in ("0x7e5b88", "0x7e5ba0"):
                    if t in matched:
                        c706_any[t] += 1
                        if ops.strip() == "dword ptr [esi], " + t:
                            c706_slot[t] += 1

    require(tsv_hash_stream.hexdigest() == EXP_TSV_SHA, "streamed TSV sha mismatch")
    emit("TSV_ROWS=%d" % rows)
    require(rows == EXP_ROWS, "TSV row count mismatch")
    emit("TSV_STREAM_SHA256=" + tsv_hash_stream.hexdigest())

    # ---- 2. fake controls ---------------------------------------------------
    for t in FAKES:
        emit("FAKE_CONTROL_TOKEN=%s HITS=%d" % (t, hit_counts[t]))
        require(hit_counts[t] == 0, "fake control token has hits: " + t)

    # ---- 3. histograms and first 20 rows -----------------------------------
    for t in TOKENS:
        emit("TOKEN=%s EXACT_HITS=%d" % (t, hit_counts[t]))
        emit("TOKEN=%s MNEMONIC_HIST=%s" % (t, sorted(mn_hist[t].items())))
        emit("TOKEN=%s CLASS_HIST=%s" % (t, sorted(cls_hist[t].items())))
        for i, (addr, byts, mn, ops) in enumerate(hits[t]):
            emit("TOKEN=%s SAMPLE[%d] addr=0x%s bytes=%s mn=%s ops=%s"
                 % (t, i, addr, byts, mn, ops))

    # ---- 4. exact operand counts -------------------------------------------
    for t in ("0x499cc0", "0x499da0"):
        emit("EXACT_OPERAND_ANY_%s=%d" % (t, exact_operand_any[t]))
        emit("EXACT_OPERAND_MOV_SRC_%s=%d" % (t, exact_operand_mov_src[t]))
    for t in ("0x7e5b88", "0x7e5ba0"):
        emit("EXACT_OPERAND_ANY_%s=%d" % (t, exact_operand_any[t]))
        emit("EXACT_OPERAND_MOV_SRC_%s=%d" % (t, exact_operand_mov_src[t]))
    emit("C706_ANY_0x7e5b88=%d" % c706_any["0x7e5b88"])
    emit("C706_ANY_0x7e5ba0=%d" % c706_any["0x7e5ba0"])
    emit("C706_DWORD_PTR_ESI_0x7e5b88=%d" % c706_slot["0x7e5b88"])
    emit("C706_DWORD_PTR_ESI_0x7e5ba0=%d" % c706_slot["0x7e5ba0"])
    require(c706_slot["0x7e5b88"] == 58, "c706 0x7e5b88 count != 58")
    require(c706_slot["0x7e5ba0"] == 52, "c706 0x7e5ba0 count != 52")
    emit("INSTALLER_DATA_WRITE_ROWS=%d" % installer_data_write)
    emit("INSTALLER_IMMEDIATE_STORE_ROWS=%d" % installer_imm_store)
    emit("INSTALLER_CALLJUMP_ROWS=%d" % installer_calljump)

    # ---- 6. verdict ---------------------------------------------------------
    if installer_data_write > 0:
        verdict = "H1"
    elif (c706_slot["0x7e5b88"] == 58 and c706_slot["0x7e5ba0"] == 52
          and installer_data_write == 0 and installer_imm_store == 0
          and slot_vals == [0x499cc0, 0x499da0]):
        verdict = "H2"
    else:
        verdict = "H3"
    emit("VERDICT_A=" + verdict)
    if verdict == "H2":
        emit("STRONGEST_OBSERVATION=The 110 c706 writers store the .rdata slot addresses 0x7e5b88 and 0x7e5ba0 into dword ptr [esi] while the installer addresses 0x499cc0 and 0x499da0 appear as PE template dwords and never as a data-write immediate anywhere in the 1392706 decoded rows.")
    else:
        emit("STRONGEST_OBSERVATION=See the per-token counts above; the verdict follows from installer_data_write and the c706 slot counts.")
    emit("MISSING_EVIDENCE=A dynamic trace or decoded instruction that writes 0x499cc0 or 0x499da0 directly into a runtime vtable slot (or a decoded copy loop with those addresses as an immediate) would change the verdict to H1; no such instruction exists in this static corpus.")

    # ---- 7. result.txt and SUMMARY_A.md ------------------------------------
    body_sha = hashlib.sha256(("\n".join(_lines) + "\n").encode("utf-8")).hexdigest()
    emit("STDOUT_BODY_SHA256_PRE_END=" + body_sha)
    emit("R296AA_CARD_A_STATIC_PROVENANCE end OK")
    data = flush_result()
    result_sha = hashlib.sha256(data).hexdigest()
    summary = (
        "# R296AA Card A summary\n\n"
        "VERDICT_A=" + verdict + "\n\n"
        "Exact counts:\n\n"
        "- TSV rows: " + str(rows) + "\n"
        "- c706 dword ptr [esi], 0x7e5b88: " + str(c706_slot["0x7e5b88"]) + "\n"
        "- c706 dword ptr [esi], 0x7e5ba0: " + str(c706_slot["0x7e5ba0"]) + "\n"
        "- Installer address data-write rows: " + str(installer_data_write) + "\n"
        "- Installer address immediate-store rows: " + str(installer_imm_store) + "\n"
        "- Installer address call/jump rows: " + str(installer_calljump) + "\n"
        "- Relocations on slot dwords: " + str(len(reloc_hits)) + "\n"
        "- Fake control token hits: " + ",".join(str(hit_counts[t]) for t in FAKES) + "\n\n"
        "Hashes:\n\n"
        "- TSV_SHA256=" + tsv_sha + "\n"
        "- PE_SHA256=" + pe_sha + "\n"
        "- STDOUT_BODY_SHA256_PRE_END=" + body_sha + "\n"
        "- RESULT_TXT_SHA256=" + result_sha + "\n"
    )
    with open(SUMMARY, "wb") as f:
        f.write(summary.encode("utf-8"))


if __name__ == "__main__":
    main()
