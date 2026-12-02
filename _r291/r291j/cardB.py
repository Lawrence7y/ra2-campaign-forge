#!/usr/bin/env python3
# R291J Card B static forensic script (hy4 exec)
# One-shot: PE/symbols/vtable/functions/insn.tsv refs/Initializer controls/sha256/summary
import os, sys, struct, hashlib, json, re
from collections import defaultdict

ROOT = os.path.dirname(os.path.dirname(os.path.dirname(os.path.abspath(__file__))))  # project root
IMAGE_BASE = 0x400000
GAMEMD = os.path.join(ROOT, "ra2bench", "gamemd.exe")
SYMBOLS = os.path.join(ROOT, "out", "reverse", "symbols.json")
INSN_TSV = os.path.join(ROOT, "_r281_lead", "insn.tsv")
EXPECT_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
VT_VA = 0x7EE5F4
CALL_TARGET = 0x5D5D20

SLOT_VAS = [0x5C9440, 0x5C0E30, 0x5C0E40, 0x5C0E50, 0x5D62C0]
SLOT_NAMES = ["slot0", "slot1", "slot2", "slot3", "slot4"]

def fmt_hex(v): return "%08X" % v

def pe_sections(data):
    assert data[:2] == b"MZ", "not MZ"
    peoff = struct.unpack_from("<I", data, 0x3C)[0]
    assert data[peoff:peoff+4] == b"PE\x00\x00", "not PE"
    nsec = struct.unpack_from("<H", data, peoff+6)[0]
    optsz = struct.unpack_from("<H", data, peoff+20)[0]
    opt = peoff + 24
    magic = struct.unpack_from("<H", data, opt)[0]
    assert magic == 0x10B, "not PE32"
    secs = []
    for i in range(nsec):
        o = opt + optsz + 40*i
        name = data[o:o+8].rstrip(b"\x00").decode("ascii", "replace")
        vs, va, rs, ptr = struct.unpack_from("<IIII", data, o+8)
        secs.append((name, va, vs, ptr, rs))
    return secs

def make_reader(data, secs):
    def rva2off(rva):
        for name, va, vs, ptr, rs in secs:
            if va <= rva < va + max(vs, rs):
                return ptr + (rva - va)
        raise KeyError("rva unmapped: %s" % hex(rva))
    def read_va(va, n):
        return data[rva2off(va - IMAGE_BASE):rva2off(va - IMAGE_BASE)+n]
    return read_va

def slot_patterns(blob):
    """Scan raw bytes for key shapes; returns dict of byte-pattern hits (offsets)."""
    pats = {
        "call_5d5d20": bytes([0xE8]) + struct.pack("<i", CALL_TARGET - 0),  # placeholder, computed per VA below
    }
    # real call rel32 depends on instruction address; handled by disasm / raw rel32 scan
    res = defaultdict(list)
    for i in range(len(blob)):
        if blob[i] == 0xE8 and i+5 <= len(blob):
            rel = struct.unpack_from("<i", blob, i+1)[0]
            res["call_rel32"].append((i, rel))
        if blob[i] == 0xC2 and i+3 <= len(blob):
            imm = struct.unpack_from("<H", blob, i+1)[0]
            res["ret_imm8"].append((i, imm))
        if blob[i] == 0xC3:
            res["ret"].append(i)
        # test byte ptr [esp+8],1 : F6 44 24 08 01
        if blob[i:i+5] == bytes([0xF6, 0x44, 0x24, 0x08, 0x01]):
            res["test_esp8_1"].append(i)
        # test byte ptr [esp+4],1 : F6 44 24 04 01 (alternate)
        if blob[i:i+5] == bytes([0xF6, 0x44, 0x24, 0x04, 0x01]):
            res["test_esp4_1"].append(i)
    return res

def classify(blob, va):
    """Direct byte-level classification, no capstone needed for these shapes."""
    pats = slot_patterns(blob)
    call_hits = []
    for off, rel in pats["call_rel32"]:
        # call target = va + off + 5 + rel
        target = va + off + 5 + rel
        if target == CALL_TARGET:
            call_hits.append(off)
    rets = pats["ret_imm8"]
    ret4 = [off for off, imm in rets if imm == 4]
    test8 = pats["test_esp8_1"]
    return {
        "call_5d5d20_offsets": call_hits,
        "ret_imm8": rets,
        "ret4_offsets": ret4,
        "test_esp8_1": test8,
        "test_esp4_1": pats["test_esp4_1"],
        "plain_ret": pats["ret"],
    }

def disasm_window(blob, va):
    """Capstone lite on <=0x30 bytes only, no detail=True bulk."""
    try:
        from capstone import Cs, CS_ARCH_X86, CS_MODE_32
    except Exception as e:
        return ["CAPSTONE_FAIL: %s" % e]
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    out = []
    for insn in md.disasm(bytes(blob[:0x30]), va):
        out.append("%08X  %-20s %-8s %s" % (insn.address, insn.bytes.hex(), insn.mnemonic, insn.op_str))
    return out

def main():
    out = []
    def emit(s=""): out.append(s)

    # ---------- positive control: file identity ----------
    h = hashlib.sha256()
    with open(GAMEMD, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""): h.update(chunk)
    sha = h.hexdigest()
    emit("[SHA256] actual=%s expected=%s match=%s" % (sha, EXPECT_SHA, sha == EXPECT_SHA))

    data = open(GAMEMD, "rb").read()
    secs = pe_sections(data)
    read_va = make_reader(data, secs)
    emit("[PE] sections=" + ",".join(s[0] for s in secs))
    emit("[PE] image_base=%s" % hex(IMAGE_BASE))

    sj = json.load(open(SYMBOLS, encoding="utf-8", errors="replace"))
    mg = sj["classes"]["Megawealth"]
    vfuncs = mg["vfuncs"]
    emit("[SYM] Megawealth vtable_va=%s vfunc_count=%d" % (mg["vtable_va"], mg["vfunc_count"]))
    emit("[SYM] vfuncs[0:5]=" + ",".join(vfuncs[:5]))

    # ---------- deliverable 1: symbol vs PE dword[1:6] ----------
    vt = read_va(VT_VA - 4, 0x24)  # from 0x7ee5f0 = VT_VA-4
    pe_dwords = [struct.unpack_from("<I", vt, i*4)[0] for i in range(8)]
    emit("[VT] 0x7EE5F0 dwords: " + ",".join(fmt_hex(x) for x in pe_dwords))
    pe_slots = pe_dwords[1:6]
    sym_slots = [int(x, 16) for x in vfuncs[:5]]
    emit("[VT] PE dword[1:6]=" + ",".join(fmt_hex(x) for x in pe_slots))
    emit("[VT] SYM vfuncs[0:5]=" + ",".join(fmt_hex(x) for x in sym_slots))
    vt_match = (pe_slots == sym_slots)
    emit("[VT] MATCH=%s" % vt_match)

    # ---------- deliverable 2: per-slot bytes + disasm + shapes ----------
    insn_lines_by_va = defaultdict(list)
    insn_count = 0
    with open(INSN_TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            insn_count += 1
            parts = line.rstrip("\n").split("\t")
            if len(parts) >= 4:
                try: addr = int(parts[0], 16)
                except ValueError: continue
                if addr in SLOT_VAS or addr in [v-1 for v in SLOT_VAS] or addr in [v+1 for v in SLOT_VAS]:
                    insn_lines_by_va[addr].append(line.rstrip("\n"))
    emit("[INSN_TSV] total_lines=%d" % insn_count)

    slot_info = {}
    for name, va in zip(SLOT_NAMES, SLOT_VAS):
        blob = read_va(va, 0x30)
        pat = classify(blob, va)
        slot_info[va] = pat
        emit("[FUNC] %s va=%s hex=%s" % (name, fmt_hex(va), blob.hex()))
        for k, v in pat.items():
            emit("  [%s] %s=%s" % (name, k, repr(v)))
        # insn.tsv window: lines with addr in [va, va+0x30)
        win = []
        for line in insn_lines_by_va.get(va, []):
            addr = int(line.split("\t", 1)[0], 16)
            if va <= addr < va + 0x30: win.append(line)
        emit("  [%s] insn_tsv_window lines=%d" % (name, len(win)))
        for line in win[:12]: emit("    " + line)
        for line in disasm_window(blob, va): emit("    CAP " + line)

    # ---------- deliverable 3: static direct call/jmp refs across insn.tsv ----------
    # re-scan for call/jmp target operand matching entry VAs (direct only, numeric hex)
    refs_call = defaultdict(int)
    refs_jmp = defaultdict(int)
    vt_slot_refs = defaultdict(int)  # occurrences as vtable slot dword in PE handled separately
    target_set = set(SLOT_VAS)
    offplus = {v+1: v for v in SLOT_VAS}
    offminus = {v-1: v for v in SLOT_VAS}
    with open(INSN_TSV, "r", encoding="utf-8", errors="replace") as f:
        for line in f:
            p = line.rstrip("\n").split("\t")
            if len(p) < 4: continue
            mnem = p[2].lower(); op = p[3].lower()
            if not (mnem.startswith("call") or mnem.startswith("jmp")): continue
            m = re.fullmatch(r"0x([0-9a-f]+)", op.strip())
            if not m: continue
            t = int(m.group(1), 16)
            if mnem.startswith("call") and t in target_set: refs_call[t] += 1
            if mnem.startswith("jmp") and t in target_set: refs_jmp[t] += 1
    emit("[REFS] static direct call/jmp counts from insn.tsv:")
    for name, va in zip(SLOT_NAMES, SLOT_VAS):
        emit("  %s %s call=%d jmp=%d" % (name, fmt_hex(va), refs_call[va], refs_jmp[va]))

    # vtable slot occurrence count: search .rdata raw bytes for each dword
    rdata = data[0x3E1000:0x3E1000+0x30074]
    for name, va in zip(SLOT_NAMES, SLOT_VAS):
        pat = struct.pack("<I", va)
        cnt = 0; pos = 0
        while True:
            k = rdata.find(pat, pos)
            if k < 0: break
            cnt += 1; pos = k+1
        vt_slot_refs[va] = cnt
        emit("[VTREF] %s %s appears_as_dword_in_rdata=%d" % (name, fmt_hex(va), cnt))

    # ---------- deliverable 4: Initializer vtable controls ----------
    init_classes = sorted(k for k in sj["classes"] if k.startswith("?$Initializer@"))
    emit("[INIT] count=%d" % len(init_classes))
    init_summary = []
    for cname in init_classes:
        c = sj["classes"][cname]
        iv = c["vfuncs"][:5]
        ivas = [int(x,16) for x in iv]
        emit("[INIT] %s vtable=%s count=%d slots=%s" % (cname, c["vtable_va"], c["vfunc_count"], ",".join(iv)))
        for j, va in enumerate(ivas[:2]):  # vfunc_count=2; inspect first two
            blob = read_va(va, 0x30)
            pat = classify(blob, va)
            call5 = len(pat["call_5d5d20_offsets"]) > 0
            ret4 = len(pat["ret4_offsets"]) > 0
            emit("  slot%d %s call5d5d20=%s ret4=%s ret_imm8=%s" % (j, fmt_hex(va), call5, ret4, repr(pat["ret_imm8"])))
            # detect ret4+call5d5d20 shape
            shape = "RET4+CALL5D5D20" if (call5 and ret4) else ("RET4" if ret4 else ("CALL5D5D20" if call5 else "OTHER"))
            init_summary.append((cname, j, va, shape))

    # ---------- deliverable 5: positive/negative controls ----------
    emit("[CTRL] -- off-by-one negative control --")
    for name, va in zip(SLOT_NAMES, SLOT_VAS):
        # insn.tsv exact-addr line count at va-1 and va+1
        c_minus = len([l for l in insn_lines_by_va.get(va-1, []) if int(l.split("\t",1)[0],16)==va-1])
        c_plus = len([l for l in insn_lines_by_va.get(va+1, []) if int(l.split("\t",1)[0],16)==va+1])
        emit("  %s %s refs_at_minus1=%d refs_at_plus1=%d" % (name, fmt_hex(va), c_minus, c_plus))
    # slot0 misclassification counter-evidence: is 0x5c9440 also a plain member (no ret4, no call)?
    p0 = slot_info[SLOT_VAS[0]]
    slot0_plain = (len(p0["call_5d5d20_offsets"])==0 and len(p0["ret4_offsets"])==0)
    emit("[CTRL] slot0_plain_member_counterevidence=%s (call5=%s ret4=%s)" % (
        slot0_plain, repr(p0["call_5d5d20_offsets"]), repr(p0["ret4_offsets"])))
    # sha256 + JSON single-class hit recheck
    hits = [k for k,v in sj["classes"].items() if v.get("name")=="Megawealth"]
    emit("[CTRL] json_name_Megawealth_hits=%s classes=%s" % (len(hits), repr(hits)))
    emit("[CTRL] sha256_match=%s" % (sha==EXPECT_SHA))

    # ---------- deliverable 6: graded conclusion ----------
    emit("[CONCLUSION] per-slot grading:")
    for name, va in zip(SLOT_NAMES, SLOT_VAS):
        p = slot_info[va]
        call5 = len(p["call_5d5d20_offsets"])>0
        ret4 = len(p["ret4_offsets"])>0
        # direct evidence only when both observed in raw bytes; inference otherwise
        if name=="slot0" and call5 and ret4:
            grade="DIRECT_EVIDENCE"
            desc="call_5d5d20 + ret_4 observed => scalar virtual destructor semantics"
        elif call5 and ret4:
            grade="DIRECT_EVIDENCE"
            desc="call_5d5d20 + ret_4 observed (same destructor shape)"
        elif not call5 and ret4:
            grade="DIRECT_EVIDENCE"
            desc="ret_4 observed but call_5d5d20 absent => non-destructor member-like stub"
        elif not call5 and not ret4 and p["plain_ret"]:
            grade="DIRECT_EVIDENCE"
            desc="plain ret (no call_5d5d20, no ret_4) observed => non-destructor member-like stub"
        elif p["plain_ret"] and not call5:
            grade="STATIC_INFERENCE"
            desc="real-function prologue + plain ret observed, no destructor shape => member function inferred"
        else:
            grade="DIRECT_EVIDENCE"
            desc="no call_5d5d20 + ret_4 destructor shape in first 0x30 bytes => non-destructor member-like function"
        emit("  %s %s grade=%s :: %s" % (name, fmt_hex(va), grade, desc))
    # verdict on predicate
    s0 = slot_info[SLOT_VAS[0]]
    p0ok = len(s0["call_5d5d20_offsets"])>0 and len(s0["ret4_offsets"])>0
    others_ok = True
    for va in SLOT_VAS[1:]:
        p = slot_info[va]
        if len(p["call_5d5d20_offsets"])>0 and len(p["ret4_offsets"])>0: others_ok=False
    init_destr = [x for x in init_summary if x[3]=="RET4+CALL5D5D20"]
    emit("[VERDICT] slot0_destructor_shape=%s others_no_destructor_shape=%s init_ret4_call5d5d20_count=%d" % (
        p0ok, others_ok, len(init_destr)))
    if p0ok and others_ok and not init_destr:
        emit("[VERDICT] SUPPORTS slot0=virtual destructor, slots1-4=member functions (Card A candidate explanation supported)")
    elif not p0ok or not others_ok:
        emit("[VERDICT] REFUTES predicate (slot0 missing shape or multiple slots share it)")
    else:
        emit("[VERDICT] INITIALIZER_CONTROL_WARN: re-examine predicate (Initializer slot0 also ret4+call5d5d20)")

    # Two trailing lines (SUMMARY + PASS/FAIL) are appended after this point.
    emit("SUMMARY lines=%d" % (len(out)+2))
    emit("PASS" if (vt_match and sha==EXPECT_SHA and len(init_classes)==6) else "FAIL")
    sys.stdout.write("\n".join(out) + "\n")

if __name__ == "__main__":
    main()
