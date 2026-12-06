import hashlib
import json
import os
import re

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = BASE + "/_r281_lead/insn.tsv"
PE = BASE + "/ra2bench/gamemd.exe"
SYM = BASE + "/out/reverse/symbols.json"
OUTDIR = BASE + "/_r325u/cardB"
RESULT = OUTDIR + "/result.txt"

VTAS = [0x007E1AFC, 0x007E1B04, 0x007E4E78, 0x007EA5F4,
        0x007EE184, 0x007EE258, 0x007EE370, 0x007EE390]
NEG = 0x7EAFD
LO = 0x5C0000
HI = 0x5C2000
IMAGE_BASE = 0x400000
BT = chr(96)

SPLIT_RE = re.compile(r"[\s,\[\]\(\)]+")
HEX_TOKEN_RE = re.compile(r"^(?:0x)?[0-9a-fA-F]+$")


def sha256_file(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def parse_va(s):
    if s is None:
        return None
    s = str(s).strip().lower()
    if s.startswith("0x"):
        s = s[2:]
    if not re.fullmatch(r"[0-9a-f]+", s):
        return None
    return int(s, 16)


def operand_tokens(ops):
    return [t for t in SPLIT_RE.split(ops) if t]


def token_is_addr(tok, addr):
    if not HEX_TOKEN_RE.fullmatch(tok):
        return False
    try:
        n = int(tok, 16)
    except ValueError:
        return False
    return n == addr


REGISTERS = set("""
eax ebx ecx edx esi edi ebp esp ax bx cx dx si di bp sp
al bl cl dl ah bh ch dh
r8 r9 r10 r11 r12 r13 r14 r15
r8d r9d r10d r11d r12d r13d r14d r15d
""".split())


def classify_store(mnemonic, operands, vta):
    mn = mnemonic.strip().lower()
    parts = [p.strip() for p in operands.split(",")]
    if mn != "mov" or len(parts) < 2:
        return False, "not_mov_or_missing_operands"
    dst = parts[0]
    src = parts[-1]
    if not token_is_addr(src, vta):
        return False, "final_source_not_exact_vtable_immediate"
    dst_l = dst.lower()
    is_mem = ("[" in dst_l) or ("ptr" in dst_l)
    is_reg = dst_l in REGISTERS
    if not (is_mem or is_reg):
        return False, "destination_not_memory_or_register"
    kind = "memory" if is_mem else "register"
    return True, "mov_final_immediate_write_to_" + kind


class Emitter:
    def __init__(self, path):
        self.f = open(path, "w", encoding="utf-8", newline="\n")
        self.cr = 0
        self.bt = 0
        self.lines = 0

    def line(self, s=""):
        s = str(s)
        self.cr += s.count("\r")
        self.bt += s.count(BT)
        s = s.replace("\r", "_CR_").replace(BT, "_BT_")
        self.f.write(s + "\n")
        self.lines += 1

    def close(self):
        self.f.close()


def load_pe_sections():
    import pefile
    pe = pefile.PE(PE, fast_load=True)
    sections = []
    for s in pe.sections:
        name = s.Name.decode("latin1").rstrip("\x00").strip()
        sections.append({
            "name": name,
            "va": IMAGE_BASE + int(s.VirtualAddress),
            "vsize": int(s.Misc_VirtualSize),
            "raw": int(s.PointerToRawData),
            "rawsize": int(s.SizeOfRawData),
        })
    ib = int(pe.OPTIONAL_HEADER.ImageBase)
    pe.close()
    return sections, ib


def map_va(sections, va):
    for s in sections:
        if s["va"] <= va < s["va"] + s["vsize"]:
            off = s["raw"] + (va - s["va"])
            return off, s["name"]
    raise ValueError("unmapped VA " + hex(va))


def main():
    os.makedirs(OUTDIR, exist_ok=True)
    targets = VTAS + [NEG]
    target_set = set(targets)

    e = Emitter(RESULT)
    e.line("R325U CARD B STATIC EVIDENCE")
    e.line("QUESTION do the eight vtables have any static write anchor outside 0x5c0000-0x5c2000")
    e.line("TOKEN_RULE exact operand token equals vtable hex with optional 0x prefix and optional leading zeros")
    e.line("RANGE hit address inside means 0x5c0000 <= hit_address <= 0x5c2000")

    tsv_hasher = hashlib.sha256()
    rows = 0
    ret_rows = 0
    hits = {v: [] for v in targets}
    edges = {v: [] for v in targets}
    body_records = []

    body = []
    body_hits = []
    body_start_after = None
    max_body_len = 0

    with open(TSV, "rb") as f:
        for raw in f:
            tsv_hasher.update(raw)
            rows += 1
            text = raw.decode("utf-8", "replace").rstrip("\r\n")
            fields = text.split("\t")
            if len(fields) < 4:
                continue
            addr_s, bytes_s, mn, ops = fields[0], fields[1], fields[2], fields[3]
            try:
                addr = int(addr_s, 16)
            except ValueError:
                continue
            row = {"addr": addr, "bytes": bytes_s, "mn": mn, "ops": ops}
            loc = "inside" if LO <= addr <= HI else "outside"

            toks = operand_tokens(ops)
            matched = []
            for v in targets:
                if any(token_is_addr(t, v) for t in toks):
                    matched.append(v)
            if matched:
                for v in matched:
                    hits[v].append({
                        "addr": addr, "bytes": bytes_s, "mn": mn,
                        "ops": ops, "loc": loc,
                    })
                outside_matched = [v for v in matched if loc == "outside"]
                if outside_matched:
                    body_hits.append((addr, outside_matched, row))

            if len(bytes_s) >= 10 and bytes_s[:2] in ("e8", "e9"):
                try:
                    raw5 = bytes.fromhex(bytes_s[:10])
                    rel = int.from_bytes(raw5[1:5], "little", signed=True)
                    tgt = addr + 5 + rel
                    if tgt in target_set:
                        edges[tgt].append((addr, bytes_s[:2], bytes_s, tgt))
                except ValueError:
                    pass

            body.append(row)
            if len(body) > max_body_len:
                max_body_len = len(body)
            mn_l = mn.strip().lower()
            is_ret = mn_l == "ret" or mn_l.startswith("retn") or mn_l.startswith("ret ")
            if is_ret:
                ret_rows += 1
                if body_hits:
                    body_records.append({
                        "start_after": body_start_after,
                        "end": addr,
                        "total": len(body),
                        "rows": body[:256],
                        "hits": list(body_hits),
                    })
                body = []
                body_hits = []
                body_start_after = addr

    if body_hits:
        body_records.append({
            "start_after": body_start_after,
            "end": body[-1]["addr"] if body else None,
            "total": len(body),
            "rows": body[:256],
            "hits": list(body_hits),
        })

    tsv_hash = tsv_hasher.hexdigest()
    pe_hash = sha256_file(PE)
    sym_hash = sha256_file(SYM)

    sections, image_base = load_pe_sections()
    pe_cache = {}

    def pe_verify(addr):
        if addr in pe_cache:
            return pe_cache[addr]
        off, sec = map_va(sections, addr)
        with open(PE, "rb") as pf:
            pf.seek(off)
            b = pf.read(16)
        if len(b) != 16:
            raise ValueError("short PE read at " + hex(addr))
        text_ok = True
        if sec == ".text":
            text_ok = (off == addr - image_base)
        pe_cache[addr] = (off, sec, b.hex(), text_ok)
        return pe_cache[addr]

    for v in targets:
        for h in hits[v]:
            off, sec, phex, text_ok = pe_verify(h["addr"])
            want = h["bytes"].lower()
            h["pe_off"] = off
            h["pe_sec"] = sec
            h["pe_hex"] = phex
            h["pe_text_map_ok"] = text_ok
            h["pe_bytes_match"] = phex.startswith(want)

    outside_genuine = []
    for v in VTAS:
        for h in hits[v]:
            if h["loc"] == "outside":
                ok, why = classify_store(h["mn"], h["ops"], v)
                h["store_class"] = why
                if ok:
                    outside_genuine.append((v, h["addr"], why))
    verdict = "H1" if outside_genuine else "H2"

    e.line("SECTION 1 EXACT_OPERAND_TOKEN_HITS")
    for v in targets:
        recs = hits[v]
        inside = sum(1 for h in recs if h["loc"] == "inside")
        outside = len(recs) - inside
        label = "NEGATIVE_CONTROL" if v == NEG else "VTABLE"
        e.line(label + " vtable=" + hex(v) + " hits=" + str(len(recs)) +
               " inside=" + str(inside) + " outside=" + str(outside))
        for h in recs:
            e.line("HIT vtable=" + hex(v) + " addr=" + hex(h["addr"]) +
                   " bytes=" + h["bytes"] + " mnemonic=" + h["mn"] +
                   " operands=" + h["ops"] + " loc=" + h["loc"] +
                   " pe_sec=" + h["pe_sec"] + " pe_off=" + hex(h["pe_off"]) +
                   " pe_hex16=" + h["pe_hex"] +
                   " pe_text_map_ok=" + str(h["pe_text_map_ok"]) +
                   " pe_bytes_match=" + str(h["pe_bytes_match"]))

    e.line("SECTION 2 OUTSIDE_HIT_RET_BODIES")
    e.line("BODY_CAP 256 decoded instructions from nearest preceding ret boundary through first following ret")
    e.line("MAX_CURRENT_BODY_LEN " + str(max_body_len))
    for br in body_records:
        e.line("BODY start_after_ret=" + str(br["start_after"]) +
               " end_ret=" + str(br["end"]) + " body_rows=" + str(br["total"]) +
               " printed_rows=" + str(len(br["rows"])))
        for row in br["rows"]:
            e.line("BODYROW addr=" + hex(row["addr"]) + " bytes=" + row["bytes"] +
                   " mnemonic=" + row["mn"] + " operands=" + row["ops"])
        if br["total"] > len(br["rows"]):
            e.line("BODY_TRUNCATED omitted_rows=" + str(br["total"] - len(br["rows"])))
        for addr, vs, row in br["hits"]:
            for v in vs:
                ok, why = classify_store(row["mn"], row["ops"], v)
                e.line("OUTSIDE_CLASS vtable=" + hex(v) + " addr=" + hex(addr) +
                       " mnemonic=" + row["mn"] + " operands=" + row["ops"] +
                       " genuine_store=" + str(ok) + " reason=" + why)

    e.line("SECTION 3 RAW_REL32_E8_E9_IN_EDGES")
    for v in targets:
        recs = edges[v]
        label = "NEGATIVE_CONTROL" if v == NEG else "VTABLE"
        e.line(label + " edge_target=" + hex(v) + " total=" + str(len(recs)) +
               " zero_in_edges=" + str(len(recs) == 0))
        for src, op, bs, tgt in recs:
            e.line("EDGE opcode=" + op + " source=" + hex(src) + " bytes=" + bs +
                   " target=" + hex(tgt))

    e.line("SECTION 4 PE_BYTE_ANCHORS")
    anchor_addrs = sorted(set(h["addr"] for v in VTAS for h in hits[v]
                              if h["loc"] == "outside")) + sorted(VTAS)
    seen = set()
    for addr in anchor_addrs:
        if addr in seen:
            continue
        seen.add(addr)
        off, sec, bhex, text_ok = pe_verify(addr)
        if sec == ".text":
            e.line("PE_ANCHOR addr=" + hex(addr) + " section=" + sec +
                   " offset=" + hex(off) + " vamina=" + hex(addr - image_base) +
                   " text_map_assert=" + str(text_ok) + " bytes16=" + bhex)
        else:
            e.line("PE_ANCHOR addr=" + hex(addr) + " section=" + sec +
                   " offset=" + hex(off) + " text_map_assert=not_text" +
                   " bytes16=" + bhex)

    e.line("SECTION 5 SYMBOLS_JSON_CROSSCHECK")
    with open(SYM, "r", encoding="utf-8") as sf:
        sym = json.load(sf)
    classes = sym.get("classes", {}) if isinstance(sym, dict) else {}
    for v in VTAS:
        matches = []
        for cname, info in classes.items():
            if isinstance(info, dict) and parse_va(info.get("vtable_va")) == v:
                matches.append((cname, info.get("vfunc_count")))
        e.line("SYMBOL vtable=" + hex(v) + " matches=" + str(len(matches)) +
               " zero_matches=" + str(len(matches) == 0))
        for cname, cnt in matches:
            e.line("SYMBOL_MATCH vtable=" + hex(v) + " class=" + cname +
                   " vfunc_count=" + str(cnt))

    e.line("SECTION 6 CONTROLS_AND_ASSERTIONS")
    distinct_ok = (len(set(VTAS)) == 8)
    all_present = all(len(hits[v]) > 0 for v in VTAS)
    neg_ok = (len(hits[NEG]) == 0 and len(edges[NEG]) == 0)
    pe_match_all = all(h["pe_bytes_match"] for v in targets for h in hits[v])
    cr_count = e.cr
    bt_count = e.bt
    e.line("HASH pe=" + pe_hash)
    e.line("HASH tsv=" + tsv_hash)
    e.line("HASH symbols=" + sym_hash)
    e.line("CORPUS rows=" + str(rows) + " ret_rows=" + str(ret_rows))
    e.line("CONTROL distinct_vtables=" + str(distinct_ok))
    e.line("CONTROL all_eight_in_tsv=" + str(all_present))
    e.line("CONTROL negative_control_zero_hits_and_edges=" + str(neg_ok))
    e.line("CONTROL all_hit_pe_byte_prefixes_match=" + str(pe_match_all))
    e.line("CONTROL result_cr_count=" + str(cr_count))
    e.line("CONTROL result_backtick_count=" + str(bt_count))
    e.line("VERDICT " + verdict)
    e.line("OUTSIDE_GENUINE_STORE_COUNT " + str(len(outside_genuine)))
    for v, addr, why in outside_genuine:
        e.line("OUTSIDE_GENUINE_STORE vtable=" + hex(v) + " addr=" + hex(addr) +
               " reason=" + why)

    assert distinct_ok
    assert all_present
    assert neg_ok
    assert pe_match_all
    assert cr_count == 0
    assert bt_count == 0
    e.close()

    print("VERDICT", verdict)
    print("OUTSIDE_GENUINE_STORE_COUNT", len(outside_genuine))
    print("TSV_ROWS", rows)
    print("HASH_TSV", tsv_hash)
    print("HASH_PE", pe_hash)
    print("HASH_SYMBOLS", sym_hash)
    print("NEG_HITS", len(hits[NEG]), "NEG_EDGES", len(edges[NEG]))
    print("RESULT_LINES", Emitter.lines if False else "see_file")
    print("RESULT_CR", cr_count, "RESULT_BACKTICK", bt_count)
    print("RESULT_PATH", RESULT)


if __name__ == "__main__":
    main()
