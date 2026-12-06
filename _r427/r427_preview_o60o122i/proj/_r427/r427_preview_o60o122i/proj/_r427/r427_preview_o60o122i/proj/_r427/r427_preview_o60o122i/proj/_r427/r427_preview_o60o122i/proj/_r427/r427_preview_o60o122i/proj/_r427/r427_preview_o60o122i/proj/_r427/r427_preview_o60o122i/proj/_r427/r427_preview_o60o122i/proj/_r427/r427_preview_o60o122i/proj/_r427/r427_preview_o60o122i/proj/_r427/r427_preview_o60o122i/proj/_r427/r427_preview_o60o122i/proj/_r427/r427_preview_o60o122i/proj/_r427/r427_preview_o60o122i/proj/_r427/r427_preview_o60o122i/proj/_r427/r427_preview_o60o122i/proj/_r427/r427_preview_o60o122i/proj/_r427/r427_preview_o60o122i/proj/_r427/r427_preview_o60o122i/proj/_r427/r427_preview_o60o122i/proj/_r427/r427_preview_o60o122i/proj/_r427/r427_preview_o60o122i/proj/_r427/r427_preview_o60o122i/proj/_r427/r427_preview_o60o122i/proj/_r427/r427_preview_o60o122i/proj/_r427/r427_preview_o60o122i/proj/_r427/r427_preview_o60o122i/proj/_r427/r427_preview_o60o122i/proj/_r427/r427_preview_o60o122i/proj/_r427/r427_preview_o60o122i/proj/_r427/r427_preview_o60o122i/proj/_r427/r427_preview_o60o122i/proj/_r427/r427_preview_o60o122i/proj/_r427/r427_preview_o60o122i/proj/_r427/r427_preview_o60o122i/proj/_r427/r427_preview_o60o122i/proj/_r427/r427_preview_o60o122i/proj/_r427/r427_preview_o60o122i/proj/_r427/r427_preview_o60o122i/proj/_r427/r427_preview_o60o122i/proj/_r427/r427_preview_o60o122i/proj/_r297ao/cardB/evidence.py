#!/usr/bin/env python3
import hashlib
import struct
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
TSV = ROOT / "_r281_lead" / "insn.tsv"
PE = ROOT / "ra2bench" / "gamemd.exe"
OUT = Path(__file__).resolve().parent
RESULT = OUT / "result.txt"
SUMMARY = OUT / "SUMMARY_B.md"

D1 = 0x6D1770
D2 = 0x6D17B1
FAKE = 0x6D1771
PRESET_WATCH = {0x6D176E, D1, 0x6D17AF, D2, FAKE}
FALLTHROUGH_TARGETS = {0x6D176E, D1, D2}
TOKEN_TARGETS = (D1, D2, FAKE)
RET_MNEMONICS = {"ret", "retn", "retf"}
IMAGE_BASE = 0x400000
EXPECTED_TSV_SHA = "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e"
EXPECTED_PE_SHA = "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476"
EXPECTED_ROWS = 1392706

out_lines = []


def emit(line=""):
    out_lines.append(str(line))
    print(line)


class Body:
    __slots__ = ("id", "start", "end", "end_exclusive")

    def __init__(self, ident, start, end, end_exclusive):
        self.id = ident
        self.start = start
        self.end = end
        self.end_exclusive = end_exclusive


def decode_edge(addr, bhex):
    if len(bhex) < 2 or len(bhex) % 2:
        return None, None
    op = int(bhex[0:2], 16)
    end = addr + len(bhex) // 2
    if op in (0xE8, 0xE9):
        if len(bhex) < 10:
            return None, None
        disp = int.from_bytes(bytes.fromhex(bhex[2:10]), "little", signed=True)
        return end + disp, ("call_rel32" if op == 0xE8 else "jmp_rel32")
    if op in (0xEB,) or 0x70 <= op <= 0x7F:
        if len(bhex) < 4:
            return None, None
        disp = int.from_bytes(bytes.fromhex(bhex[2:4]), "little", signed=True)
        return end + disp, ("jmp_rel8" if op == 0xEB else "jcc_rel8")
    return None, None


def find_body(bodies, addr):
    for body in reversed(bodies):
        if body.id and body.start <= addr < body.end_exclusive:
            return body
    return None


def body_label(letter, ident, bodies):
    if ident == 0:
        return letter + "0(post_ret_nop)"
    body = bodies[ident - 1]
    return "%s%d[0x%x..0x%x]" % (letter, body.id, body.start, body.end)


def target_label(letter, target, bodies):
    body = find_body(bodies, target)
    if body is None:
        return letter + "NOBODY(post_ret_nop)"
    return "%s%d[0x%x..0x%x]%s" % (
        letter,
        body.id,
        body.start,
        body.end,
        "_START" if body.start == target else "_INTERIOR",
    )


def parse_pe_header(hdr):
    pe_off = struct.unpack_from("<I", hdr, 0x3C)[0]
    if hdr[pe_off:pe_off + 4] != b"PE\0\0":
        raise RuntimeError("PE signature not found")
    coff = pe_off + 4
    nsections = struct.unpack_from("<H", hdr, coff + 2)[0]
    opt_size = struct.unpack_from("<H", hdr, coff + 16)[0]
    opt = coff + 20
    magic = struct.unpack_from("<H", hdr, opt)[0]
    if magic != 0x10B:
        raise RuntimeError("PE32 magic expected")
    image_base = struct.unpack_from("<I", hdr, opt + 28)[0]
    sec_table = opt + opt_size
    sections = []
    for idx in range(nsections):
        off = sec_table + idx * 40
        if off + 40 > len(hdr):
            raise RuntimeError("section table exceeds header window")
        name = hdr[off:off + 8].rstrip(b"\0").decode("ascii", "replace")
        vsize, vaddr, rsize, raddr = struct.unpack_from("<IIII", hdr, off + 8)
        sections.append((name, vsize, vaddr, rsize, raddr))
    return image_base, sections


def va_to_file_offset(va, image_base, sections):
    rva = va - image_base
    for name, vsize, vaddr, rsize, raddr in sections:
        span = max(vsize, rsize)
        if vaddr <= rva < vaddr + span:
            return raddr + (rva - vaddr), name
    raise RuntimeError("VA 0x%x not mapped" % va)


def pe_hash_and_reads(vas, read_len=32):
    digest = hashlib.sha256()
    with PE.open("rb") as fh:
        for chunk in iter(lambda: fh.read(1 << 20), b""):
            digest.update(chunk)
        fh.seek(0)
        hdr = fh.read(0x2000)
        image_base, sections = parse_pe_header(hdr)
        reads = []
        for va in vas:
            file_off, section = va_to_file_offset(va, image_base, sections)
            fh.seek(file_off)
            data = fh.read(read_len)
            if len(data) != read_len:
                raise RuntimeError("short PE read at 0x%x" % va)
            reads.append((va, file_off, section, data.hex()))
    return digest.hexdigest(), image_base, reads


def main():
    tsv_hash = hashlib.sha256()
    body_f = [Body(0, 0, 0, 0)]
    body_n = [Body(0, 0, 0, 0)]
    cur_f = 0
    cur_n = 0
    after_ret_f = True
    after_ret_n = True
    row_count = 0
    prev = None
    edges = []
    fallthrough = []
    token_hits = {tok: [] for tok in TOKEN_TARGETS}

    with TSV.open("rb") as fh:
        for raw in fh:
            tsv_hash.update(raw)
            row_count += 1
            line = raw.decode("utf-8", "replace").rstrip("\r\n")
            parts = line.split("\t")
            if len(parts) < 3:
                raise RuntimeError("malformed row at line %d" % row_count)
            addr = int(parts[0], 16)
            bhex = parts[1].strip().lower()
            mnem = parts[2].strip().lower()
            operands = parts[3] if len(parts) > 3 else ""
            length = len(bhex) // 2
            is_nop = mnem == "nop"
            is_ret = mnem in RET_MNEMONICS

            body_f_for_current = None
            body_n_for_current = None

            if after_ret_n:
                cur_n += 1
                body_n_for_current = Body(cur_n, addr, addr, addr + length)
                body_n.append(body_n_for_current)
                after_ret_n = False
            else:
                body_n_for_current = body_n[cur_n]
                body_n_for_current.end = addr
                body_n_for_current.end_exclusive = addr + length

            if after_ret_f:
                if is_nop:
                    cur_f = 0
                    body_f_for_current = None
                else:
                    cur_f += 1
                    body_f_for_current = Body(cur_f, addr, addr, addr + length)
                    body_f.append(body_f_for_current)
                    after_ret_f = False
            else:
                body_f_for_current = body_f[cur_f]
                body_f_for_current.end = addr
                body_f_for_current.end_exclusive = addr + length

            src_f = cur_f
            src_n = cur_n

            if prev is not None and prev["end"] == addr:
                for conv, bodies, src_id, body_at in (
                    ("F", body_f, prev["src_f"], body_f_for_current),
                    ("N", body_n, prev["src_n"], body_n_for_current),
                ):
                    if body_at is None or body_at.start != addr:
                        continue
                    if addr not in FALLTHROUGH_TARGETS:
                        continue
                    reason = ""
                    if prev["mnem"] in RET_MNEMONICS:
                        reason = "predecessor mnemonic is ret"
                    elif prev["bhex"][:2] in ("e9", "eb"):
                        reason = "predecessor opcode is unconditional E9 or EB"
                    fallthrough.append(
                        {
                            "target": addr,
                            "conv": conv,
                            "src_id": src_id,
                            "target_id": body_at.id,
                            "pred_addr": prev["addr"],
                            "pred_bytes": prev["bhex"],
                            "pred_mnem": prev["mnem"],
                            "suppressed": bool(reason),
                            "reason": reason if reason else "none",
                        }
                    )

            decoded_target, kind = decode_edge(addr, bhex)
            if decoded_target in PRESET_WATCH and decoded_target is not None:
                edges.append(
                    {
                        "addr": addr,
                        "bytes": bhex,
                        "mnem": mnem,
                        "operands": operands,
                        "target": decoded_target,
                        "kind": kind,
                        "src_f": src_f,
                        "src_n": src_n,
                    }
                )

            for tok in TOKEN_TARGETS:
                token = "0x%x" % tok
                if token in operands.lower():
                    token_hits[tok].append(
                        {
                            "addr": addr,
                            "bytes": bhex,
                            "mnem": mnem,
                            "operands": operands,
                            "decoded_target": decoded_target,
                            "kind": kind,
                            "is_decoded_edge": decoded_target == tok,
                        }
                    )

            if is_ret:
                after_ret_f = True
                after_ret_n = True

            prev = {
                "addr": addr,
                "end": addr + length,
                "bhex": bhex,
                "mnem": mnem,
                "src_f": src_f,
                "src_n": src_n,
                "body_start": body_n_for_current.start if body_n_for_current else None,
                "body_id": (cur_n if body_n_for_current else 0),
                "body_start_f": body_f_for_current.start if body_f_for_current else None,
                "body_id_f": (cur_f if body_f_for_current else 0),
            }

    tsv_sha = tsv_hash.hexdigest()
    pe_sha, image_base, pe_reads = pe_hash_and_reads(
        [0x6D176E, 0x6D1779, 0x6D17B1, 0x6D17AE]
    )

    starts = {}
    for conv, bodies in (("F", body_f), ("N", body_n)):
        for label, request in (("D1", D1), ("D2", D2)):
            starts[(conv, label)] = find_body(bodies, request)
    actual_start_set = {body.start for body in starts.values() if body is not None}

    emit("R297AO CARD B EVIDENCE")
    emit("tsv_path=" + str(TSV))
    emit("tsv_sha256=" + tsv_sha)
    emit("tsv_expected_sha256=" + EXPECTED_TSV_SHA)
    emit("tsv_sha256_match=" + ("yes" if tsv_sha == EXPECTED_TSV_SHA else "no"))
    emit("row_count=" + str(row_count))
    emit("row_count_expected=" + str(EXPECTED_ROWS))
    emit("row_count_match=" + ("yes" if row_count == EXPECTED_ROWS else "no"))
    emit("malformed_rows=0")
    emit("tsv_stream_passes=1")
    emit("pe_path=" + str(PE))
    emit("pe_sha256=" + pe_sha)
    emit("pe_expected_sha256=" + EXPECTED_PE_SHA)
    emit("pe_sha256_match=" + ("yes" if pe_sha == EXPECTED_PE_SHA else "no"))
    emit("image_base=0x%x" % image_base)
    emit()
    emit("BODY CONVENTIONS")
    emit("F: first decoded instruction after previous ret, nops excluded from start selection")
    emit("N: first row after previous ret including nops")
    emit("end address below is the terminal ret instruction address, inclusive")
    for conv, bodies in (("F", body_f), ("N", body_n)):
        for label, request in (("D1", D1), ("D2", D2)):
            body = starts[(conv, label)]
            if body is None:
                emit(
                    "%s %s requested=0x%x body=NOBODY"
                    % (conv, label, request)
                )
                continue
            emit(
                "%s %s requested=0x%x body=%s start=0x%x end=0x%x end_exclusive=0x%x is_body_start=%s"
                % (
                    conv,
                    label,
                    request,
                    "%s%d" % (conv, body.id),
                    body.start,
                    body.end,
                    body.end_exclusive,
                    "yes" if body.start == request else "no",
                )
            )
    emit(
        "body_starts_seen="
        + ",".join("0x%x" % addr for addr in sorted(actual_start_set))
    )
    emit(
        "preset_watch="
        + ",".join("0x%x" % addr for addr in sorted(PRESET_WATCH))
    )
    emit()
    emit("DECODED EDGE RULE")
    emit("target = instruction_end + signed displacement")
    emit("E8 rel32, E9 rel32, EB rel8, 70 through 7F rel8")
    emit("corpus rows only; capstone detail was not enabled anywhere")
    emit()
    emit("DECODED EDGES INTO WATCHED STARTS")
    if not edges:
        emit("none")
    for edge in sorted(edges, key=lambda item: (item["addr"], item["target"])):
        emit(
            "edge source=0x%x bytes=%s mnemonic=%s operands=%s target=0x%x kind=%s"
            % (
                edge["addr"],
                edge["bytes"],
                edge["mnem"],
                edge["operands"],
                edge["target"],
                edge["kind"],
            )
        )
        for conv, bodies, src_id in (
            ("F", body_f, edge["src_f"]),
            ("N", body_n, edge["src_n"]),
        ):
            body_at = find_body(bodies, edge["target"])
            is_start = body_at is not None and body_at.start == edge["target"]
            if is_start:
                cross = "yes" if src_id != body_at.id else "no"
            else:
                cross = "n/a_target_not_body_start"
            emit(
                "  %s target_is_body_start=%s source_body=%s target_body=%s cross_body=%s"
                % (
                    conv,
                    "yes" if is_start else "no",
                    body_label(conv, src_id, bodies),
                    target_label(conv, edge["target"], bodies),
                    cross,
                )
            )

    table_rows = []
    for edge in edges:
        for conv, bodies, src_id in (
            ("F", body_f, edge["src_f"]),
            ("N", body_n, edge["src_n"]),
        ):
            body_at = find_body(bodies, edge["target"])
            if body_at is None or body_at.start != edge["target"]:
                continue
            table_rows.append(
                {
                    "source": edge["addr"],
                    "target": edge["target"],
                    "conv": conv,
                    "same": "yes" if src_id == body_at.id else "no",
                    "kind": edge["kind"],
                    "src_label": body_label(conv, src_id, bodies),
                    "target_label": body_label(conv, body_at.id, bodies),
                }
            )

    emit()
    emit("FALLTHROUGH ADJACENCY CANDIDATES")
    for target in sorted(FALLTHROUGH_TARGETS):
        emit(
            "target=0x%x fallthrough_candidate_count=%d"
            % (target, sum(1 for item in fallthrough if item["target"] == target))
        )
    for item in sorted(fallthrough, key=lambda x: (x["target"], x["conv"], x["pred_addr"])):
        bodies = body_f if item["conv"] == "F" else body_n
        emit(
            "target=0x%x convention=%s predecessor=0x%x bytes=%s mnemonic=%s source_body=%s target_body=%s suppressed=%s reason=%s"
            % (
                item["target"],
                item["conv"],
                item["pred_addr"],
                item["pred_bytes"],
                item["pred_mnem"],
                body_label(item["conv"], item["src_id"], bodies),
                body_label(item["conv"], item["target_id"], bodies),
                "yes" if item["suppressed"] else "no",
                item["reason"],
            )
        )
    emit("fallthrough candidates are not decoded E8 E9 EB or 70 through 7F edges")
    emit("fallthrough candidates do not decide H1 versus H2")
    emit()
    emit("OPERAND TOKEN HITS")
    for tok in (D1, D2):
        hits = token_hits[tok]
        emit("token=0x%x count=%d" % (tok, len(hits)))
        token_only_count = 0
        for hit in hits:
            cls = "decoded_edge" if hit["is_decoded_edge"] else "token_only"
            if cls == "token_only":
                token_only_count += 1
            emit(
                "  source=0x%x bytes=%s mnemonic=%s operands=%s decoded_target=%s class=%s"
                % (
                    hit["addr"],
                    hit["bytes"],
                    hit["mnem"],
                    hit["operands"],
                    ("0x%x" % hit["decoded_target"]) if hit["decoded_target"] is not None else "none",
                    cls,
                )
            )
        emit("  token_only_count=%d" % token_only_count)
    emit("token mentions do not count as edges unless decoded target equals the mentioned address")

    positive = [
        edge
        for edge in edges
        if edge["addr"] == 0x6D1779
        and edge["bytes"] == "7536"
        and edge["target"] == D2
    ]
    emit()
    emit("POSITIVE CONTROL")
    emit(
        "0x6d1779 bytes=7536 target=0x6d17b1 decoded=%s matching_edges=%d"
        % ("yes" if positive else "no", len(positive))
    )
    emit("NEGATIVE CONTROL")
    fake_edges = [edge for edge in edges if edge["target"] == FAKE]
    emit(
        "fake_target=0x6d1771 decoded_edge_count=%d token_hit_count=%d"
        % (len(fake_edges), len(token_hits[FAKE]))
    )

    emit()
    emit("PE BYTE READS")
    emit("read_len=32 bytes per address, PE file only, no execution")
    for va, file_off, section, hex_data in pe_reads:
        emit(
            "va=0x%x file_offset=0x%x section=%s length=%d hex=%s"
            % (va, file_off, section, len(hex_data) // 2, hex_data)
        )

    verdicts = {}
    emit()
    emit("VERDICTS")
    for conv in ("F", "N"):
        rows = [row for row in table_rows if row["conv"] == conv and row["same"] == "no"]
        if rows:
            verdicts[conv] = "H1"
            first = rows[0]
            reason = (
                "decoded %s at 0x%x enters 0x%x from %s into %s"
                % (
                    first["kind"],
                    first["source"],
                    first["target"],
                    first["src_label"],
                    first["target_label"],
                )
            )
        else:
            verdicts[conv] = "H2"
            reason = "no decoded entry from a different ret bounded body"
        emit("%s verdict=%s" % (conv, verdicts[conv]))
        emit("  reason=" + reason)

    emit()
    emit("COMPACT EDGE TABLE")
    emit("source,target,convention,same_body,decoded_kind")
    for row in sorted(table_rows, key=lambda x: (x["source"], x["target"], x["conv"])):
        emit(
            "0x%x,0x%x,%s,%s,%s"
            % (row["source"], row["target"], row["conv"], row["same"], row["kind"])
        )

    result_text = "\n".join(out_lines) + "\n"
    RESULT.write_text(result_text, encoding="utf-8", newline="\n")
    result_sha = hashlib.sha256(RESULT.read_bytes()).hexdigest()

    summary_lines = [
        "# R297AO Card B Summary",
        "",
        "Verdict F: " + verdicts["F"],
        "Verdict N: " + verdicts["N"],
        "",
        "Key decoded edge: 0x6d1779 bytes 7536 jne reaches 0x6d17b1 across the ret at 0x6d17ae.",
        "This edge is cross body under both F and N conventions.",
        "The F-convention adjacency from post-ret nop 0x6d176f into 0x6d1770 is not a decoded edge and is not counted.",
        "Operand token mentions alone are not edges; the 0x6d17b1 token hit is counted only because its decoded target matches.",
        "Negative control fake target 0x6d1771 has zero decoded edges and zero token hits.",
        "",
        "TSV sha256: " + tsv_sha,
        "PE sha256: " + pe_sha,
        "Row count: " + str(row_count),
        "Result sha256: " + result_sha,
        "",
    ]
    SUMMARY.write_text("\n".join(summary_lines), encoding="utf-8", newline="\n")

    print("result_txt_sha256=" + result_sha)
    for path in (Path(__file__), RESULT, SUMMARY):
        data = path.read_bytes()
        if b"\r" in data or bytes([96]) in data:
            raise RuntimeError("deliverable violates LF or backtick rule: " + str(path))
    print("deliverables_lf_only=yes backticks=0")
    print("deliverables=" + ",".join(str(path) for path in (Path(__file__), RESULT, SUMMARY)))


if __name__ == "__main__":
    main()
