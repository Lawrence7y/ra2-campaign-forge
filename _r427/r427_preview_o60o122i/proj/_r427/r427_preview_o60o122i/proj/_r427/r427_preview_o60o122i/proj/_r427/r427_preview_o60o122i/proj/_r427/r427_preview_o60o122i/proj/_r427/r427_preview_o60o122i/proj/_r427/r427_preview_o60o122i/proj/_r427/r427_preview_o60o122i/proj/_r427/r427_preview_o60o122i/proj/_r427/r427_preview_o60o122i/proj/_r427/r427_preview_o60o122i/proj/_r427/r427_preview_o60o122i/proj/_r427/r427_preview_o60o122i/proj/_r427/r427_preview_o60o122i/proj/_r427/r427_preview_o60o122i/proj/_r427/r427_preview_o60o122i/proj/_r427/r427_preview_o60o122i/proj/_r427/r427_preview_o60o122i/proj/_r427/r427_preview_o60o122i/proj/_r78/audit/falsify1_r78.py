"""R78-FALSIFY-1 量算子。只做度量与打印，不写任何文件。"""
import os
import sys

ROOT = os.path.abspath(os.path.join(os.path.dirname(__file__), "..", ".."))
SKIP_TOP = {"_r78"}          # 本次审计产物与调度卡所在目录，禁止读
SKIP_DIR_NAMES = {".git"}    # 版本库元数据，非本库内容

# 控制字节判据：字节值 < 0x20 且不属于 0x09 / 0x0A / 0x0D。
ALLOWED_CTRL = frozenset((0x09, 0x0A, 0x0D))


def ctrl_sites(data):
    return sum(1 for b in data if b < 0x20 and b not in ALLOWED_CTRL)


def iter_files(root, skip_top, skip_dir_names):
    """产出 (相对路径, 绝对路径)。不跟随软链，跳过指定目录。"""
    rel_root = os.path.abspath(root)
    for dp, dn, fn in os.walk(root, followlinks=False):
        rel_dp = os.path.relpath(dp, rel_root)
        top = rel_dp.split(os.sep)[0] if rel_dp != "." else "."
        if top in skip_top:
            dn[:] = []
            continue
        dn[:] = sorted(d for d in dn if d not in skip_dir_names)
        for f in sorted(fn):
            p = os.path.join(dp, f)
            if os.path.islink(p) or not os.path.isfile(p):
                continue
            yield os.path.normpath(os.path.join(rel_dp, f)), p


def scan_utf16():
    """头两字节 FF FE 或 FE FF；去 BOM 后按对应端序严格解码。"""
    candidates = []
    decode_fail = []
    for rel, p in iter_files(ROOT, SKIP_TOP, SKIP_DIR_NAMES):
        with open(p, "rb") as fh:
            head = fh.read(2)
        if head not in (b"\xff\xfe", b"\xfe\xff"):
            continue
        with open(p, "rb") as fh:
            data = fh.read()
        enc = "utf-16-le" if head == b"\xff\xfe" else "utf-16-be"
        try:
            text = data[2:].decode(enc)
        except UnicodeDecodeError as e:
            decode_fail.append((rel, len(data), enc, str(e)))
            continue
        candidates.append({
            "rel": rel,
            "bytes": len(data),
            "enc": enc,
            "u0000": text.count("\u0000"),
            "ctrl_sites": ctrl_sites(data),
        })
    return candidates, decode_fail


def scan_yrm():
    rows = []
    for rel, p in iter_files(ROOT, SKIP_TOP, SKIP_DIR_NAMES):
        if not rel.lower().endswith(".yrm"):
            continue
        with open(p, "rb") as fh:
            data = fh.read()
        rows.append((rel, len(data), ctrl_sites(data)))
    return rows


def controls():
    """三条控制：合成样本，不写入库。"""
    line = []
    # (a) UTF-16LE 合成文件，含一个真正 U+0000 码元（编码为 00 00，不是高字节）
    a = "A\u0000B".encode("utf-16-le")
    a_text = a.decode("utf-16-le")
    line.append(("ctrl-a", "utf16le true U+0000 count", a_text.count("\u0000")))
    # (b) 纯 ASCII 合成 .yrm 样本
    b = b"MAP\x09\x0a\x0d names\t\n\r XYZ"
    line.append(("ctrl-b", "ascii yrm ctrl sites", ctrl_sites(b)))
    # (c) 解码失败但头两字节是 FF FE/FE FF 的文件清单由 scan_utf16 返回；
    #      这里额外确认：对候选去 BOM 后严格解码，无异常即计入成功。
    line.append(("ctrl-c", "see DECODE_FAIL section", None))
    return line


def main():
    cand, dfail = scan_utf16()
    yrm = scan_yrm()

    print("=== UTF16 CANDIDATES ===")
    print("total", len(cand))
    for c in sorted(cand, key=lambda x: x["rel"]):
        print("%s\t%d\t%s\tU0000=%d\tCTRL=%d" % (
            c["rel"], c["bytes"], c["enc"], c["u0000"], c["ctrl_sites"]))

    print("=== DECODE_FAIL ===")
    print("total", len(dfail))
    for rel, n, enc, err in sorted(dfail):
        print("%s\t%d\t%s\t%s" % (rel, n, enc, err))

    print("=== YRM ===")
    print("total", len(yrm))
    nz = [r for r in yrm if r[2] > 0]
    print("nonzero_total", len(nz))
    for rel, n, s in sorted(nz):
        print("%s\t%d\t%d" % (rel, n, s))

    print("=== CONTROLS ===")
    for name, label, val in controls():
        print("%s\t%s\t%s" % (name, label, "NA" if val is None else val))


if __name__ == "__main__":
    main()
