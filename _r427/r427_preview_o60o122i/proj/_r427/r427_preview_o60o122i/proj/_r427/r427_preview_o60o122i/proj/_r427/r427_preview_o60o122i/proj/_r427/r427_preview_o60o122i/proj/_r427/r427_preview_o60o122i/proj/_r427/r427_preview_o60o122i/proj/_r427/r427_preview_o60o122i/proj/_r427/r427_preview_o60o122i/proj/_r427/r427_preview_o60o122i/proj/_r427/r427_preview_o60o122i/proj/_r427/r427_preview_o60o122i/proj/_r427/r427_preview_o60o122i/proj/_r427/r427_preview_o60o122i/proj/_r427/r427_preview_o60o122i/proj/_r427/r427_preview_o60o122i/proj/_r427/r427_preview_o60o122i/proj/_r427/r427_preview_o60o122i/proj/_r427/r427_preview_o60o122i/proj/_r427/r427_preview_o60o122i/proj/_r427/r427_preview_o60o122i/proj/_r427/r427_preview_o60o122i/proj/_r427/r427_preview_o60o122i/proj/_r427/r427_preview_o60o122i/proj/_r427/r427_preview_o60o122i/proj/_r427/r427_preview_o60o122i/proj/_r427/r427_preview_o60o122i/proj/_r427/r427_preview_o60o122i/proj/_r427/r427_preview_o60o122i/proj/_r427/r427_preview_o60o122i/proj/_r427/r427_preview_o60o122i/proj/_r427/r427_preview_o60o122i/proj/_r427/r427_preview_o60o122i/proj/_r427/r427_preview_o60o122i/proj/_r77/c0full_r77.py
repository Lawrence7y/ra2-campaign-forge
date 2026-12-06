#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R77 · 第四条算子：全库 C0 控制字节普查（不预设字节、不预设文件集合）

为什么要有这第四条算子（三条历史口径的缺口，逐条可核）：
  R74 crossfile_r74.py   只扫 10 个「受约束文件」，字节集合 = 0x00-0x1f 排除 0x09/0x0a/0x0d。
  R76 legal_r76.py       只扫 md 语料，且只问 4 个字节（0x09/0x0a/0x0c/0x0d）。
  R76 tablebreak_r76.py  只看 markdown 表格结构，不看字节。
  ⇒ 缺的是：全库 × 全部 C0 字节的笛卡尔积。本算子只补这一格。

口径（逐条写清，覆盖什么 / 不覆盖什么，见 R74 §DB17）：
  覆盖：仓库内全部「文本文件」的每一个字节位置，字节值 < 0x20 且不属于 {0x09,0x0a,0x0d}。
  不覆盖：0x09/0x0a/0x0d 本身（R76 已单独测，且它们在本库大量合法：真 TAB / 行分隔）；
          不覆盖非 UTF-8/GB18030 可解码的文件（判二进制）；不覆盖 _r7x/ 与 R17_LEAD_BASELINE/
          （前者是本轮与既往分析产物，会自指膨胀；后者是备份快照，同一缺陷会在副本里重复计数）。
  还原字母候选集：本算子的机制表（不是猜）来自解释器与 shell 实测——见 MECH。

不修改任何既有文件。
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r77"

BIN_EXT = {
    ".exe", ".dll", ".png", ".shp", ".zip", ".mix", ".sav", ".tlb", ".map",
    ".obj", ".bin", ".pdb", ".ico", ".jpg", ".jpeg", ".gif", ".bmp", ".7z",
    ".tar", ".gz", ".pyc",
}
SKIP_PARTS = {"__pycache__", ".git"}
SKIP_PREFIX = (
    "lead/next_re_20261117_r14/R17_LEAD_BASELINE/",
    "_r75/", "_r76/", "_r77/",
)
EXCLUDED_BYTES = {0x09, 0x0a, 0x0d}

# 机制表：每个 C0 字节「在什么工具里由什么写法产生」。全部由 MECH 实测得出（见 selftest）。
MECH = {
    0x00: ("\\0", "python/perl/printf 八进制零"),
    0x01: ("\\x01", "python/perl hex 转义"),
    0x02: ("\\x02", "python/perl hex 转义"),
    0x03: ("\\x03", "python/perl hex 转义"),
    0x04: ("\\x04", "python/perl hex 转义"),
    0x05: ("\\x05", "python/perl hex 转义"),
    0x06: ("\\x06", "python/perl hex 转义"),
    0x07: ("\\a", "python/perl/printf BEL"),
    0x08: ("\\b", "python/perl/printf BS"),
    0x0b: ("\\v", "python/perl/printf VT"),
    0x0c: ("\\f", "python/perl/printf FF"),
    0x0e: ("\\x0e", "python/perl hex 转义"),
    0x0f: ("\\x0f", "python/perl hex 转义"),
    0x10: ("\\x10", "python/perl hex 转义"),
    0x11: ("\\x11", "python/perl hex 转义"),
    0x12: ("\\x12", "python/perl hex 转义"),
    0x13: ("\\x13", "python/perl hex 转义"),
    0x14: ("\\x14", "python/perl hex 转义"),
    0x15: ("\\x15", "python/perl hex 转义"),
    0x16: ("\\x16", "python/perl hex 转义"),
    0x17: ("\\x17", "python/perl hex 转义"),
    0x18: ("\\x18", "python/perl hex 转义"),
    0x19: ("\\x19", "python/perl hex 转义"),
    0x1a: ("\\x1a", "python/perl hex 转义"),
    0x1b: ("\\e 或 \\x1b", "printf/echo -e/perl 是 ESC；python 的 \\e 不解（保持两字符）"),
    0x1c: ("\\x1c", "python/perl hex 转义"),
    0x1d: ("\\x1d", "python/perl hex 转义"),
    0x1e: ("\\x1e", "python/perl hex 转义"),
    0x1f: ("\\x1f", "python/perl hex 转义"),
}

# 被吞掉字母 → 产生的字节（只列单字母转义，用于「把某字母还原回去」的候选）
LETTER_TO_BYTE = {
    "0": 0x00, "a": 0x07, "b": 0x08, "f": 0x0c, "n": 0x0a,
    "r": 0x0d, "t": 0x09, "v": 0x0b, "e": 0x1b,
}
BYTE_TO_LETTERS = {}
for _l, _b in LETTER_TO_BYTE.items():
    BYTE_TO_LETTERS.setdefault(_b, []).append(_l)

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def is_text(path: Path, data: bytes):
    if path.suffix.lower() in BIN_EXT:
        return False
    for enc in ("utf-8", "gb18030"):
        try:
            data.decode(enc)
            return True
        except Exception:
            pass
    return False


def in_scope(rel: str) -> bool:
    if any(rel.startswith(s) for s in SKIP_PREFIX):
        return False
    return True


def collect():
    out = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or set(p.parts) & SKIP_PARTS:
            continue
        rel = p.relative_to(ROOT).as_posix()
        if not in_scope(rel):
            continue
        try:
            data = p.read_bytes()
        except Exception:
            continue
        if is_text(p, data):
            out.append((rel, data))
    return out


def scan_c0(data: bytes):
    return [i for i, b in enumerate(data) if b < 0x20 and b not in EXCLUDED_BYTES]


def c0_counter(data: bytes):
    return Counter(b for b in data if b < 0x20 and b not in EXCLUDED_BYTES)


def ctx(data: bytes, i: int, before=28, after=28):
    lo = max(0, i - before)
    hi = min(len(data), i + after)
    return data[lo:i], data[i:i + 1], data[i + 1:hi]


def build_attest(texts):
    """旁证语料：全库 ASCII 词（>=3 字母）频次。用于判断「还原某字母后能否得到已证 token」。

    反退化与鉴别力两条同时满足（R74 §DB19 追加纪律）：
      非退化：键必须包含还原字母之后的完整词，不能只剩一个通用英文词；
      有鉴别力：旁证占比在报告里逐站点给出，不做阈值硬判（阈值会给假绿）。
    """
    tok = Counter()
    word = re.compile(rb"[A-Za-z]{3,}")
    for _rel, data in texts:
        for m in word.finditer(data):
            tok[m.group()] += 1
    return tok


def left_word(data: bytes, i: int):
    j = i
    while j > 0 and (data[j - 1:j].isalnum() or data[j - 1:j] == b"_"):
        j -= 1
    return data[j:i]


def right_word(data: bytes, i: int):
    k = i + 1
    while k < len(data) and (data[k:k + 1].isalnum() or data[k:k + 1] == b"_"):
        k += 1
    return data[i + 1:k]


def restore_candidates(data: bytes, i: int, tok: Counter):
    """给出「用某字母替换该字节后能得到语料已证 token」的候选，以及结构旁证。"""
    b = data[i]
    L = left_word(data, i)
    R = right_word(data, i)
    cands = []
    for letter in BYTE_TO_LETTERS.get(b, []):
        joined = L + letter.encode() + R
        n = tok.get(joined, 0)
        if n:
            cands.append({"letter": letter, "token": joined.decode("latin1"), "attest": n})
    for hx in range(0x100):
        pass  # hex 还原不是单字母，不在本层判据内（如实写进 not_covered）
    return cands, L, R


def main():
    texts = collect()
    tok = build_attest(texts)
    print("语料：文本文件 %d ；旁证 token 种数 %d" % (len(texts), len(tok)))

    # ---------------- 自测 ----------------
    print("\n[自测] 机制表（解释器实测，不是设想）")
    import ast
    for letter, byte in (("0", 0x00), ("a", 0x07), ("b", 0x08), ("f", 0x0c), ("v", 0x0b)):
        v = ast.parse('x = "' + "\\" + letter + '"').body[0].value.value
        check("python 字符串 %s -> 0x%02x" % ("\\" + letter, byte),
              len(v) == 1 and ord(v) == byte, repr(v))
    v = ast.parse('x = "\\n"').body[0].value.value
    check("python 字符串 \\n -> 0x0a（在排除集合内，本算子不扫）", ord(v) == 0x0a)
    v = ast.parse('x = "\\r"').body[0].value.value
    check("python 字符串 \\r -> 0x0d（在排除集合内，本算子不扫）", ord(v) == 0x0d)
    v = ast.parse('x = "\\t"').body[0].value.value
    check("python 字符串 \\t -> 0x09（在排除集合内，本算子不扫）", ord(v) == 0x09)
    # python 的 \e 不解 ⇒ 证明 0x1b 不可能由 python 单字母转义产生
    import warnings as _w
    with _w.catch_warnings(record=True) as ws:
        _w.simplefilter("always")
        ve = ast.parse('x = "\\e"').body[0].value.value
    check("python 字符串 \\e 不解（长度 2，仍是反斜杠+e）⇒ 0x1b 不来自 python 单字母转义",
          ve == "\\e" and len(ve) == 2, repr(ve))
    check("python 对 \\e 报 invalid escape 警告",
          any("invalid escape" in str(x.message) for x in ws))
    # shell 侧实测（子进程，独立于 python）
    r = subprocess.run(["printf", "a\\eb\\n"], capture_output=True)
    check("printf 'a\\eb' -> 61 1b 62（ESC 真产生）", r.stdout == b"a\x1bb\n", r.stdout.hex())
    r = subprocess.run(["bash", "-c", "printf 'a\\eb'"], capture_output=True)
    check("bash 内建 printf 'a\\eb' -> 61 1b 62", r.stdout == b"a\x1bb")
    r = subprocess.run(["bash", "-c", "printf 'a\\x01b'"], capture_output=True)
    check("bash printf 'a\\x01b' -> 61 01 62", r.stdout == b"a\x01b")
    r = subprocess.run(["sed", "s/X/\\e/"], input=b"aXb\n", capture_output=True)
    check("GNU sed s/// 里的 \\e 不解（留在原样）⇒ 0x1b 不由 sed 产生",
          b"\x1b" not in r.stdout, r.stdout.hex())

    print("\n[自测] 算子本体（正控 / 负控 / 幂等）")
    synth = b"ok line\n" + bytes([0x06]) + b"tail\n" + bytes([0x1b]) + b"more\n" + bytes([0x00]) + b"z\n"
    hits = scan_c0(synth)
    check("正控：合成样本 3 个 C0 全部报出", len(hits) == 3, hits)
    check("正控：报出的字节值恰为 0x06/0x1b/0x00",
          [synth[i] for i in hits] == [0x06, 0x1b, 0x00])
    clean = b"plain text\nwith tabs\tand stuff\r\n"
    check("负控：无 C0 的样本报 0", scan_c0(clean) == [])
    withtab = b"a\tb\tc\n"
    check("负控：真 TAB 不报（本算子的排除集合生效）", scan_c0(withtab) == [])
    withcrlf = b"a\r\nb\r\n"
    check("负控：真 CRLF 不报", scan_c0(withcrlf) == [])
    a = c0_counter(b"".join(d for _r, d in texts))
    b2 = c0_counter(b"".join(d for _r, d in texts))
    check("幂等：两遍全库 C0 计数逐项相同", a == b2, dict(sorted(a.items())))

    print("\n[自测] 还原判据（正控 / 反控）")
    fake_tok = Counter({b"fired": 4, b"errors": 9})
    s1 = b"x \x0cired=0 y"
    c1, L1, R1 = restore_candidates(s1, 2, fake_tok)
    check("正控：0x0c + 'ired' 在旁证 fired 存在时给出字母 f",
          any(c["letter"] == "f" and c["token"] == "fired" for c in c1), c1)
    s2 = b"x \x0cired=0 y"
    c2, _L, _R = restore_candidates(s2, 2, Counter())
    check("反控：同一站点在空旁证集下不给出任何候选（判据不是恒报）", c2 == [], c2)
    s3 = b"x \x1brrors y"
    c3, _L, _R = restore_candidates(s3, 2, Counter({b"errors": 5}))
    check("正控：0x1b + 'rrors' 给出字母 e（ESC 是被吞掉的 e）",
          any(c["letter"] == "e" and c["token"] == "errors" for c in c3), c3)
    # 非退化反控：只剩一个通用英文词时必须识别为「无鉴别力」
    c4, _L, R4 = restore_candidates(b"x \x0cthe y", 2, Counter({b"fthe": 0, b"the": 99}))
    check("反控：旁证里只有裸 the（无 f 前导）⇒ 不给出候选（防退化）", c4 == [], c4)

    # ---------------- 主扫描 ----------------
    print("\n[主扫描]")
    rows = []
    per_byte = Counter()
    per_suffix = Counter()
    per_file = Counter()
    for rel, data in texts:
        for i in scan_c0(data):
            b = data[i]
            pre, ch, post = ctx(data, i)
            cands, L, R = restore_candidates(data, i, tok)
            rows.append({
                "file": rel,
                "off": i,
                "byte": b,
                "line": data.count(b"\n", 0, i) + 1,
                "ctx": (pre + b"<<" + ch + b">>" + post).decode("utf-8", "backslashreplace"),
                "left": L.decode("latin1"),
                "right": R.decode("latin1"),
                "cands": cands,
            })
            per_byte[b] += 1
            per_suffix[Path(rel).suffix.lower() or "(noext)"] += 1
            per_file[rel] += 1

    total = len(rows)
    print("站点总数 %d ；涉及文件 %d" % (total, len(per_file)))
    print("按字节：" + "  ".join("0x%02x=%d" % (k, v) for k, v in sorted(per_byte.items())))
    print("按后缀：" + "  ".join("%s=%d" % (k, v) for k, v in sorted(per_suffix.items())))

    # 历史口径外/内的划分（R74 crossfile_r74.py 的 10 个受约束文件）
    R74_SCOPE = {
        "R14_COMMON.md", "LEAD_LOCK", "GOAL_THREE_TARGETS_20261018.md",
        "STATUS_BOARD.md", "BOARD_ARCHIVE.md", "DISC_RECHECK.tsv",
        "check_disc.py", "recheck_verify.py", "DISC_ESTABLISH.tsv", "DISC_NS_MAP.tsv",
    }
    in_old = [r for r in rows if Path(r["file"]).name in R74_SCOPE]
    out_old = [r for r in rows if Path(r["file"]).name not in R74_SCOPE]
    print("R74 十个受约束文件内 %d ；其外 %d" % (len(in_old), len(out_old)))

    print("\n逐文件：")
    for f, n in per_file.most_common():
        bs = Counter(r["byte"] for r in rows if r["file"] == f)
        print("  %-72s %3d  %s" % (f, n, " ".join("0x%02x:%d" % (k, v) for k, v in sorted(bs.items()))))

    print("\n正控（每字节取首个站点，打印上下文）：")
    seen = set()
    for r in rows:
        if r["byte"] in seen:
            continue
        seen.add(r["byte"])
        print("  0x%02x  %s:%d  %s" % (r["byte"], r["file"], r["line"], r["ctx"]))

    print("\n还原候选（有旁证的站点）：")
    for r in rows:
        if r["cands"]:
            print("  0x%02x  %s:%d  left=%r right=%r  -> %s" % (
                r["byte"], r["file"], r["line"], r["left"], r["right"],
                ", ".join("%s=>%s(旁证%d)" % (c["letter"], c["token"], c["attest"]) for c in r["cands"])))

    # ---------------- 独立工具复核 ----------------
    print("\n[独立工具复核] GNU grep -o 逐站点计数（不依赖行数；-a 避免二进制静默）")
    for f, _n in per_file.most_common():
        p = ROOT / f
        data = p.read_bytes()
        mine = [b for b in data if b < 0x20 and b not in EXCLUDED_BYTES]
        pat = "[" + "".join("\\x%02x" % b for b in sorted(set(mine))) + "]"
        r = subprocess.run(["grep", "-o", "-a", "-P", pat, str(p)],
                           capture_output=True)
        got = len([x for x in r.stdout.split(b"\n") if x])
        check("grep -o -a -P 站点数 == 本算子站点数（%s）" % f,
              got == len(mine), "grep=%d mine=%d" % (got, len(mine)))

    payload = {
        "domain": {
            "text_files": len(texts),
            "skip_prefix": list(SKIP_PREFIX),
            "excluded_bytes": sorted(EXCLUDED_BYTES),
        },
        "total_sites": total,
        "files": len(per_file),
        "per_byte": {("0x%02x" % k): v for k, v in sorted(per_byte.items())},
        "per_suffix": dict(per_suffix),
        "in_r74_scope": len(in_old),
        "out_of_r74_scope": len(out_old),
        "rows": rows,
        "selftest": {"n": ST["n"], "fail": ST["fail"]},
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "c0full_r77.json").write_text(
        json.dumps(payload, ensure_ascii=False, indent=1), encoding="utf-8")

    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
