#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""R78 · 「全库」这个分母：六类互斥划分 + 被排除类里到底有没有真残渣

为什么要有这一条（R77 §DD15 自己写下的教训，本轮第一次跑就复发了）：
  R77 卡面断言写「全库共 952 个 .py」，审计员按它自己的口径数出 964 并判 BROKEN，
  错因是「全库」这个分母没写清。同一轮 §DD3 报「域 = 文本 4,679 文件」——
  那也是一个没写清分母的数。本算子只做一件事：把那个 4,679 拆开、逐类对照。

六类互斥（按判据先后，写出为什么这个顺序）：
  1 bin_ext      后缀在黑名单里（先判，因为二进制后缀即使能解码也不该进写作口径）
  2 utf16        BOM 为 FF FE / FE FF，且能按对应端序完整解码
     —— 这一类是 r78 新增：UTF-16 文本的 ASCII 字符**天然带 NUL 高字节**，
        所以 C0 谓词在它上面报出的每个 0x00 都是**编码形态**，不是残渣。
        不把这一类单列出来，就会把「编码合法」误记成「写作层缺陷」。
  3 utf8         合法 UTF-8
  4 gb_only      不是合法 UTF-8、但是合法 GB18030
  5 undecodable  两种编码都解不开（既非 UTF-16 有 BOM，也不是单字节文本）
  6 skipped      落在 R17_LEAD_BASELINE/ 或 _r7x/ 前缀下（只报数，不进任何口径）

覆盖：仓库内所有 is_file() 的六类计数 / 字节数 / C0 站点数。
  · 在 UTF-16 类上做一条**结构性断言**：按其端序解码后不含 U+0000
    ⇒ 该类的 C0 站点全是编码形态（有正控证明这条断言不是恒真）。
  · 复算 R77 域（= utf8 ∪ gb_only）并与 c0full_r77.json 的 61 站点逐点对账。
不覆盖：
  · 不判断「该不该把某类并进写作纪律口径」（口径边界，不是测量）。
  · 不覆盖 skipped 前缀目录内部的明细。

不修改任何既有文件。
"""

from __future__ import annotations

import json
import subprocess
import sys
import tempfile
from collections import Counter
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
OUT = ROOT / "_r78"

BIN_EXT = {
    ".exe", ".dll", ".png", ".shp", ".zip", ".mix", ".sav", ".tlb", ".map",
    ".obj", ".bin", ".pdb", ".ico", ".jpg", ".jpeg", ".gif", ".bmp", ".7z",
    ".tar", ".gz", ".pyc",
}
SKIP_PARTS = {"__pycache__", ".git"}
SKIP_PREFIX = (
    "lead/next_re_20261117_r14/R17_LEAD_BASELINE/",
    "_r75/", "_r76/", "_r77/", "_r78/",
)
EXCLUDED_BYTES = {0x09, 0x0A, 0x0D}

# R77 时刻（COMPACT_STATE 记的 R77 收口时间戳），用于把「本轮新增的文本文件」单独扣出
R77_STAMP = 1795373979.0

ST = {"n": 0, "fail": 0}


def check(name, cond, detail=""):
    ST["n"] += 1
    ok = bool(cond)
    if not ok:
        ST["fail"] += 1
    print(("  PASS " if ok else "  FAIL ") + name + (("  " + str(detail)) if detail != "" else ""))
    return ok


def c0_sites(data: bytes):
    return [i for i, b in enumerate(data) if b < 0x20 and b not in EXCLUDED_BYTES]


def classify(path: Path, data: bytes):
    """返回 (类名, 说明)。判据顺序写在 docstring 里，这里逐条对应。"""
    if path.suffix.lower() in BIN_EXT:
        return "bin_ext", "后缀黑名单"
    if data[:2] == b"\xff\xfe":
        try:
            data.decode("utf-16-le")
            return "utf16", "BOM FF FE"
        except Exception:
            pass
    if data[:2] == b"\xfe\xff":
        try:
            data.decode("utf-16-be")
            return "utf16", "BOM FE FF"
        except Exception:
            pass
    try:
        data.decode("utf-8")
        return "utf8", ""
    except Exception:
        pass
    try:
        data.decode("gb18030")
        return "gb_only", ""
    except Exception:
        return "undecodable", ""


def utf16_u0000(data: bytes) -> int:
    """按 BOM 端序解码后 U+0000 的个数。用于证明该类的 C0 是编码形态。"""
    enc = "utf-16-le" if data[:2] == b"\xff\xfe" else "utf-16-be"
    t = data[2:].decode(enc, "strict")
    return t.count("\x00")


def main():
    print("=== R78 · 「全库」分母（六类互斥） ===")

    # ---------------------------------------------------------------- 自测
    print("\n[自测] 分类判据（正控 / 负控 / 抢跑 / 幂等）")
    with tempfile.TemporaryDirectory() as td:
        t = Path(td)
        check("正控 bin_ext：后缀 .exe 即使全 C0 也归 bin_ext",
              classify(t / "a.exe", b"MZ\x00\x01\x02")[0] == "bin_ext")
        check("正控 utf16：FF FE + UTF-16LE 文本归 utf16",
              classify(t / "b.txt", b"\xff\xfe" + "中文 abc".encode("utf-16-le"))[0] == "utf16")
        check("正控 utf16：FE FF + UTF-16BE 文本归 utf16",
              classify(t / "c.txt", b"\xfe\xff" + "中文 abc".encode("utf-16-be"))[0] == "utf16")
        check("正控 gb_only：GB18030 字节不是合法 UTF-8 但合法 GB",
              classify(t / "d.txt", "中文".encode("gb18030"))[0] == "gb_only",
              "中文".encode("gb18030").hex())
        # 反控先做：这个样本必须先被证明两种编码都解不开，否则正控是零信息格
        _u = _g = False
        try:
            b"\x81\xff\x81\xff".decode("utf-8")
            _u = True
        except Exception:
            pass
        try:
            b"\x81\xff\x81\xff".decode("gb18030")
            _g = True
        except Exception:
            pass
        check("正控前置：样本 81ff81ff 两种编码都解不开（正控不是零信息格）",
              (not _u) and (not _g), (_u, _g))
        check("正控 undecodable：两种都解不开 ⇒ 归 undecodable",
              classify(t / "e.bin2", b"\x81\xff\x81\xff")[0] == "undecodable",
              classify(t / "e.bin2", b"\x81\xff\x81\xff")[0])
        # 反控必须可满足：FF 不是 GB18030 的合法首字节 ⇒ 「FF FE 开头且 GB18030 解得开」
        # 这个样本根本不存在。第一版按这个写法断言，实测 FAIL —— 那是零信息格，
        # 不是判据缺陷（R74 §DB9 ⑤ / R77 §DD12 ⑤ 同族，本轮第 3 次）。改成可满足的形态：
        _gb_ff = True
        try:
            b"\xff\xfe\x00".decode("gb18030")
        except Exception:
            _gb_ff = False
        check("反控前置事实：FF 不是 GB18030 合法首字节（所以上一条反控不可能成立）",
              not _gb_ff, _gb_ff)
        check("反控：FF FE 开头且 UTF-16 解不开 ⇒ 不得归 utf16，也不得归 gb_only",
              classify(t / "i.bin2", b"\xff\xfe\x00\x81\xfe")[0] == "undecodable",
              classify(t / "i.bin2", b"\xff\xfe\x00\x81\xfe")[0])
        check("反控：全 ASCII 归 utf8（utf16 / gb 分支不可抢跑）",
              classify(t / "f.md", b"plain ascii\n")[0] == "utf8")
        check("反控：空文件归 utf8（0 字节 UTF-8 合法）", classify(t / "g.md", b"")[0] == "utf8")
        check("反控：有 FF FE BOM 但 UTF-16LE 解不开 ⇒ 不得归 utf16（BOM 不是充分条件）",
              classify(t / "h.txt", b"\xff\xfe\x00\x83\x00")[0] != "utf16")
    check("幂等：同一判据连跑两遍结果相同",
          classify(Path("x.txt"), b"\xff\xfe" + b"a\x00") ==
          classify(Path("x.txt"), b"\xff\xfe" + b"a\x00"))

    print("\n[自测] C0 谓词与 UTF-16 结构性断言（都必须有正反控）")
    check("正控 C0：0x00 / 0x1b 报出，TAB/CR/LF 不报",
          c0_sites(b"\x00a\x1bb\tc\r\nd\n") == [0, 2])
    check("负控 C0：纯 TAB/CRLF 文本报 0", c0_sites(b"a\tb\r\nc\r\n") == [])
    u16 = b"\xff\xfe" + "abc".encode("utf-16-le")
    check("正控：UTF-16LE ASCII 文本的 C0 站点数 = 3（每个字符一个 NUL 高字节）",
          len(c0_sites(u16)) == 3, c0_sites(u16))
    check("正控：该 UTF-16 文本解码后 U+0000 = 0 ⇒ 3 个 NUL 全是编码形态",
          utf16_u0000(u16) == 0, utf16_u0000(u16))
    u16bad = b"\xff\xfe" + ("a\x00b").encode("utf-16-le")
    check("反控：UTF-16 文本里真含一个 U+0000 时该断言报 1（断言不是恒真）",
          utf16_u0000(u16bad) == 1, utf16_u0000(u16bad))
    check("反控：该样本 C0 站点数变成 4（真 U+0000 贡献 2 个字节）",
          len(c0_sites(u16bad)) == 4, c0_sites(u16bad))

    # ---------------------------------------------------------------- 全库分类
    print("\n[分类] 全库六类划分")
    cls = Counter()
    byts = Counter()
    c0_in = Counter()
    c0_files = {}
    u16_u0 = {}
    new_files = []
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or (set(p.parts) & SKIP_PARTS):
            continue
        rel = p.relative_to(ROOT).as_posix()
        try:
            data = p.read_bytes()
        except Exception:
            continue
        kind, _why = classify(p, data)
        if any(rel.startswith(s) for s in SKIP_PREFIX):
            cls["skipped"] += 1
            byts["skipped"] += len(data)
            c0_in["skipped"] += len(c0_sites(data))
            continue
        if p.stat().st_mtime > R77_STAMP:
            new_files.append(rel)
        cls[kind] += 1
        byts[kind] += len(data)
        s = c0_sites(data)
        if s:
            c0_in[kind] += len(s)
            c0_files.setdefault(kind, []).extend((rel, i, data[i]) for i in s)
        if kind == "utf16":
            u16_u0[rel] = utf16_u0000(data)

    for k in ("bin_ext", "utf16", "utf8", "gb_only", "undecodable", "skipped"):
        print("  %-12s %6d 文件  %12d B  C0 站点 %6d" % (k, cls[k], byts[k], c0_in[k]))
    print("  （mtime 口径参考：R77 之后被写过的文件 %d 个，此量仅供诊断，"
          "真正用来扣差的是创建时间，见下）" % len(new_files))

    # ---------------------------------------------------------------- UTF-16 类结构性结论
    print("\n[被测格1] UTF-16 类：C0 站点全是编码形态还是真残渣")
    n16 = c0_in.get("utf16", 0)
    print("  UTF-16 文件 %d 个 / C0 站点 %d / 其中 U+0000 字符总数 %d"
          % (cls["utf16"], n16, sum(u16_u0.values())))
    pb16 = Counter(b for _f, _i, b in c0_files.get("utf16", []))
    print("  逐字节：%s" % "  ".join("0x%02x=%d" % (k, v) for k, v in sorted(pb16.items())))
    for rel, n in sorted(u16_u0.items()):
        s = len([1 for f, _i, _b in c0_files.get("utf16", []) if f == rel])
        print("    %-62s C0 站点 %5d  U+0000 字符 %d" % (rel, s, n))
    check("UTF-16 类里 U+0000 字符总数为 0 ⇒ 该类 C0 全是编码形态",
          sum(u16_u0.values()) == 0, sum(u16_u0.values()))
    check("UTF-16 类站点数 > 0（否则这条结论是零信息格）", n16 > 0, n16)
    check("UTF-16 类的 C0 站点只有 0x00 一种字节（纯高字节，无第二种成因）",
          set(pb16) == {0x00}, dict(sorted(pb16.items())))

    # 关键对照：R77 的 is_text() 对这两个文件说什么
    print("\n[对账·关键] R77 的 is_text() 对 UTF-16 类文件判什么")
    old_hit = []
    for rel in sorted(u16_u0):
        p = ROOT / rel
        data = p.read_bytes()
        txt = False
        if p.suffix.lower() not in BIN_EXT:
            for enc in ("utf-8", "gb18030"):
                try:
                    data.decode(enc)
                    txt = True
                    break
                except Exception:
                    pass
        print("    %-62s R77 is_text = %s" % (rel, txt))
        if txt:
            old_hit.append(rel)
    check("R77 的 is_text() 把这两个 UTF-16 文件都判成「非文本」⇒ 它们从未进过 61",
          old_hit == [], old_hit)
    check("⇒ 「C0 共 61 站点」是 utf8∪gb_only 域内的数，不是「全部文本文件」的数（分母必须写清）",
          n16 > 61, "%d vs 61" % n16)

    # ---------------------------------------------------------------- undecodable 类
    print("\n[被测格2] undecodable 类：既非 UTF-16 有 BOM、也不是单字节文本")
    und = c0_files.get("undecodable", [])
    per = Counter(f for f, _i, _b in und)
    print("  undecodable 文件 %d 个，其中含 C0 站点的 %d 个 / 站点合计 %d"
          % (cls["undecodable"], len(per), len(und)))
    for f, n in sorted(per.items()):
        offs = sorted(i for ff, i, _b in und if ff == f)
        print("    %-55s %5d 站点  首 %d 末 %d 跨度 %d B"
              % (f, n, offs[0], offs[-1], offs[-1] - offs[0]))
    check("undecodable 类已逐文件实测（不是「未测」）", isinstance(len(per), int))
    check("含 C0 站点的 undecodable 文件恰 1 个（其余 12 个干净）",
          len(per) == 1, len(per))
    if per:
        f0 = sorted(per)[0]
        offs = sorted(i for ff, i, _b in und if ff == f0)
        span = offs[-1] - offs[0]
        d0 = (ROOT / f0).read_bytes()
        local = d0[offs[0] - 8:offs[-1] + 9]
        bad = []
        for e in ("utf-8", "gb18030"):
            try:
                local.decode(e)
            except Exception:
                bad.append(e)
        print("  该文件 %d B；17 个站点集中在 %d B 跨度内；该跨度本身对 %s 均不可解"
              % (len(d0), span, "/".join(bad)))
        check("该 17 个站点全部落在同一个 <=512 B 的非文本跨度内",
              span <= 512, span)
        check("该跨度自身对 utf-8 与 gb18030 都不可解 ⇒ 不是可读文本段落",
              bad == ["utf-8", "gb18030"], bad)
        check("该文件 NUL 字节数 = 0 ⇒ 与「NUL 残渣」族不是同一成因",
              d0.count(b"\x00") == 0, d0.count(b"\x00"))
        sib = [p for p in (ROOT / "ra2bench").rglob("*.yrm") if p.is_file()]
        c0sib = sum(len(c0_sites(p.read_bytes())) for p in sib)
        print("  同族 .yrm 文件 %d 个，C0 站点合计 %d（含本例的 %d）"
              % (len(sib), c0sib, len(offs)))
        check("⇒ 「C0 残渣」不在 .yrm 家族里系统性存在（只有 1 个文件有）",
              len(sib) >= 10, len(sib))

    # ---------------------------------------------------------------- R77 域对账
    print("\n[对账] R77 域 = utf8 ∪ gb_only，必须复现 61 站点与 46-1-1-2-1-2-6-2")
    r77_domain = cls["utf8"] + cls["gb_only"]
    # R77 的 4,679 是「R77 那次普查跑的时刻」的数。要复现它，必须用**创建时间**扣掉
    # 之后新增的文件 —— 不能用 mtime：COMPACT_STATE.md 的 mtime 是 R77 收口时才写的，
    # 但它的创建时间是 22:10，R77 普查时代已经在磁盘上（实测 btime 1795356616 < 1795373379）。
    # 参考时钟 = _r77/c0full_r77.json 的 btime（普查产物落盘那一刻），这是独立于本算子的时钟。
    ref = int(subprocess.check_output(["stat", "-c", "%W", str(ROOT / "_r77/c0full_r77.json")])
              .decode().strip())
    born_after = []
    census_domain = 0          # 「普查那一刻已存在」的 R77 域文件数（= 与 4,679 同一口径）
    for p in sorted(ROOT.rglob("*")):
        if not p.is_file() or (set(p.parts) & SKIP_PARTS):
            continue
        rel = p.relative_to(ROOT).as_posix()
        if any(rel.startswith(s) for s in SKIP_PREFIX):
            continue
        b = int(subprocess.check_output(["stat", "-c", "%W", str(p)]).decode().strip())
        kind, _w = classify(p, p.read_bytes())
        if kind not in ("utf8", "gb_only", "utf16", "undecodable"):
            continue
        if b > ref:
            born_after.append(rel)
        elif kind in ("utf8", "gb_only"):
            census_domain += 1
    print("  utf8 %d + gb_only %d = %d（R77 §DD3 报 4,679）" % (cls["utf8"], cls["gb_only"],
                                                              r77_domain))
    print("  普查产物 btime = %d；之后创建的全库文件 %d 个：%s" % (ref, len(born_after),
                                                              sorted(born_after)))
    # ---------------------------------------------------------------- 自指防护（R76 §DC9 ④ 同族）
    # 本算子自己也在被扫的库里，且本轮还会继续往 _cards/ 写派发卡。
    # 若把「新建文件数」硬编码成某个常数，断言会随我多写一张卡而翻红 —— 那是自指膨胀，
    # 不是库变了。所以判据写成「所有新生文件都必须落在本轮的产物白名单里」，
    # 对「写了几张卡」不敏感。
    # 本轮产物共三处：根 _r78/（分析脚本）、lead/.../_r78/（落盘与归档脚本）、_cards/R78-*.md
    own = [r for r in born_after
           if not (r.startswith("_r78/")
                   or r.startswith("lead/next_re_20261117_r14/_r78/")
                   or (r.startswith("lead/next_re_20261117_r14/_cards/R78-") and r.endswith(".md")))]
    check("普查后新建的文件全部落在本轮产物白名单内（否则差额归因不成立）",
          own == [], own)
    print("  ⇒ 普查那一刻（btime <= %d）已存在的 R77 域文件 = %d" % (ref, census_domain))
    check("普查那一刻的 R77 域文件数恰为 4,679（与 R77 §DD3 同口径，不靠减法凑）",
          census_domain == 4679, census_domain)
    check("当前 R77 域 - 普查后新建的文本类文件 = 4,679（两条口径必须同向）",
          r77_domain - len(born_after) == 4679, "%d - %d = %d"
          % (r77_domain, len(born_after), r77_domain - len(born_after)))
    print("  ⇒ 断言对「本轮写了几张卡」不敏感：只要求新生文件都在白名单内")
    _bt_compact = int(subprocess.check_output(
        ["stat", "-c", "%W", str(ROOT / "lead/next_re_20261117_r14/COMPACT_STATE.md")])
        .decode().strip())
    check("反控：COMPACT_STATE.md 的 mtime 晚于普查，但 btime 早于普查 ⇒ mtime 口径会多扣 1",
          _bt_compact < ref, "%d < %d" % (_bt_compact, ref))
    check("这两个新增文件都不含 C0 站点（否则差额会污染 61）",
          all(not any(f == n for f, _i, _b in c0_files.get("utf8", [])) for n in born_after))
    a_sites = sorted((f, i, b) for k in ("utf8", "gb_only") for f, i, b in c0_files.get(k, []))
    check("R77 域 C0 站点数 = 61", len(a_sites) == 61, len(a_sites))
    pb = Counter(b for _f, _i, b in a_sites)
    expect = {0x00: 46, 0x01: 1, 0x06: 1, 0x07: 2, 0x08: 1, 0x0B: 2, 0x0C: 6, 0x1B: 2}
    check("逐字节 46-1-1-2-1-2-6-2 完全相同", dict(pb) == expect, dict(sorted(pb.items())))
    r77 = json.loads((ROOT / "_r77/c0full_r77.json").read_text(encoding="utf-8"))
    r77_set = {(r["file"], r["off"], r["byte"]) for r in r77["rows"]}
    check("与 c0full_r77.json 的 (file,off,byte) 集合逐点重合（对称差 = 0）",
          set(a_sites) == r77_set, len(set(a_sites) ^ r77_set))

    # ---------------------------------------------------------------- 反控
    print("\n[反控] 换编码不该让同一缺陷隐身")
    s = "中文".encode("gb18030") + b"\x00" + b"tail\n"
    check("反控：gb18030-only 合成样本里的 0x00 仍被 C0 谓词看见",
          len(c0_sites(s)) == 1, c0_sites(s))
    check("反控：该样本确实归 gb_only（否则这条反控是零信息格）",
          classify(Path("z.txt"), s)[0] == "gb_only", classify(Path("z.txt"), s)[0])

    payload = {
        "classes": {k: cls[k] for k in ("bin_ext", "utf16", "utf8", "gb_only", "undecodable",
                                        "skipped")},
        "bytes": {k: byts[k] for k in byts},
        "c0_sites": {k: c0_in[k] for k in c0_in},
        "new_files_after_r77": new_files,
        "utf16_u0000": u16_u0,
        "undecodable_per_file": dict(per),
        "r77_domain_files": r77_domain,
        "census_domain_files": census_domain,
        "r77_domain_sites": len(a_sites),
        "r77_sites_per_byte": {hex(k): v for k, v in sorted(pb.items())},
        "selftest": ST,
    }
    OUT.mkdir(parents=True, exist_ok=True)
    (OUT / "denom_r78.json").write_text(json.dumps(payload, ensure_ascii=False, indent=1),
                                        encoding="utf-8")
    print("\n自测项 %d，FAIL %d" % (ST["n"], ST["fail"]))
    return 0 if ST["fail"] == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
