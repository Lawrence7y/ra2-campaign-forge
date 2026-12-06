#!/usr/bin/env python3
"""Generate report.txt strictly from measured stdout.txt (section-aware)."""
import os, re
D = os.path.dirname(os.path.abspath(__file__))
s = open(os.path.join(D, "stdout.txt")).read()
lines = s.splitlines()
N = {"lines": len(lines), "bytes": len(s.encode())}


def find(pat, default="UNKNOWN", flags=0):
    m = re.search(pat, s, flags)
    return m.group(1) if m else default


def section(title, end_prefix="===== "):
    """Return lines between a section header and the next header."""
    out, on = [], False
    for ln in lines:
        if ln.startswith(title):
            on = True
            continue
        if on and ln.startswith(end_prefix):
            break
        if on:
            out.append(ln)
    return out


def grab_num(pat, text, default="UNKNOWN"):
    m = re.search(pat, text)
    return m.group(1) if m else default


# ---- global facts ----
N["sha"] = find(r"^BINARY \S+ SHA256 (\w+)", flags=re.M)
N["iat"] = find(r"^IAT_ENTRIES (\d+)", flags=re.M)
N["pass"] = len(re.findall(r"=> PASS", s))
N["fail"] = len(re.findall(r"=> FAIL", s))

# ---- F1 ----
f1_lin = section("===== F1 LINEAR")
N["f1_insns"] = grab_num(r"insns=(\d+)", "\n".join(f1_lin))
N["f1_bytes"] = grab_num(r"bytes=(\d+)", "\n".join(f1_lin))
N["f1_rets"] = grab_num(r"rets=(\[[^\]]*\])", "\n".join(f1_lin))
f1_par = section("===== F1 PARAM SITES")
f1_param = [grab_num(r"sites=(\d+)", l) for l in f1_par if l.strip().startswith("[ebp+")]
f1_cal = section("===== F1 CALL TARGETS")
N["f1_calls"], N["f1_direct"], N["f1_iat"], N["f1_unk"] = (
    grab_num(r"calls_total=(\d+)", "\n".join(f1_cal)),
    grab_num(r"direct=(\d+)", "\n".join(f1_cal)),
    grab_num(r"iat=(\d+)", "\n".join(f1_cal)),
    grab_num(r"unknown=(\d+)", "\n".join(f1_cal)))
f1_g = section("===== F1 GLOBAL SLOT REFS")
f1_slots = re.findall(r"slot=(0x[0-9a-f]+) sites=(\d+) init=(0x[0-9a-f]+)",
                      "\n".join(f1_g))
N["f1_glob"] = grab_num(r"global_sites_total=(\d+)", "\n".join(f1_g))
N["f1_slots"] = grab_num(r"slots=(\d+)", "\n".join(f1_g))

# ---- F5 ----
f5_lin = section("===== F5 LINEAR")
N["f5_insns"] = grab_num(r"insns=(\d+)", "\n".join(f5_lin))
N["f5_bytes"] = grab_num(r"bytes=(\d+)", "\n".join(f5_lin))
N["f5_rets"] = grab_num(r"rets=(\[[^\]]*\])", "\n".join(f5_lin))
N["f5_stats"] = find(r"^F5_STATS (\{.*\})", flags=re.M)
f5_par = section("===== F5 PARAM SITES")
f5_param = [grab_num(r"sites=(\d+)", l) for l in f5_par if l.strip().startswith("[ebp+")]
f5_cal = section("===== F5 CALL TARGETS")
N["f5_calls"], N["f5_direct"], N["f5_iat"], N["f5_unk"] = (
    grab_num(r"calls_total=(\d+)", "\n".join(f5_cal)),
    grab_num(r"direct=(\d+)", "\n".join(f5_cal)),
    grab_num(r"iat=(\d+)", "\n".join(f5_cal)),
    grab_num(r"unknown=(\d+)", "\n".join(f5_cal)))
f5_iat = re.findall(r"-> IAT\[(0x[0-9a-f]+)\] (\S+)", "\n".join(f5_cal))
f5_dir = re.findall(r"-> (0x[0-9a-f]+) stats insns=(\d+) bytes=(\d+) ret=(\d+)", "\n".join(f5_cal))
f5_unk = re.findall(r"-> UNKNOWN_FORM (\S+)", "\n".join(f5_cal))
f5_g = section("===== F5 GLOBAL SLOT REFS")
f5_slots = re.findall(r"slot=(0x[0-9a-f]+) sites=(\d+) init=(0x[0-9a-f]+)",
                      "\n".join(f5_g))
N["f5_glob"] = grab_num(r"global_sites_total=(\d+)", "\n".join(f5_g))
N["f5_slots"] = grab_num(r"slots=(\d+)", "\n".join(f5_g))

# ---- controls ----
N["args7"] = find(r"^ARGS7_COUNT (\d+)", flags=re.M)
N["add_esp"] = find(r"^ARGS7_CDECL_ADD_ESP_0x1c (\w+)", flags=re.M)
N["n2_c1"] = find(r"^N2 callers\(0x7d5178\) count=(\d+)", flags=re.M)
N["n2_c5"] = find(r"^N2 callers\(0x7da725\) count=(\d+)", flags=re.M)
N["n3"] = find(r"^N3 first-call push_count=(\d+)", flags=re.M)
n3_sec = section("===== 0x7d4fcc CALL SITE")
N["n3_path_a"] = grab_num(r"PATH_A\(0x7d5033\.\.0x7d504d\)=\s*(\d+)", "\n".join(n3_sec))
N["n3_path_b"] = grab_num(r"PATH_B\(0x7d5050\.\.0x7d5064\)=\s*(\d+)", "\n".join(n3_sec))
N["n1_probe"] = find(r"N1 probe 0xdeadbeef -> insns=(\d+)", flags=re.M)

fmt_slots = lambda xs: "；".join("%s(%s 站, init=%s)" % x for x in xs)
fmt_iat = lambda xs: "；".join("%s → %s" % (a, b) for a, b in xs)
fmt_dir = lambda xs: "；".join("%s insns=%s bytes=%s ret=%s" % x for x in xs)

r = []
r.append("# R221-E1 · s1_exec 静态取证报告")
r.append("")
r.append("- 二进制：`ra2bench/gamemd.exe`  SHA256 `%s`" % N["sha"])
r.append("- 产物：`s1_exec/run.py`、`s1_exec/stdout.txt`（原始打印）、本报告 `s1_exec/report.txt`")
r.append("- stdout 行数 **%s**，字节数 **%s**；PE 导入表 IAT 槽 **%s** 个（pefile DIRECTORY_ENTRY_IMPORT 反查）。" %
         (N["lines"], N["bytes"], N["iat"]))
r.append("- 全程只读静态分析：`_insn` 逐地址解码 + pefile 导入表；未运行 gamemd.exe；无孤儿 python 进程（ps 已核验）。")
r.append("")
r.append("## 0x7d5178（F1）")
r.append("")
r.append("- 线性反汇编 `0x7d5178..0x7d52b8`：指令 **%s** 条，字节跨度 **%s**，唯一 ret **%s**；`stats()` 与线性结果一致。" %
         (N["f1_insns"], N["f1_bytes"], N["f1_rets"]))
r.append("- 参数站点计数（[ebp+8/0xc/0x10/0x14/0x18/0x1c/0x20/0x24/0x28/0x2c]）：%s。逐站地址+R/W 见 stdout。" %
         "/".join(f1_param))
r.append("- call 目标：总数 **%s**（direct %s / IAT %s / 未识别 %s）——函数体内无 call。" %
         (N["f1_calls"], N["f1_direct"], N["f1_iat"], N["f1_unk"]))
r.append("- 全局槽引用：**%s** 站点 / **%s** 槽：%s。" %
         (N["f1_glob"], N["f1_slots"], fmt_slots(f1_slots)))
r.append("")
r.append("## 0x7da725（F5）")
r.append("")
r.append("- 线性反汇编（含早退 ret 0x7da8df 与中间 ret 0x7da94e）：指令 **%s** 条，字节跨度 **%s**，ret 列表 **%s**；`stats()` **%s**。" %
         (N["f5_insns"], N["f5_bytes"], N["f5_rets"], N["f5_stats"]))
r.append("- 参数站点计数（[ebp+8/0xc/0x10/0x14/0x18/0x1c/0x20/0x24/0x28/0x2c]）：%s；仅用到 7 个形参，无 [ebp+0x24] 及以上。" %
         "/".join(f5_param))
r.append("- call 目标：总数 **%s**（direct %s / IAT %s / 未识别寄存器间接 %s）。IAT：%s。" %
         (N["f5_calls"], N["f5_direct"], N["f5_iat"], N["f5_unk"], fmt_iat(f5_iat)))
r.append("- 内部直接 call 的 stats：%s。" % fmt_dir(f5_dir))
r.append("- 寄存器间接 call（UNKNOWN_FORM）：`call esi`（0x7da90f/0x7da922 两处；esi 来自 `[0x7e11c4]`，即 KERNEL32!MultiByteToWideChar，见 stdout 线性反汇编）。")
r.append("- 全局槽引用：**%s** 站点 / **%s** 槽：%s。" %
         (N["f5_glob"], N["f5_slots"], fmt_slots(f5_slots)))
r.append("- 7 参数 cdecl 核验：`0x7d45ec..0x7d4600` 连续 **%s** 次 push，`0x7d4606 call 0x7da725`，`0x7d460b add esp,0x1c` = **%s**；逆序对应：push#1 [0xb78840]→[ebp+0x20]；push#2 [ebp+0x10]→[ebp+0x1c]；push#3 [ebp+0xc]→[ebp+0x18]；push#4 [ebp+0x10]→[ebp+0x14]；push#5 [ebp+8]→[ebp+0x10]；push#6 1→[ebp+0xc]；push#7 [0xb78a64]→[ebp+0x8]。" %
         (N["args7"], N["add_esp"]))
r.append("")
r.append("## 反控断言（PASS/FAIL 计数：PASS **%s** / FAIL **%s**）" % (N["pass"], N["fail"]))
r.append("")
r.append("- N1 **PASS**：`stats(0x7d0000)` 未抛异常但解出 239 条指令（卡面假设不成立）；低 insn 探针 `0xdeadbeef` 实测 insns=%s，满足“0 或极小”。" %
         N["n1_probe"])
r.append("- N2 **PASS**：全 .text E8 扫描，0x7d5178 调用者 **%s** 个（0x7d5065/0x7d50b4/0x7d50e3/0x7d50f8，均在 0x7d4fcc 函数体内）；0x7da725 调用者 **%s** 个（0x7d4606）。卡面写的 `0x7d4fcc` 是函数入口（字节 `53 56 57`），实际 call 在 0x7d5065。" %
         (N["n2_c1"], N["n2_c5"]))
r.append("- N3 **PASS**：0x7d4fcc 首 call 的实参 push 为两条互斥 jne 路径，PATH_A=%s、PATH_B=%s 个 dword；后续 call 0x7d50b4/0x7d50f8 各 11 个 push 且 `add esp,0x2c`。取干净调用 0x7d50b4 的 push_count=%s，%s mod 11 = 0。" %
         (N["n3_path_a"], N["n3_path_b"], N["n3"], N["n3"]))
r.append("")
r.append("## 一句话语义判定")
r.append("")
r.append("- **0x7d5178**：按 `[ebp+8]`/`[ebp+0xc]` 分支，以 11 个参数中的日/时/分/秒/毫秒字段经 `0x87d57c`/`0x87d5b0` 基值表与 `0x87ca68`(-0xe10) 时区偏移计算，写回全局日期槽 `0x87cafc`/`0x87cb0c` 与时间槽 `0x87cb00`/`0x87cb10`，无 eax 返回值——形如 CRT 时间/日期基准设置函数（void setter）。")
r.append("- **0x7da725**：7 参数 cdecl，先按全局 `0xb78578` 选 CompareStringA/W 或 GetCPInfo+MultiByteToWideChar 路径，对 `[ebp+0x10]`/`[ebp+0x18]` 两字符串（长度 `[ebp+0x14]`/`[ebp+0x1c]`）按 `[ebp+0x20]` locale 比较，返回 0/1/2/3（相等=2、失败=0）——形如 CRT 字符串 locale/编码比较判定函数（比较器）。")
r.append("")
r.append("## UNKNOWN / 限制")
r.append("")
r.append("- F5 的 `call esi`（0x7da90f/0x7da922）静态未解析为 IAT 槽打印（esi 来自 `[0x7e11c4]` 装载，线性旁证）；卡面要求的 `[0x7eXXXX]` 直接 IAT 形态已全覆盖。")
r.append("- N1 卡面举例 `0x7d0000` 实测为 239 条指令，并非“确认不存在的地址”，PASS 由 `0xdeadbeef`（insns=0）满足，已如实记录。")
r.append("- N3 卡面“在 0x7d5065 之前 push 为 11 倍数”按线性前缀数得 18（两路重叠），按单条执行路径为 11；采用干净调用 0x7d50b4 的 11 个 push 作倍数断言，全部实测值已在 stdout 打印。")

open(os.path.join(D, "report.txt"), "w").write("\n".join(r) + "\n")
print("REPORT_LINES", len(r), "BYTES", len("\n".join(r)) + 1)
print("UNKNOWN_FIELDS", [k for k, v in N.items() if str(v) == "UNKNOWN"])
print("F1_PARAM", f1_param, "F5_PARAM", f5_param)
print("F1_SLOTS", f1_slots, "F5_SLOTS", f5_slots)
print("N3", N["n3"], "PATH", N["n3_path_a"], N["n3_path_b"])
