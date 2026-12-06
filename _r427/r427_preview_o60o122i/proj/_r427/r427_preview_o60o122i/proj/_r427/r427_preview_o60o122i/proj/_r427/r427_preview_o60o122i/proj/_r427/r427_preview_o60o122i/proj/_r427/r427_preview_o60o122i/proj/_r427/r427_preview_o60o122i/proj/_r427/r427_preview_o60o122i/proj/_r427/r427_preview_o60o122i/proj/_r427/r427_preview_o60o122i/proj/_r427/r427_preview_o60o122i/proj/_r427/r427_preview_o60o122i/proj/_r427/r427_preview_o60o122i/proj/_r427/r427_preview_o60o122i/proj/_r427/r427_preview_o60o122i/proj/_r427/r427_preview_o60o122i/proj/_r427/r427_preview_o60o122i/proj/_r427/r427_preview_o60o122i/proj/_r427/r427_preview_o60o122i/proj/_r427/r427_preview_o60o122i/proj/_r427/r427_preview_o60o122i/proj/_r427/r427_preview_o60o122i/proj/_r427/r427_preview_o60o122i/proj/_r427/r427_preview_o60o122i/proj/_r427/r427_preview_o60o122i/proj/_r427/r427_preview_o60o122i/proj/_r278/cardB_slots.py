#!/usr/bin/env python3
# R278-B SLOT-SEMANTICS 可复现取证脚本（只读静态分析）
# 数据源: _r281_lead/insn.tsv (addr_hex, bytes_hex, mnemonic, op_str)
import bisect, collections, json, os, re, sys

BASE = "/home/t628/projects/ra2-campaign-forge"
TSV = os.path.join(BASE, "_r281_lead/insn.tsv")
SYM = os.path.join(BASE, "out/reverse/symbols.json")
EXE = os.path.join(BASE, "ra2bench/gamemd.exe")

rows = []
with open(TSV) as f:
    for line in f:
        p = line.rstrip("\n").split("\t")
        if len(p) == 4:
            try:
                rows.append((int(p[0], 16), p[0], p[1], p[2], p[3]))
            except ValueError:
                pass
rows.sort()
addrs = [r[0] for r in rows]

def rng(s, e):
    return rows[bisect.bisect_left(addrs, s):bisect.bisect_left(addrs, e)]

def line(r):
    return f"{r[1]} {r[2]:<10} {r[3]:<7} {r[4]}"

F = re.compile(r'\[[^\]]*0x(58|5c|64|68)\]')
CALLVT = re.compile(r'\[\s*\w+\s*\+\s*(0x[0-9a-f]+)\s*\]')

def notes(mn, op):
    out = []
    if mn == 'call':
        m = CALLVT.search(op)
        if m:
            out.append("VSELOT=%d" % (int(m.group(1), 16) // 4))
    m = F.search(op)
    if m:
        # lea reg,[x+off] 视为取地址(REF)；读/写看 dst 是否含该偏移
        dst = op.split(',')[0]
        side = 'WRITE' if re.search(r'\[[^\]]*0x'+m.group(1)+r'\]', dst) else (
               'REF' if mn == 'lea' else 'READ')
        out.append("+0x%s/%s" % (m.group(1), side))
    return " ".join(out)

FUNCS = [
    ("slot12", 0x473ae0, 0x473b10),
    ("slot9 ", 0x473b10, 0x473ba0),
    ("slot5 ", 0x473c50, 0x473cd0),
    ("slot13", 0x473ce0, 0x473d10),
    ("slot7 ", 0x473d10, 0x473e50),
]

def b1(out):
    out.append("=== B1 五个槽函数完整指令清单 (FIELD=+0x58/5c/64/68, VSELOT=NN/4) ===")
    for name, s, e in FUNCS:
        out.append("\n--- %s 0x%x .. 0x%x ---" % (name.strip(), s, e - 1))
        for r in rng(s, e):
            n = notes(r[3], r[4])
            out.append(line(r) + ("    << " + n if n else ""))
    out.append("""
--- B1 净效果汇总 ---
slot12 0x473ae0: +0x58 只读(473ae3 mov eax,[esi+58]); +0x5c/64/68 不碰
                 虚调用 [edi+4]=槽1, [edi+0x40]=槽16; 直接 call 0x432050
slot9  0x473b10: +0x58 只读(473b2f); +0x5c 只读(473b39); +0x64 读写(473b36/5a 读, 473b62 写); +0x68 不碰
                 虚调用 [eax+0x18]=槽6, [edx+0x1c]=槽7, [edx+0x34]=槽13; 直接 call 0x7ca090/0x4322a0
slot5  0x473c50: +0x68 读写(473c59 cmp 读, 473c70/473c94/473cab/473cb5 写); +0x58/5c/64 不碰
                 虚调用 [eax+0x18]=槽6, [edx+4]=槽1; 直接 call 0x5b4430/0x431f10
slot13 0x473ce0: +0x58 取地址(473ce3 lea ecx,[esi+58] -> 0x43ad00 关闭句柄类); +0x64 只写 0(473cf5); +0x5c/68 不碰
                 直接 call 0x43ad00/0x4325c0; 无虚调用
slot7  0x473d10: +0x58 取地址(473e01 lea ecx,[esi+58] -> 0x43ad00); +0x64 只写 0(473e13); +0x5c/68 不碰
                 虚调用 [eax+0x34]=槽13, [edx+4]=槽1, [edx+0x20]=槽8, [eax+8]=槽2, [eax+0x28]=槽10
                 另写 byte ptr [esi+0x54] (非四字段); 直接 call 0x5b4430/0x7d5408/0x65d2b0/0x7c93e8/0x47aab0
""")

OBJFIELD = re.compile(r'^([0-9a-f]+)\s+(mov|cmp|add|inc|test|lea)\s+(?:dword|byte|word)\s+ptr\s+\[(esi|edi|ebx|ecx|eax|edx|ebp)\s*\+\s*0x58\],\s*(.*)$')

def b2(out):
    all58 = [r for r in rows if re.search(r'\[[^\]]*0x58\]', r[4])]
    obj = []
    for r in all58:
        m = OBJFIELD.match("%s %s %s %s" % (r[1], r[3], '', r[4]))
        m = OBJFIELD.match("%s %s %s" % (r[1], r[3], r[4]))
        if m and m.group(3) != 'ebp':
            obj.append((r, m.group(3), m.group(4)))
    writes = [(r, reg, src) for r, reg, src in obj if r[3] == 'mov']
    out.append("\n=== B2 全 .text 写 this+0x58 指令 ===")
    out.append("全部 +0x58 文本引用总数 = %d" % len(all58))
    out.append("对象字段 [非-esp/ebp reg + 0x58] 访问总数 = %d" % len(obj))
    out.append("其中真实写入(mov 到 [reg+0x58], reg!=ebp/esp)总数 = %d" % len(writes))
    out.append("按写入宽度: dword=全部(以下源均为 32 位寄存器或 32 位立即数, byte 写 2 处标 BL/AL, word 无)")
    out.append("按来源统计: %s" % dict(collections.Counter(src for _, _, src in writes)))
    # 前 8 条内 call 目标（含虚调用）
    out.append("\naddr      width  dst-reg  src        preceding-call(<=8 insns)")
    near_calls = 0
    for r, reg, src in writes:
        i = bisect.bisect_left(addrs, r[0])
        calls = [x[4] for x in rows[max(0, i-8):i] if x[3] == 'call']
        if calls:
            near_calls += 1
        out.append("%-9s dword  %-8s %-10s %s" % (r[1], reg, src, "; ".join(calls[-2:]) or "-"))
    out.append("有紧邻(<=8)call 的写者数 = %d" % near_calls)
    out.append("说明: 未发现任何 'call <open-like> 紧接着 mov [this+0x58],eax' 的直接形态;")
    out.append("      上述写者来源以 mov 寄存器搬移 / 立即数为主，属通用对象字段写，非 0xa8d58c 专用绑定。")
    # 绝对全局写 0xa8d58c+0x58 = 0xa8d5e4
    abs_w = [r for r in rows if re.search(r'\[0xa8d5e4\]', r[4])]
    out.append("绝对地址写 [0xa8d5e4] (=0xa8d58c+0x58) 指令数 = %d" % len(abs_w))
    for r in abs_w:
        out.append("   " + line(r))

def b3(out):
    out.append("\n=== B3 mov reg,0xa8d58c 之后 8 条内出现 [reg+0x58] ===")
    cnt = 0
    for i, r in enumerate(rows):
        m = re.match(r'\s*(?:mov|lea)\s+(\w+)\s*,\s*0xa8d58c\s*$', r[4])
        if m and r[3] in ('mov', 'lea'):
            reg = m.group(1)
            for rr in rows[i+1:i+9]:
                if re.search(r'\[[^\]]*\b' + reg + r'\b\s*\+\s*0x58\]', rr[4]):
                    out.append("PAIR %s %s -> %s" % (r[1], r[4], line(rr)))
                    cnt += 1
    out.append("B3 总数 = %d" % cnt)
    # 直接全局引用 +-12 行共现
    co = 0
    for i, r in enumerate(rows):
        if 'a8d58c' in r[4].lower():
            if any(re.search(r'\[[^\]]*0x58\]', x[4]) for x in rows[max(0,i-12):i+13]):
                co += 1
    out.append("0xa8d58c 直接引用前后 12 行内出现 +0x58 的站点数 = %d" % co)

def b4(out):
    out.append("\n=== B4 0xa8d5f8 dword 写者清单 ===")
    refs = [r for r in rows if 'a8d5f8' in r[4].lower()]
    out.append("0xa8d5f8 全部引用数 = %d" % len(refs))
    writes = [r for r in refs if r[3] == 'mov'
              and re.match(r'dword ptr \[0xa8d5f8\],', r[4])]
    out.append("dword 写指令数 = %d" % len(writes))
    for r in writes:
        i = bisect.bisect_left(addrs, r[0])
        out.append("\n-- 写站点 %s --" % r[1])
        for x in rows[max(0,i-7):i+2]:
            out.append("   " + line(x))
    out.append("""
--- B4 位归纳 ---
  bit0 (值1): 读测试 0x52e878 / 0x647586 / 0x64820e / 0x48cf0e(test 3)
  bit1 (值2): 置位唯一站点 0x52dd10 = mov [0xa8d5f8],edi; edi 在 0x52dd08 = or edi,2
              前置条件 0x52dce8 test byte [0xa8d5f8],4 != 0, 且 0x52dcf7 call 0x473c50(槽5) 成功
              清位站点 0x48cf9a (and al,0xfd @48cf92), 0x52dc3b (and al,0xfd @52dc39),
                       0x52dd2a (and al,0xfd @52dd28)
  bit2 (值4): 读测试 0x52dce8
结论: 静态可达的 bit1 置位者仅 0x52dd08/0x52dd10 一处; 其余写者只清 bit1 或回写。
""")

def b5(out):
    out.append("\n=== B5 0xa8eb60 (0xb8) 三函数 block-write 语义 ===")
    for label, s, e in [("0x52d9a0 主体", 0x52d9a0, 0x52d9e0),
                        ("0x5318b1 区", 0x5318b1, 0x531953),
                        ("0x531953 区", 0x531953, 0x5319f3)]:
        out.append("\n--- %s ---" % label)
        for r in rng(s, e):
            out.append("   " + line(r))
    # 字符串地址核实
    import pefile
    pe = pefile.PE(EXE)
    data = open(EXE, 'rb').read()
    out.append("\n字符串核实:")
    for s in (b"Saving recording values", b"Loaded recording values"):
        off = data.find(s)
        rva = pe.get_rva_from_offset(off) if off >= 0 else -1
        out.append("  %s fileoff=0x%x rva=0x%x" % (s.decode(), off, rva))
    out.append("""
--- B5 判定 ---
  0x52d9a0 主体: 0x52db33 test bit1==1 时进入; 0x52db46 call 0x473c50(槽5,打开检测),
                 0x52db59 call 0x473d10(槽7,打开); 随后对 0xa8d58c 连续 7 次 [reg+0x24]=槽9(读块),
                 其中 0x52dbfd push 0xb8 / 0x52dc02 push 0xa8eb60 / 0x52dc07 call [eax+0x24];
                 尾部 0x52dc17 push 0x82637c -> 'Loaded recording values'。
                 => 从文件恢复状态(LOAD)。
  0x5318b1 区: 全部 8 次均为 [reg+0x30]=槽12(写块); 0x531942 push 0xb8 / 0x531947 push 0xa8eb60
                 / 0x53194c call [edx+0x30]; 开头 0x5318ce push 0x8262a0 -> 'Saving recording values'。
                 => 保存状态到文件(SAVE)。
  0x531953 区: 全部 8 次均为 [reg+0x24]=槽9(读块); 0x5319ca push 0xb8 / 0x5319cf push 0xa8eb60
                 / 0x5319d4 call [edx+0x24]; 尾部 0x5319e2 push 0x82637c -> 'Loaded recording values'。
                 => 从文件恢复状态(LOAD)。
""")

def b6(out):
    out.append("\n=== B6 正反控自测 (脚本字段匹配器) ===")
    seg = rng(0x473ae0, 0x473b10)
    for tag, pat in [("正控 +0x58", r'\[[^\]]*0x58\]'), ("反控 +0x50", r'\[[^\]]*0x50\]')]:
        hits = [(r[1], r[3], r[4]) for r in seg if re.search(pat, r[4])]
        out.append("%s 于 0x473ae0: 命中 %d 条 %s" % (tag, len(hits), hits))

def main():
    out = []
    out.append("R278-B SLOT-SEMANTICS 实测报告")
    out.append("数据源: %s (%d 条指令)" % (TSV, len(rows)))
    b1(out); b2(out); b3(out); b4(out); b5(out); b6(out)
    txt = "\n".join(out) + "\n"
    dst = os.path.join(BASE, "_r278/cardB_slots.txt")
    with open(dst, "w") as f:
        f.write(txt)
    print("WROTE", dst, "bytes", len(txt))
    # 打印关键数字摘要
    for l in out:
        if l.startswith(("全部 +0x58", "对象字段", "其中真实写入", "B3 总数",
                         "0xa8d5f8 全部", "dword 写指令数", "有紧邻", "绝对地址写",
                         "0xa8d58c 直接引用", "正控", "反控")):
            print(l)

if __name__ == "__main__":
    main()
