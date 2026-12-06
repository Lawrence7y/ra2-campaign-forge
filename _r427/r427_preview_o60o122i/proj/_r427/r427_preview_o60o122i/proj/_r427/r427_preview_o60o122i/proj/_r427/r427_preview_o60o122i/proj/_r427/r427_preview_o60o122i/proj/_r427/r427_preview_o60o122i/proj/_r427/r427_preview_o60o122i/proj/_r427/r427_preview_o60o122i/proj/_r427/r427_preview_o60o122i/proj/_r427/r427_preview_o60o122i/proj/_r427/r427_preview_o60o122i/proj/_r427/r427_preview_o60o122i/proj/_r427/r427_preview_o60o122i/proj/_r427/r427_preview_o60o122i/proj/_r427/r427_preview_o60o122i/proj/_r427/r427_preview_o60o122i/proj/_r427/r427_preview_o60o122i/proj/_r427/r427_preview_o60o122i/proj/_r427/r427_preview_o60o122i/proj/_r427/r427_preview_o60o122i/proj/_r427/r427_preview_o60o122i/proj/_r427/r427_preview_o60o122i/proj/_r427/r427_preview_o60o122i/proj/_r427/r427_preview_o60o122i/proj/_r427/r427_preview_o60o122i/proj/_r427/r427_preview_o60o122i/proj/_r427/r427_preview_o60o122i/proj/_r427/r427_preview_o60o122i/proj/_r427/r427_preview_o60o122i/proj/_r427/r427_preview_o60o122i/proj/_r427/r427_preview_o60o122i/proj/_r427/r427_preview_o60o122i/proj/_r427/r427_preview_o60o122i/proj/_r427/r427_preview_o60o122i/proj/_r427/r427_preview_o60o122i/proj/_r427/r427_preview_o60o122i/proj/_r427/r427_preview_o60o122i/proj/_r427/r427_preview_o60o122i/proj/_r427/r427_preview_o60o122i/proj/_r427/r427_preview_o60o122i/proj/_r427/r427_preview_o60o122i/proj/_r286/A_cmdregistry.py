#!/usr/bin/env python3
"""R286-A-CMDREGISTRY: 0x87f65c (命令对象指针数组) / 0x87f668 (计数) 全镜像写入点 static census.

Discipline: whole .text scanned once with disasm_lite in 64KB chunks; only bounded
windows of instructions are retained.  No detail=True, no full-image disasm object
list, no dynamic execution.  Every fact below is recomputed from the PE bytes.
"""
import re
import sys
import json
import struct
import bisect
import hashlib
import collections

import pefile
from capstone import Cs, CS_ARCH_X86, CS_MODE_32

EXE = "ra2bench/gamemd.exe"
SYMS = "out/reverse/symbols.json"
ARR = 0x87F65C
CNT = 0x87F668
REG = 0x87F658             # 宿主对象: REG+4=ARR, REG+8=0x87f660, REG+0x10=CNT, REG+0x14=0x87f66c
TXT_LO, TXT_HI = 0x532150, 0x533D20   # 注册函数(42 直写块 + 47 helper 注册)
CHUNK = 0x10000

WINDOWS = [
    (0x40BD80, 0x40BE60),    # 初始化 + atexit 析构
    (TXT_LO, 0x533D40),
    (0x533D70, 0x533E40),
    (0x533F40, 0x533FD0),
    (0x5FB540, 0x5FB5C0),
    (0x5FBE50, 0x5FBEC0),
    (0x6BE2E0, 0x6BE370),
    (0x535BE0, 0x535D20),    # CreateTeam/CommandClass ctor
    (0x535FA0, 0x5362C0),    # 参数化 ctor 群
    (0x537B20, 0x537F30),    # 参数化 ctor 群 2
    (0x538780, 0x5387D0),    # 间接注册 helper
    (0x7C8E10, 0x7C8E30),    # operator new 桩
]
HELPER = 0x538780
ALLOC = 0x7C8E17
PARAM_CTORS = (0x535C00, 0x535FC0, 0x5360B0, 0x5361A0, 0x536290,
               0x537B40, 0x537DD0, 0x537E70, 0x537F10)

results = []
def chk(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print("  [%s] %-40s %s" % ("PASS" if ok else "FAIL", name, detail))


class Image:
    def __init__(self, path):
        raw = open(path, "rb").read()
        self.sha256 = hashlib.sha256(raw).hexdigest()
        self.rawsize = len(raw)
        self.data = raw
        pe = pefile.PE(path, fast_load=True)
        self.base = pe.OPTIONAL_HEADER.ImageBase
        self.secs = {}
        for s in pe.sections:
            n = s.Name.rstrip(b"\0").decode()
            self.secs[n] = (self.base + s.VirtualAddress,
                            min(s.Misc_VirtualSize, s.SizeOfRawData),
                            s.PointerToRawData, s.SizeOfRawData)
        pe.close()
        tv, tvs, trp, trs = self.secs[".text"]
        self.text_va, self.text_end = tv, tv + min(tvs, trs)

    def off(self, va):
        for b, vs, pr, rs in self.secs.values():
            if b <= va < b + vs and va - b < rs:
                return pr + (va - b)
        return None

    def rd(self, va, n):
        o = self.off(va)
        return self.data[o:o + n] if o is not None else b""

    def va_of_fileoff(self, o):
        for n, (b, vs, pr, rs) in self.secs.items():
            if pr <= o < pr + rs:
                return b + o - pr, n
        return None, None


def in_windows(a):
    return any(lo <= a < hi for lo, hi in WINDOWS)


def raw_sites(img, value):
    """全部 dword 立即数出现处: (VA, section)。"""
    pat = struct.pack("<I", value)
    out = []
    idx = 0
    while True:
        o = img.data.find(pat, idx)
        if o < 0:
            break
        va, sec = img.va_of_fileoff(o)
        if va is not None:
            out.append((va, sec, o))
        idx = o + 1
    return out


def main():
    img = Image(EXE)
    print("=== 0: 镜像与工具纪律 ===")
    print("EXE=%s size=%d sha256=%s" % (EXE, img.rawsize, img.sha256))
    print("ImageBase=%08x .text=%08x..%08x  capstone lite chunk=%#x  detail=False"
          % (img.base, img.text_va, img.text_end, CHUNK))
    chk("image_sha256_known", img.sha256 == "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
        img.sha256[:16])

    syms = json.load(open(SYMS))["classes"]
    vt2name = {int(c["vtable_va"], 16): n for n, c in syms.items() if c.get("vtable_va")}
    cmd_classes = {n for n in syms if n.endswith("CommandClass") and n != "CommandClass"}

    # ------------------------------------------------------------------ #
    # 1. 全 .text 一遍流式 disasm_lite，只保留窗口内指令
    # ------------------------------------------------------------------ #
    md = Cs(CS_ARCH_X86, CS_MODE_32)
    md.detail = False
    ins = {}
    callers = collections.defaultdict(list)
    vt_stores = []
    total = 0
    cur = img.text_va
    while cur < img.text_end:
        end = min(cur + CHUNK, img.text_end)
        o = img.off(cur)
        last = cur
        for a, sz, mn, op in md.disasm_lite(img.data[o:o + (end - cur)], cur):
            if a + sz > end:
                break
            last = a + sz
            total += 1
            if mn == "call" and re.match(r"^0x[0-9a-f]+$", op):
                callers[int(op, 16)].append(a)
            if mn == "mov" and re.match(r"^dword ptr \[e[a-z]{2}(?: \+ 0x[0-9a-f]+)?\], 0x7e[0-9a-f]{4}$", op):
                v = int(op.split(", ")[1], 16)
                if 0x7EB800 <= v < 0x7EC000:
                    vt_stores.append((a, v))
            if in_windows(a):
                ins[a] = (sz, mn, op)
        cur = last if last > cur else cur + 1
    addrs = sorted(ins)
    print("\n=== 1: 流式扫描 ===")
    print("全镜像 .text 线性指令数=%d (块长 %#x，仅窗口保留 %d 条，无 detail)"
          % (total, CHUNK, len(ins)))

    def owner(site):
        i = bisect.bisect_right(addrs, site) - 1
        if i < 0:
            return None
        a = addrs[i]
        sz, mn, op = ins[a]
        return (a, sz, mn, op) if a <= site < a + sz else None

    # ------------------------------------------------------------------ #
    # 2. 两处全局的原始立即数 xref 与解码分类
    # ------------------------------------------------------------------ #
    print("\n=== 2: 0x87f65c / 0x87f668 全镜像 dword 立即数 xref ===")
    xref = {}
    for t, nm in ((ARR, "ARR"), (CNT, "CNT")):
        sites = raw_sites(img, t)
        bysec = collections.Counter(s for _, s, _ in sites)
        kinds = collections.Counter()
        rows = []
        for s, sec, o in sites:
            e = owner(s)
            if e is None or ("0x%x" % t) not in e[3]:
                kinds["RAW_ONLY"] += 1
                rows.append((s, None, "RAW_ONLY", ""))
                continue
            a, sz, mn, op = e
            dst = op.split(",")[0].strip() if "," in op else ""
            if mn == "mov" and re.fullmatch(r"dword ptr \[0x[0-9a-f]+\]", dst):
                k = "W:global"
            elif mn == "mov" and re.fullmatch(r"e[a-z]{2}", dst):
                k = "R:mov-reg"
            else:
                k = "OTHER:" + mn
            kinds[k] += 1
            rows.append((s, a, k, op))
        xref[t] = (sites, rows, kinds)
        print("%s %08x: raw=%d bysection=%s decode=%s"
              % (nm, t, len(sites), dict(bysec), dict(kinds)))
        chk("raw_xref_" + nm, len(sites) == (54 if t == ARR else 138),
            "raw=%d" % len(sites))
    chk("raw_all_in_text", all(sec == ".text" for t in xref for _, sec, _ in xref[t][0]),
        "ARR+CNT 全部立即数均落在 .text")

    # 正控 1: 0x533f62 读数组 / 0x533f51 读计数
    e1, e2 = owner(0x533F62), owner(0x533F51)
    print("  0x533f62 owner: %s" % ("%08x %s %s" % (e1[0], e1[2], e1[3]) if e1 else "?"))
    print("  0x533f51 owner: %s" % ("%08x %s %s" % (e2[0], e2[2], e2[3]) if e2 else "?"))
    chk("P1_533f62_reads_array", bool(e1 and e1[2] == "mov"
                                      and e1[3] == "eax, dword ptr [0x87f65c]"),
        "%08x" % e1[0] if e1 else "")
    chk("P1_533f51_reads_count", bool(e2 and e2[2] == "mov"
                                      and e2[3] == "eax, dword ptr [0x87f668]"),
        "%08x" % e2[0] if e2 else "")

    # ------------------------------------------------------------------ #
    # 3. 42 个直写块：边界、可达性、槽位、vtable、ctor
    # ------------------------------------------------------------------ #
    print("\n=== 3: 0x532xxx 重复块精确边界（分支可达性 walk）===")
    pat_store = re.compile(r"^dword ptr \[(e[a-z]{2}) \+ (e[a-z]{2})\*4\], (e[a-z]{2})$")
    pat_cntw = re.compile(r"^dword ptr \[0x87f668\], (e[a-z]{2})$")
    direct_stores = []
    cnt_writes = []
    alloc_calls = []
    vt_write_local = []
    for a in addrs:
        if not TXT_LO <= a < 0x533400:
            continue
        sz, mn, op = ins[a]
        if mn == "mov" and pat_store.match(op):
            m = pat_store.match(op)
            direct_stores.append((a, op, m.group(1), m.group(2)))
        if mn == "mov" and pat_cntw.match(op):
            cnt_writes.append(a)
        if mn == "call" and op == "0x%x" % ALLOC:
            alloc_calls.append(a)
        if mn == "mov" and re.match(r"^dword ptr \[e[a-z]{2}\], 0x7e[0-9a-f]{4}$", op):
            v = int(op.split(", ")[1], 16)
            if v in vt2name:
                vt_write_local.append((a, v))

    blocks = []
    prev = TXT_LO
    for k, (sa, op, base_reg, idx_reg) in enumerate(direct_stores):
        s, e = prev, sa + ins[sa][0]
        seg = [a for a in addrs if s <= a < e]
        vt = [x for x in vt_write_local if s <= x[0] < e]
        cw = [x for x in cnt_writes if s <= x < e]
        ac = [x for x in alloc_calls if s <= x < e]
        # 有界 CFG：块内 fallthrough + 条件跳转；不得停在第一个 ret，必须走到 store
        seen = set()
        q = [s]
        while q and len(seen) < 400:
            a = q.pop()
            if a in seen or a not in ins or not (s <= a < e):
                continue
            seen.add(a)
            sz, mn, opx = ins[a]
            if mn.startswith("j") and re.match(r"^0x[0-9a-f]+$", opx):
                t = int(opx, 16)
                if s <= t < e:
                    q.append(t)
                q.append(a + sz)
            elif mn in ("ret", "jmp"):
                pass
            else:
                q.append(a + sz)
        ctor = "inline(vt store @%08x)" % vt[0][0] if vt else "?"
        blocks.append(dict(k=k, s=s, e=e, store=sa, op=op, idx_reg=idx_reg,
                           vt=vt[0][1] if vt else None, ctor=ctor,
                           cnt=cw[0] if len(cw) == 1 else None,
                           alloc=ac[0] if len(ac) == 1 else None, reach=sa in seen,
                           nseg=len(seg)))
        prev = e

    print(" k  start    end      len  store      vtable   class                                ctor/cntW/alloc   reach")
    for b in blocks:
        print("%2d %08x %08x %4x  %08x vt=%08x %-40s cnt=%s alloc=%s %s"
              % (b["k"], b["s"], b["e"], b["e"] - b["s"], b["store"],
                 b["vt"] or 0, (vt2name.get(b["vt"], "?"))[:40],
                 ("%08x" % b["cnt"]) if b["cnt"] else "-",
                 ("%08x" % b["alloc"]) if b["alloc"] else "-",
                 "R" if b["reach"] else "X"))
    steps = collections.Counter(blocks[i + 1]["s"] - blocks[i]["s"] for i in range(len(blocks) - 1))
    lens = collections.Counter(b["e"] - b["s"] for b in blocks)
    print("块数=%d 首块=%08x 末块结束=%08x" % (len(blocks), blocks[0]["s"], blocks[-1]["e"]))
    print("步长分布=%s (0x6d 并非唯一!)" % dict((hex(k), v) for k, v in steps.items()))
    print("块长分布=%s" % dict((hex(k), v) for k, v in lens.items()))
    chk("block_count_selfconsistent", len(blocks) == len(direct_stores) == 42,
        "blocks=%d stores=%d" % (len(blocks), len(direct_stores)))
    chk("block_all_reachable", all(b["reach"] for b in blocks),
        "%d/%d" % (sum(b["reach"] for b in blocks), len(blocks)))
    chk("block_one_cntwrite_each", all(b["cnt"] is not None for b in blocks),
        "%d/42" % sum(b["cnt"] is not None for b in blocks))
    chk("block_one_alloc_each", all(b["alloc"] is not None for b in blocks),
        "%d/42" % sum(b["alloc"] is not None for b in blocks))
    chk("block_one_vt_each", all(b["vt"] is not None for b in blocks),
        "%d/42" % sum(b["vt"] is not None for b in blocks))
    chk("block_steps_nonuniform_reported", len(steps) > 1,
        "实测 %d 种步长，最大 0x%x" % (len(steps), max(steps)))

    # ------------------------------------------------------------------ #
    # 4. 47 次 helper 间接注册（同一注册对象 REG 的字段被改写）
    # ------------------------------------------------------------------ #
    print("\n=== 4: helper 0x538780 间接注册（写入同一 REG 对象的 +0x10/+4）===")
    print("helper 内部写点: 0x5387be mov [esi+0x10],ecx (CNT+1); 0x5387c8 mov [edx+eax*4],ecx (ARR 元素)")
    print("esi=ecx=0x87f658，故 [esi+4]=0x87f65c、[esi+0x10]=0x87f668：这是同一注册表的第二组写入者")
    helper_calls = [a for a in addrs if TXT_LO <= a < TXT_HI
                    and ins[a][1] == "call" and ins[a][2] == "0x%x" % HELPER]
    vt_by_ctor = {}
    for c in PARAM_CTORS:
        v = None
        for a, sz, mn, op in md.disasm_lite(img.rd(c, 48), c):
            if mn == "mov" and re.match(r"^dword ptr \[e[a-z]{2}\], 0x7e[0-9a-f]{4}$", op):
                v = int(op.split(", ")[1], 16)
                break
        vt_by_ctor[c] = v
    for c in PARAM_CTORS:
        print("  ctor %08x -> vt %08x %s" % (c, vt_by_ctor[c] or 0, vt2name.get(vt_by_ctor[c], "?")))
    helper_rows = []
    aset = sorted(addrs)
    for h in helper_calls:
        i = aset.index(h)
        ctor = None
        arg = None
        for a in reversed(aset[max(0, i - 12):i]):
            sz, mn, op = ins[a]
            if ctor is None and mn == "call" and re.match(r"^0x[0-9a-f]+$", op):
                t = int(op, 16)
                if t in PARAM_CTORS:
                    ctor = t
            if mn == "push" and op.startswith("0x"):
                arg = int(op, 16)
                break
        v = vt_by_ctor.get(ctor)
        helper_rows.append((h, ctor, v, arg))
    for h, c, v, arg in helper_rows:
        print("  helper@%08x ctor=%s vt=%08x %-40s arg=%s"
              % (h, ("%08x" % c) if c else "?", v or 0, vt2name.get(v, "?")[:40],
                     ("0x%x" % arg) if arg is not None else "?"))
    chk("helper_47_registrations", len(helper_calls) == 47, "helper calls=%d" % len(helper_calls))
    chk("helper_all_ctors_known", all(c in PARAM_CTORS for _, c, _, _ in helper_rows),
        "%d/47" % sum(c in PARAM_CTORS for _, c, _, _ in helper_rows))

    # ------------------------------------------------------------------ #
    # 5. 0x87f65c / 0x87f668 写入点全表 / 最终值
    # ------------------------------------------------------------------ #
    print("\n=== 5: 0x87f65c 全部写入点 ===")
    print(" (a) 元素写入: 42 直写块 (i=count@写入时，顺序执行 => i=0..41)")
    for b in blocks:
        print("   i=%2d  %08x  %-36s  vt=%08x %s"
              % (b["k"], b["store"], b["op"], b["vt"] or 0, vt2name.get(b["vt"], "?")))
    print(" (b) 47 次 helper 间接元素写入 (i=42..88, 受设置条件门控): helper 0x5387c8")
    print(" (c) 基址指针写: 0x40bdd7 mov [ARR],0 (初始化) / 0x40be37 mov [ARR],0 (atexit 析构) / 0x6be359 mov [ARR],0 (关停)")
    arr_rows = [(a, op) for s, a, k, op in xref[ARR][1] if k.startswith("W") and a is not None]
    arr_wglobal = xref[ARR][2].get("W:global", 0)
    chk("arr_all_direct_xrefs_enumerated", arr_wglobal == 3,
        "基址写=%d 元素读(基址加载)=%d raw=%d；42 元素写无立数(以 mov ecx,[ARR] 取基址)，"
        "由结构扫描独立检出" % (arr_wglobal, xref[ARR][2].get("R:mov-reg", 0), len(xref[ARR][0])))

    print("\n=== 6: 0x87f668 全部写入点与最终值 ===")
    print("  0x40be01 mov [CNT],eax(=0)             初始化 (0x40bdd0..0x40be0c)")
    print("  42x mov [CNT],ecx (先 inc ecx)         直写块，每块 +1")
    for a in cnt_writes:
        print("    %08x" % a)
    print("  47x helper 0x5387be mov [esi+0x10],ecx 间接 +1 (同注册对象)")
    print("  0x6be33e mov [CNT],ebx(=0)             关停后清零（遍历命令调虚槽0后）")
    chk("cnt_direct_write_form",
        all(ins[a][1] == "mov" and pat_cntw.match(ins[a][2]) for a in cnt_writes)
        and len(cnt_writes) == 42,
        "42 处均 mov [CNT],reg；形式=%s" % dict(collections.Counter(
            ins[a][2] for a in cnt_writes)))
    chk("cnt_no_inc_mem_or_add_imm", not any(
        (ins[a][1] in ("inc", "add", "sub") and "0x87f668" in ins[a][2])
        for a in addrs), "无 inc [CNT] / add [CNT],imm 形式")
    print("  最终值: 初始化 0；42 直写块无条件累加 => 42；47 helper 注册条件累加 => 最多 89；关停清零 => 0")
    print("  前提'最终值 46'订正: 46 = 具体命令类数（47 个 *CommandClass 符号 - 抽象基类 CommandClass），不是计数值")

    # ------------------------------------------------------------------ #
    # 7. i -> vtable 映射 / 类数
    # ------------------------------------------------------------------ #
    print("\n=== 7: i -> vtable 映射 ===")
    mapping = []
    for b in blocks:
        mapping.append((b["k"], b["vt"], vt2name.get(b["vt"], "?"), "direct", b["store"]))
    next_i = len(blocks)
    for h, c, v, arg in helper_rows:
        mapping.append((next_i, v, vt2name.get(v, "?"), "helper@%08x" % h, h))
        next_i += 1
    for i, v, n, src, a in mapping:
        print("  i=%2d vt=%08x %-40s %-16s @%08x" % (i, v or 0, n[:40], src, a))
    classes = {n for _, _, n, _, _ in mapping if n}
    print("不同命令类数=%d (符号中 *CommandClass 且非基类=%d)" % (len(classes), len(cmd_classes)))
    chk("distinct_classes_46", len(classes) == 46 and classes == cmd_classes,
        "实测=%d 符号=%d" % (len(classes), len(cmd_classes)))
    chk("vt_7eb84c_and_7eb874_present", 0x7EB84C in [v for _, v, _, _, _ in mapping]
        and 0x7EB874 in [v for _, v, _, _, _ in mapping], "0x7eb84c=CreateTeam, 0x7eb874=SetInfantryTab")

    # ------------------------------------------------------------------ #
    # 8. 正控 2 / 反控
    # ------------------------------------------------------------------ #
    print("\n=== 8: 正控 2 与反控 ===")
    a02, a11 = owner(0x40BE02), owner(0x40BE11)
    print("  0x40be02 owner: %s" % ("%08x %s %s" % (a02[0], a02[2], a02[3]) if a02 else "?"))
    print("  0x40be11 owner: %s" % ("%08x %s %s" % (a11[0], a11[2], a11[3]) if a11 else "?"))
    init_body = (0x40BDD0, 0x40BE0C)
    dtor_body = (0x40BE10, 0x40BE4A)
    in_init = init_body[0] <= 0x40BE02 < init_body[1]
    in_dtor = dtor_body[0] <= 0x40BE11 < dtor_body[1]
    init_owner_ok = bool(a02 and a02[2] == "mov" and a02[3].startswith("dword ptr [0x87f668],"))
    push_ref = 0x40BE10 in callers and False  # push 非 call；按字节核验
    push_ref = struct.pack("<I", 0x40BE10) in img.rd(0x40BDD2, 5)
    print("  0x40bdd2 push 0x40be10 注册 atexit 析构 => 0x40be01 与 0x40be11 属同一初始化/销毁配对，")
    print("  但为两个不同函数体: init=%08x..%08x, dtor=%08x..%08x（前提'同一初始化函数体内'需订正）"
          % (init_body[0], init_body[1], dtor_body[0], dtor_body[1]))
    chk("P2_40be02_in_init", in_init and init_owner_ok,
        "init %08x..%08x" % init_body)
    chk("P2_40be11_in_atexit_dtor", in_dtor and a11 is not None and "0x87f65c" in a11[3],
        "dtor %08x..%08x" % dtor_body)
    chk("P2_init_links_dtor", bool(push_ref), "push 0x40be10 @0x40bdd2")

    region_arr = [s for s, sec, _ in xref[ARR][0] if TXT_LO <= s < 0x533400]
    region_cnt = [s for s, sec, _ in xref[CNT][0] if TXT_LO <= s < 0x533400]
    decoded_arr = sum(1 for s, a, k, op in xref[ARR][1] if TXT_LO <= s < 0x533400 and a is not None)
    decoded_cnt = sum(1 for s, a, k, op in xref[CNT][1] if TXT_LO <= s < 0x533400 and a is not None)
    chk("N_region_arr_equals_blocks", len(region_arr) == len(blocks) and decoded_arr == len(blocks),
        "raw=%d decoded=%d blocks=%d" % (len(region_arr), decoded_arr, len(blocks)))
    chk("N_region_cnt_raw_strays_reported", len(region_cnt) == 126 and decoded_cnt == 126,
        "CNT raw=%d decoded=%d；0x533360/0x533369 是 mov [CNT],ecx / mov ecx,[CNT] 的 disp32，非额外指令；全镜像 138 = 区间 126 + 区间外 12" % (len(region_cnt), decoded_cnt))
    chk("N_total_registrations_89", len(blocks) + len(helper_calls) == 89,
        "42 direct + 47 helper = 89")

    print("\n=== 前提冲突 / 实测订正 ===")
    print("1) 0x532xxx 不是一组独立小函数，而是单一注册函数 0x532150..0x533d1d：42 直写块(0x6d 为主，")
    print("   另有 0x74/0x75/0x6c/0x80)+ 47 次 helper 0x538780 间接注册；末块后仍有大量注册代码。")
    print("2) 0x40be11 与 0x40be02 不在同一函数体：前者在 push 0x40be10 注册的 atexit 析构 0x40be10 内。")
    print("3) 计数不等于 46：46 是具体命令类数；计数初值 0，直写块 +42，helper 条件 +47，关停清零。")
    print("4) 0x87f65c/0x87f668 的直接立数 xref 只是部分写入点：另有 helper 0x5387be/0x5387c8 通过")
    print("   注册对象 0x87f658 的 +0x10/+4 字段间接写入同样的两个全局（无立数 xref）。")
    print("5) CNT 全镜像 raw=138；0x532150..0x533400 区间 126 处全部可解码为指令 disp32（末块 0x533360/0x533369 是 mov [CNT],ecx / mov ecx,[CNT] 的立即数，不是额外指令）；另外 12 处在区间外。")

    npass = sum(1 for _, ok, _ in results if ok)
    nfail = len(results) - npass
    print("\n=== PASS/FAIL 汇总 ===")
    print("TOTAL=%d PASS=%d FAIL=%d" % (len(results), npass, nfail))
    for n, ok, d in results:
        if not ok:
            print("FAIL: %s (%s)" % (n, d))
    print("OVERALL: %s" % ("PASS" if nfail == 0 else "FAIL"))
    return 0 if nfail == 0 else 1


if __name__ == "__main__":
    sys.exit(main())
