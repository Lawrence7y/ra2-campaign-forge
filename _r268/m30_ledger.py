#!/usr/bin/env python3
"""R268 m30: FACT_INDEX V633 -> V634（F58 追加 R268 组）+ 指针 + 门禁重钉
写入纪律：wx 独占备份 -> 断言旧 sha/CR -> 一次性写入 -> 回读校验
"""
import csv, hashlib, io, os, shutil, sys, time

ROOT = '/home/t628/projects/ra2-campaign-forge'
TIER = os.path.join(ROOT, 'lead', 'next_re_20261117_r14')
OLD_DIR = os.path.join(TIER, 'R17_R131_FACTINDEX_V633')
NEW_DIR = os.path.join(TIER, 'R17_R131_FACTINDEX_V634')
BASE = os.path.join(ROOT, 'R17_LEAD_BASELINE')
TS = time.strftime('%Y%m%d_%H%M%S')

OLD_SHA = 'e64fa51a94b6272f511d6fe58a52335852d3fa1a662d3304b1117c1a86adb95d'
OLD_BYTES = 451931

def sha(b): return hashlib.sha256(b).hexdigest()

ADD = (
 "\n⑱ **R268 静态构造表（0x812000..0x815da4）**: 该区间是 CRT 静态构造函数表，n=**3945** dword"
 "（首项 0 为哨兵、其余 **3944 项全落 .text 且严格单调递增**、目标 VA 跨度 0x403ce0..0x7bc950、"
 "每项前一字节属 {c3,c2,90,cc,00} 的比例 **3944/3944 = 100%**）；驱动函数入口 **0x7cbdaf**"
 "（唯一直接调用站点 0x7cd8b4）先读 0x87beb8 并 call *eax，再两次调用遍历器 **0x7cbed3**"
 "（cmp 表尾 / mov (%esi),%eax / test / call *%eax / add $0x4 / 回跳），参数分别为"
 "（0x815da8,0x815dbc）4 项第二表与（0x812000,0x815da4）主表。**由此闭合 R267 遗留 (d)**："
 "0x4069f0 / 0x406a30 / 0x406a60 / 0x406a90 在整段 .text 的直接 call/jmp 站点各为 **0**、"
 "全文件 dword 立即数各只出现 **1** 次且该次即表项（索引 **20/21/22/23**）⇒ 静态唯一到达路径是"
 "该表被 CRT 遍历器间接调用。反控：表基址 +4 得 3944、−4 得 3943、伪表 0x81a000 得 **127**、"
 "全量非抽样基线（0x812000..0x87e000 共 110592 dword）落 .text **13067 = 11.816%**（表区 99.97%，"
 "比值 **8.5x**）。\n"
 "⑲ **构造顺序（表索引 = 初始化顺序，1..26 逐项定性）**: idx1 0x403ce0（sqrt(2*pow(256,2)) = "
 "**362.038671967512** = 256·√2 → 0x87e1a0）、idx7 0x403db0（**W = trunc(tan(30°)×C×0.5) = 104** → "
 "0x87e288）、idx10 0x403e50（**trunc(4W+0.5) = 416** → 0x87e27c）、idx14 0x406920（同式复算 → "
 "**0x87e448 = 362.038671967512**）、idx15 0x406950（0x87e448/60 = **6.033977866125206** → 0x87e698）、"
 "idx16 0x406970（1/0x87e698 = **0.165728151840597** → 0x87e680）、idx17/18/19 = π/4、π/3、π/2 → "
 "0x87e678 / 0x87e4d0 / 0x87e2b8、idx20 0x4069f0（**W = 104** → 0x87e720）、idx21 0x406a30"
 "（atan(104/256) = **22.109448°** → 0x87e4d8）、idx22 0x406a60（atan(2×104/0x87e448) = **29.878413°** → "
 "0x87e570）、idx23 0x406a90（**416** → 0x87e694）、idx24/25/26 = 清零/清零/0x80 组。"
 "**0x403ed0（AudioEvents 簇，R265）与 0x406b10（启动链）、0x406d40（关闭链）三者不在表内**"
 "（分别有直接调用 0x406d09 / 0x52bbc7 / 0x6be0c6+0x6bec33），自洽。\n"
 "⑳ **0x406de0 静态不可达（闭合 R267 遗留 (e)）**: 全文件 dword 0x00406de0 出现 **0** 次、RVA 形 0 次、"
 "直接 call/jmp 0 次、不在表内、PE 无导出表（Export 0/0）与无异常目录（EXCEPTION 0/0）；函数体"
 "（sub $0x20,%esp → call 0x402af0 → 0x4085a0 → 0x4085b0 → 0x402c70 → 0x403530 → 返回 1/0）与活的 "
 "0x406bc9 块归一化后相似度 **0.6885**，callee 序列是活块的**前缀子集**（缺 0x402940 与 0x4739f0），"
 "栈偏移整体差 8 B（活块多压一个 ebx）⇒ 同源早退版本，无引用。\n"
 "㉑ **0x7edf50 单槽虚表 + slot0 析构器（闭合 R267 遗留 (f) 的槽数部分）**: 0x7edf50 +0x00 = "
 "**0x005b4630**（.text），+0x04 起 0x00000000 / 0x00000000 / 0x404e0000 / 0xa2529d39 / 0x3f91df46 全非代码 ⇒ "
 "**槽数 = 1**；0x7edf50 − 0x7edf38 = **0x18**（两 0x28 B 对象按 0x28 计会在 0x7edf50..0x7edf60 重叠 0x10 B）。"
 "0x5b4630 判**标量删除析构器**：入口 movl $0x7edf50,(%esi)、0x5b46a0 movl $0x7e1b0c,(%esi) 降基类表、"
 "对 +0x0c/+0x24/+0x20 判空后调 0x7c93e8 / 0x7c8b3d 并清零、结尾 test byte [esp+0xc],1 + 条件 delete + ret 4。"
 "写该 vptr 共 3 站（0x5b3c52 构造 / 0x5b3f59 / 0x5b4639 析构）。0x5b3c20 全 .text **60** 处调用"
 "（不止两实例 ⇒ 另有 58 个实例宿主待定）。构造器对对象除 vptr 外写集 = "
 "{0x04,0x08,0x0c,0x10,0x11,0x12,0x14,0x18,0x1c,0x20,0x24}（覆盖全部非 vptr 字节），读集至少 {0x04,0x08,0x0c,0x14}。\n"
 "㉒ **0x87e89c = DirectSound COM 接口指针 + 虚槽集合收窄（订正 R267）**: 创建调用 0x40948e call **0x7c89da**"
 "（前压 0 / &0x87e89c / 0），0x7c89da 只有 jmp *0x7e1050，pefile 解析 IAT 0x7e1050 = **DSOUND.dll!ord1**；"
 "相邻 0x40947f call *0x7e11f4 = KERNEL32!InitializeCriticalSection(0x87e880)。使用的虚槽 **{0x0c, 0x10, 0x18}**"
 "（0x40a16d / 0x40a1cc / 0x4094b6）。**订正 R267**：R267 记的 +0x38 实属 **0x87e8a0**——0x40a196 的 "
 "call *0x38(%ecx) 里 ecx 来自 0x40a194 mov (%eax),%ecx、eax 来自 0x40a189 读 0x87e8a0；同理 +0x48/+0x08 亦属 "
 "0x87e8a0。释放侧 0x40a215 call *0x7e11e8 = EnterCriticalSection、0x40a22a call *0x7e11ec = LeaveCriticalSection"
 "（临界区对象 0x87e880）。\n"
 "㉓ **0x406b10 启动链与字符串实读**: call 0x409360 → 8×（mov ecx 实例 + call 0x401000）构造 0x87e2c0 / "
 "0x87e4e0 / 0x87e578 / 0x87e450 / 0x87e340 / 0x87e6a0 / 0x87e5f8 / 0x87e3c0 并依序写槽 0x87e73c/744/740/748/74c/754/750/758"
 "（与 R266 的 slot→obj 映射逐项相等）；0x4085a0 栈结构含 movl $0x5622（**22050**）与 movl $0x4；"
 "call 0x402c70 分配 MixFileClass 0x1e8 B 写 0x87e728；0x406c4c 写 0x87e73c = [0x87e728]+0x68（R266 已记）；"
 "按 0x4739f0 返回值分叉 push **0x816280 = AUDIOMD.MIX** / **0x816274 = AUDIO.MIX** → 0x5b3c20 → 0x87e734；"
 "mov $0x81626c（**audio**）→ 0x4011c0 → 0x87e724；call 0x407550 → call 0x403ed0(edx=0x87e724, ecx=0x87e728) → "
 "0x752290 / 0x752ad0 → mov esi,0x87e72c。关闭链 0x406d40 反序：0x87e728（0x403730+0x404e70+0x4081a0+0x752340+"
 "0x752b40+0x403fa0+0x407780）→ 0x87e724（0x401580）→ 0x87e734 / 0x87e738（mov (%ecx),%eax + push $1 + call *(%eax)，"
 "虚槽 0）→ 0x87e728（0x4033c0）→ 清零 → jmp 0x402990。\n"
 "㉔ **0x7c8fb0 语义定向**: R264 只证「含 fyl2x」。本轮由调用形态约束：0x406920 压 0x7e1710(256.0) 再压 "
 "0x7e1708(2.0) 后调用，helper 体内 fxch st(1) + fstpl + fstl + fyl2x(0x7c901f) + call 0x7cf3d5 还原 2 的幂 ⇒ "
 "语义 = **exp2(y·log2(x))**；pow(256,2) = 65536 → ×2 = 131072 → 0x4cac40 位运算 sqrt = **362.038671967512**，"
 "与 R264 记录的 C = 256·√2 **逐位相等（差 0）**。据此 audio 簇全部槽值一次算出（见 ⑲）。"
 "**订正 R264 表述**：R264 同一段里的 atan(W/256) = 21.336292 属 0x403ce0 组写入的 **0x87e1b0**，"
 "不是 W 派生组；本轮实测 0x403df0 → 0x87e1b0 = 22.109448（W = 0x87e288 = 104）；两组不是同一 W，不构成矛盾。\n"
 "㉕ **.data 槽族普查基线（供下一轮选目标）**: 0x87e1a0..0x8b8000 绝对操作数普查（排除控制流指令、只计落 "
 ".data/.rdata 的操作数）得 cell **3314** / 去重站点 **23294**；扰动对照 −1 不变（3314/23294）、+1 得 3313/23290；"
 "随机 300 个 .data dword 落已命中集合仅 3 个。**两条负控按实测登记为不成立**：(a) 桶 +0x1000 得 **39** 条而非 0"
 "（0x87f7xx 是真浮点数据区，fstpl 8 B 宽度自然覆盖相邻 4 B 槽）；(b) 「未引用地址应成连续大洞」被 "
 "0x8b3ab0..0x8b3ff0（235 cell）等密集段否证。\n"
)

ADD_LIM = (
 "\nR268 未取得：① 0x87e89c 的 DSOUND COM 具体接口类型（ordinal 无名）与其 Release 虚调用归属"
 "（0x409ffc 的 call *0x8(%ecx) 数据流未回溯完）；② 0x87e734 / 0x87e738 是否各占完整 0x28 B 及 BSS 连续性"
 "（文件字节不可读），0x5b3c20 另 58 个实例宿主未定；③ 0x406de0 的源码侧成因（为何编译两份、哪份被保留）"
 "静态不可判，「链接器保留」只是相容解释；④ 静态构造表 3944 项中已定性只有索引 1..26，索引 27 起的 "
 "0x40ad60 等簇语义未取；⑤ 0x87e720 节流阈值 0x21(33) 的时间单位（QPU 计数 vs 毫秒）仍未定，"
 "须追 0x4093b0 的归一化位置。"
)

ADD_EVID = (
 ";  _r268/EVIDENCE.md; _r268/m1_census.py; _r268/m1_census.txt; _r268/m1_cells.txt; _r268/m2_structure.py;"
 " _r268/m2_structure.txt; _r268/m3_ctortable.py; _r268/m3_ctortable.txt; _r268/m3_ctor_table.txt;"
 " _r268/m4_audio_ctor.py; _r268/m4_audio_ctor.txt; _r268/m5_close.py; _r268/m5_close.txt;"
 " _r268/m6_chain.txt; _r268/m7_detail.txt; _r268/m9_record.txt; _r268/m10_ruleD.txt; _r268/m11_verify.txt;"
 " _r268/m12_fix.txt; _r268/m13_dup.txt; _r268/m15_selfcheck.txt; _r268/m16_consts.txt; _r268/m18_numbers.txt;"
 " _r268/work_A/REPORT.md; _r268/work_B/REPORT.md;"
 " lead/next_re_20261117_r14/_cards/_r268/card_A.md; lead/next_re_20261117_r14/_cards/_r268/card_B.md"
)

def main():
    old_path = os.path.join(OLD_DIR, 'FACT_INDEX.tsv')
    old = open(old_path, 'rb').read()
    assert sha(old) == OLD_SHA, 'old sha mismatch: ' + sha(old)
    assert len(old) == OLD_BYTES, 'old bytes mismatch: %d' % len(old)
    assert old.count(b'\r') == 0, 'old CR != 0'

    rows = list(csv.reader(io.StringIO(old.decode('utf-8')), delimiter='\t'))
    hdr, body = rows[0], rows[1:]
    n = 0
    for r in body:
        if r and r[0] == 'F58':
            r[1] = r[1] + ADD
            r[3] = r[3] + ADD_EVID
            r[4] = r[4] + ADD_LIM
            n += 1
    assert n == 1, 'F58 rows=%d' % n
    assert len(body) == 62, 'body rows=%d' % len(body)

    out = io.StringIO()
    w = csv.writer(out, delimiter='\t', lineterminator='\n', quoting=csv.QUOTE_MINIMAL)
    w.writerow(hdr)
    for r in body:
        w.writerow(r)
    new = out.getvalue().encode('utf-8')

    # 备份（wx 独占）
    bp = os.path.join(BASE, 'FACT_INDEX.tsv.before_r268_%s.bak' % TS)
    fd = os.open(bp, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o644)
    os.write(fd, old); os.close(fd)

    os.makedirs(NEW_DIR, exist_ok=False)
    np_ = os.path.join(NEW_DIR, 'FACT_INDEX.tsv')
    with open(np_, 'wb') as fh:
        fh.write(new)
    back = open(np_, 'rb').read()
    assert back == new, 'readback mismatch'

    rows2 = list(csv.reader(io.StringIO(back.decode('utf-8')), delimiter='\t'))
    print('NEW: sha=%s bytes=%d rows=%d CR=%d' % (sha(back), len(back), len(rows2), back.count(b'\r')))
    f58 = [r for r in rows2 if r and r[0] == 'F58'][0]
    print('F58 stmt=%d B lim=%d B evid=%d B' % (len(f58[1].encode()), len(f58[4].encode()), len(f58[3].encode())))
    print('backup: %s' % bp)
    return sha(back), len(back), len(f58[1].encode()), len(f58[4].encode()), len(f58[3].encode())

if __name__ == '__main__':
    main()
