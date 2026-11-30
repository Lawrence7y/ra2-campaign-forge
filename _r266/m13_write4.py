import hashlib, os, io, time
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path, tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r266_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst, os.O_WRONLY|os.O_CREAT|os.O_EXCL, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst, sha(b), b
def apply(path, new_bytes, exp_cr, tag):
    bk, old_sha, old = backup(path, tag)
    assert old.count(b'\r')==exp_cr, 'old CR %d != %d'%(old.count(b'\r'),exp_cr)
    open(path,'wb').write(new_bytes)
    now=open(path,'rb').read()
    assert now==new_bytes, 'readback mismatch'
    print('OK %-52s bak=%s\n   old %s/CR%d -> new %s/CR%d bytes %d->%d'%(
        os.path.basename(path), os.path.basename(bk), old_sha[:12], old.count(b'\r'),
        sha(now)[:12], now.count(b'\r'), len(old), len(now)))
    return bk

S312 = '''

## 2.312 R266（2026-12-01）· 音频流三子缓冲对象（0x78 B）+ 8 实例 + 9 槽索引表全解：0x87e73c 有第二写点 0x406c4c（a3 动态），成对律只对 4 个函数成立，0x4071b0 订正为 0x4072b0

**问题.** R265 待办②③：0x87e294 所指 audio 类对象的 vtable 槽语义、0x87e1b8 三缓冲对象除自身外是否另有同族实例及其索引表。判别观察：H1 0x87e1b8 是孤例（只有 0x401000 一处构造 + 0x405714 一处回填）；H2 存在一族同构实例，被一张绝对地址槽表索引，槽序==地址序（则表是数组下标），或槽序与 ctor 顺序对齐（则表是显式字段表）。

**结论.** ①**0x401000 = 0x78 B 三子缓冲对象构造器**：子缓冲在 +0x00 / +0x28 / +0x50，每块 0x28 B（由 0x407150 / 0x4071a0 的写入位移与 +0x50+0x28 推得，不是从分配长度推得——0x401000 不分配）。三块先经 0x407100 初置（edx=0x4000 / 0x64 / 0x2000 @ 0x401005 / 0x401012 / 0x401021），再由 0x4071a0 覆盖速率三元组 (edx, 1000, 0)：+0x00 块 cap=0x4000 rate=0x10624d、+0x28 块 cap=0x64 rate=0x28f、+0x50 块 cap=0x2000 **但 rate 参数仍取 0x4000** ⇒ rate=0x10624d（实测不对称，照实记录，不解释为 bug）。尾部 0x401066..0x401070 再对 +0x00 调 0x407150 (cap=0x4000)。②**子缓冲字段表**（全部来自字节位移实测）：+0x00 标志（bit0=已初置，0x407116 `or ecx,1` / 0x407150 `or al,1`；bit1=待冲刷，置位 0x4071e1 `or al,2`、清零 0x401170 `and 0xfffffffd`）、+0x04 读指针/已消费计数、+0x08 cap<<16（0x407125 / 0x407159 / 0x407195）、+0x0c rate=(cap_arg<<16)/ms（0x4071a0 内 `shl 0x10` + `div`）、+0x10 ms=1000（0x407119 / 0x4071ae）、+0x14 辅助参数（0x407132 清 0、0x4071b9 取第二栈参）、+0x18/+0x1c 时基低/高（0x407113 / 0x407128 / 0x40718c，底为 0x4093b0 的 QueryPerformanceCounter 包装）。③**8 个新实例**：0x87e2c0 / 0x87e4e0 / 0x87e578 / 0x87e450 / 0x87e340 / 0x87e6a0 / 0x87e5f8 / 0x87e3c0，全部由 0x406b10 构造，形如 `mov ecx,imm32`（0x406b1f / b29 / b3d / b51 / b65 / b79 / b8d / ba1）→ 中间夹一条 `c7 05 槽=上一实例` → `call 0x401000`（0x406b24 / b38 / b4c / b60 / b74 / b88 / b9c / bb0），mov 与 call 跨度恰 10 B；**严格 `b9…e8` 相邻口径全文件只有 1 处（0x406b1f）**，40 B 窗口口径 9 处（含 0x403eea→0x403efb 的 0x87e1b8，跨度 12 B）与 objdump 文本逐地址相等。0x406b10 唯一静态 e8 调用点 **0x52bbc7**（函数 0x52bb95；前序 0x52bbb7→0x60d430、0x52bbbc→0x72aa40、0x52bbc1 `mov ecx,ds:0x840a70`）；析构侧 0x406d40 两站点 0x6be0c6 / 0x6bec33。④**9 槽索引表 0x87e73c..0x87e758**：8 条立即数写（0x406b2e→73c=0x87e2c0、0x406b42→744=0x87e4e0、0x406b56→740=0x87e578、0x406b6a→748=0x87e450、0x406b7e→74c=0x87e340、0x406ba6→750=0x87e5f8、0x406b92→754=0x87e6a0、0x406bb7→758=0x87e3c0）**加 1 条 a3 动态写 0x406c4c `mov ds:0x87e73c,eax`**，eax=`[[0x87e728]+0x68]`（0x406c3a + 0x406c40）⇒ **0x87e73c 有 2 个写点、其余 7 槽各 1 个、合计 9 个**（推翻「8 槽各 1 写点」）。这一条由审计 #885 与主会话原始字节双实现独立确认。⑤**槽序非地址序**：slot→obj 为 0:0x87e2c0 1:0x87e578 2:0x87e4e0 3:0x87e450 4:0x87e340 5:0x87e5f8 6:0x87e6a0 7:0x87e3c0，恒等 0/8，但与 ctor 顺序严格对齐（第 k 个被构造者写进第 k 个被写槽），相对地址升序只差两对交换（740↔744、750↔754）。⑥**读写点与消费函数**（函数入口按「上一条 ret 之后跳过 90/cc 填充」定界）：idx0 2W/4R、idx1 1W/9R、idx2 1W/8R、idx3 1W/8R、idx4 1W/4R、idx5 1W/15R、idx6 1W/5R、idx7 1W/30R，合计 9W/83R、26 个消费函数；8 槽全表循环函数恰 3 个：0x406b10（构造）、0x4095b0（运行期，8×0x401080 复位 + 8×0x401170 清 bit1）、0x40a9a0（析构，同形 8+8）。⑦**成对律收窄**：读恰好 2 槽的函数对为 {(3,7):1, (5,7):6, (2,6):1, (1,5):2}；gap=4 只有 4 个、gap=2 有 6 个 ⇒ 「slot i 与 slot i+4 成对」只对 4 个函数成立，不可推广。⑧**三个命名流**（`call 0x408080(name)` 后接 0x407b40 / 0x407b50）：Music Stream（0x844750）→ idx2 / idx6；EVA Stream（0x84667c）→ idx1 / idx5；Taunt Stream（0x846688）→ idx1 / idx5。两 helper 落地字段实测 0x407b40 = `[ecx+0x14]` 取基址后 `[eax+0x94]=edx`、0x407b50 同形落 **+0x9c**（全 .text 写 +0x94 161 处、+0x9c 145 处，非专属字段）。⑨**两处 R265 订正**：(a) 「0x4071b0 读 [+8]>>16」错——0x4071b0 不是函数入口（落在 0x4071a0 体内 +0x14），该 getter 真入口是 **0x4072b0**（`mov eax,[ecx+8]` / `shr eax,0x10` / `ret`，全 .text 唯一调用点 0x683ebc）；(b) 「三缓冲环形日志对象」改称**三子缓冲计时统计对象**——子缓冲无环形回绕证据（0x4071c0 只做边界钳位与 bit1 置位），日志语义未证。⑩**字节 vs 文本**：c7 05 与 a3 站点集合与 objdump 文本**对称差 0**；7 个 ctor 的 mov/call 之间夹 10 B 槽写是 R262 失步普查之外的独立形态，已由原始字节双实现确认。

**反控（全部实测）.** (a) 9 槽 dst 整体 +0x1000 的写点负控**得 3（非 0）**——+0x1000 处 0x87f73c..0x87f758 是另一张真实全局表（0x40c7bd 装 0x7e18bc、0x40c7e8 装 0x7e18dc），该负控按实测登记为「不成立」，不当作无命中；+0x2000 位移负控得 0。(b) 9 对象 imm 整体 +0x1000 的 ctor 负控 0 命中，call 目标改 0x401001 也 0 命中。(c) 随机 200 个 4 字节对齐伪槽用 c7 05 模式统计 0 命中。(d) 0x78 尺寸检验：8 实例相邻间隙 0x80/0x80/0x90/0x90/0x98/0x80/0xa8 与 0x87e6a0→0x87e724 的 0x84 全部容得下 0x78（最小 0x80）；0x80/0x90/0x98/0xa8 作为尺寸会在 9/10、5/10、3/10、1/10 处越界，0x78 与 0x7c/0x80 同分 9/10，故 0x78 只是**与间隙相容**而非唯一解，边界写在 limitations。

**未取得.** (a) 8 个实例自身各只有 2 处引用（构造 + 写槽），无独立消费者，消费路径只能经槽间接判；(b) 0x406c4c 的动态覆盖使 idx0 内容静态不可唯一确定（取决于 0x406c43 前是否跳 0x406cf6）；(c) 三流与槽的绑定只由「同函数内 name 调用后的两 helper」判据给出，未做运行期回读，EVA 与 Taunt 两侧槽对相同（1,5），静态无法区分是否共用同两缓冲；(d) +0x50 子缓冲 cap=0x2000 而 rate 按 0x4000 算这一不对称的业务含义未定；(e) 子缓冲是否为环形（回绕）未证。
'''
p=os.path.join(TIER,'R14_COMMON.md')
old=open(p,'rb').read()
assert old.count(b'\r')==1081
new=old+S312.encode('utf-8')
apply(p,new,1081,'s312')
sec_bytes=len(('\n'.join([l for l in ('## 2.312'+S312.split('## 2.312',1)[1]).split('\n')])).encode('utf-8'))
print('SECTION 2.312 body bytes =', sec_bytes, ' floor(//2) =', sec_bytes//2)
