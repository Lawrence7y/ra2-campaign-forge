import hashlib, os, io, sys, time
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path, tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r265_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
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

S311 = '''

## 2.311 R265（2026-12-01）· 0x403ed0「AudioEvents」静态簇结案：两链表哨兵 + 三缓冲日志对象 + 十一标量定性（audio 类对象指针 0x87e294 由唯一调用点 0x406d09 的 edx 入参写入）

**问题.** R264 待办⑤⑥：0x87e180 / 0x87e250 / 0x87e1b8 三个头的对象身份未定，0x87e28c..0x87e2b4 十一个块内共享标量的语义未定。判别观察：H1 三头都是循环双向链表哨兵（节点 [next][prev][key]，故三槽自指、按 [node+8] 排序、有 unlink/push_back 家族）vs H2 三头都是 12 字节定长容器（与链表函数无关、只被缓冲族调用）。

**结论.** ①H1 对 0x87e180 / 0x87e250 成立、对 0x87e1b8 否证：0x4072c0 函数体仅 89 09 / 89 49 04 / 89 49 08（[0]=[4]=[8]=ecx 自指），配 0x4072e0 / 0x407330 按 [node+8] 双向有序插入、0x407380 整链搬迁、0x4073b0 计数、0x4073c0 取首、0x407400 取第 n、0x407420 push_back、0x407450 unlink、0x4074d0 分配指针数组（ecx 项 × (edx+8) B）；0x87e180 的 38 处引用中 24 处是 cmp reg,0x87e180 的哨兵终止判定，0x87e250 的 7 处全是 ecx 装载后进链表家族。0x87e1b8 的 4 处引用中 3 处进缓冲族（0x401000 ctor / 0x407170 resize / 0x401080 dtor），1 处（0x405714）把它写进某节点 [+0x98]，故它是**三缓冲环形日志对象**：描述符在 +0 / +0x28 / +0x50，容量 0x4000 / 0x64 / 0x2000，0x4071a0 以 0x3e8=1000 ms 为时间基准算 16.16 定点速率 ([+0xc]=(cap<<16)/1000)，0x4071b0 读 [+8]>>16 取容量。②初始化器 0x403ed0 全 .text **唯一 e8 站点 0x406d09**（立即数地址形 0 处）；入参去向实测 0x403ed2 8b f9 mov edi,ecx / 0x403ed4 8b f2 mov esi,edx → 0x403eef 89 35 mov ds:0x87e294,esi / 0x403ef5 89 3d mov ds:0x87e29c,edi；调用侧 0x406d03 8b 0d 28e78700 mov edx,ds:0x87e724 与 0x406d05 8b 0d 28e78700(截) mov ecx,ds:0x87e728，而 0x87e724 是 0x4011c0 的返回值、其 ecx 入参 0x406ce3 b9 6c 62 81 00 = 0x81626c，该处字面量实测为 61 75 64 69 6f 00 = **"audio"** ⇒ **0x87e294 = audio 类对象指针**（不是常量标签：它另被 9 处 cmp dword ptr [reg+0xc],0x87e294 与 1 处 0x405be2 mov dword ptr [ecx+0xc],0x87e294 用作类型标记）。③十一标量全部落在 BSS：0x87e28c = AudioEvents 当前计数（7 写 / 7 读 / 4 dec）、0x87e290 = 历史最大值（.rdata@0x81624c = "AudioEvents : %05d - Max: %05d"，全镜像唯一引用 0x406783 push 0x81624c；0x405246 起字节 a1 8c.. / 8b 0d 90.. / 40 inc / 3b c1 / a3 8c.. / 7e 05 / a3 90.. ⇒ 先自增当前值再条件抬最大值）、0x87e2a0 = 子系统已启动 guard（27 处引用散在 27 个不同函数，2 写 25 读）、0x87e2a4 = 初始化全成功标志（0x403f8a 置 1、0x404122 置 0、0x4051aa 读）、0x87e2b4 = 0x4041d0 重入保护（0x4041e0 a1 b4e28700 读→非零跳 0x4046f0 提前返回；0x404204 c7 05 b4e28700 01000000 写 1；0x4046d6 与 0x4046e6 89 3d b4e28700 写 edi，且 0x4046e4 33 ff 先清 0 ⇒ 非 0 非 1 路径不存在）、0x87e2ac 与 0x87e2b0 = 递增轮次计数器、0x87e298 = 定长块池管理器（0x4019e0 先 push 0xe8 分配头部 + b9 3a000000 / f3 ab 清 0x3a dword；池1 = 0x100000/(0x2000+0x1c) = **127 块 × 0x201c B**、池2 = **0xc8 块 × 0x64 B**，两池指针在 [+4]/[+8]）、0x87e2a8 = 300 项 × 0x280 B 指针表（0x403f42 b9 2c010000 + 0x403f3d ba 80020000 → 0x4074d0）。④**BSS 边界**：.data VA 0x812000 / VS 0x00367be4 / raw 0x00412000 / RS 0x0006c000 ⇒ 文件实体止 **0x87e000**，未初始化尾 **3,128,292 B（0x2FBBE4）**，0x87e180 及其后加载时全清零（自抓错：m1 首版未做 file-backed 判定，把 0x412000+0x6c180 处的 .rsrc 字节当成槽内容，m2 判定 filebacked=False 后作废）。⑤**十四槽立即数计数 154**（0x87e180=38、0x87e250=7、0x87e1b8=4、0x87e28c=18、0x87e290=4、0x87e294=14、0x87e298=12、0x87e29c=3、0x87e2a0=27、0x87e2a4=3、0x87e2a8=13、0x87e2ac=4、0x87e2b0=3、0x87e2b4=4），按 objdump 指令字节跨度对齐后**误撞 0**；大类分布 写 24 / 读改写 4 / 读 79 / 立即数为操作数 47。⑥**负控**：0x87e184 / 0x87e254 / 0x87e1bc（各 +4）、0x87e38c（+0x100）、0x87e2bc、0x87e2bd → 命中 **全 0**；0x4072c0 的 15 个 e8 站点里只有 0x403edb / 0x403ee5 以 0x87e180 / 0x87e250 为 ecx（其余 13 个是别的对象的同类初始化），故"三个头都由同一初始化器建"不是由地址相邻推出，而是由 ecx 逐站点解析得出。⑦0x4068e0 在本镜像实测为 **c3 单字节空函数**：R265 卡 A 曾把它当"表填充调用"，**作废**。

**规则 D 复算（审计 #881）.** 审计 #881（deepseek-v4.1-flash / role=audit / 11 轮 / 6.02 分 / 无 OVERTIME）对六条断言（.data 实体止 0x87e000 与未初始化尾 3128292 B；十四槽计数 154 逐项一致；0x87e294 由唯一调用点 edx 写入且字面量为 "audio"；AudioEvents 格式串唯一引用与先增后抬最大值序列；0x87e2b4 四址读写与非 0 非 1 路径不存在；0x4019e0 两次 0x4074d0 的 (127, 0x201c) 与 (0xc8, 0x64)）全判 TRUE，与主会话 _r265/m10_verify.py 独立复算一致。**采纳 7 条精度订正**：(a) push 0x81624c 的指令首址是 **0x406783**（0x406784 只是 disp32 字段）；(b) 0x87e724 写点指令首址 **0x406cef 与 0x406d84**；(c) [reg+0xc] 形态 10 处里 **9 处是 cmp、第 10 处 0x405be2 是 mov**（写类标记，不能一律称"比较"）；(d) 计数序列实为 **0x405246..0x40525f**（0x405240 属上一段 je 0x4052cb）；(e) 0x87e298 存的是 0xe8 B **头对象**、两池在 [+4]/[+8]，另有第三池 300×0x280 存 0x87e2a8（卡面未提）；(f) "audio 工厂"改称 **"audio 类对象指针"**（静态证据只支持类标记/类对象，不支持工厂语义）；(g) 0x4046d6 / 0x4046e6 写的是 **edi** 而非立即数（结论不变，但该环必须单独核）。

**未取得.** (a) 0x403ed0 虽只剩一个静态 call 站点，运行期是否被调用、调用顺序静态不可判；(b) 0x87e180 / 0x87e250 两条链表的**节点类名**未取得（只由节点内偏移 +0x18 标志、+0xa8 指针数组计数、+0x138、+0x278、+0x6c 字符串键刻画）；(c) 0x87e294 所指 audio 对象的 vtable 槽语义未做；(d) 0x87e2a8 池的 300 项元素（0x280 B/项）未拆字段；(e) 三个 BSS 头的"加载时清零"由 PE 段属性推出，未做运行期回读；(f) 0x4068e0 的真实用途未定。

**防 OOM.** 复用一次 objdump Intel 全 .text 文本（1,401,544 行）做指令跨度对齐；4 字节直搜走 pefile 直读 .text 原始字节单遍扫描；未对整段 .text 开 capstone detail=True；后台命令全带 timeout，收口 0 个遗留进程。并发峰值 2（#879 + #880），审计卡 #881 单独 1 个，均 ≤ MAX_SUBAGENTS。
'''
p=os.path.join(TIER,'R14_COMMON.md')
old=open(p,'rb').read()
assert old.count(b'\r')==1081
new=old+S311.encode('utf-8')
apply(p,new,1081,'s311')

# ---- LEDGER §1362 ----
LED=os.path.join(ROOT,'lead','GOAL_THREE_TARGETS_20261018.md')
S1362='''

## §1362 R265（2026-12-01）· 0x403ed0 AudioEvents 静态簇结案（两链表哨兵 + 三缓冲日志对象 + 11 标量定性、0x87e294 = audio 类对象指针）

**问题.** R264 待办⑤⑥未定：三个 12/0x6c 字节头身份、0x87e28c..0x87e2b4 十一标量语义。判别观察：H1 三头皆循环双向链表哨兵（自指初始化 + [node+8] 排序 + unlink/push_back 家族）vs H2 三头皆定长容器（只进缓冲族）。

**结论.** ①H1 对 0x87e180 / 0x87e250 成立（0x4072c0 三条自指写；引用 38 / 7，前者 24 处是 cmp 哨兵终止判定；链表家族 0x4072c0..0x4074d0 逐函数定名），对 0x87e1b8 否证（4 处引用 3 处进缓冲族：0x401000 ctor / 0x407170 resize / 0x401080 dtor）⇒ 0x87e1b8 = 三缓冲环形日志对象（描述符 +0/+0x28/+0x50，容量 0x4000/0x64/0x2000，时间基准 0x3e8 ms，速率 ([+0xc]=(cap<<16)/1000)）。②初始化器 0x403ed0 唯一 e8 站点 0x406d09；0x403eef 存 edx 入参到 0x87e294、0x403ef5 存 ecx 到 0x87e29c；调用侧 edx=ds:0x87e724（0x4011c0 返回值，其 ecx=0x81626c 字面量实读 "audio"）⇒ **0x87e294 = audio 类对象指针**（9 处 cmp [reg+0xc] + 1 处 0x405be2 mov 写类标记）。③11 标量全部落 BSS：0x87e28c 当前计数 / 0x87e290 历史最大（格式串 0x81624c 唯一引用 0x406783；0x405246..0x40525f 先 inc 再条件抬最大）/ 0x87e2a0 已启动 guard（27 函数）/ 0x87e2a4 初始化成功标志 / 0x87e2b4 重入保护（写值域仅 {0,1}）/ 0x87e2ac 与 0x87e2b0 轮次计数 / 0x87e298 块池头（池1 127×0x201c、池2 200×0x64）/ 0x87e2a8 300×0x280 指针表。④BSS 边界：.data 实体止 0x87e000、未初始化尾 3,128,292 B（自抓错：m1 未判 file-backed 曾把 .rsrc 字节当槽内容，已作废）。⑤十四槽立即数合计 154、指令跨度对齐后误撞 0；负控 6 址全 0；0x4068e0 实测 c3 空函数（卡 A 读法作废）。⑥规则 D：审计 #881（deepseek / audit / 11 轮 / 6.02 分）六条断言全 TRUE，主会话 m10_verify.py 独立复算一致，采纳 7 条精度订正（0x406783 指令首址、0x406cef/0x406d84 写点首址、10 处 [reg+0xc] 里 9 cmp + 1 mov、序列 0x405246..0x40525f、0x87e298 为头对象且第三池在 0x87e2a8、"audio 类对象指针"取代"工厂"、0x4046d6/e6 写 edi）。

**审计.** #881 deepseek / role=audit / 11 轮 / 6.02 分 / 无 OVERTIME / 报告 _r265/AUDIT_REPORT.md；六条断言全 TRUE，7 条精度订正全部由主会话复算采纳。

**未取得.** 节点类名；运行期调用顺序；0x87e294 所指对象 vtable 槽语义；0x87e2a8 池元素字段；BSS 清零未做运行期回读；0x4068e0 真实用途。
'''
old=open(LED,'rb').read()
assert old.count(b'\r')==337, old.count(b'\r')
apply(LED, old+S1362.encode('utf-8'), 337, 's1362')

# ---- LEAD_LOCK RB ----
LL=os.path.join(TIER,'LEAD_LOCK')
RBTXT='''

## RB · R17 第 265 轮（2026-12-01）· 0x403ed0 AudioEvents 静态簇结案：0x87e180/0x87e250 = 循环双向链表哨兵、0x87e1b8 = 三缓冲环形日志对象（描述符 +0/+0x28/+0x50、容量 0x4000/0x64/0x2000）、11 标量逐个定性（0x87e28c 当前 / 0x87e290 最大 / 0x87e2b4 重入位写域仅 {0,1} / 0x87e298 块池 127×0x201c + 200×0x64 / 0x87e2a8 300×0x280）+ 0x87e294 = audio 类对象指针（唯一调用点 0x406d09 的 edx，字面量 0x81626c = "audio"）+ 十四槽计数 154 误撞 0 + 审计 #881 六条全 TRUE 采纳 7 条精度订正
'''
old=open(LL,'rb').read()
assert old.count(b'\r')==137, old.count(b'\r')
apply(LL, old+RBTXT.encode('utf-8'), 137, 'rb')

# ---- STATUS_BOARD ----
SB=os.path.join(TIER,'STATUS_BOARD.md')
old=open(SB,'rb').read()
assert old.count(b'\r')==0
lines=old.count(b'\n')
print('board lines', lines)
