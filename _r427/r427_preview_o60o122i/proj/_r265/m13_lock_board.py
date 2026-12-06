import hashlib, os, time
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
BASE=os.path.join(TIER,'R17_LEAD_BASELINE')
def sha(b): return hashlib.sha256(b).hexdigest()
def backup(path,tag):
    b=open(path,'rb').read()
    dst=os.path.join(BASE, os.path.basename(path)+'.before_r265_%s_%s.bak'%(tag,time.strftime('%Y%m%d_%H%M%S')))
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(b)
    return dst,sha(b),b
def apply(path,new,exp_cr,tag):
    bk,o,b=backup(path,tag)
    assert b.count(b'\r')==exp_cr
    open(path,'wb').write(new)
    n=open(path,'rb').read(); assert n==new
    print('OK %-40s old %s/CR%d %dB -> new %s/CR%d %dB'%(os.path.basename(path),o[:12],b.count(b'\r'),len(b),sha(n)[:12],n.count(b'\r'),len(n)))

LL=os.path.join(ROOT,'lead','LEAD_LOCK')
RBTXT='''

## RB · R17 第 265 轮（2026-12-01）· 0x403ed0 AudioEvents 静态簇结案：0x87e180 / 0x87e250 = 循环双向链表哨兵（0x4072c0 三自指写 + 0x407450 unlink / 0x407420 push_back 家族）、0x87e1b8 = 三缓冲环形日志对象（描述符 +0/+0x28/+0x50、容量 0x4000/0x64/0x2000、时间基准 0x3e8 ms）、11 标量逐个定性（0x87e28c AudioEvents 当前计数 / 0x87e290 历史最大 / 0x87e2a4 初始化成功 / 0x87e2b4 重入位写域仅 {0,1} / 0x87e298 块池 127×0x201c + 200×0x64 / 0x87e2a8 300×0x280 指针表）+ 0x87e294 = audio 类对象指针（唯一调用点 0x406d09 的 edx 入参，字面量 0x81626c = "audio"）+ 十四槽立即数 154 且指令跨度对齐后误撞 0（负控 6 址全 0）+ .data 实体止 0x87e000（未初始化尾 3,128,292 B）+ 审计 #881 六条断言全 TRUE（采纳 7 条精度订正）
'''
old=open(LL,'rb').read()
assert old.count(b'\r')==137, old.count(b'\r')
apply(LL, old+RBTXT.encode('utf-8'), 137, 'rb')

SB=os.path.join(TIER,'STATUS_BOARD.md')
old=open(SB,'rb').read()
print('board before: bytes %d lines %d CR %d'%(len(old), old.count(b'\n'), old.count(b'\r')))
ROW='''
## R265（2026-12-01）· 0x403ed0 AudioEvents 静态簇结案：两链表哨兵 + 三缓冲日志对象 + 11 标量定性 + 0x87e294 = audio 类对象指针

**① 问题与判别.** R264 待办⑤⑥：三个头身份未定、11 个块内标量语义未定。H1 三头皆循环双向链表哨兵（自指初始化 + [node+8] 排序 + unlink/push_back 家族）vs H2 三头皆 12 字节定长容器（只进缓冲族）。

**② 结论（H1 对两哨兵成立、对 0x87e1b8 否证）.** 0x4072c0 体仅 89 09 / 89 49 04 / 89 49 08（[0]=[4]=[8]=ecx 自指）⇒ 循环链表哨兵；链表家族逐函数定名：0x4072e0 / 0x407330 按 [node+8] 有序插入、0x407380 整链搬迁、0x4073b0 计数、0x4073c0 取首、0x407400 取第 n、0x407420 push_back、0x407450 unlink、0x4074d0 分配指针数组（ecx 项 ×(edx+8) B）。引用：0x87e180=38（24 处 cmp reg,0x87e180 哨兵终止判定）、0x87e250=7（全为 ecx 装载后进链表家族）。0x87e1b8=4：3 处进缓冲族（0x401000 ctor / 0x407170 resize / 0x401080 dtor）、1 处 0x405714 写入节点 [+0x98] ⇒ **三缓冲环形日志对象**（+0/+0x28/+0x50，容量 0x4000/0x64/0x2000，0x4071a0 以 0x3e8=1000 ms 算 16.16 速率 ([+0xc]=(cap<<16)/1000)，0x4071b0 读 [+8]>>16）。

**③ 初始化器与 audio 指针.** 0x403ed0 全 .text 唯一 e8 站点 **0x406d09**（立即数地址形 0）；0x403ed2 8b f9 mov edi,ecx / 0x403ed4 8b f2 mov esi,edx → 0x403eef 89 35 存 0x87e294=edx / 0x403ef5 89 3d 存 0x87e29c=ecx；调用侧 0x406d03 mov edx,ds:0x87e724（=0x4011c0 返回值，其 ecx 入参 0x81626c 实读 61 75 64 69 6f 00 = "audio"）⇒ **0x87e294 = audio 类对象指针**；9 处 cmp [reg+0xc],0x87e294 与 1 处 0x405be2 mov [ecx+0xc],0x87e294 为类标记读写。

**④ 11 标量.** 0x87e28c AudioEvents 当前计数（7 写 7 读 4 dec）、0x87e290 历史最大（.rdata@0x81624c = "AudioEvents : %05d - Max: %05d" 唯一引用 0x406783；0x405246..0x40525f 序列 a1 8c.. / 8b 0d 90.. / 40 inc / 3b c1 / a3 8c.. / 7e 05 / a3 90..）、0x87e2a0 已启动 guard（27 引用散在 27 函数）、0x87e2a4 初始化成功标志（0x403f8a 置 1 / 0x404122 置 0）、0x87e2b4 重入保护（0x4041e0 读→非零跳 0x4046f0；0x404204 c7 05 ..01000000 写 1；0x4046d6/e6 写 edi 且 0x4046e4 33 ff 前置 ⇒ 写域仅 {0,1}）、0x87e2ac 与 0x87e2b0 轮次计数、0x87e298 块池头（0x4019e0：push 0xe8 + b9 3a000000/f3 ab 清 0x3a dword；池1 = 0x100000/(0x2000+0x1c) = **127 × 0x201c**、池2 = **0xc8 × 0x64**，指针在 [+4]/[+8]）、0x87e2a8 300 × 0x280 指针表（0x403f42 b9 2c010000 + 0x403f3d ba 80020000）。

**⑤ BSS 边界与计数.** .data VA 0x812000 / VS 0x367be4 / raw 0x412000 / RS 0x6c000 ⇒ 实体止 **0x87e000**、未初始化尾 **3,128,292 B（0x2FBBE4）**；14 槽立即数合计 **154**（38/7/4/18/4/14/12/3/27/3/13/4/3/4），按 objdump 指令字节跨度对齐后**误撞 0**，大类 写 24 / 读写 4 / 读 79 / 立即数操作数 47。负控 0x87e184 / 0x87e254 / 0x87e1bc / 0x87e38c / 0x87e2bc / 0x87e2bd → **全 0**；0x4072c0 的 15 个 e8 站点里只有 0x403edb / 0x403ee5 用两哨兵地址作 ecx。

**⑥ 自抓错与规则 D.** 自抓错：m1 首版未判 file-backed，把 0x412000+0x6c180 处的 .rsrc 字节当成槽内容（m2 判 filebacked=False 后作废）；0x4068e0 实测为 c3 单字节空函数，卡 A 的"表填充调用"读法作废。规则 D：审计 **#881**（deepseek-v4.1-flash / role=audit / 11 轮 / 6.02 分 / 无 OVERTIME / _r265/AUDIT_REPORT.md）六条断言全 TRUE，主会话 _r265/m10_verify.py 独立复算一致；**采纳 7 条精度订正**：(a) push 0x81624c 指令首址 0x406783（0x406784 是 disp32 字段）；(b) 0x87e724 写点首址 0x406cef / 0x406d84；(c) [reg+0xc] 10 处里 9 cmp + **1 mov(0x405be2)**；(d) 计数序列 0x405246..0x40525f（0x405240 属上一段 je）；(e) 0x87e298 为 0xe8 B 头对象、两池在 [+4]/[+8]、第三池 300×0x280 存 0x87e2a8；(f) "audio 工厂"改称"audio 类对象指针"；(g) 0x4046d6/e6 写 edi 而非立即数。

**⑦ 台账与门禁.** FACT_INDEX **V630 → V631**（sha f2b4ec4e → d45f5b1a / 432925 → **438345 B** / 63 行 / CR=0；F58 stmt 22637→**26799**、lim 7615→**8531**、evid 1724→**2054 B**/77→**90 项**）；FACT_INDEX_CURRENT 指针同步（13806 → 待落盘 B）；facts_floors 五点重钉（EXPECT_CUR / CUR_SHA256 / TOTAL_BYTES / FLOORS['F58'] / EVIDB['F58']）+ D7 ITEMS/UNIQ 399/289 → **412/302**（lost 43/16 不变）+ MASTER 1f6a8a4c → **1f09 待门禁实测**；check_disc C16_FLOORS += **311:待实测**，随后重钉 C16_FLOORS_SHA256；gate_runner LEDGER V630 → V631。

**⑧ 未取得.** (a) 0x403ed0 运行期是否被调用与调用顺序（静态不可判）；(b) 两链表**节点类名**（只由 +0x18 标志、+0xa8 计数、+0x138/+0x278、+0x6c 字符串键刻画）；(c) 0x87e294 所指 audio 对象的 vtable 槽语义；(d) 0x87e2a8 池元素（0x280 B/项）字段未拆；(e) BSS 清零未做运行期回读；(f) 0x4068e0 真实用途。

**⑨ 预算与并发.** 子代理 #879（hy4 免费 / exec / 28 轮 / 10.72 分 / OVERTIME 10.72' vs 8'）、#880（hy4 免费 / exec / 22 轮 / 9.23 分 / OVERTIME）、#881（deepseek / audit / 11 轮 / 6.02 分 / 无 OVERTIME）；并发峰值 2 + 审计 1，均 ≤ MAX_SUBAGENTS；0 孤儿进程。
'''
new=old+ROW.encode('utf-8')
apply(SB,new,0,'board265')
n=open(SB,'rb').read().count(b'\n')
print('board lines after',n)
