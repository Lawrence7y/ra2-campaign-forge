import csv, io, hashlib, os, shutil, sys
TIER='lead/next_re_20261117_r14'
SRC=os.path.join(TIER,'R17_R131_FACTINDEX_V630','FACT_INDEX.tsv')
DSTDIR=os.path.join(TIER,'R17_R131_FACTINDEX_V631')
DST=os.path.join(DSTDIR,'FACT_INDEX.tsv')
raw=open(SRC,'rb').read()
assert hashlib.sha256(raw).hexdigest()=='f2b4ec4e43a83218853722ea7a1bb1145b82320874f8c29eb75ebca5605ab9b4', 'V630 sha mismatch'
assert raw.count(b'\r')==0
rows=list(csv.reader(io.StringIO(raw.decode('utf-8')),delimiter='\t'))
assert len(rows)==63 and all(len(r)==5 for r in rows)
hdr,data=rows[0],rows[1:]
idx={r[0]:i for i,r in enumerate(data)}
i58=idx['F58']
f=data[i58]
assert f[2]=='[已证]'
STMT_ADD=('**R265·AudioEvents 静态簇（0x403ed0 初始化器）**：① **0x403ed0 = 音频子系统静态初始化器**，全 .text 唯一 e8 站点 '
 '0x406d09（立即数地址形 0 处）；两入参去向实测：`403ed2 mov edi,ecx` / `403ed4 mov esi,edx` → `403eef mov ds:0x87e294,esi` / '
 '`403ef5 mov ds:0x87e29c,edi`；调用侧 `406d03 mov edx,ds:0x87e724` + `406d05 mov ecx,ds:0x87e728`，而 0x87e724 是 0x4011c0 的返回值、'
 '其 ecx 入参为 0x81626c 处字面量 **"audio"**（实测字节 61 75 64 69 6f 00）⇒ 0x87e294 = audio 类对象指针（不是常量标签：它被 9 处 '
 '`cmp dword ptr [reg+0xc],0x87e294` 与 1 处 `mov dword ptr [ecx+0xc],0x87e294` 用作类型标记比较）。'
 '② **三个 12 B 头语义分立**：0x87e180 与 0x87e250 由 `0x4072c0`（`89 09` / `89 49 04` / `89 49 08`，[0]=[4]=[8]=self）初始化为'
 '**循环双向链表哨兵**，配 `0x407420` push_back / `0x407450` unlink / `0x4073c0` 取首 / `0x4074d0` 分配；0x87e1b8 不是链表，由 '
 '`0x401000` 建成**三缓冲环形日志对象**（描述符在 +0/+0x28/+0x50，容量 0x4000/0x64/0x2000，时间基准 0x3e8=1000 ms，16.16 速率 '
 '[+0xc]=(cap<<16)/1000，析构 0x401080 / resize 0x407170）。'
 '③ **十一个标量全部定性（BSS 内，加载时清零）**：0x87e28c = AudioEvents 当前计数（4 处 `dec ds:` + 3 处读改写）、0x87e290 = 历史最大'
 '（0x81624c 字面量 **"AudioEvents : %05d - Max: %05d"** 全镜像唯一引用 `406783 push 0x81624c`，0x405246..0x40525f 为 '
 '`a1 8c..` / `8b 0d 90..` / `40 inc` / `3b c1` / `a3 8c..` / `7e 05` / `a3 90..` ⇒ 先自增当前值再条件抬最大值）、'
 '0x87e2a0 = 子系统已启动 guard（27 处引用落在 27 个不同函数，其中 2 处写）、0x87e2a4 = 初始化全成功标志（0x403f8a 置 1、0x404122 置 0）、'
 '0x87e2b4 = 0x4041d0 重入保护（0x4041e0 读→非零跳 0x4046f0 提前返回、0x404204 `c7 05 .. 01 000000` 写 1、0x4046d6/0x4046e6 写 edi 且 '
 '0x4046e4 前置 `33 ff xor edi,edi` ⇒ 非 0 非 1 路径不存在）、0x87e2ac 与 0x87e2b0 = 递增轮次计数器、0x87e298 = 定长块池管理器'
 '（0x4019e0：头部 `push 0xe8` 分配 + `mov ecx,0x3a`/`rep stos` 清 0x3a dword；池1 = 0x100000/(0x2000+0x1c) = **127 块 × 0x201c B**，'
 '池2 = **0xc8 块 × 0x64 B**）、0x87e2a8 = 300 项 × 0x280 B 指针表（`403f42 mov ecx,0x12c` + `403f3d mov edx,0x280` → 0x4074d0）。'
 '④ **BSS 边界**：.data VA 0x812000 / VS 0x367be4 / raw 0x412000 / RS 0x6c000 ⇒ 文件实体止 **0x87e000**，未初始化尾部 '
 '**3,128,292 B（0x2FBBE4）**，故 0x87e180 及其后全部在加载时清零（0x87e180 区实测文件字节为相邻 .rsrc 数据，不作证据）。'
 '⑤ **十四槽立即数计数 154**（0x87e180=38、0x87e250=7、0x87e1b8=4、0x87e28c=18、0x87e290=4、0x87e294=14、0x87e298=12、0x87e29c=3、'
 '0x87e2a0=27、0x87e2a4=3、0x87e2a8=13、0x87e2ac=4、0x87e2b0=3、0x87e2b4=4），按 objdump 指令字节跨度对齐后**误撞 0**；'
 '按大类：写 24 + 读改写 4 + 读 79 + 立即数常量 47。'
 '⑥ **负控**：0x87e184 / 0x87e254 / 0x87e1bc（各 +4）+ 0x87e38c（+0x100）+ 0x87e2bc / 0x87e2bd → **全 0**；'
 '0x4072c0 的 15 个 e8 站点里只有 0x403edb/0x403ee5 以 0x87e180/0x87e250 为 ecx，其余 13 个是别的对象的同类初始化。'
 '⑦ **规则 D 复算 #881**：六条断言经主会话 _r265/m10_verify.py 逐条独立复算**全 TRUE**；采纳审计 7 条精度订正（(a) `push 0x81624c` '
 '指令首址 0x406783、0x406784 是 disp32 字段；(b) 0x87e724 写点首址 0x406cef 与 0x406d84；(c) 0x87e294 的 10 处 [reg+0xc] 形态里 '
 '**9 处是 cmp、第 10 处 0x405be2 是 mov**（写类标记）；(d) 计数序列实为 0x405246..0x40525f（0x405240 属上一段 `je 0x4052cb`）；'
 '(e) 0x87e298 存的是 0xe8 B 头对象、两个池在 [+4]/[+8]，另有第三池 300×0x280 存 0x87e2a8；(f) "audio 工厂"改为 "audio 类对象指针"，'
 '静态证据只支持类标记/类对象；(g) 0x4046d6/0x4046e6 写的是 edi 而非立即数）。豁免：本条音频簇的运行期调用顺序、两链表的业务实体类名、'
 '0x87e294 所指对象的 vtable 归属均未在静态侧取得。')
LIM_ADD=('；**【R265 边界】**（a）0x403ed0 只剩一个静态 call 站点，但"运行期是否被调用、调用顺序"静态不可判（启动表项解析未做到该函数级别）；'
 '（b）0x87e180 / 0x87e250 两条链表的节点类型只由节点内偏移（+0x18 标志、+0xa8 指针数组计数、+0xa8/0x138/0x278、+0x6c 字符串键）刻画，'
 '**类名未取得**；（c）0x87e294 所指 audio 对象的 vtable 槽语义未做；（d）0x87e2a8 池的 300 项元素布局（0x280 B/项）未拆字段；'
 '（e）三个 BSS 头的"加载时清零"由 PE 段属性推出，未做运行期回读；（f）0x4068e0 在镜像内是 `c3` 单字节空函数，卡 A 曾把它当表填充调用，'
 '已作废，其真实用途未定；（g）本轮全部数字由主会话 _r265/m1..m10 自写脚本复算，审计 #881（deepseek / role=audit / 11 轮 / 6.02 分）'
 '六条断言全 TRUE，7 条精度订正已采纳。')
EVID_ADD=('_r265/EVIDENCE.md; _r265/m1_scalars.py; _r265/m2_bss.py; _r265/m3_xref.py; _r265/m4_callers.py; _r265/m5_listinit.py; '
 '_r265/m9_final.py; _r265/m9.json; _r265/m10_verify.py; _r265/CARD_A_REPORT.md; _r265/CARD_B_REPORT.md; '
 'lead/next_re_20261117_r14/_cards/r265_cardA_403ed0.md; lead/next_re_20261117_r14/_cards/r265_cardB_gap11.md')
new=list(f)
new[1]=f[1]+' '+STMT_ADD
new[4]=f[4]+LIM_ADD
new[3]=f[3]+'; '+EVID_ADD
data[i58]=new
os.makedirs(DSTDIR, exist_ok=True)
buf=io.StringIO()
w=csv.writer(buf, delimiter='\t', lineterminator='\n', quoting=csv.QUOTE_MINIMAL)
w.writerow(hdr)
for r in data: w.writerow(r)
out=buf.getvalue()
assert '\r' not in out
open(DST,'w',encoding='utf-8',newline='').write(out)
b=open(DST,'rb').read()
print('V631 written bytes=%d lf=%d cr=%d rows=%d sha=%s'%(len(b),b.count(b'\n'),b.count(b'\r'),len(data)+1,hashlib.sha256(b).hexdigest()))
print('F58 stmt=%d lim=%d evid=%d items=%d'%(len(new[1].encode()),len(new[4].encode()),len(new[3].encode()),len(new[3].split('; '))))
