import sys, os, hashlib, time
BASE='/home/t628/projects/ra2-campaign-forge'
D=BASE+'/lead/next_re_20261117_r14'
B=D+'/R17_LEAD_BASELINE'
G=BASE+'/lead/GOAL_THREE_TARGETS_20261018.md'
STAMP=time.strftime('%Y%m%d_%H%M%S')
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def cnt(p):
    d=open(p,'rb').read(); return d.count(b'\r'), d.count(b'\n'), len(d)
def backup(p,tag):
    b=B+'/'+os.path.basename(p)+'.before_r281_'+tag+'_'+STAMP+'.bak'
    fd=os.open(b, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(p,'rb').read())
    assert sha(b)==sha(p), 'backup sha mismatch'
    return b
def append(p, text, exp_cr, tag, exp_lf=None):
    old_sha=sha(p); cr,lf,n=cnt(p)
    assert cr==exp_cr, ('pre cr',p,cr,exp_cr)
    if exp_lf is not None: assert lf==exp_lf, ('pre lf',p,lf,exp_lf)
    b=backup(p,tag)
    body=open(p,'rb').read()
    assert hashlib.sha256(body).hexdigest()==old_sha, 'sha drift before write'
    payload=text.replace('\r\n','\n').encode('utf-8')
    fd=os.open(p, os.O_WRONLY|os.O_APPEND)
    with os.fdopen(fd,'wb') as f: f.write(payload)
    cr2,lf2,n2=cnt(p)
    assert cr2==exp_cr, ('post cr',p,cr2,exp_cr)
    assert n2==n+len(payload), ('post bytes',p,n2,n+len(payload))
    back=open(p,'rb').read()
    assert back[-len(payload):]==payload, 'readback tail mismatch'
    return dict(backup=os.path.basename(b), old_sha=old_sha, new_sha=sha(p),
                cr=cr2, lf=lf2, bytes=n2, d_lf=lf2-lf)

def rd(p): return open(p,'rb').read().decode('utf-8')

def mk(rel, files, callers, mins):
    return '''## 2.335
**R281 · 二级表 0xb07e80 定为 4 行 × 60 格 × 0x38 字节的屏幕格子表（三条独立取址链 + 0xd20 行步进游标）+ record+0x38 = 记录序号兼表行号（唯一写者 0x6a8224，入参即记录循环计数器）+ 元素坐标由屏幕间距全局 0xb0b4fc/0xb0b500 与原点半数组 0x880d4c/0x880d50 线性合成 + 每记录初始化实写 23 个偏移（订正卡面 18/19）+ [element+0x14/+0x18] 无读者（审计 UNDETERMINED）**

- **A · 开局问题与判据.** R280 遗留「[record+0x38] × 0x3c 的二级表是什么」。判据一：若 0x38 的载入点普遍紧跟 imul 0x3c 且交换常量的反控为 0，则 +0x38 是行号而非元素总数；判据二：若表容量恰为 4 × 60 × 元素步长且 rec+0x38 的取值域恰为 0..3，则表行与对象内 4 条记录一一对应；判据三：若元素字段由屏幕相关全局（横向间距 / 纵向间距 / 原点）线性合成，则元素是屏幕格子而非逻辑记录。三条判据全部成立。
- **B · 元素步长 0x38（三条独立链）.** 链 A 0x6a6510 `8d0cc500000000`(lea ecx,[eax*8]) + 0x6a6517 `2bc8`(sub ecx,eax) 得 7·eax，再 0x6a6519 `8d14cd807eb000` 得 56·eax+0xb07e80；链 B 0x6a8287 `8d0440`(·3) / `8d1480`(·5→15) / `8d0497`(+edi→edi+60r) / `8d14c500000000` / `2bd0`(·7) / `8d04d5807eb000`(·8+base)；链 C 0x6a8386 `8d04408d0c808d048e`(·3/·5/+esi) 加 0x6a838f..0x6a8398 同样 ·7→·8+base。三链互不共用寄存器与函数。
- **C · 每行 60 格与 4 行.** 0x6a652c `83fe3c`+`7c`(cmp esi,0x3c; jl) 与 0x6a6914 `83fb3c`+`7c` 两处独立循环；行字节 0x3c·0x38=0xd20，4 行 0x3480，表尾 0xb07e80+0x3480=0xb0b300。第三处证据是表遍历游标 0x6abfb2 `81c6200d0000`(add esi,0xd20) + 0x6abfb8 `81fe00b3b000`(cmp esi,0xb0b300) + 内层 0x6abfa1 `83c638`(add esi,0x38) 与 0x6abfa4 `83ff02`(cmp edi,2)（每 2 格一组）。0xb07e80 与 0xb07dc8 相差 0xb8，非紧邻。
- **D · record+0x38 = 行号兼记录序号.** 唯一写者为 0x6a8224 `894138`，其值来自函数 0x6a8220 的唯一 E8 调用点 0x6a552c 之前的 0x6a5501 `55`(push ebp)，而 ebp 是记录循环计数器（0x6a54f1 `33ed`、0x6a5531 `45`、0x6a5538 `83fd04` cmp ebp,4）⇒ rec+0x38 恒等于该记录自身序号 0..3。全 .text 中 `mov reg,dword ptr [X+0x38]` 之后 3 条内出现 `imul reg,reg,0x3c` 的站点 17 处（锚点 0x6a6508 `8b4538` → 0x6a650b `6bc03c`）；反控：+0x3c 载入接 imul 0x3c 为 0、+0x38 载入接 imul 0x38 为 0。
- **E · 格子坐标由屏幕全局合成.** 0x6a82b7 `8b2dfcb4b000`([0xb0b4fc]) + 0x6a82bd `0fafee`(imul ebp,esi) + 0x6a82c0 `8b14954c0d8800`([idx*4+0x880d4c]) + 0x6a82c9 `89500c`(elem+0xc)；0x6a82dc `8b2d00b5b000`([0xb0b500]) + 0x6a82e2 `0faf6c2414`(imul ebp,[esp+0x14]) + 0x6a82e7 `8b1495500d8800`([idx*4+0x880d50]) + 0x6a82f3 `8d542a01`(+1) + 0x6a82fa `895010`(elem+0x10)。间距常量：0xb0b4fc = 0x3f（0x6a50b9 `c705fcb4b0003f000000`）或 0x40（0x6a511d），0xb0b500 = 0x32（0x6a51f5）。与常量 0x3c / 0x30 比较得横向间隙 3..4、纵向间隙 2 ⇒ 元素是 60×48 的屏幕格子。
- **F · 元素其余字段（本函数内 7 个写点）.** +0x14=0x3c（0x6a82fd `c740143c000000`）、+0x18=0x30（0x6a8304）、+0x24=0xca（0x6a82a0 `c74024ca000000`）、+0x2c=记录指针（0x6a830b `89482c`）、+0x30=线性序号（0x6a82ee `897830`），内层循环 0x6a82f7 `83fe02`(cmp esi,2) 每行 2 格一组。0xca 是裸立即数、与行列无关；同族对象在同一 +0x24 存 0xc9（0x6a549d，0xb0b328+0x24）与 0xc8（0x6a54d0，0xb0b408+0x24），构成 200/201/202 序列 ⇒ 判为 id 而非像素。
- **G · 第二初始化通路（4 条记录）.** 0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) → 0x6a5526 `8d4edc`(lea ecx,[esi-0x24]=rec 基址 0x1544) → call 0x6a8220。循环体内写 rec+0x20=[0xb0b4f4]、rec+0x24=[0xb0b4f8]、rec+0x28=0、rec+0x2c=0、rec+0x30=0x3c（0x6a551e `b93c000000`）、rec+0x34=[0xb0b504]；步进 0x6a5532 `81c6940f0000`、上界 0x6a5538 `83fd04`。同一构造器此前已在 0x6a5411..0x6a5484 建 4×0x60 全局数组 0xb07c48..0xb07dec（`be6c7cb000` / `83c660` / `81feec7db000` / `7c`，元素基址 = esi-0x24），id 由 0x6a542a `8d8dcb000000`(lea ecx,[ebp+0xcb]) 得 0xcb..0xce。
- **H · 记录内嵌向量几何.** 0x58 + 75·0x34 = 0xf94（记录步长），销毁游标 0x53ec − 4·0xf94 = 0x159c = 0x1544+0x58（0x6ac7f5 `8db3ec530000`、0x6ac805 `81ee940f0000`）；反控：0x58+75·0x38=0x10c0、0x58+0x66·0x34=0x1510 均不等于 0xf94。元素构造器 0x6ac7c0 写 6 个字段 0x14/0x18/0x1c/0x24/0x28/0x2c，与 0x6a811c..0x6a8150 两段内联循环的字段集合逐项一致（第一段 6 字段 + 第二段清 4 个 dword 于 0x00/0x04/0x08/0x0c）。
- **I · 每记录初始化实写 23 个偏移（订正卡面 18/19）.** 0x6a80a0 经 eax 直写 19 个偏移（0x00,0x04,0x08,0x10,0x14,0x18,0x20,0x24,0x38,0x3c,0x3d,0x3e,0x3f,0x40,0x44,0x48,0x4c,0x50,0x54），另经 0x6a80ce `8d4828`(lea ecx,[eax+0x28]) 写 0x28/0x2c/0x30/0x34 四个（源自全局 0xb07dc8/0xb07dcc/0xb07dd0/0xb07dd4，四者由 0x6a4a02..0x6a4a11 清零点初始化）⇒ 合计 23 个。卡面原写 18 个、执行卡写 19 个，均由跨家族审计 P6-C 判 REFUTED，主会话复算后采用 23。
- **J · 可见行数公式.** 0x6ac430 返回 2·(([0x886f9c] − [0xb0b4f8] − eax) + [0x886f94] − 7) / 0x32（eax = 0x1a 或 0x12，按 [0xa8b230]+0x34b8 二选一），即 2 × 可见行数；同一算术在 0x6a7f41..0x6a7f54 与 0x6a825c..0x6a826d 各出现一次，三处互为复算。
- **K · 否证（5 条）.** ① 主会话 m20 首版把 `[ecx - 0x30]` 负偏移漏解析，6 项断言假 FAIL；② 卡面「0x6a80a0 写 18 个偏移」错（实 23），审计 P6-C 判 REFUTED 并经复算采纳；③ 审计 P4b 判 [element+0x14]/[element+0x18] 语义 UNDETERMINED（全 .text 无读者，列界比较的是寄存器而非字段），采纳，撤回「+0x14=列数 / +0x18=行高」的语义外推；④ 审计提出的「表行数 4 与 0xb07c48 数组 4 元素是同值不同义」成立，二者不可互证；⑤ 主会话首版把 0xb0b328/0xb0b408 的第一 dword 当虚表 VA 校验，实为 BSS（rd 返回 None，.data raw 止于 0x87e000），断言作废。
- **L · 复算入口.** `_r281_lead/m20_final.py` **69 项正反控全 PASS**（SHA256 0bbb52b265b8fb52）；`_r281_lead/m21_grid.py` **38 项全 PASS**（SHA256 a82e4228774af602）；`_r281_lead/build_tsv.py` 生成全 .text 4 列指令转储 `_r281_lead/insn.tsv`（1392706 行 / 41.99 MB，capstone 5 skipdata=True，64KB 分块）；`_r281_lead/s01..s14` 为逐点取证脚本。
- **M · 子代理.** #977 hy4flash-free/exec 卡 R281-A-SEC2（80 轮配额）实测 **60 轮 / 10.95 min（OVERTIME）**，交付 `_r281_lead/cardA2.py`+`cardA2.txt` 13 PASS / 0 FAIL；#978 hy4flash-free/exec 卡 R281-B-RECFIELDS（80 轮配额）实测 **22 轮 / 7.92 min**，交付 `_r281_lead/cardB2.py`+`cardB2.txt` 14 PASS / 0 FAIL；#979 deepseek-v4.1-flash/audit 卡 R281-C-AUDIT（50 轮配额）实测 **32 轮 / 16.4 min（OVERTIME）**，交付 `_r281_lead/audit/auditC.py`+`auditC.txt`（CONFIRMED 10 / REFUTED 1 / UNDETERMINED 1）。并发峰值 3 ≤ MAX_SUBAGENTS=4（harness-mem-budget 报 4，re-tool 报 cap 3，取小者 3）。
- **N · 未取得.** ① element+0x14（=0x3c）与 +0x18（=0x30）的读者：全 .text 0 处，静态不可定其语义；② 原点数组 0x880d4c / 0x880d50 的写入者与长度；③ 0xb0b328+0x24=0xc9 / 0xb0b408+0x24=0xc8 / 表元素 +0x24=0xca 三者对应的三个面板业务名；④ rec+0x38（0..3）与「4 玩家槽」的对应关系（静态仅得 0..3 值域）；⑤ push 0xf0 / 0xf1 哨兵在 CCToolTip 内部的消费端（R280 遗留）。

'''
def mk_goal():
    return '''## §1388
**R281 · 二级表 0xb07e80 = 4 行 × 60 格 × 0x38 字节屏幕格子表（三链步长 + 0xd20 行步进 + 0xb0b300 上界）+ record+0x38 = 记录序号兼行号 + 格子坐标 = 原点 + 间距×索引 + 每记录初始化实写 23 偏移**

- 元素步长 0x38 三条独立链：A 0x6a6510 `8d0cc500000000`+0x6a6517 `2bc8`+0x6a6519 `8d14cd807eb000`；B 0x6a8287 `8d0440`/`8d1480`/`8d0497`/`8d14c500000000`/`2bd0`/`8d04d5807eb000`；C 0x6a8386 `8d04408d0c808d048e`+0x6a838f..0x6a8398。三链末步均为 base 0xb07e80。
- 每行 60 格：0x6a652c `83fe3c`+`7c`、0x6a6914 `83fb3c`+`7c`。行字节 0x3c·0x38=0xd20，4 行 0x3480，尾部 0xb0b300；表游标 0x6abfb2 `81c6200d0000`(add esi,0xd20) + 0x6abfb8 `81fe00b3b000`(cmp esi,0xb0b300)，内层 0x6abfa1 `83c638` + 0x6abfa4 `83ff02`（每 2 格一组）。
- record+0x38 = 记录序号：唯一写者 0x6a8224 `894138`，入参来自唯一调用点 0x6a552c 之前的 0x6a5501 `55`(push ebp)，ebp 为 4 次记录循环计数器（0x6a54f1 `33ed` / 0x6a5531 `45` / 0x6a5538 `83fd04`）⇒ 值域 0..3。17 处 `+0x38 载入 → imul 0x3c`（锚点 0x6a6508 → 0x6a650b），反控 +0x3c→imul 0x3c 与 +0x38→imul 0x38 各 0。
- 格子坐标：elem+0xc = [idx·4+0x880d4c] + [0xb0b4fc]·esi（0x6a82b7/0x6a82bd/0x6a82c0/0x6a82c9）；elem+0x10 = [idx·4+0x880d50] + [0xb0b500]·outer + 1（0x6a82dc/0x6a82e2/0x6a82e7/0x6a82f3/0x6a82fa）。间距全局 0xb0b4fc = 0x3f（0x6a50b9）或 0x40（0x6a511d）、0xb0b500 = 0x32（0x6a51f5）⇒ 60×48 格、横向间隙 3..4、纵向间隙 2。
- 元素其余字段：+0x14=0x3c（0x6a82fd）、+0x18=0x30（0x6a8304）、+0x24=0xca（0x6a82a0）、+0x2c=记录指针（0x6a830b）、+0x30=线性序号（0x6a82ee）。0xca 同族序列 0xc9（0x6a549d @0xb0b328+0x24）/ 0xc8（0x6a54d0 @0xb0b408+0x24）⇒ id 非像素（审计 Q3 CONFIRMED）。
- 第二初始化通路 0x6a54f5..0x6a553b：4 次写 rec+0x20=[0xb0b4f4]、+0x24=[0xb0b4f8]、+0x28=0、+0x2c=0、+0x30=0x3c、+0x34=[0xb0b504]；4×0x60 全局数组 0xb07c48..0xb07dec 由 0x6a5411..0x6a5484 建立，id 0xcb..0xce（0x6a542a `8d8dcb000000`）。
- 记录内嵌向量 0x58+75·0x34=0xf94，销毁游标 0x53ec−4·0xf94=0x159c=0x1544+0x58；反控 0x58+75·0x38=0x10c0、0x58+0x66·0x34=0x1510。
- 每记录初始化 0x6a80a0 实写 23 个偏移（eax 直写 19 + 经 0x6a80ce `8d4828` 的 ecx 写 4 个：0x28/0x2c/0x30/0x34 来自 0xb07dc8..0xb07dd4）；卡面 18 / 执行卡 19 均被审计 P6-C 判 REFUTED，复算采纳 23。
- 可见行数 0x6ac430 = 2·(([0x886f9c]−[0xb0b4f8]−eax)+[0x886f94]−7)/0x32（eax = 0x1a 或 0x12 按 [0xa8b230]+0x34b8 二选一）；同算术另见 0x6a7f41..0x6a7f54 与 0x6a825c..0x6a826d。
- 否证 5 条：负偏移漏解析致 6 项假 FAIL；卡面 18 偏移；审计 P4b「+0x14/+0x18 语义」经复算维持 UNDETERMINED（全 .text 无读者）；表行数 4 与 0xb07c48 数组 4 元素同值不同义；0xb0b328/0xb0b408 首 dword 非虚表 VA（BSS，.data raw 止于 0x87e000）。
- 复算：`_r281_lead/m20_final.py` 69 项全 PASS（SHA256 0bbb52b265b8fb52）、`_r281_lead/m21_grid.py` 38 项全 PASS（SHA256 a82e4228774af602）；子代理 #977 hy4 60 轮 10.95 min（OVERTIME，13 PASS）、#978 hy4 22 轮 7.92 min（14 PASS）、#979 deepseek 32 轮 16.4 min（OVERTIME，CONFIRMED 10 / REFUTED 1 / UNDETERMINED 1）；并发峰值 3 ≤ MAX_SUBAGENTS=4。
'''
def mk_lock():
    return '''**RO · R281.**

**A · 交付.** 二级表 0xb07e80 定案为 4 行 × 60 格 × 0x38 字节的屏幕格子表：步长 0x38 由三条互不共用寄存器的取址链同时给出（A 0x6a6510/0x6a6517/0x6a6519；B 0x6a8287/0x6a828a/0x6a828d/0x6a8290/0x6a8297/0x6a8299；C 0x6a8386/0x6a8389/0x6a838c/0x6a838f/0x6a8396/0x6a8398）；每行 60 格由 0x6a652c `83fe3c` 与 0x6a6914 `83fb3c` 两处独立循环给出；行步进 0xd20 与上界 0xb0b300 由表遍历游标 0x6abfb2 `81c6200d0000` + 0x6abfb8 `81fe00b3b000` 给出，内层 0x6abfa1 `83c638` 步长 0x38、0x6abfa4 `83ff02` 每 2 格一组。表尾 0xb07e80+0x3480=0xb0b300。

**B · record+0x38 = 记录序号兼行号.** 唯一写者 0x6a8224 `894138`；其入参来自 0x6a8220 的唯一 E8 调用点 0x6a552c 之前的 0x6a5501 `55`(push ebp)，ebp 为记录循环计数器（0x6a54f1 `33ed`、0x6a5531 `45`、0x6a5538 `83fd04`）⇒ 值域 0..3，故行号 = 记录序号。17 处 `+0x38 载入 → imul 0x3c`（锚点 0x6a6508 `8b4538` → 0x6a650b `6bc03c`）；反控 +0x3c→imul 0x3c 为 0、+0x38→imul 0x38 为 0。

**C · 格子坐标合成.** elem+0xc = [idx·4+0x880d4c] + [0xb0b4fc]·esi（0x6a82b7 `8b2dfcb4b000`、0x6a82bd `0fafee`、0x6a82c0 `8b14954c0d8800`、0x6a82c9 `89500c`）；elem+0x10 = [idx·4+0x880d50] + [0xb0b500]·outer + 1（0x6a82dc、0x6a82e2 `0faf6c2414`、0x6a82e7、0x6a82f3 `8d542a01`、0x6a82fa `895010`）。间距全局 0xb0b4fc = 0x3f/0x40（0x6a50b9 / 0x6a511d）、0xb0b500 = 0x32（0x6a51f5）⇒ 格 60×48、横向间隙 3..4、纵向间隙 2。

**D · 元素字段.** +0x14=0x3c（0x6a82fd）、+0x18=0x30（0x6a8304）、+0x24=0xca（0x6a82a0）、+0x2c=记录指针（0x6a830b）、+0x30=线性序号（0x6a82ee）；0xca 与同族 0xb0b328+0x24=0xc9、0xb0b408+0x24=0xc8 构成 200/201/202 序列 ⇒ id。但 +0x14/+0x18 全 .text 无读者，其「列数/行高」语义维持 UNDETERMINED。

**E · 第二初始化通路.** 0x6a54f5 `8db768150000`(lea esi,[edi+0x1568]) → 0x6a5526 `8d4edc`(lea ecx,[esi-0x24]) → call 0x6a8220；体内写 rec+0x20=[0xb0b4f4]、+0x24=[0xb0b4f8]、+0x28=0、+0x2c=0、+0x30=0x3c、+0x34=[0xb0b504]。同一构造器 0x6a5411..0x6a5484 另建 4×0x60 全局数组 0xb07c48..0xb07dec（`be6c7cb000`/`83c660`/`81feec7db000`/`7c`），id 0xcb..0xce（0x6a542a `8d8dcb000000`）。

**F · 订正.** 0x6a80a0 每记录初始化实写 **23** 个偏移（eax 直写 19 + 经 0x6a80ce `8d4828`(lea ecx,[eax+0x28]) 写 0x28/0x2c/0x30/0x34，源自全局 0xb07dc8..0xb07dd4）；卡面 18 与执行卡 19 均被审计 P6-C 判 REFUTED。可见行数 0x6ac430 = 2·(([0x886f9c]−[0xb0b4f8]−eax)+[0x886f94]−7)/0x32，eax = 0x1a 或 0x12，同一算术另见 0x6a7f41..0x6a7f54、0x6a825c..0x6a826d。

**G · 子代理.** #977 hy4flash-free/exec 卡 R281-A-SEC2（80 轮配额）实测 **60 轮 / 10.95 min（OVERTIME）**，13 PASS；#978 hy4flash-free/exec 卡 R281-B-RECFIELDS（80 轮配额）实测 **22 轮 / 7.92 min**，14 PASS；#979 deepseek-v4.1-flash/audit 卡 R281-C-AUDIT（50 轮配额）实测 **32 轮 / 16.4 min（OVERTIME）**，CONFIRMED 10 / REFUTED 1 / UNDETERMINED 1。并发峰值 3 ≤ MAX_SUBAGENTS=4。

**H · 未取得.** ① element+0x14/+0x18 的读者（全 .text 0 处，不能静态定语义）；② 原点数组 0x880d4c / 0x880d50 的写入者与长度；③ 0xc9/0xc8/0xca 三个 +0x24 值对应的三个面板业务名；④ rec+0x38 值域 0..3 与「4 玩家槽」的对应；⑤ push 0xf0 / 0xf1 哨兵在 CCToolTip 内部的消费端。

'''
def mk_board():
    return '''### R281 二级表 0xb07e80 定为 4 行 × 60 格 × 0x38 字节屏幕格子表（三链步长 + 0xd20 行步进游标 + 0xb0b300 上界）+ record+0x38 = 记录序号兼行号 + 格子坐标 = 原点 + 间距 × 索引 + 每记录初始化实写 23 偏移（订正卡面 18/19）
- 开局问题：R280 遗留「[record+0x38] × 0x3c 的二级表是什么」。判据：① 若 0x38 载入点普遍紧跟 imul 0x3c 且交换常量反控为 0 ⇒ 行号；② 若表容量 = 4×60×步长且 rec+0x38 值域 0..3 ⇒ 表行与记录一一对应；③ 若元素字段由屏幕间距/原点全局线性合成 ⇒ 元素是屏幕格子。三条全成立
- 元素步长 0x38 三链：A 0x6a6510 `8d0cc500000000` + 0x6a6517 `2bc8` + 0x6a6519 `8d14cd807eb000`；B 0x6a8287 `8d0440`/`8d1480`/`8d0497`/`8d14c500000000`/`2bd0`/`8d04d5807eb000`；C 0x6a8386 `8d04408d0c808d048e` + 0x6a838f..0x6a8398。三链末步均 base 0xb07e80
- 每行 60 格：0x6a652c `83fe3c`+`7c`、0x6a6914 `83fb3c`+`7c`；行字节 0x3c·0x38=0xd20，4 行 0x3480，尾 0xb07e80+0x3480=0xb0b300；表游标 0x6abfb2 `81c6200d0000`(add esi,0xd20) + 0x6abfb8 `81fe00b3b000`(cmp esi,0xb0b300)，内层 0x6abfa1 `83c638` + 0x6abfa4 `83ff02`（每 2 格一组）
- record+0x38 = 记录序号兼行号：唯一写者 0x6a8224 `894138`，入参来自 0x6a8220 唯一调用点 0x6a552c 之前的 0x6a5501 `55`(push ebp)，ebp 为 4 次记录循环计数器（0x6a54f1 `33ed`/0x6a5531 `45`/0x6a5538 `83fd04`）⇒ 值域 0..3。17 处 `+0x38 → imul 0x3c`（锚点 0x6a6508 `8b4538` → 0x6a650b `6bc03c`）；反控 +0x3c→imul 0x3c 与 +0x38→imul 0x38 各 0
- 格子坐标：elem+0xc = [idx·4+0x880d4c] + [0xb0b4fc]·esi（0x6a82b7/0x6a82bd/0x6a82c0/0x6a82c9）；elem+0x10 = [idx·4+0x880d50] + [0xb0b500]·outer + 1（0x6a82dc/0x6a82e2 `0faf6c2414`/0x6a82e7/0x6a82f3 `8d542a01`/0x6a82fa）。间距 0xb0b4fc = 0x3f(0x6a50b9) 或 0x40(0x6a511d)、0xb0b500 = 0x32(0x6a51f5) ⇒ 格 60×48、横间隙 3..4、纵间隙 2
- 元素其余字段：+0x14=0x3c(0x6a82fd)、+0x18=0x30(0x6a8304)、+0x24=0xca(0x6a82a0)、+0x2c=记录指针(0x6a830b)、+0x30=线性序号(0x6a82ee)；0xca 与同族 0xb0b328+0x24=0xc9(0x6a549d)、0xb0b408+0x24=0xc8(0x6a54d0) 构成 200/201/202 ⇒ id 非像素
- 第二初始化通路 0x6a54f5..0x6a553b（4 次 × add esi,0xf94）：写 rec+0x20=[0xb0b4f4]、+0x24=[0xb0b4f8]、+0x28=0、+0x2c=0、+0x30=0x3c、+0x34=[0xb0b504]；同构造器 0x6a5411..0x6a5484 建 4×0x60 全局数组 0xb07c48..0xb07dec（`be6c7cb000`/`83c660`/`81feec7db000`/`7c`），id 0xcb..0xce（0x6a542a `8d8dcb000000`）
- 记录内嵌向量 0x58+75·0x34=0xf94，销毁游标 0x53ec−4·0xf94=0x159c=0x1544+0x58；反控 0x58+75·0x38=0x10c0、0x58+0x66·0x34=0x1510 均 ≠ 0xf94；元素构造器 0x6ac7c0 的 6 字段与两段内联循环字段集合逐项一致
- 订正：0x6a80a0 实写 23 个偏移（eax 直写 19 + 经 0x6a80ce `8d4828` 的 ecx 写 0x28/0x2c/0x30/0x34，源自全局 0xb07dc8..0xb07dd4）；卡面 18 与执行卡 19 均被审计 P6-C 判 REFUTED。可见行数 0x6ac430 = 2·(([0x886f9c]−[0xb0b4f8]−eax)+[0x886f94]−7)/0x32（eax = 0x1a 或 0x12），同算术另见 0x6a7f41..0x6a7f54、0x6a825c..0x6a826d
- 否证 5 条：① 主会话 m20 首版负偏移 `[ecx-0x30]` 漏解析致 6 项假 FAIL；② 卡面「写 18 偏移」错（实 23）；③ 审计提出并获采纳——+0x14/+0x18 全 .text 无读者，语义维持 UNDETERMINED，撤回「列数/行高」外推；④ 表行数 4 与 0xb07c48 数组 4 元素同值不同义，不可互证；⑤ 主会话首版把 0xb0b328/0xb0b408 首 dword 当虚表 VA，实为 BSS（.data raw 止 0x87e000），断言作废
- 子代理：#977 hy4flash-free/exec 卡 R281-A-SEC2（80 轮配额）实测 **60 轮 / 10.95 min（OVERTIME）**，`_r281_lead/cardA2.py`+`cardA2.txt` 13 PASS / 0 FAIL；#978 hy4flash-free/exec 卡 R281-B-RECFIELDS（80 轮配额）实测 **22 轮 / 7.92 min**，`_r281_lead/cardB2.py`+`cardB2.txt` 14 PASS / 0 FAIL；#979 deepseek-v4.1-flash/audit 卡 R281-C-AUDIT（50 轮配额）实测 **32 轮 / 16.4 min（OVERTIME）**，`_r281_lead/audit/auditC.py`+`auditC.txt` CONFIRMED 10 / REFUTED 1 / UNDETERMINED 1；并发峰值 3 ≤ MAX_SUBAGENTS=4
- 自测：`_r281_lead/m20_final.py` **69 项全 PASS**（SHA256 0bbb52b265b8fb52）；`_r281_lead/m21_grid.py` **38 项全 PASS**（SHA256 a82e4228774af602）；`_r281_lead/build_tsv.py` 生成全 .text 4 列指令转储 `insn.tsv`（1392706 行 / 41.99 MB，skipdata=True，64KB 分块）
- 未取得：① element+0x14/+0x18 的读者（0 处，静态不能定语义）；② 原点数组 0x880d4c / 0x880d50 的写入者与长度；③ 0xc9/0xc8/0xca 三值对应的三个面板业务名；④ rec+0x38 值域 0..3 与「4 玩家槽」的对应；⑤ push 0xf0/0xf1 哨兵在 CCToolTip 内部的消费端
- 下轮待办：R282 继续 gamemd.exe 静态本体取证：(1)【最高优先】定原点数组 0x880d4c / 0x880d50 的写入者、长度与初值 —— 给出格子坐标公式的完整闭合（原点 + 间距 × 索引）；(2) 找 element+0x14 与 +0x18 的读者，含经 elem+0x2c 记录指针回读的间接路径，据此判定「列数/行高」是否成立；(3) 定 0xb0b328 / 0xb0b408 / 表元素三者 +0x24 = 0xc9 / 0xc8 / 0xca 的面板分组语义；(4) 次优先门禁：C11 永不 FAIL id 现态复测、C7 三死分支找自然真实行。禁投项与元审计红线不变
'''

res={}
res['R14_COMMON']=append(D+'/R14_COMMON.md', '\n'+mk(D,None,None,None), 1081, 'COMMON')
res['GOAL']=append(G, '\n'+mk_goal(), 337, 'LEDGER')
res['LEAD_LOCK']=append(BASE+'/lead/LEAD_LOCK', '\n'+mk_lock(), 137, 'LOCK')
res['STATUS_BOARD']=append(D+'/STATUS_BOARD.md', '\n'+mk_board()+'\n', 0, 'BOARD', exp_lf=235)
for k,v in res.items(): print(k, v)
