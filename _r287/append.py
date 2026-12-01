# -*- coding: utf-8 -*-
import hashlib, os, time
BL='/home/t628/projects/ra2-campaign-forge/R17_LEAD_BASELINE'
def sh(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
def app(path, text, exp_cr, tag):
    ts=time.strftime('%Y%m%d_%H%M%S')
    dst=BL+'/'+os.path.basename(path)+'.before_r287_'+tag+'_'+ts+'.bak'
    fd=os.open(dst,os.O_WRONLY|os.O_CREAT|os.O_EXCL,0o644)
    with os.fdopen(fd,'wb') as f: f.write(open(path,'rb').read())
    assert sh(dst)==sh(path)
    old=open(path,'rb').read(); b0=sh(path)
    cr0=old.count(b'\r'); assert cr0==exp_cr,(path,'CR',cr0)
    new=old+text.encode('utf-8')
    open(path,'wb').write(new)
    back=open(path,'rb').read(); assert back==new
    assert back.count(b'\r')==exp_cr
    print('%-34s %s->%s CR %d->%d +%dB'%(os.path.basename(path),b0[:10],sh(path)[:10],cr0,back.count(b'\r'),len(new)-len(old)))
P='/home/t628/projects/ra2-campaign-forge/lead/next_re_20261117_r14'
S2=open('/tmp/r287_S2.md',encoding='utf-8').read()
LED=open('/tmp/r287_LED.md',encoding='utf-8').read()
LOCK=open('/tmp/r287_LOCK.md',encoding='utf-8').read()
BOARD = """
## R287（2026-12-01）· 订正 TabClass 主视图虚表基址为 0x7edfb4（否证 R286 的 0x7edfe0 槽 0）+ 命令槽元素类定案为 ShapeButtonClass + 槽 0x48/0x2c 跨类共享实现律 17⊆20 + 25 槽构造链与两处运行期遍历循环
- 基准状态：R14_COMMON §2.330 (CR=1081) | 台账 §1383 (CR=337) | LEAD_LOCK RJ (CR=137) | 看板 (CR=0) | 归档 CR=2952
- 开局问题：R286 记「0x6d0680 全镜像唯一出现于 .rdata 0x7edfdc = 虚表 0x7edfe0 槽 0」，但 0x7edfdc 比 0x7edfe0 低 4 字节，槽号会算成 −1。到底哪张虚表的哪个槽装了分发器？判别观察：(i) 类构造器把哪个立即数写进 [this]；(ii) 该立即数前一个 dword 是否为 MSVC COL 且 offset 与该视图相符；(iii) 该立即数作为 dword 在全镜像的出现次数
- 答案（订正）：**主视图虚表基址 = 0x7edfb4**，0x7edfdc = 基址 + 0x28 = **零基槽 10**。证据三条：① 两构造器 0x5be9c7 / 0x6cfe86 均 `c706b4df7e00` 写 [this]=0x7edfb4，同函数内 +0x5518 写 0x7edfac（0x5be9cd `c78618550000acdf7e00`；0x6cfe6e `c707acdf7e00`，edi 来自 0x6cfe30 `lea edi,[esi+0x5518]`）；② 0x7edfb0 = COL 0x805ea0（offset 0、pTD 0x816c58 = .?AVTabClass@@、pCHD 0x805e90 numBase 10、末位 .?AVINoticeSink@@ mdisp 0x5518），0x7edfa8 = COL 0x805e48（offset 0x5518、同 pTD 同 pCHD）；③ 0x7edfb4 起 55 dword 全落 .text 止于 0x7ee090 = 0，**0x7edfe0 全镜像 0 命中**（若为基址则 0x7edfdc 在其之前，槽号 −1，自相矛盾）
- 反控：0x7edfb4 / 0x7edfb8 / 0x7edfe0 三候选分别给出槽 10 / 9 / −1，互不相同（基址偏移敏感）；槽 0 值 0x4f4240（0x7edfb4）vs 0x4f43f0（0x7edfe0）
- 主视图槽表：槽 10 0x6d0680（分发器）、11 0x4f43f0、12 0x4f4410、13 0x4f4450、14 0x4f42f0、16 0x6d0a20、18 0x4c9150（`33c0c3` 纯 xor eax,eax; ret 桩）。分发器内间接调用折算：0x6d06ba/0x6d08e6/0x6d095e 的 `ff5038` → 0x4f42f0（`a124738800` = mov eax,[0x887324]）；0x6d0883 `ff5234` → 0x4f4450；0x6d08c8 `ff5230` → 0x4f4410
- 命令槽元素类定案：0x7e8088 前导 COL 0x7fffb8（offset 0、pTD 0x8202b8 = .?AVShapeButtonClass@@、pCHD 0x7fffa8 numBase 5：ShapeButtonClass/ToggleClass/ControlClass/GadgetClass/LinkClass，mdisp 全 0），35 个代码槽止于 0x7e8114 = 0x800010 ⇒ 25 个「命令槽」元素是 Gadget 派生 UI 控件实例；同类槽 0x38 实现者 0x488690 与 TabClass 主视图 0x4f42f0 不同（两类互非同族）
- 跨类共享实现律（新事实 17 ⊆ 20）：0x4e1960（`c6411c01c3` = mov byte [ecx+0x1c],1; ret）在 .rdata 出现 17 次，17/17 全在「虚表 + 0x48」；0x4e1570（0x2c 槽实现者，循环 + ret 4 尾转 [eax+0x6c]）出现 20 次，20/20 全在「虚表 + 0x2c」；且 17 个前者的虚表全部包含于 20 个后者的集合
- thunk 真实落点：0x723ea0 / 0x723eb0 = 9 字节 `8b01 c6412d 01|00 ff6048`，仅 imm8 相差；ecx = 槽地址 ⇒ [ecx]=0x7e8088 ⇒ 尾转发 [eax+0x48] 必落 0x4e1960，即进入/退出时**同时**置 [slot+0x1c]=1，与 +0x2d 并行两个状态字节
- 槽数组构造链：0x6cfba0 `bec0c1b000`(mov esi,0xb0c1c0) / `bf19000000`(25) / `call 0x69dcf0` / `83c660`(add esi,0x60) / `4f`(dec edi)；0xb0c1c0 + 25×0x60 = 0xb0cb20（恰为 Deploy 命令全局）。元素构造器 0x69dcf0：先 `call 0x723e60`（装 0x7e8118 ToggleClass、ret 0x14、清 +0x2c/+0x2d/+0x30）→ 清零 +0x34/+0x38/+0x3c/+0x40/+0x44/+0x48/+0x4c/+0x55/+0x5c → 从 [0x87f6c4] 拷入 +0x50 → 0x69dd23 `c70688807e00` 覆写 [esi]=0x7e8088。全镜像 0x7e8088 出现 6 次全为装表指令，数据段 0 处静态指针
- 两处 25 槽运行期遍历循环：0x6d04d1..0x6d04ea（call [eax+0x20] + call [eax+0x34]，cmp esi,0xb0cb20，jl）与 0x6d05cc..0x6d05e2（mov edi,0xb0c1c0、call [edx+0x34]、83c760、81ff20cbb000、7ced），上界常量与构造区间一致
- 子代理：#961 hy4flash-free/exec 卡 R287-A-HANDLERS（80 轮配额）实测 **15 轮 / 5.42 min**，交付 `_r287/cardA.py`+`cardA.txt`（10/10 PASS，8 个 handler 体内 0 处命令槽相对访问）；#962 hy4flash-free/exec 卡 R287-B-TEAM（80 轮配额）实测 **11 轮 / 3.20 min**，交付 `_r287/cardB.py`+`cardB.txt`（17/17 PASS，edi = eax − [0xb0cc20] + 1 ∈ 1..3；0x730990 纯谓词 al=1@0x7309f7 / al=0@0x7309fe）；#963 deepseek/recheck 跨家族只读卡 R287-AUDIT（50 轮配额）实测 **29 轮 / 5.13 min**，交付 `_r287/audit/auditA.py`+`auditA.txt`（23/23 PASS，主张 1/2 均 CONFIRMED，补报「R286 槽 0 应为槽 10」）；并发峰值 3 ≤ MAX_SUBAGENTS=4
- 否证 5 条：R286「0x7edfe0 槽 0」；卡 A 的「handler 入口 ecx = 命令槽基址」前提（ecx 恒为 TabClass this，槽地址只在 eax 中算出）；主会话 m50 首版自身 6 条错判（第 5 字节判据却比整串、槽数上限 80 越过 COL、函数定界把前向 jmp 当终结、rd 多读 1 字节、Σ 集合方向写反、0x4c9150 误当 ret 桩实为 xor eax,eax; ret）；审计员报的 0x6d04dc call [eax+0x34]（实为 0x6d04de）；卡 A 对 0x730af0 末指令形态的描述（末指令是 jmp，控制流仍终结于 ret）
- 自测：`_r287/m52_final.py` **35 项全 PASS**、`_r287/m80_final2.py` **23 项全 PASS**、`_r287/m82_auditrecheck.py` **7 项全 PASS**、`_r287/m61_slotverify.py` **15 项全 PASS**、`_r287/m11_shared.py`（0x4e1960 17 处 / 0x4e1570 20 处逐条虚表归属与类名）、`_r287/m22_img.py`（全镜像 dword 站点扫描）
- 未取得：① 0x80ef / 0xc0ef 两个 id 空洞来历；② Team02（0xb0cc28）写而不读的用途；③ 槽 0x18 实现者所写 +0x1c 的语义与读者；④ [slot+0x2d] 与 [slot+0x1c] 两状态字节的依赖次序；⑤ 两处 25 槽遍历循环的宿主函数定界与业务名
- 下轮待办：R288 继续 gamemd.exe 静态本体取证：(1)【最高优先】两处 25 槽遍历循环 0x6d04d1 / 0x6d05d1 的宿主函数定界（入口/出口/指令数）及其调用的槽实现者（0x20/0x30/0x34）逐个定界，据此把「槽元素 = UI 控件」钉到绘制/输入回调；(2) 定出 [slot+0x1c] 的全部读者（0x4e1960 是唯一写者则读者必在 else 分支），判它与 +0x2d 的先后依赖；(3) 6 个直连 handler 的实际入参（eax/edx/栈）语义，因为 ecx 恒为 TabClass this，故 handler 拿到的命令槽必从别的寄存器或全局取；(4) 次优先：C11 永不 FAIL id 现态复测、C7 三死分支
"""
app(P+'/R14_COMMON.md', S2, 1081, 'R14')
app('/home/t628/projects/ra2-campaign-forge/lead/GOAL_THREE_TARGETS_20261018.md', LED, 337, 'LED')
app('/home/t628/projects/ra2-campaign-forge/lead/LEAD_LOCK', LOCK, 137, 'LOCK')
app(P+'/STATUS_BOARD.md', BOARD, 0, 'BOARD')
print('APPENDED')
