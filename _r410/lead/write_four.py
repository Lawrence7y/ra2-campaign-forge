#!/usr/bin/env python3
"""R410 four-piece append with wx backup + pre/post SHA+CR assertions, single write per file."""
import hashlib, os, datetime
BASE="/home/t628/projects/ra2-campaign-forge/"
BK=BASE+"R17_LEAD_BASELINE/"
STAMP=datetime.datetime.now().strftime("%Y%m%dT%H%M%S")
def E(s): return s.encode('utf-8')
def sha(b): return hashlib.sha256(b).hexdigest()
SPEC={
 "COMMON":dict(path="lead/next_re_20261117_r14/R14_COMMON.md",cr=1081,sha="3fcdd823cdb75d548739d638f225df38d6db0f09784e505d432dc2d3bee6dd57",
   tag="2.697",section=E(
   "## 2.697\n\n"
   "- R410 静态主攻双卡（任务2351 Card A / 任务2352 Card B，HY4-free 请求80/实际36轮(19.43min，[OVERTIME 19.43' vs 8'])/44轮(3.93min，无OVERTIME)）：Card A 裁定 0xa83d10 全局容器 +0x18/+0x24 字段在静态代码中无写点（lea 加载 0、mov reg!=ecx 立即数 0、绝对写 +0x18/+0x24 各 0、mov ecx 后 24B 窗口写 0），H2（运行期/外部构造填充）成立，H1/H3/H4 排除；正控 b9 10 3d a8 00=114、反控 11 3d a8 00=0。\n"
   "- R410 +0x3c（0xa83d4c）主会话独立复算纠正 Card A 口径：绝对写操作码 4 处（0x52d9de 891d→ebx、0x685231 891d→ebx、0x688109 892d→ebp、0x68ace9 a3→eax），Card A detail 过滤漏掉 89 1d/2d 形式，但读多写少的定性不变（读锚点 a1=198/8b0d=192/8b15=84）。\n"
   "- R410 Card B 裁定 0x408610 输出结构 +0x14 槽为字节率 bytes/sec（H1）：唯一直接消费者 0x408560 以 RIFF data 块字节数（0x408743 mov ecx,[esp+0x18] / 0x408749 mov [edx],ecx）为分子、[ecx+0x14] 为分母，商=毫秒；唯一 E8 call 点 0x7208ce，0x7208af lea edx,[esp+0x18]→0x7208b8 call 0x408610→0x7208c4 mov edx,[esp+0x10]→0x7208c8 lea ecx,[esp+0x18]→0x7208ce call 0x408560→0x7208dc call 0x7c9380→0x7208ec fstp [edx+0x284]，同源链闭合。\n"
   "- R410 主会话 _r410/lead/recompute.py 独立复算：exe sha 73201cc0...3476、.text sha c0368a17...eb738；b9 锚点 114/反控 0；lea 0；call 0x408560 唯一 0x7208ce；0x408560/0x7208 窗口逐条反汇编与卡面一致。看板 257 行无需归档；五项 CR OK(1081/137/337/0/2952)。未启动 gamemd.exe、未整段 detail、未运行期推断、未改门禁/FACT_INDEX。\n")),
 "LED":dict(path="lead/GOAL_THREE_TARGETS_20261018.md",cr=337,sha="0adb7ba1f763ff6d2af2b61bf81cbcd0b61fb81c7762534eb8a137b1dd29e286",
   tag="1744",section=E(
   "## §1744\n\n"
   "- R410 静态取证：0xa83d10 全局容器对象 +0x18（数组基址）/+0x24（元素数）静态代码无写点（lea 加载 0、mov reg!=ecx 立即数 0、绝对地址写 0、ecx 加载后窗口写 0），H2 运行期/外部构造填充；+0x3c 主会话复算有 4 处静态写（0x52d9de/0x685231/0x688109/0x68ace9），纠正 Card A 细节口径但不改变裁定。\n"
   "- R410 静态取证：0x408610 输出结构 +0x14 槽 = bytes/sec。唯一 call 0x408560 点 0x7208ce；分子来自 RIFF data 块字节数（0x408749 mov [edx],ecx），分母 [ecx+0x14] 与 0x408610 ebx+0x14 同源（0x7208af/0x7208c8 同一 &[esp+0x18]）；商经 0x7c9380 再除 1000 写浮点 [edx+0x284]，H1 字节率，H2/H3/H4 排除。\n")),
 "LOCK":dict(path="lead/LEAD_LOCK",cr=137,sha="b1b1ea7ee97684d5d4efbe9ca98959d3f6af93e93b6c28f008f0eabf2a7cc9dc",
   tag="AAY",section=E(
   "\n## AAY · R17 第 410 轮（2026-12-06）· 0xa83d10 字段初始化缺位与 0x14 字节率语义双实证\n\n"
   "- 任务2351(Card A，HY4-free 请求80/实际36轮，19.43min，[OVERTIME 19.43' vs 8'])：H2，0xa83d10 的 +0x18/+0x24 静态无写点（lea 0 / mov reg!=ecx 0 / 绝对写 0 / ecx 后窗口写 0），正控 b9 锚点 114、反控 0；字段由运行期或外部构造填充。\n"
   "- 任务2352(Card B，HY4-free 请求80/实际44轮，3.93min，无OVERTIME)：H1，0x408610 输出 +0x14 = bytes/sec；唯一消费者 0x408560 以 RIFF data 字节数为分子、[ecx+0x14] 为分母得毫秒；唯一 E8 call 点 0x7208ce，同源链 &[esp+0x18] 闭合。\n"
   "- 主会话 _r410/lead/recompute.py 独立复算通过：exe sha 73201cc0...3476；纠正 Card A +0x3c 写口径（实为 4 处：0x52d9de/0x685231/0x688109/0x68ace9）不改裁定；看板 257 行无需归档；wx 备份+SHA/CR 断言写入§2.697/§1744/AAY 第410轮/R410 记录；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n")),
 "BOARD":dict(path="lead/next_re_20261117_r14/STATUS_BOARD.md",cr=0,sha="a004553ade6d0d8d19c70609947ff37dca786150d5f05b5820ae5d31ae068539",
   tag="R410",section=E(
   "## R410（2026-12-06）0xa83d10 字段初始化缺位与 0x14 字节率语义双实证\n\n"
   "- 任务2351(Card A HY4-free请80/实际36轮，[OVERTIME 19.43' vs 8'])：H2，0xa83d10 的 +0x18/+0x24 静态无写点（lea 0 / reg!=ecx 立即数 0 / 绝对写 0 / ecx 后窗口写 0），正控 b9=114、反控 0。\n"
   "- 任务2352(Card B HY4-free请80/实际44轮，无OVERTIME)：H1，0x408610 输出 +0x14=bytes/sec；唯一消费者 0x408560 以 RIFF data 字节数/字节率得毫秒；唯一 E8 call 点 0x7208ce，同源链闭合。\n"
   "- 主会话独立复算通过，纠正 Card A +0x3c 写口径（4 处）不改裁定；看板 257 行无需归档；五项CR OK(1081/137/337/0/2952)。未启动gamemd.exe、未整段detail、未运行期推断、未改门禁/FACT_INDEX、无孤儿进程。\n")),
}
for tag,s in SPEC.items():
    p=BASE+s["path"]; old=open(p,'rb').read()
    assert sha(old)==s["sha"],(tag,"old sha mismatch")
    assert old.count(b'\r')==s["cr"],(tag,"old CR mismatch")
    assert old.endswith(b'\n'),(tag,"no trailing LF")
    assert b'\r' not in s["section"],(tag,"section has CR")
    # wx-exclusive unique backup
    bk=BK+f"R410_{tag}_{STAMP}_{sha(old)[:12]}.wx.bak"
    with open(bk,'xb') as f: f.write(old); f.flush(); os.fsync(f.fileno())
    assert open(bk,'rb').read()==old,(tag,"backup readback mismatch")
    new=old+s["section"]
    assert new.count(b'\r')==s["cr"],(tag,"new CR mismatch")
    with open(p,'ab') as f:
        f.write(s["section"]); f.flush(); os.fsync(f.fileno())
    chk=open(p,'rb').read()
    assert chk==new,(tag,"readback mismatch")
    print(tag,"OK CR",chk.count(b'\r'),"LF",chk.count(b'\n'),"sha",sha(chk)[:16],"backup",os.path.basename(bk))
