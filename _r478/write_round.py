#!/usr/bin/env python3
"""R478 atomic four-piece append + C16 section 766 re-pin."""
import os, hashlib, datetime, re
ROOT = "/home/t628/projects/ra2-campaign-forge"
D = os.path.join(ROOT, "lead/next_re_20261117_r14")
BAK = os.path.join(ROOT, "R17_LEAD_BASELINE")
STAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
LOG = open(os.path.join(ROOT,"_r478/four_piece_append.log"),"w",encoding="utf-8")
def log(s): print(s); LOG.write(s+"\n"); LOG.flush()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b"\r")
def read(p): return open(p,"rb").read()
def wx_backup(path,label):
    src=read(path); name=os.path.basename(path)+".R478_%s_%s.wx.bak"%(STAMP,label)
    bp=os.path.join(BAK,name)
    with os.fdopen(os.open(bp,os.O_CREAT|os.O_EXCL|os.O_WRONLY,0o644),"wb") as f: f.write(src)
    return src,bp
def write_assert(path,old,new,expect_cr=None):
    assert sha(old)!=sha(new),"no change: "+path
    if expect_cr is not None: assert cr(new)==expect_cr,(path,"CR",cr(new))
    tmp=path+".tmp_r478"
    with open(tmp,"wb") as f: f.write(new)
    os.replace(tmp,path)
    back=read(path); assert back==new,"readback mismatch "+path
    return sha(old),sha(new)
r14=os.path.join(D,"R14_COMMON.md")
led=os.path.join(ROOT,"lead/GOAL_THREE_TARGETS_20261018.md")
lock=os.path.join(ROOT,"lead/LEAD_LOCK")
bp=os.path.join(D,"STATUS_BOARD.md")
specs=[
 (r14,
  "\n## 2.766\n"
  "- R478 静态主攻：KERNEL32!WaitForMultipleObjects 槽 0x7E113C（idx=27/hint=0x2CC）裸锚 ff153c117e00 实测 .text 3 处（0x664639/0x787E21/0x787F23），detail 均为真实 ff15 call 且每处有 0x102(WAIT_TIMEOUT) 判定，判 H2；KERNEL32!GetCurrentThreadId 槽 0x7E11D0（idx=64/hint=0xFA）裸锚 ff15d0117e00 实测 5 处（0x411B3B/0x4C90D0/0x6BB9D2/0x7D13C5/0x7D1450），EAX 分别为参数传递/全局缓存读比较/全局缓存写/对象字段写两处，判 H2。全局 0xB730E8 字面量引用恰 2（0x4C90D8 读/0x6BB9D9 写），单写单读配对成立但静态不排除间接寻址。错锚 +1/+2、末字节 01、deadbeef 反控全 0，HeapFree 正控 4。卡 A 入栈参数实测与调度提示不符：0x12 是 nCount、dwMilliseconds=0；0x787E21/0x787F23 函数入口及 E8 入站仍缺稳定证据。主会话规则 D 复算 44/44 PASS，落 _r478/。\n",1081),
 (led,
  "\n## §1812\n"
  "- R478 台账：WaitForMultipleObjects 0x7E113C 与 GetCurrentThreadId 0x7E11D0 调用链证据落 _r478/，任务 2576（46 轮/7.13 分）与 2577（23 轮/5.42 分）均 succeeded 无 OVERTIME；主会话规则 D 复算 _r478/main_recompute.txt 44/44 PASS 与 FINDINGS.md。未改 EXE 业务判据/FACT_INDEX/DISC_RECHECK；运行期参数值留 win-main。\n",337),
 (lock,
  "\n## ADO · R17 第 478 轮（2026-12-07）· WaitForMultipleObjects/GetCurrentThreadId 双槽静态闭合\n"
  "- 任务 2576（HY4-free 执行卡 A 申请 80 轮，权威 46 轮/7.13 分/无 OVERTIME）交付 _r478/cardA_summary.md/cardA_evidence.txt/cardA_forensic.py；任务 2577（23 轮/5.42 分/无 OVERTIME）交付 cardB 三件。两卡脚本独立重跑、正反控自测通过。\n"
  "- 实测：WaitForMultipleObjects idx27/hint0x2CC/IAT 0x7E113C 裸锚 3 处站点 0x664639/0x787E21/0x787F23，均真实 call 且 EAX 首消费即 0x102 超时判定；GetCurrentThreadId idx64/hint0xFA/IAT 0x7E11D0 裸锚 5 处站点 EAX 消费域互异，0xB730E8 字面量单写单读配对。两个目标错锚/末字节/deadbeef 反控均 0、HeapFree 正控 4。\n"
  "- 卡 A 纠正调度提示：bWaitAll=1/dwMilliseconds=0x12 未获字节支持；实际 0x12 为 nCount、dwMilliseconds=0。站点 0x787E21/0x787F23 函数入口与 E8 入站仍缺稳定证据，运行期线程 ID/缓存一致性留 win-main。看板 255 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 766 节；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 判据（仅 C16 逐节重钉）；未启动 gamemd.exe、未整段 detail、无孤儿。\n",137),
]
for path,addition,want_cr in specs:
    old,bak=wx_backup(path,"FOUR"); assert cr(old)==want_cr,(path,cr(old))
    new=old+addition.encode("utf-8"); o,n=write_assert(path,old,new,expect_cr=want_cr)
    log("%s old_sha=%s backup=%s new_sha=%s CR=%d LF=%d"%(os.path.basename(path),o,os.path.basename(bak),n,cr(new),new.count(b"\n")))
b_pre=read(bp); assert cr(b_pre)==0 and b_pre.count(b"\n")==255
board_add=("## R478 · 2026-12-07\n"
 "- 2576/2577 两张 HY4-free 执行卡：WaitForMultipleObjects 0x7E113C 裸锚 3 处（0x664639/0x787E21/0x787F23）均 WAIT_TIMEOUT 消费判 H2；GetCurrentThreadId 0x7E11D0 裸锚 5 处、0xB730E8 单写单读字面量配对判 H2；反控全 0。主会话复算 44/44 PASS，FINDINGS.md。\n"
 "- 卡 A 纠正 bWaitAll/dwMilliseconds 提示，0x12 实测为 nCount；0x787E21/0x787F23 入口级 E8 入站仍缺稳定证据。看板 255 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.766 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。\n")
b_post=b_pre+board_add.encode("utf-8")
o,n=write_assert(bp,b_pre,b_post,expect_cr=0); assert b_post.count(b"\n")<=300
log("BOARD old_sha=%s new_sha=%s CR=%d LF=%d"%(o,n,cr(b_post),b_post.count(b"\n")))
cp=os.path.join(D,"check_disc.py")
c_old,c_bak=wx_backup(cp,"C16REPIN"); src=c_old.decode("utf-8")
r14b=read(r14).decode("utf-8")
m=re.search(r"^## 2\.766\b.*?(?=^## 2\.|\Z)",r14b,re.M|re.S); assert m,"2.766 section not found"
floor766=len(m.group(0).encode("utf-8")); assert floor766>100
assert re.search(r"^    765: \d+,$",src,re.M)
src2=re.sub(r"^    765: (\d+),$",lambda mm:"    765: %s,\n    766: %d,"%(mm.group(1),floor766),src,count=1,flags=re.M)
assert src2!=src
m2=re.search(r"C16_FLOORS\s*=\s*\{(.*?)\n\}",src2,re.S); table={}
for line in m2.group(1).splitlines():
    mm=re.match(r"\s*(\d+):\s*(\d+),",line)
    if mm: table[int(mm.group(1))]=int(mm.group(2))
norm="\n".join("%d:%d"%(k,table[k]) for k in sorted(table))
new_c16sha=hashlib.sha256(norm.encode()).hexdigest()
assert table[766]==floor766
old_c16sha=re.search(r"C16_FLOORS_SHA256\s*=\s*'([0-9a-f]{64})'",src).group(1)
src3=src2.replace(old_c16sha,new_c16sha,1); assert src3!=src2 and new_c16sha!=old_c16sha
o,n=write_assert(cp,c_old,src3.encode("utf-8"))
log("check_disc.py old_sha=%s backup=%s new_sha=%s floor766=%d old_c16sha=%s new_c16sha=%s"%(o,os.path.basename(c_bak),n,floor766,old_c16sha,new_c16sha))
LOG.close(); print("DONE")
