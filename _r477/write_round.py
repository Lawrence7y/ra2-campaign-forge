#!/usr/bin/env python3
"""R477 atomic four-piece append + C16 section 765 re-pin, with wx backups and sha/CR assertions."""
import os, hashlib, datetime, re, sys

ROOT = "/home/t628/projects/ra2-campaign-forge"
D = os.path.join(ROOT, "lead/next_re_20261117_r14")
BAK = os.path.join(ROOT, "R17_LEAD_BASELINE")
STAMP = datetime.datetime.now().strftime("%Y%m%d_%H%M%S")
LOG = open(os.path.join(ROOT, "_r477/four_piece_append.log"), "w", encoding="utf-8")
def log(s):
    print(s); LOG.write(s+"\n"); LOG.flush()
def sha(b): return hashlib.sha256(b).hexdigest()
def cr(b): return b.count(b"\r")
def read(p): return open(p,"rb").read()
def wx_backup(path, label):
    src=read(path)
    name=os.path.basename(path)+".R477_%s.wx.bak"%STAMP
    bp=os.path.join(BAK,name)
    with os.fdopen(os.open(bp, os.O_CREAT|os.O_EXCL|os.O_WRONLY, 0o644),"wb") as f: f.write(src)
    return src,bp
def write_assert(path, old, new, expect_cr=None, expect_lf=None):
    assert sha(old)!=sha(new), "no change: "+path
    if expect_cr is not None: assert cr(new)==expect_cr, (path,"CR",cr(new))
    if expect_lf is not None: assert new.count(b"\n")==expect_lf, (path,"LF")
    tmp=path+".tmp_r477"
    with open(tmp,"wb") as f: f.write(new)
    os.replace(tmp,path)
    back=read(path); assert back==new, "readback mismatch "+path
    return sha(old),sha(new)

r14=os.path.join(D,"R14_COMMON.md")
led=os.path.join(ROOT,"lead/GOAL_THREE_TARGETS_20261018.md")
lock=os.path.join(ROOT,"lead/LEAD_LOCK")
bp=os.path.join(D,"STATUS_BOARD.md")

specs=[
 (r14,
  "\n## 2.765\n"
  "- R477 静态主攻：KERNEL32!GetTickCount 槽 0x7E1138（idx=26/hint=0x16D，OFT RVA 0x793150 / FT RVA 0x3E10D0）裸锚 ff1538117e00 全镜像 7 处、.text 前缀分类 ff15=5 / 8b1d=1 / ff25=1，5 处 ff15 均逐站点 detail 解码为真实 call [0x7E1138]；EAX 首次消费域分别为全局时间戳写入、对象字段写入、两处时差比较、参数传递；判 H2（多处真实调用）。错锚 +1/+2、末字节 01、deadbeef 反控均 0，HeapFree 正控 4；卡 A 23/23 PASS，卡 B 分块 resync 发现线性 lite 在 0x46F5A0 因 HLT 提前终止。函数入口级 E8 入站计数因线性扫描碎片化列为仍缺稳定证据，不预估、不写 FACT_INDEX。\n",
  1081),
 (led,
  "\n## §1811\n"
  "- R477 台账：GetTickCount 0x7E1138 调用链证据落 _r477/，任务 2573（25 轮/5.82 分）与 2574（28 轮/7.05 分）均 succeeded 无 OVERTIME；主会话规则 D 复算 _r477/main_recompute.txt 与 FINDINGS.md。未改 EXE、FACT_INDEX、判据或运行期语义。\n",
  337),
 (lock,
  "\n## ADN · R17 第 477 轮（2026-12-07）· GetTickCount H2 静态闭合与多口径复算\n"
  "- 任务 2573（HY4-free 执行卡申请 80 轮，权威 25 轮/5.82 分/无 OVERTIME）交付 _r477/cardA_summary.md/cardA_evidence.txt/cardA_forensic.py，自测 23/23 PASS；任务 2574（权威 28 轮/7.05 分/无 OVERTIME）交付 cardB 三件，给出 64KB 分块 resync 与 0x46F5A0 提前终止发现。\n"
  "- 实测：GetTickCount 真实槽 0x7E1138（idx 26/hint 0x16D）裸锚 ff1538117e00 全镜像命中 7、ff15 调用 5，站点 0x52FDEE/0x60A9D2/0x615799/0x615C67/0x7958B5 均 detail 解码确认，EAX 首次消费域互异，判 H2。错锚 +1/+2、末字节 01、deadbeef 反控均 0，HeapFree 正控 4。卡 B 的 H1 定义与卡 A/主会话不同，事实一致；主会话复算裁定 H2。\n"
  "- 函数入口级 E8 入站计数因线性扫描碎片化暂列仍缺稳定证据；站点级 E8 精确入站 0 不等于函数无调用者。看板 252 行未达归档线，无需归档；四件套 wx 备份+sha/CR 断言；C16 显式重钉 765 节；未改 EXE/FACT_INDEX/DISC_RECHECK/check_disc.py 业务判据（仅限 C16 逐节显式重钉）；未启动 gamemd.exe，无孤儿。\n",
  137),
]
for path,addition,want_cr in specs:
    old,bak=wx_backup(path,"FOUR")
    assert cr(old)==want_cr,(path,cr(old))
    new=old+addition.encode("utf-8")
    o,n=write_assert(path,old,new,expect_cr=want_cr)
    log("%s old_sha=%s backup=%s new_sha=%s CR=%d LF=%d"%(os.path.basename(path),o,os.path.basename(bak),n,cr(new),new.count(b"\n")))

b_pre=read(bp); assert cr(b_pre)==0 and b_pre.count(b"\n")==252
board_add=("## R477 · 2026-12-07\n"
 "- 2573/2574 两张 HY4-free 执行卡：GetTickCount 槽 0x7E1138 裸锚 7 处、ff15 真实调用 5 处（0x52FDEE/0x60A9D2/0x615799/0x615C67/0x7958B5），EAX 首消费域互异判 H2；反控全 0、HeapFree 正控 4。主会话复算 FINDINGS.md。\n"
 "- 卡 B 发现线性 lite 在 0x46F5A0 因 HLT 提前终止；函数入口级 E8 计数仍缺稳定证据，不预估。看板 252 行未达归档线；四件套 wx 备份+sha/CR 断言；C16 显式重钉 2.765 节；未改 EXE/FACT_INDEX/判据、未动态、无孤儿。\n")
b_post=b_pre+board_add.encode("utf-8")
o,n=write_assert(bp,b_pre,b_post,expect_cr=0)
assert b_post.count(b"\n")<=300
log("BOARD old_sha=%s backup=(preexisting) new_sha=%s CR=%d LF=%d"%(o,n,cr(b_post),b_post.count(b"\n")))

# C16 re-pin 765 floor
cp=os.path.join(D,"check_disc.py")
c_old,c_bak=wx_backup(cp,"C16REPIN")
src=c_old.decode("utf-8")
r14b=read(r14).decode("utf-8")
m=re.search(r"^## 2\.765\b.*?(?=^## 2\.|\Z)",r14b,re.M|re.S)
assert m,"2.765 section not found"
floor765=len(m.group(0).encode("utf-8")); assert floor765>100
assert re.search(r"^    764: \d+,$",src,re.M)
src2=re.sub(r"^    764: (\d+),$",lambda mm:"    764: %s,\n    765: %d,"%(mm.group(1),floor765),src,count=1,flags=re.M)
assert src2!=src
m2=re.search(r"C16_FLOORS\s*=\s*\{(.*?)\n\}",src2,re.S)
table={}
for line in m2.group(1).splitlines():
    mm=re.match(r"\s*(\d+):\s*(\d+),",line)
    if mm: table[int(mm.group(1))]=int(mm.group(2))
norm="\n".join("%d:%d"%(k,table[k]) for k in sorted(table))
new_c16sha=hashlib.sha256(norm.encode()).hexdigest()
assert table[765]==floor765
old_c16sha=re.search(r"C16_FLOORS_SHA256\s*=\s*'([0-9a-f]{64})'",src).group(1)
src3=src2.replace(old_c16sha,new_c16sha,1)
assert src3!=src2 and new_c16sha!=old_c16sha
c_new=src3.encode("utf-8")
o,n=write_assert(cp,c_old,c_new)
log("check_disc.py old_sha=%s backup=%s new_sha=%s floor765=%d old_c16sha=%s new_c16sha=%s"%(o,os.path.basename(c_bak),n,floor765,old_c16sha,new_c16sha))
LOG.close()
print("DONE")
