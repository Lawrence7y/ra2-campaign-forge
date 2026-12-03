#!/usr/bin/env python3
"""R293CJ four-piece append with strict xb backup + CR/prefix checks."""
import os,hashlib,datetime,json
ROOT='/home/t628/projects/ra2-campaign-forge'
BASE=ROOT+'/lead/next_re_20261117_r14'
BL=BASE+'/R17_LEAD_BASELINE'
FILES={
 'R14_COMMON': BASE+'/R14_COMMON.md',
 'LEDGER': ROOT+'/lead/GOAL_THREE_TARGETS_20261018.md',
 'LEAD_LOCK': ROOT+'/lead/LEAD_LOCK',
 'STATUS_BOARD': BASE+'/STATUS_BOARD.md',
}
CR={'R14_COMMON':1081,'LEDGER':337,'LEAD_LOCK':137,'STATUS_BOARD':0}
sha=lambda b: hashlib.sha256(b).hexdigest()
def read(p): return open(p,'rb').read()
stamp=datetime.datetime.now().strftime('%Y%m%dT%H%M%S')

R14=(
"\n## 2.430 · R293CJ 静态本体两问：DynamicVector slot2 函数体语义与双 vtable 对照\n\n"
"- Q1 H1：0x5d8730 是 DynamicVectorClass<MultiplayerGameMode*> slot2(+8) 的 Set_Capacity。入口 53558b6c240c5685ed，67 指令至 0x5d87d4 ret 8(c20800)；字段集 {0x0,4,8,0xc,0xd,0x10}（+0 裸 [esi] 在 0x5d87ba 取 vptr，+4 数组指针 0x5d87aa 写新值，+8 used 0x5d87b2，+0xc/+0xd 标志，+0x10 容量 0x5d87cb）；直接 E8 0x7c8e17(0x5d8752)/0x7c8b3d(0x5d8799) 加间接 call [edx+0xc] 0x5d87be；元素拷贝 8b5482fc/895487fc scale 4。.text 到 0x5d8730 的 E8/E9 边均 0（raw rel32 与 disasm_lite 双法），E8/E9 总数因 0x46f59d 数据岛 strict disasm 截断不可复算，不落盘。\n"
"- Q2 H2：0x7eed40 基类 slot2=0x5d8590 与 0x5d8730 实质不同。订正子代理首 ret 截断假象：0x5d8590 完整 body 到 0x5d863b，三 ret（0x5d85d2/0x5d862b/0x5d863b），字段集 {0x0,4,8,0xc,0xd}（缺 +0x10），调用 0x7c8e17/0x7c8b3d 与间接 [edx+0xc] 0x5d8632。c7 05 写 0xabfda0=0x7eed20 共 8 处、=0x7eed40 仅 0x5d5b28 一处，链 0x5d79f5→0x5d7a05，0xabfda8 无 c7 写。raw [0x7eed28]=0x5d8730/[0x7eed48]=0x5d8590 与 symbols.json 一致。\n"
"- 子代理：free 1349 卡 A 16 轮/2.47 分 H1，free 1350 卡 B 13 轮/4.23 分 H2，audit 1351 deepseek 21 轮/5.98 分 PARTIAL（抓出 B 体截断与 A2 总数不可复算），均无 OVERTIME。规则 D 主会话复算 ruleD_final.txt 全 PASS（含裸 [esi] 与三 ret 订正）。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。证据 _r293/r293cj/EVIDENCE_R293CJ.md。\n"
)

LEDGER=(
"\n## §1483 · R293CJ slot2 函数体语义与双 vtable 对照\n\n"
"- Q1 H1：0x5d8730 = DynamicVectorClass<MultiplayerGameMode*> Set_Capacity，67 指令/ret 8@0x5d87d4，字段 {0,4,8,0xc,0xd,0x10}，E8 0x7c8e17/0x7c8b3d + 间接 [edx+0xc]，元素拷贝 scale 4，E8/E9 边到 0x5d8730 为 0。\n"
"- Q2 H2：0x5d8590 完整 body 三 ret 到 0x5d863b，字段 {0,4,8,0xc,0xd} 缺 +0x10，与 0x5d8730 实质不同；写点 8×0x7eed20+1×0x7eed40 全在 0xabfda0，0xabfda8 无 c7 写。审计订正首 ret 截断假象；总数不可复算不落盘。\n"
"- 子代理与复算同 R14_COMMON 2.430。证据 _r293/r293cj/EVIDENCE_R293CJ.md。\n"
)

LOCK=(
"\n\n**CJ · R293CJ slot2 函数体与双 vtable 对照.** 静态两问闭合：Q1 H1——0x5d8730 为 DynamicVectorClass<MultiplayerGameMode*> 的 Set_Capacity，67 指令、字段 {0,4,8,0xc,0xd,0x10}、E8 0x7c8e17/0x7c8b3d + 间接 [edx+0xc]、元素拷贝 scale 4，到 0x5d8730 的 E8/E9 边 0。Q2 H2——0x5d8590 基类版完整 body 三 ret 到 0x5d863b、字段 {0,4,8,0xc,0xd} 缺 +0x10、两直接 E8 加一间接，与 0x5d8730 实质不同；订正首 ret 截断。c7 写 0xabfda0=0x7eed20 八处、=0x7eed40 一处，0xabfda8 无写。free 1349/1350 实跑 16/13 轮，audit 1351 实跑 21 轮 PARTIAL，规则 D 复算全 PASS。运行期 vptr 装载/落点留 win-main。证据 _r293/r293cj/EVIDENCE_R293CJ.md。\n"
)

BOARD=(
"- R293CJ 静态本体两问：Q1 H1 0x5d8730 Set_Capacity（字段 {0,4,8,0xc,0xd,0x10}，E8 0x7c8e17/0x7c8b3d，E8/E9 边 0）；Q2 H2 0x5d8590 完整三 ret 字段缺 +0x10，与派生版实质不同，订正首 ret 截断。写点 8×0x7eed20+1×0x7eed40 全在 0xabfda0。free 1349 16 轮、1350 13 轮、audit 1351 21 轮 PARTIAL；规则 D 复算全 PASS，无 OVERTIME。CR 1081/337/137/0/2952 全绿，未启动游戏，无孤儿。\n"
"- 证据：_r293/r293cj/EVIDENCE_R293CJ.md。\n"
)

APPEND={'R14_COMMON':R14,'LEDGER':LEDGER,'LEAD_LOCK':LOCK,'STATUS_BOARD':BOARD}
res={}
for k,path in FILES.items():
    old=read(path)
    assert old.count(b'\r')==CR[k], (k,'old CR',old.count(b'\r'))
    bak=os.path.join(BL,f'{stamp}_R293CJ_{k}.bak')
    with open(bak,'xb') as f: f.write(old)
    assert read(bak)==old, (k,'backup mismatch')
    new=old+APPEND[k].encode('utf-8')
    assert new.count(b'\r')==CR[k], (k,'new CR',new.count(b'\r'))
    with open(path,'wb') as f: f.write(new)
    back=read(path)
    assert back==new and back.startswith(old) and back.count(b'\r')==CR[k], (k,'readback fail')
    res[k]={'bak':os.path.basename(bak),'old_cr':old.count(b'\r'),'new_cr':back.count(b'\r'),'old_sha':sha(old)[:12],'new_sha':sha(back)[:12],'added_bytes':len(new)-len(old)}
board=read(FILES['STATUS_BOARD'])
assert board.count(b'\r')==0
assert board.count(b'\n')<=300, ('board too long',board.count(b'\n'))
print(json.dumps({'ok':True,'writes':res,'board_lines':board.count(b'\n')},ensure_ascii=False,indent=2))
