import os,hashlib,io
BASE='R17_LEAD_BASELINE'
TS='20261202T051500'
def sha(p):
    return hashlib.sha256(open(p,'rb').read()).hexdigest()
targets={
 'lead/next_re_20261117_r14/R14_COMMON.md':('3116a8057f9bf31cf45547bd3ad6b65146e3e6374d823cbf6c8aef0aa505ae3f',1081),
 'lead/GOAL_THREE_TARGETS_20261018.md':('ea853ed848beeb92d4774b5ffc7cf619d2598c3af7c93a04ac5d844e2ad24b6c',337),
 'lead/LEAD_LOCK':('8563f6ef78c4fe48031747e4b23892ae231019182489f3e115e116ee9febf9aa',137),
 'lead/next_re_20261117_r14/STATUS_BOARD.md':('4b1aa4e95db47bddcb330bf2627224cc38282d1e61a966d1efe2e5840fc5309c',0),
}
# 1) backup with wx (exclusive create) + assert old sha/CR
for p,(old_sha,old_cr) in targets.items():
    d=open(p,'rb').read()
    assert sha(p)==old_sha, p
    assert d.count(b'\r')==old_cr, (p,d.count(b'\r'))
    bak=os.path.join(BASE, os.path.basename(p)+'.r289_'+TS+'.bak')
    with open(bak,'xb') as f: f.write(d)
    print("BAK %s %d bytes sha %s.."%(bak,len(d),sha(bak)[:16]))

SEC357 = """
## 2.357 · R289 TechnoClass+0x21c 是 HouseClass*（推翻 R288「标量」结论）：vtable 槽 9 = 0x6f3f40 的「判空 + 与 [0xa83d4c] 比较 + 派生 +0x41a」形态 ＋ 355 处直接解引用 ＋ 0x7514d0 为按名查表返回索引（同偏移跨类复用的真因）

**A 写站点全表（10 处对象成员 + 2 处栈局部）.** 对象成员写：0x595aa5 89 9e 1c 02 00 00（ebx=0）、0x665958 89 ae 1c 02 00 00（ebp 整块清零）、0x669a54 89 86 1c 02 00 00（eax=0x7514d0 返回值，属另一类）、0x69712e c6 85 1c 02 00 00 01（唯一 byte 写）、0x6f2d1b 89 96 1c 02 00 00（edx=[esp+0x14]）、0x6f4610 89 9e 1c 02 00 00（ebx=0）、0x701735 89 ae 1c 02 00 00（ebp）、0x7018c4 89 81 1c 02 00 00（eax=参数）、0x707a8e 89 9e 1c 02 00 00（ebx=0）、0x75f1d3 89 96 1c 02 00 00（edx）。栈局部 2 处：[esp+0x21c] 在 0x4b8f1f 与 0x632838，不计入对象字段。

**B TechnoClass 身份.** 0x7f4960 的 RTTI = .?AVTechnoClass@@；构造器 0x6f4500 于 0x6f450d c7 06 60 49 7f 00 写 [esi]=0x7f4960，0x6f4515 / 0x6f451c / 0x6f4523 依次写 +4/+8/+0xc = 0x7f4944 / 0x7f493c / 0x7f4934（同 RTTI 四视图）；0x6f4610 清 +0x21c、0x6f4616 清 +0x41a；0x6f4623 b9 78 ec a8 00 + 0x6f462c ff 52 10 把 this 登记进 0xa8ec78（DynamicVectorClass<TechnoClass*>，R288 直证）。

**C 唯一消费者是 vtable 槽 9 = 0x6f3f40.** 0x6f3f43 8b 86 1c 02 00 00 读 +0x21c；0x6f3f49 85 c0 + 74 18 判空；0x6f3f4d 39 05 4c 3d a8 00 与全局 [0xa83d4c] 比较；0x6f3f53 75 09；0x6f3f55 c6 86 1a 04 00 00 01 相等写 +0x41a=1；0x6f3f5e c6 86 1a 04 00 00 00 不等写 0；0x6f3f65 起 call [eax+0x84]。⇒ 指针语义 + +0x41a 是「是否本位玩家」缓存布尔。

**D [0xa83d4c] 是玩家本位 HouseClass*.** 0x688109 89 2d 4c 3d a8 00 存 ebp，被 0x6880ff 85 c0 + 0x688107 75 0d 门控（[esp+0x10]==0）；ebp 来自 0x687fc3 call 0x4f54a0（0x687fc8 mov ebp,eax），调用前 0x687f9b 68 b8 60 01 00 push 0x160b8、0x687fa8 call 0x7c8e17；0x4f54a0 于 0x4f5dcc c7 45 00 a0 a8 7e 00 写 [ebp]=0x7ea8a0，RTTI = .?AVHouseClass@@；同站点 0x68810f c6 85 ed 01 00 00 01 置该 House 的 +0x1ed=1。

**E 0x50b6f0 的实参即 HouseClass*.** 0x50b6f9 8a 81 ec 01 00 00 读 [ecx+0x1ec]、0x50b703 8a 81 ed 01 00 00 读 [ecx+0x1ed]，正是 0x4f56e5 88 9d ec 01 00 00 / 0x4f56eb 88 9d ed 01 00 00 清 0 的两字节（ebp=this）；模式非 0 分支 0x50b716 8b 15 4c 3d a8 00 + 0x50b71e 3b ca 0f 94 c0 = (ecx == 玩家本位 House)。217 个直接调用点中 174 个的 ecx 由 mov ecx,[X+0x21c] 直接装入（8 条指令窗口 146 个）；CreateTeam 0x731083 8b 8e 1c 02 00 00 + 0x73108d / 0x731095 即此链。

**F 直接解引用 355 处.** 判据：mov REG,[BASE+0x21c] 后 8 条指令内出现 [REG] / [REG+disp] / [REG*4] 且此前未重定义 REG。样例 0x413f98 → 0x413fa3 8b 40 34、0x4140d6 → 0x4140dc mov byte [eax+0x1fc],1、0x415a60 → 0x415a66 mov eax,[ecx+0x1e0]、0x43bf0b → 0x43bf11 mov byte [ecx+0x5778],1。⇒ R288「零处指针形态」被推翻。

**G 字段包含律.** 解引用目标 83 个互异偏移，75 个落在 0x4f54a0 的 [ebp+off] 写集合内；该类对象尺寸 0x160b8（0x687f9b push），构造器最大字段 0x160b4。8 个不在集合内的偏移为 0x108 / 0x258 / 0xe54 / 0x5704 / 0x5708 / 0x5714 / 0x5720 / 0x5750，其中 0x5704 处是 lea ecx,[eax+0x5704] 后 call [edx+0x14]（子对象虚调用），0xe54 有 6 个独立写者且邻近不出现 HouseClass vptr ⇒ 属同对象其它视图或跨类复用，不影响主结论（TechnoClass 侧最大字段仅 0x514）。

**H 同偏移跨类复用（R288 用例的真因）.** 0x669a54 所属函数体内 0x6699fe / 0x669a3f 两次 call 0x7514d0；0x7514d0 是「按名查表返回索引」：0x75151b 8b c6 返回循环下标 esi，无命中 0x751516 83 c8 ff 返回 −1，表基址 [0xb1d37c]、计数 [0xb1d388]、初始化 byte [0xb1d384]（0x750311 唯一写 1），比较器 0x7c8d20 为 ASCII 折叠大小写无关 strcmp（0x7c8d4a 2c 41 / 3c 1a / 1a c9 / 80 e1 20 / 02 c1 / 04 41）。该处 +0x21c 存索引而非指针 ⇒ 同一偏移在不同类语义不同。

**I 对齐反控.** +0x218 引用 416、+0x220 引用 70、+0x21a / +0x21b 引用 0、+0x21d 与 +0x21e 各 1；0x21c 的 1302 条引用是真实对齐 dword 字段。

**J 复算与子代理.** _r289/m35_final_verify.py 27 PASS / 0 FAIL、m42_ext.py 8 PASS / 0 FAIL、m43_recheckA.py 7 PASS / 0 FAIL，另有 m39/m40/m45/m46 明细；全部复用 _r281_lead/insn.tsv，未重扫 .text、未开 detail。子代理 #1064 hy4flash-free/exec R289_A_21CPTR 25 轮（独立复算得 487 直接解引用 / 187 ecx 传递，与我方 355 / 174 口径差异已定位为窗口与去重口径，结论一致）、#1065 hy4flash-free/exec R289_B_LOOKUP 22 轮（0x7514d0 返回索引 -1 形态、三全局定性、0x7c8d20 折叠 strcmp 全部对上）。#1066 deepseek/audit 本轮判为 running，未回收（见看板 R289 记录）。

**K 未取得.** ① 0xa83d4c 写者 0x68ace9 的索引来源 [0xa8022c]+idx*4 未定；② HouseClass +0x1ec 业务名（0x6880ad 置 1 条件已见 [esp+0x10]==0）；③ 8 个未落构造器写集合的偏移子对象归属；④ 0x6f3f40 后续 [eax+0x84] 调用链语义。
"""
p='lead/next_re_20261117_r14/R14_COMMON.md'
d=open(p,'rb').read()
assert d.count(b'\r')==1081
add=SEC357.replace('\r\n','\n')
if not d.endswith(b'\n'): add='\n'+add
with open(p,'r+b') as f:
    f.seek(0,2); f.write(add.encode('utf8'))
d2=open(p,'rb').read()
print("R14_COMMON CR=%d LF=%d bytes=%d"%(d2.count(b'\r'),d2.count(b'\n'),len(d2)))
assert d2.count(b'\r')==1081
print("TAIL:",d2[-140:].decode('utf8','replace').replace('\n','|'))
