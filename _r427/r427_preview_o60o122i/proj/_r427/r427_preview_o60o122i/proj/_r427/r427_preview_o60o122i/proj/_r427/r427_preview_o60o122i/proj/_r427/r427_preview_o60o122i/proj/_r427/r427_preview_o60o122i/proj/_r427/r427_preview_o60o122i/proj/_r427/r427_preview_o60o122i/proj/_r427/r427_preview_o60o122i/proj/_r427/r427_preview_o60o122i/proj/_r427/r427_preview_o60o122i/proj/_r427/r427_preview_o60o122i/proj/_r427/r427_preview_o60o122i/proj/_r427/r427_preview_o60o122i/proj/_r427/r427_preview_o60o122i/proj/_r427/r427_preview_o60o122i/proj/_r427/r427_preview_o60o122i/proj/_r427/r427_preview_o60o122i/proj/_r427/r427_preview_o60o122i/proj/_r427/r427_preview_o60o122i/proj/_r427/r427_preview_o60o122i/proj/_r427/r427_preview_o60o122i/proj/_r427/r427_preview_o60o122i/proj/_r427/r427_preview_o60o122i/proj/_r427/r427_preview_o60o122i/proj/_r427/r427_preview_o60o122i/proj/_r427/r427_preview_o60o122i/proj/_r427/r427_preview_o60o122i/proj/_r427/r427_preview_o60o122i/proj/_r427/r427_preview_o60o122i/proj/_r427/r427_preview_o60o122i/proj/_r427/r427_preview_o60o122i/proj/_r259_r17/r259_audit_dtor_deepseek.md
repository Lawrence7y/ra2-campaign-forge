# R259 审计（deepseek 家族，只读复核）：宿主装表点是析构函数 / 基类回收 这条订正

审计对象：`_r259_r17/*`（m9~m13）与 `_r259_r17/exec/cardA_fs.json`、`EVIDENCE_A.md`、`_r258_r17/m5_B_forbid_br_only.json`
被测二进制：`ra2bench/gamemd.exe` sha256 `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476` size 4825360
工具链复现一致性：我的独立解析得违例表 98 张、表-token 存点 4200 个（排除 esp），与 m9/m12/m13 一致。

## 判定总表

| 主张 | 判定 | 实测核心数 |
|---|---|---|
| 1 | CONFIRMED（“4 个”是下界） | test[esp+X],1 命中 3/11；call 0x7c8b3d 命中 7/11 |
| 2 | REFUTED | ctor 顺序与 dtor 相反（成员 0x65a77c 早于宿主 0x65a798） |
| 3 | 数字 CONFIRMED / 归因 REFUTED | 6/6、92/12000；5/5、82/10000；5/5、82/10000 |
| 4 | 数字 CONFIRMED / 检验恒真 REFUTED | 11/11 disp<=M；全库 172/172，0 反例 |
| 5 | 链 CONFIRMED / 推论弱 | 0x7f4960 含 RadioClass；0x7e1af4 含 INIClass |
| 6 | 观察 CONFIRMED / 推论 REFUTED | 3 seed 位级相同；机制为判据不读 token |

## 主张 1：CONFIRMED

- 0x65aea4：testb 0x1,0x8(esp) @0x65af32；call 0x7c8b3d @0x65af3a 与 0x65aeed；0x65af12 起恢复 0x7edcc0 后 call 0x5f3b80（基类 dtor）。
- 0x4f3f58：test @0x4f3fa0；call @0x4f3fa8 与 0x4f3f7f；尾部 call 0x4f3a70。
- 0x7655fd：test @0x765665；call @0x76566d；另有 0x76562e 间接虚调用。
- 0x6f44f2：无 test[esp],1（非 deleting dtor），但 3 处 call 0x7c8b3d（0x6f46c5/0x6f46fc/0x6f4759）
  槽梯 0x7f4960@0x6f450d -> 0x7e920c@0x6f469d -> 0x7f0508@0x6f4721 -> 0x7edcc0@0x6f4775 -> call 0x5f3b80。
  MissionClass(0x7edcc0) 在 RadioClass(0x7f0508) 的 bcdnames 内，属基类回收。
- 0x7c8b3d = push [esp+4]; call 0x7c93e8; pop ecx; ret，0x7c93e8 为 test esi,esi / push 9 的 MSVC free 路径。

口径订正：若判据放宽为“函数内出现 operator delete 调用”，11 个宿主函数中命中 7 个
（额外含 0x4f3e62、0x5256e7、0x6cf1cf；0x5256e7 装 0x7ea5f4 后释放 [esi+0x28] 并解链三张 List，
是 INIClass 的 D2；0x4f3e62 尾部 call 0x4f3a70 与 0x4f3f58 同基类 dtor）。
无 dtor 痕迹的只有 0x5cedc7、0x633cbd、0x764f2a、0x767ffb 四个。故“4 个非构造点”是下界。

## 主张 2：REFUTED（让步不足）

同一对象两个函数顺序相反：
- ctor 0x65a750：0x65a77c mov [esi+0xe0],0x7e180c（成员先）；0x65a798 mov [esi],0x7f0508（宿主后）。
- dtor 0x65aea4：0x65aeb3 mov [esi],0x7f0508（宿主先）；0x65aed4 mov [esi+0xe0],0x7e180c（成员后）。
- m5_B 的 8 对 11 站点 host_site 全部小于 member_site，即在构造序里 R258 判据会失败：
  顺序证据不是被削弱，而是在这些站点上方向相反。

“成员身份不受影响”不成立：fixed 与 first_install 的多宿主键集差 2 组
（fixed 独有 0x7e1fb4@12、0x7e1fbc@8；first 独有 0x7e3890@4444、0x7ed480@312），
宿主归因口径改变了“哪张表宣告哪个成员”。

## 主张 3：数字对，两句归因错

- 复现 m11：raw multi 6、L1 6/6、N1 92/12000=0.767%；fixed 5、5/5、82/10000=0.820%；
  first 5、5/5、82/10000=0.820%。multi_raw 与 m4 的 6 组字典级完全相同。
- raw -> fixed 被排除的那 1 组是 0x7ed480@312（GScreenClass/MapClass），不是 Radio/Mission 组。
  Radio/Mission 组被改写而非排除：{0x7edcc0 Mission, 0x7f0508 Radio} -> {0x7f0508 Radio, 0x7f4960 Techno}。
  RadioClass 仍在（确认），但新进宿主来自同一函数 0x6f44f2 的首装 0x6f450d，仍是析构梯子上的两级。
  fixed 的 INIClass 宿主 0x7ea5f4 来自 0x5256e7（INIClass 析构），故 fixed 并非无 dtor。
- 三口径都报 5/5，但集合不同（2 进 2 出），只报计数会误导为互相印证。
- L1 负控并不显著：每对宿主可比概率 = 同表 0.0824% + 异表层级可比 0.614% = 0.696%，
  12000 次期望 83.5，实测 92（约 0.9 sigma）。即 0.767% 里约 91% 来自“两次抽到同一张表”。

## 主张 4：11 行数据对，但检验恒真

- 复算 11 行 (disp, maxdisp) 与 m13 完全一致，11/11 disp<=M。
- 恒真理由：M 取同函数内同一寄存器上所有内存操作数的最大位移，而成员存点本身就在同函数、
  同一寄存器上（例 0x7e180c@224：成员存 mov [esi+0xe0] @0x65aed4，M=232），故 M>=disp 由构造保证。
- 全库 172 个 R258 式三元组 0 反例，印证恒真。
- 造 disp>M 需要成员存点换基址寄存器：lea ecx,[esi+0x2000]; mov [ecx],V。
  本二进制存在该写法（0x52575b/0x525760、0x765645、0x765653、0x764f75 均为 lea 后经 ecx 存），
  此时在宿主寄存器上量的 M 看不到该位移，即可出 disp>M。

## 主张 5：链对，推论弱

- 0x7f4960 bcdnames = [TechnoClass, RadioClass, MissionClass, ...] 含 RadioClass（确认）。
- 0x7e1af4 bcdnames = [CCINIClass, INIClass] 含 INIClass（确认）。
- 但“两两可比”正是基类梯子的签名：0x6f44f2 在 33 字节内对 [esi] 依次装 Techno/…/Radio/Mission
  并最终恢复 Mission，无法区分“共同成员”与“一次析构走几级”。
- 判据偏松：与 {Radio, Mission} 同时可比的表 43/1214；与 {Abstract, TaskForce} 可比的 14/1214；
  与 {CCINI, INI} 可比的 2/1214；与 {GScreen, Map} 可比的 12/1214。
- GenericList@12 的 INIClass 一侧来自 0x5256e7（INIClass 析构），这组仅 PLAUSIBLE。

## 主张 6：观察对，推论混为一谈

- 复现 m12：真值 174/280=62.14%、76/98=77.55%；三个 seed 位级相同。
- 机制（fs_cardA.py 151-212、278-296）：tok_of 返回的 token 只用于
  (a) tok not in self.tokens —— 随机值必在集合内，恒不生效；
  (b) tok == V 自排除 —— 每次候选命中概率 1/1214 约 0.08%；
  宿主选取按地址最近，不按 token。故随机化对判定近乎 no-op，280 站点每 seed 期望翻动约 0.23 次。
- 解释 A（判据无鉴别力）与解释 B（判据不读表身份）结论不同：
  A 意味着 76 张命中含真实结构；B 意味着该负控是空负控，77.55% 只是“同段内存在另一个 disp0
  vtable 存点”的布局统计量，对宿主类身份零信息。作者 EVIDENCE_A.md:54、:160 把 B 当作 A 的证据，
  “FS 判据无鉴别力”的表述不成立，正确表述是“该控制实验对表身份敏感性毫无检验力”。

## 方法论提醒

1. 编译器把整条析构梯子内联进一个函数，“最后一次 disp0 装表”系统性得到祖先类（最根），
   “第一次”才得到最派生类。m4/raw 的宿主归因有系统偏祖先倾向；fixed 只是截短梯子，未消除。
2. m13 的上界检验应作废（恒真）。要独立定上界须跨寄存器：对 lea r,[this+off]; mov [r],V
   按 this 反算 off，否则 M 只反映宿主寄存器自身写过的偏移。

## 最小复算命令

    i686-w64-mingw32-objdump -d --start-address=0x65aea4 --stop-address=0x65af45 ra2bench/gamemd.exe | grep -E "testb?\\s+.*esp|call\\s+0x7c8b3d|0x7edcc0"
    i686-w64-mingw32-objdump -d --start-address=0x6f44f2 --stop-address=0x6f4798 ra2bench/gamemd.exe | grep -E "movl\\s+\\\\\\\$0x7[ef][0-9a-f]{4}|call\\s+0x7c8b3d|call\\s+0x5f3b80"
    i686-w64-mingw32-objdump -d --start-address=0x65a77c --stop-address=0x65a79e ra2bench/gamemd.exe
    python3 -c "import json;d=json.load(open('_r259_r17/m11_chain_fix.json'));print(d['metrics']);print(sorted(set(d['multi_fixed'])-set(d['multi_first'])),sorted(set(d['multi_first'])-set(d['multi_fixed'])))"
    python3 -c "import json;print([(r['V'],r['disp'],r['maxdisp']) for r in json.load(open('_r259_r17/m13_extent.json'))['sites']])"
    python3 -c "import json;m={t['V']:t for t in json.load(open('_r255_r17/m7.json'))};print(m[0x7f4960]['bcdnames'][:4]);print(m[0x7e1af4]['bcdnames'])"
    sed -n '175,182p;280,296p' _r259_r17/exec/fs_cardA.py
