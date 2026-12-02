import os,hashlib
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V652'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V653'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv'); d=open(src,'rb').read()
assert d.count(b'\r')==0
print("src bytes=%d sha=%s"%(len(d),sha(src)))
ADD=(" 【R293 续·消费方定名】0xa8b238 的 GameType 值由 class **LoadOptionsClass** 驱动/读取（RTTI 逐跳实证，R292 未定名项闭合）。"
 "虚表 0x7ED2E4，-1 槽 0x7ED2E0 = CompleteObjectLocator 0x8053B8；COL=[0,0,0,TypeDescriptor 0x829E80,CHD 0x8053A8]；"
 "TypeDescriptor 0x829E80 名字 = .?AVLoadOptionsClass@@；CHD 0x8053A8=[0,0,1,BaseClassArray 0x8053A0]；BCA[0]=0x805388；BCD 0x805388=[TypeDescriptor 0x829E80,0,0,-1,0,0] ⇒ 单继承、无基类、numContainedBases=0。"
 "槽位语义：+0x00 0x55A0D0；+0x04 0x559D60 = 载入触发（0x559DA9 mov ecx,0xa8b238 → 0x559DBC call 0x69BB40 → 0x559DC5 call 0x67E440 LOADING GAME，字面量 LoadDlg.CPP，66 条）；"
 "+0x08 0x559E40 = 存档触发（0x559E85 call 0x67CEF0 SAVING GAME，35 条）；+0x0C 0x559EB0（唯一有直接调用者的槽 0x597D55）；"
 "+0x10 0x559ED0 = SAVEGAME.NET 旁路（字面量 0x820DAC，115 条，0x559F22 call 0x67FD20 → 0x67FD84 call 0x681840，全程不写 0xa8b238）；"
 "+0x14/+0x18/+0x1C = 0x55A050/0x55A070/0x55A090（字面量均 LoadDlg.CPP）。"
 "**R292 断链原因已查明**：slot1/slot2/slot4 三个入口的直接 callers 集合全为空（纯虚表分派），且这三个地址作为 4 字节小端常量在全镜像中各只出现 1 次（就是各自虚表槽），故按 call 边追溯必然断链，必须从 .rdata 函数指针表反查。"
 "【载入器两路径关系订正】0x681B81 mov esi,eax / 0x681B83 test esi,esi / 0x681B85 jge 0x682132 ⇒ 0x681B7C call 0x682570 成功即跳到共同收尾并**跳过**第二条；失败才走 0x6820E9 jge 0x682103 → 0x68210F call 0x6824B0。"
 "两路径是「主（带 0x682615 cmp WORD PTR [esp+0x10],3 类型门）+ 回退（0x68252E push 0 / 0x682530 push 4 / 0x682532 push edi / 0x682534 call [edx+0xc] 直读 4 字节）」，不是顺序两写。R293-A 报告与审计 #1082 均把顺序说反或说成顺序两写，此处更正。"
 "【审计 #1082 十三条】A1/A4/A5/A6/B2/B4/B5 CONFIRMED；A2/B1/B6 PARTIAL；A3/B3 REJECTED。m15_audit_fix 16 PASS / 0 FAIL 全部复算，采纳三点："
 "① A3 补证 —— 0x682615 cmp WORD [esp+0x10],3 类型门与 0x6824B0 直读路径；"
 "② B1 边界订正 —— 0x5EFED6 是 pop esi 不是 ret，失败 stub 0x5EFED6..0x5EFEE0 有体内入边 0x5EF50C je 0x5efed6，严格函数体 [0x5EF4E0,0x5EFEE0] 共 712 条（tab-aware 走查一致），B 的 707 只对应线性区间 [0x5EF4E0,0x5EFED5]；"
 "③ B4 理由订正 —— 「edi 恒为 0」不成立（0x5EF4E0..0x5EF85A 间有 5 处 edi 定义：0x5EF597/0x5EF5AB xor、0x5EF699/0x5EF6E4 mov 0xac11e8、0x5EF6CF mov [edx+eax*4]），但分支 C 区间 [0x5EF7B0,0x5EF85A] 内 edi 无重定义，结论仍成立。"
 "【本方自查两处错】① m11_adjudicate 原有 2 条空断言（chk 传字面 True），已全部改写为实算判据，现 19 PASS / 0 FAIL；② 此前「181 处 cmp」口径错 —— 立即数形式 130 + 寄存器形式 50 = 180，第 181 条是 dword ptr [ecx + 0xa8b238], eax（不同寻址）。"
 "【全文改正】0x559F60 此前误标为「SUN.EXE 相关宿主」，实为 0x559ED0 内的一条 call 0x6810C0 指令；SUN.EXE 字面量 0x83D5BC 全语料只在 0x67CFEE（保存侧）引用一次。"
 "【mode5 收窄】0x67E3BD（真入口 0x67D300，1706 条）与 0x67F72E（真入口 0x67E730，1660 条）在 cmp [0xa8b238],5 之后分别 push \"Writing Skirmish Session.Options\" 与 \"Reading Skirmish Session.Options\"（0x83D5DC / 0x83D634）⇒ mode5 可收窄为「遭遇战（Skirmish）会话进行中」；另两处 0x687B18（宿主 0x687932，字面量 TMCJ4F.INI/Official/Basic）与 0x5D614F（宿主 0x5D6130，无字面量）仍未定。这两对站点均不触及 +0x3F0。"
 "【mode 语义权重】cmp 立即数 130 条中 4 占 117 ⇒ GameType 更可能是「当前所处游戏模式」而非「所选战役类型」；「0xa8db30 的 2=单人战役」应降级为待证假设。")
out=[];hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+";_r293/m13_mode5.py;_r293/m14_rtti.py;_r293/m15_audit_fix.py;_r293/C_AUDIT.md"
        c[4]=c[4]+(" R293 续新增边界：GameType 0..5 逐值业务名仍未定；LoadOptionsClass 的 slot0/slot3/slot5/slot6/slot7 业务名与对象完整布局（sizeof / 字段表）未定；"
              "0x67FD20（SAVEGAME.NET）路径载入后为何不写全局 mode 未定。")
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv'); os.makedirs(DST,exist_ok=True)
open(dst,'wb').write(nd)
assert nd.count(b'\r')==0 and len(nd)>len(d)
print("dst bytes=%d sha=%s"%(len(nd),sha(dst)))
open('/tmp/r293_v653.txt','w').write("%s %d"%(sha(dst),len(nd)))
