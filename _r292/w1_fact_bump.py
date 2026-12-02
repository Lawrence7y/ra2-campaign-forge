import os,hashlib
BASE='R17_LEAD_BASELINE'; TS='20261202T072500'
SRC='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V649'
DST='lead/next_re_20261117_r14/R17_R131_FACTINDEX_V650'
def sha(p): return hashlib.sha256(open(p,'rb').read()).hexdigest()
src=os.path.join(SRC,'FACT_INDEX.tsv')
d=open(src,'rb').read()
assert d.count(b'\r')==0
print("src bytes=%d sha=%s lines=%d"%(len(d),sha(src)[:16],d.count(b'\n')))
os.makedirs(DST,exist_ok=True)
out=[]
hit=0
for l in d.decode('utf-8').split('\n'):
    if l.startswith('F60\t'):
        c=l.split('\t'); assert len(c)==5
        ADD=(" 【R292 组】全局模式 dword 0xa8b238 = Init.CPP 每局阶段状态量（0x52d9a0 是 Init.CPP 初始化函数，真边界 0x52d9a0..0x52eb57 共 0x11b7 字节 1148 条，订正 R291 的 0x52f3f0 call 目标口径）。"
             "边界三证：0x52d000..0x530000 内 sub esp,0x110 仅 0x52d9a0 一处；配对 add esp,0x110 共 4 处 0x52e810/0x52e858/0x52e871/0x52eb51 全在体内；0x52eb57 是 ret，0x52eb58 起为 5 张跳转表（19+6+5+5+5 dwords 共 160 字节）→ 0x52ebf9..0x52ebff 共 7 条 nop → 0x52ec00 另一函数 sub esp,0x10。"
             "反控：5 张表共 40 个 dword 去重 33 个目标无一落入 0x52eb58..0x52ebf8，函数内全部条件跳转目标亦无一落入该区间 ⇒ 该区间确为非代码。"
             "写站点穷举 30 处（5 mov 立即数 0x52dd61<-4 / 0x52dd7f<-3 / 0x52e10f<-5 / 0x52e3c6<-3 / 0x5efdc3<-0；25 mov 寄存器），其中 16 处在 0x52d9a0 体内。寄存器来源全部回溯：ebx 在该函数内 4 处写且全为 xor ebx,ebx（0x52d9c4/0x52e0fe/0x52e342/0x52e5e1）；edi 在 0x52e24a mov edi,0xa8dc2c 后归零；ebp 在 0x77b2a0 内由 0x77b35b/0x77b39b/0x77b51f 三处 xor ebp,ebp 归零 ⇒ 全语料实际写出值集 {0,1,2,3,4,5}，无负值、无 6。"
             "【订正】此前把 16 处 cmp [0xa8b238],ebp 当 -1 读取证据，本轮实测 ebp 在这些上下文为 0，推翻。"
             "相位表 0x52eb58：0x52dcd5 lea eax,[esi+1] / 0x52dcd8 cmp eax,0x12 / 0x52dcdb ja 0x52e446 / 0x52dce1 jmp [eax*4+0x52eb58]，esi 索引 19 项，idx0(esi=-1)→0x52dce8、idx3(esi=2)→0x52dd57 置 mode=4 且 ecx=2、idx4(esi=3)→0x52dd75 置 mode=3 且 ecx=1、idx12(esi=11)→0x52e10f 置 mode=5、idx17/18 共享 0x52e119、0x52e446 为共同收尾（出现 2 次）。"
             "二次分派 0x52e158 cmp eax,5 / ja 0x52e344 / 0x52e161 jmp [eax*4+0x52eba4]（6 项按 mode 0..5）；三次 0x52e34a lea eax,[ecx-1] / cmp eax,4 / 0x52e356 jmp [eax*4+0x52ebd0]（5 项 mode1..5，4 项落 0x52e5e3 仅 cmp 4 后继续）。"
             "模式值与字面量锚定：mode1 = 单人战役（5 处 cmp 全落 0x5f0040/0x5f0690/0x5f0d60，三函数字面量均为 D:\\ra2mdpost\\NullDlg.CPP）；mode2 = 联机/互联网（唯一站点 0x48cfdc 在 0x48ccc0，字面量 D:\\ra2mdpost\\Conquer.CPP）；mode3 = 遭遇战单机（3 站点 0x540075/0x68614c/0x693c1e，宿主 0x685dc0 字面量 Scenario.CPP）；mode4 = 战役进行中（117 站点、69 函数最广，含 0x46fb50 CampScor.cpp 与 0x685dc0 Scenario.CPP）；mode5 = 联机局内（4 站点 0x5d614f/0x67e3bd/0x67f72e/0x687b18，均无 Init.cpp 类字面量）；mode0 = 空/未选（0x5efdc3 读档失败回退），且 mode==0 无立即数比较站点。"
             "0x53f1f0 = 人类玩家数写入器（全体 mov [0x828140],ecx / ret，全语料唯一写者），唯一两个调用点 0x52dd6b（mode4 前 ecx=2）、0x52dd89（mode3 前 ecx=1）⇒ 战役=2 人、遭遇战单机=1 人。消费侧 8 处载入后比较：==1 共 5 处（0x53ecfe/0x53ed3a/0x53ed7a/0x53ee05/0x53f108）、==2 共 2 处（0x53ee7a/0x53ef6a）、另有 0x53f200 直接 cmp [0x828140],2，无 ==3。宽度语义 0x53ecf8..0x53ed19：人数==1 走 dword 键（mov edx,[ecx] / mov [eax],edx），否则 word 键（mov cx,[esp+0xc] / mov [eax],cx）⇒ 该字段是 10 字节键的比较宽度开关。"
             "0x53ecb0 = 通用十字节 0xFF 填充器（13 条：mov eax,ecx / mov cl,0xff / 10× mov byte [eax+k],cl / ret），全语料 64 个直接调用点，仅 31 处调用点前 0x28 字节内有 lea ecx,[reg+0x28] ⇒ 非 0x85 描述符专有，订正 R292-B 卡的归属表述。"
             "0x85 描述符类指纹：以「push 0x85 后 0x40 字节内同时出现 lea ecx,[reg+0x28] 与 call 0x53ecb0」判定，30 处 push 0x85 中 29 处命中，唯一未命中 0x5bacc0 其后是 mov [ecx+0x1254]（写 HouseClass 而非分配）⇒ 0x85 是「含 +0x28 十字节键的场景房描述符」尺寸常量。")
        c[1]=c[1]+' '+ADD
        c[3]=c[3]+";_r292/m01_mode_verify.py;_r292/m02_disp_bounds.py;_r292/m03_mode_semantics.py;_r292/m04_audit_recalc_A.py;_r292/m05_reads_dual.py;_r292/m06_b_recalc.py;_r292/m07_class_fingerprint.py;_r292/m08_mode_names.py;_r292/m09_phase_table.py;_r292/m10_final.py;_r292/EVIDENCE_R292.md;_r292/A_REPORT.md;_r292/B_REPORT.md"
        c[4]=c[4].replace("  R292 新增边界","")+"  R292 新增边界：mode5 精确业务名未定（四处落点均无 Init.cpp 类字面量）；mode3/mode4 的「1 人 vs 2 人」区分现为间接证据（0x53f1f0 的 ecx 取值与 CampScor.cpp 宿主归属），缺直接字面量；0xa8b238 初值来源静态不可区分（全语料无负值写入，16 处 cmp ebp 的 ebp 实测为 0）；0x828140 是「人类玩家数」还是「非电脑玩家数」需动态验证。"
        l='\t'.join(c); hit+=1
    out.append(l)
assert hit==1, hit
nd='\n'.join(out).encode('utf-8')
dst=os.path.join(DST,'FACT_INDEX.tsv')
open(dst,'wb').write(nd)
print("dst bytes=%d sha=%s lines=%d"%(len(nd),sha(dst),nd.count(b'\n')))
assert nd.count(b'\r')==0
assert len(nd)>len(d)
open('/tmp/r292_fact_sha.txt','w').write("%s %d"%(sha(dst),len(nd)))
