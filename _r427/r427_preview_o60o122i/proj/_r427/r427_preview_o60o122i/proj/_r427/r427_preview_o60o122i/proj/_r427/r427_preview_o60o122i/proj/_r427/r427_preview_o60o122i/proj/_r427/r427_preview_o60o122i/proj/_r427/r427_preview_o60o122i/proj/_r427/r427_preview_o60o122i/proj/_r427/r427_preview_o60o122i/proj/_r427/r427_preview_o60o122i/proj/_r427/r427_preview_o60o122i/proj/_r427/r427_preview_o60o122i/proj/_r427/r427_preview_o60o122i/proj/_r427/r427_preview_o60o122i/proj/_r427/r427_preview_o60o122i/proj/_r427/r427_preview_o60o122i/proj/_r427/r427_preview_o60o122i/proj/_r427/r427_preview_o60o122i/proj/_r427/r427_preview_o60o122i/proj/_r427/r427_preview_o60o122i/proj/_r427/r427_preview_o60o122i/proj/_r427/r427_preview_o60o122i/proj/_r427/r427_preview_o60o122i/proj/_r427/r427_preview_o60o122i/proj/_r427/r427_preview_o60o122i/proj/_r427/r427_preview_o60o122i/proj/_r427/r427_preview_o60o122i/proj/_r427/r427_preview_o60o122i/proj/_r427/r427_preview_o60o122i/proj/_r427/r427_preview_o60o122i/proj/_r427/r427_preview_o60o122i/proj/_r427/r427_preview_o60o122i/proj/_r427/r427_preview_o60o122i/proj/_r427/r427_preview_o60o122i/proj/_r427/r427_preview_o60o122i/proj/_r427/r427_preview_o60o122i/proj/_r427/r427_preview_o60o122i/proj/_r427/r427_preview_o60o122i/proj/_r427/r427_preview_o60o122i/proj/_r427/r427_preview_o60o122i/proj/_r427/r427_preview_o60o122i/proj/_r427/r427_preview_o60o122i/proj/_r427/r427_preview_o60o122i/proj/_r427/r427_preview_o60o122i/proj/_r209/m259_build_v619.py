# -*- coding: utf-8 -*-
"""R209S18 m259：构建 FACT_INDEX V619（新增 F59），逐项校验列数/LF/CR"""
import os,hashlib,shutil,sys
ROOT='/home/t628/projects/ra2-campaign-forge'
TIER=os.path.join(ROOT,'lead','next_re_20261117_r14')
SRC=os.path.join(TIER,'R17_R131_FACTINDEX_V618','FACT_INDEX.tsv')
NEWD=os.path.join(TIER,'R17_R131_FACTINDEX_V619')
raw=open(SRC,'rb').read()
sha=hashlib.sha256(raw).hexdigest()
assert sha=='fde29e58dcc18e134aa4a372a73f25e6815a3d21e1e8f699291edbfd6155a714', sha
assert len(raw)==377293
assert b'\r' not in raw
txt=raw.decode('utf-8')
lines=txt.rstrip('\n').split('\n')
assert len(lines)==59, len(lines)
assert lines[0].split('\t')==['fact_id','statement','grade','evidence_paths','limitations']

STMT=("COM 注册入口与 QI 分发器族的触发面（本段全解，全部字节实测）："
"（1）0x6bb9a0 的唯一调用者是 WinMain。全 .text 内 E8/E9 rel32 目标恰为 0x6bb9a0 的站点**恰 1 个**："
"0x7cd8ea（字节 E8 B1 E0 EE FF，rel32=-1122127）；该站点在 PE 入口 0x7cd80f 体内（Characteristics=0x032f 未置 0x2000、"
"Subsystem=2），入口体 CFG 口径 81 条 / 253 B / 唯一 ret 0x7cd90b，四实参 push 序列 = "
"WinMain(hInstance=GetModuleHandleA(NULL)[IAT 0x7e1240], hPrev=esi=0, lpCmdLine=[ebp-0x64]=[GetStartupInfoA 结果+?], "
"nCmdShow=eax←GetStartupInfoA.wShowWindow 或常量 0xa)。IAT 符号由导入描述符实测解析：0x7e1240=KERNEL32.GetModuleHandleA、"
"0x7e1264=KERNEL32.GetStartupInfoA、0x7e15d8=ole32.CoRegisterClassObject、0x7e11c8/0x7e11cc=InterlockedIncrement/Decrement。"
"**R209S17 报的『全 .text 对 0x6bb9a0 的 E8 站点 0』是假阴性**。"
"（2）假阴性根因已定位并可复现：capstone disasm_lite 在块内遇到不可解码字节即**整块静默放弃**，不重同步。"
"实测块 0x1000/0x4000 时站点命中 1，块 0x10000/0x40000/整段时为 0；块 0x7c1000 内 lite 只解 7002 条即停在 0x7c5d91，"
"下一字节 0x7c5d92=0xFE 不可解码，而同一块 strict+skipdata 解 23361 条。故『站点计数』必须同时声明 skipdata 与块大小。"
"（3）0x6bb9a0 **真实体界订正**为 0x6bb9a0..0x6be1b5（10261 B / 2937 条 / 7 个 ret 分支：0x6bbe53、0x6bbed3、0x6bc337、"
"0x6bd881、0x6bd8a1、0x6be074、0x6be173），末条为 0x6be06f 的 jmp 0x4c8fe0 跳板，其后 0x6be1b5 起 8 B 全 0x90 填充围栏。"
"R209S17 记的『尾部 0x6bd890..0x6bd8a1 线性失步』与把 0x6bec44 当函数尾（jmp 0x7b86b0）都是错的：0x6bd884..0x6bd8a1 在 CFG 口径下"
"是标准 SEH 收尾（xor eax,eax / mov ecx,[ebp-0x10] / mov fs:[0],ecx / pop edi/esi/ebx / mov esp,ebp / pop ebp / ret 0x10），"
"0x6bec44 属围栏后另一个函数。体内 call 计数随之定稿：call 0x6c6400=78、call 0x7c8e17(operator new)=84、call esi=82"
"（S17 的 84 含 0x6bec0a/0x6bec1c 两个围栏外站点）。"
"（4）0x7f7c70 = {0000010C-0000-0000-C000-000000000046} = **IID_IPersist**，三条独立证据线："
"(a) 字节面 data1=0x010C、data4=C000-000000000046；(b) 表结构面 0x7f7c70/0x7f7c80/0x7f7c90/0x7f7ca0 是连续 4 个 OLE 核心 IID "
"{0000010C}/{00000109}/{00000000}/{00000001} = IPersist / IPersistStream / IUnknown / IClassFactory；"
"(c) 消费面：IID 分发器 0x410260（CFG 体 60 条 / 155 B / 3 个 ret 全 0xc）以 mov ecx,4 + repe cmpsd 依次比较 "
"0x7f7c90→0x7f7c80→0x7f7c70→0x7e9ae0，另有 3 个同语义宿主 0x4f6830（82 条 / 215 B / 5 个 IID，含 0x7ea768、{CAACF210}、{B196B284}）、"
"0x5125a0（60 条 / 155 B / 4 个 IID）、0x55a9b0（63 条 / 164 B / 3 个 IID）。**0x7f7c70 全 .text imm32 站点恰 4 个**："
"0x4102b1 / 0x4f68c9 / 0x5125dd / 0x55aa2d，全部落在上述 4 个宿主体内。"
"（5）QI 分发器族全量：模板字节 8B 44 24 0C 53 85 C0 全 .text **82 站点**（首 0x410260、末 0x6c6050），按 IID 序列分组——"
"**77 个同构体**（步长恒 0x180、体 39 条 / 101 B、3 个 ret 全 0xc、序列恒 IUnknown→IClassFactory，即 77 个 TClassFactory 的 slot0），"
"加 5 个异类：0x410260 与 0x5125a0（4 IID）、0x49ff80（IUnknown→{B196B287} IRPCStubBuffer）、0x4a2990（IUnknown→{0000000C}→{0D5CD78E}）、"
"0x41eaf1（ret 8、无 IID 比较，非 QI）。"
"（6）0xa8e8c8（S17 记的『首段静态 pUnk』）落在 .data 的 **BSS 尾**：.data 文件尾 0x87e000 < 0xa8e8c8 < 虚拟尾 0xb79be4，"
"r2o 返回 None ⇒ 静态不可见其 vptr，只能是运行期赋值的静态类工厂单例槽位；全镜像 dword==0xa8e8c8 的指针站点**恰 2 个**："
".text 0x4e7ce2 与 0x6bc436（后者在注册函数首段的 push 序列里）。故『0xa8e8c8 的类型』静态不可定，须动态断点。"
"（7）执行面：.rsrc 113 叶、类型集 {1,3,4,5,12,14,16}，**RT_STRING(6)=0**（CLSID 名不可能来自资源串表），全镜像 GUID 文本 ascii/utf16 均 0，"
"CLSID 字面量 ascii 8 个；78 段注册模板与 78 个唯一 rclsid 经主会话独立复算与执行员 #670 逐位一致（交集 78、顺序全同）。")

LIM=("口径与边界：① 全部数字为 _r209/s18_FINAL.py 单遍实测（20 断言 20 PASS / 0 FAIL），gamemd.exe sha256 "
"73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476、4825360 B。"
"② 体界一律用 CFG 口径（只认 jcc/jmp 目标续解），**禁用『解到第一条 ret 即停』**——同一个陷阱本轮咬了我 3 次"
"（0x410260 首版只解 7 条、0x6bb9a0 首版误把 0x6bec44 当尾、m221 的 0x6bd8a1 判读）。"
"③ IPersist 的定名依赖『data1=0x010C 属 OLE 规范』这一外部知识，镜像内没有类型库/符号；三条证据里 (a)(b)(c) 都是镜像内字节，"
"但『0x010C 这个名字』这一步是规范映射，非纯自证 —— 若只认镜像内证据，应记 IPersist 为 strong 而非 已证。"
"④ 0x4f6830 与 0x55a9b0 两宿主的入口是**按序言字节族反推**（85 D2/85 C0 75 08 B8 03 40 00 80 C2 0C 00），"
"未被任何 E8 直接指向，故其『函数入口』身份是形态推定而非调用图实证。"
"⑤ 0xa8e8c8 的类型、78 段注册的返回值消费链（0x7cbddc→0x7cbe1c）、以及 0x6bb9a0 是否还有经 dword 函数指针的间接调用者，静态不可定，"
"留 win-main 动态。⑥ 0x7b86b0（围栏后函数尾部 jmp 目标）体内 33 条仅见 GetCommandLineA/CloseHandle 系调用，未做语义定名。")

row='F59\t'+STMT+'\t[已证]\t'+';'.join([
 '_r209/s18_FINAL.py','_r209/s18_FINAL.out','_r209/m223.out','_r209/m227.out','_r209/m229.out',
 '_r209/m232.out','_r209/m239.out','_r209/m244.out','_r209/m245.out','_r209/m247.out',
 '_r209/m248.out','_r209/m252.out','_r209/m255.out','_r209/m256.out',
 '_r209/exec_s18/CONCLUSION.md','_r209/exec_s18b/CONCLUSION.md'])+'\t'+LIM

out='\n'.join(lines+[row])+'\n'
assert '\r' not in out
b=out.encode('utf-8')
os.makedirs(NEWD) if not os.path.isdir(NEWD) else None
dst=os.path.join(NEWD,'FACT_INDEX.tsv')
# wx 独占创建
with open(dst,'x',encoding='utf-8',newline='') as f: f.write(out)
chk=open(dst,'rb').read()
assert chk==b
print('新版本：%s'%dst)
print('  bytes=%d sha256=%s'%(len(chk),hashlib.sha256(chk).hexdigest()))
print('  数据行=%d（F01..F59）'%(chk.decode().rstrip('\n').count('\n')))
print('  CR=%d'%chk.count(b'\r'))
print('  F59 stmt=%d lim=%d'%(len(STMT.encode()),len(LIM.encode())))
# 回读逐行校验
L2=chk.decode().rstrip('\n').split('\n')
assert all(len(x.split('\t'))==5 for x in L2)
assert L2[-1].split('\t')[0]=='F59'
assert L2[1].split('\t')[0]=='F01'
print('  逐行 5 列 OK，末行 F59 OK')
