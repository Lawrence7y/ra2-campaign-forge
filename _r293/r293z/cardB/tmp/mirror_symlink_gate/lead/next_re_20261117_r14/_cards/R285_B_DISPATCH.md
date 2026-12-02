# R285-B-DISPATCH · 0x87f680 命令表的全部读者与热键分发消费者

## 目标
静态测出全局 0x87f680 / 0x87f684 / 0x87f688 / 0x87f68c / 0x87f690 这五个地址在整个镜像里的每一处读写，判定 0x87f680 这个 8 字节记录数组（记录 = [ptr_key, ptr_command]）被谁消费，即热键按下时如何查到命令对象。禁止跑动态，禁止启动 gamemd.exe。

## 已确认前提（可直接用，不要重复验证）
1. 镜像 ra2bench/gamemd.exe，sha256 前 16 位 73201cc021497c95，ImageBase 0x400000。
2. 0x87f680 是 BSS 里的全局对象，ctor 入口 0x40bd70，atexit 0x40bda0；字段 base[0]、count[+4]、cap[+8]、sortedflag byte[+0xc]、step[+0x10]。
3. 唯一填充点已实测：0x533d20 体内 0x533e69..0x533e93，写 [edx+eax*8]=edi（edi = 0x5276d0 返回的热键值指针）与 [edx+ecx*8+4]=esi（esi = 0x87f65c[i]，即命令对象指针），扩容走 0x538b80。
4. 键名来自命令对象 vtable 槽 1（例如 CreateTeam 的 0x535c20 → "TeamCreate_%d"）。

## 具体任务
1. 全镜像普查这五个地址的每一处指令级引用。做法：先用 disasm_lite 做一次性全段线性扫描建立指令表（只保留 mnemonic/op_str/address，不要 detail，避免内存爆），再对命中的指令单点 detail 取操作数类型与位移。
2. 对每处引用输出：指令地址 / 指令字节 / mnemonic op_str / 读还是写 / 是否带偏移（例如 [ecx+0x87f684] 形式的基址+绝对地址要吃住，不要漏）、所在函数的最可能入口（用分支可达 walk 回推到函数头：向前找最近的 ret/jmp 之后的填充边界，或用 SEH 三连 push -1 作为入口标志）。
3. 重点回答：
   - 除了 0x533d20 的填充点和 0x40bd70 / 0x40bda0 的初始化/析构，还有谁读 0x87f680 的 base 指针？
   - 0x87f690 这个字段被谁写、被谁读？
   - byte 0x87f68c 排序标志在哪些函数里被检查？（0x533d20 只在插入时置 0，谁在某处置 1 并真的排序？）
4. 对每一个"消费者"函数，给出它的体内是否出现对命令对象 vtable 槽 0（0x535cd0，CreateTeam 表）+0 的间接 call，即 call dword ptr [reg] 形态；如果有，给出该指令地址与寄存器来源。这是判定"分发时调用 Execute"的关键证据。
5. 反控：全段扫描若报出 add byte ptr [ecx+0x815e98] 这类明显错位的伪指令，说明线性扫描失步，必须报告并改用分块重扫；给出 .byte 行数与你采用的同步方式。

## 输出与交付
- 脚本写 /home/t628/projects/ra2-campaign-forge/_r285/B_dispatch.py，输出到 _r285/B_dispatch.txt，一条命令完成：timeout 900 python3 _r285/B_dispatch.py > _r285/B_dispatch.txt 2>&1
- 自带正反控：
  - 正控：0x533e69 / 0x533e74 / 0x533e83 / 0x533e93 四处必须被扫到，且分别识别为写 base 元素、写 base 元素 +4、写 count、写 sortedflag byte。
  - 正控：0x40bd70 初始化里的五次清零必须全部命中。
  - 反控：0x87f680 的引用总数必须与 0x533d20 内自带的读写数一致可加和，列出每一处归类，出现无法归类的一处就要报告。
- 脚本末尾打印 PASS/FAIL 汇总行。正反控全 PASS 才算交付。
- 内存纪律：严禁对整段 .text 开 md.detail=True 一次性 disasm；全段用 disasm_lite，命中地址再单点 detail；后台命令带 timeout。
- 不要修改仓库里除 _r285/ 以外的任何文件。

## 交付格式
最终回答给出：脚本与 txt 路径、引用点总数与逐条归类表、消费者函数清单（地址 + 体内间接 call 证据）、PASS/FAIL 汇总、与前提冲突的实测差异（如实报告）。
