import sys, struct; sys.path.insert(0,"_r286")
import lib
out=[]
def p(s):
    out.append(s); print(s)
p("R286 证据表：槽 8（Execute）调用链全链")
p("镜像 sha256=%s"%__import__("hashlib").sha256(lib.DATA).hexdigest())
def row(va,label):
    l=lib.dis(va,16)[0]
    p("  %08x  %-24s  %s %s   # %s"%(va," ".join("%02x"%b for b in lib.rd(va,l[1])),l[2],l[3],label))
p("\n[1] 热键表 0x87f680（8 字节记录 [key, cmdobj]）装载：0x533d20")
for va,lab in [(0x533d2b,"构造栈 INI 0x535aa0"),(0x533d36,"push KEYBOARDMD.INI 0x827b88"),
               (0x533d47,"载入 0x4739f0"),(0x533d57,"枚举 0x4741f0"),(0x533d5c,"test eax,eax"),
               (0x533d5e,"je 失败 (不区分返回值 2)"),(0x533da1,"取节计数 0x526960"),
               (0x533dba,"取第 i 个键名 0x526cc0"),(0x533dcc,"取键值 0x5276d0"),
               (0x533df1,"call [eax+4] 槽1 比键串"),(0x533e60,"扩容 0x538b80"),
               (0x533e74,"写记录+0 键值"),(0x533e83,"写记录+4 命令对象"),
               (0x533e8d,"清 sortedflag"),(0x533e93,"count++")]: row(va,lab)
p("\n[2] 按键 -> 槽8 执行：0x55dee0（4 个直调者：0x55d8b4 0x55e25c 0x6485c0 0x649833）")
for va,lab in [(0x55dee8,"前置 0x55e420"),(0x55def8,"取扫描码"),(0x55defe,"读热键表 count"),
               (0x55df10,"读 step 缓存 0x87f690"),(0x55dfa0,"0x55f6c0 缓存命中校验"),
               (0x55dfb3,"0x55f6e0 二分查找(记录步长 8)"),(0x55dfc1,"取 step 记录"),
               (0x55dfc7,"记录+4 即命令对象"),(0x55dfcc,"无命中回退静态记录 0xb7883c"),
               (0x55dfd1,"esi=[eax] 命令对象"),(0x55e006,"槽6 可用性判定"),
               (0x55e00b,"al==0 跳过错槽8"),(0x55e015,"槽8 Execute"),
               (0x55e020,"槽7 后续")]: row(va,lab)
p("\n[3] 按名 -> 槽8：0x533f50（唯一调用者 0x7779aa）")
for va,lab in [(0x533f50,"读命令数组 count"),(0x533f61,"读数组基址 0x87f65c"),
               (0x533f68,"取第 i 个对象"),(0x533f6d,"槽1 键串"),(0x533fb0,"命中分支"),
               (0x533fb5,"实参 push 0"),(0x533fbc,"槽8 Execute")]: row(va,lab)
p("\n[4] 命令对象注册表：0x87f658 容器 this / 0x87f65c 元素数组 / 0x87f668 count")
for va,lab in [(0x40bded,"ctor 写 vtable 0x7e182c"),(0x40bdf7,"默认步长 0xa -> 0x87f66c"),
               (0x40be18,"dtor 改 vtable 0x7e184c"),(0x532150,"第 1 块首 读开关 0xa8b8b4"),
               (0x5321ac,"mov ecx,0x87f658 容器 this"),(0x5321b1,"call [eax+8] 扩容"),
               (0x5321c1,"count++ 第 1 块"),(0x5321cd,"写元素 [ecx+eax*4]"),
               (0x5321de,"写 vtable 0x7ebdec")]: row(va,lab)
open("_r286/R286_EVIDENCE.txt","w").write("\n".join(out)+"\n")
