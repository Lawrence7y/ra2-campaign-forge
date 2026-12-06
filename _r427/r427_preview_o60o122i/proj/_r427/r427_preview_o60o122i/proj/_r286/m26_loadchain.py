import sys; sys.path.insert(0,"/home/t628/projects/ra2-campaign-forge/_r286")
import lib
print("[A] 0x533d20 热键表装载：三个关键调用与记录写入")
for va,lab in [(0x533d2b,"0x535aa0 构造栈 INI"),(0x533d47,"0x4739f0 载入 KEYBOARDMD"),
               (0x533d57,"0x4741f0 枚举"),(0x533da1,"0x526960 取节计数"),
               (0x533dba,"0x526cc0 取第 i 个键名"),(0x533dcc,"0x5276d0 取键值"),
               (0x533df1,"call [eax+4] 槽1 键串比较"),(0x533e60,"0x538b80 扩容"),
               (0x533e74,"写记录+0 键值"),(0x533e83,"写记录+4 命令对象"),
               (0x533e8d,"清 sortedflag"),(0x533e93,"count++")]:
    l=lib.dis(va,16); i=l[0] if l else None
    print("  %08x %-22s %-26s %s"%(va," ".join("%02x"%b for b in lib.rd(va,i[1] if i else 0)),i[2]+" "+i[3] if i else "?",lab))
print("\n[B] 0x55dee0 按键执行链")
for va,lab in [(0x55dee8,"0x55e420 前置（键盘队列刷新）"),(0x55def8,"取扫描码 eax&~0xf7"),
               (0x55defe,"读热键表 count"),(0x55df10,"读 step 缓存"),(0x55dfa0,"0x55f6c0 缓存命中校验"),
               (0x55dfb3,"0x55f6e0 二分查找"),(0x55dfbc,"更新 step 缓存"),
               (0x55dfc1,"取 step 记录"),(0x55dfc7,"记录+4"),(0x55dfcc,"无命中回退静态记录"),
               (0x55dfd1,"esi=命令对象"),(0x55e006,"槽6 可用性"),(0x55e015,"槽8 Execute"),
               (0x55e020,"槽7 后续")]:
    l=lib.dis(va,16); i=l[0] if l else None
    print("  %08x %-22s %-26s %s"%(va," ".join("%02x"%b for b in lib.rd(va,i[1] if i else 0)),i[2]+" "+i[3] if i else "?",lab))
print("\n[C] 0x533f50 按名执行链")
for va,lab in [(0x533f51,"读 count"),(0x533f62,"取数组基址"),(0x533f68,"取第 i 个对象"),
               (0x533f6d,"槽1 键串"),(0x533fb0,"命中分支"),(0x533fbc,"槽8 Execute"),(0x533fb5,"实参 push 0")]:
    l=lib.dis(va,16); i=l[0] if l else None
    print("  %08x %-22s %-26s %s"%(va," ".join("%02x"%b for b in lib.rd(va,i[1] if i else 0)),i[2]+" "+i[3] if i else "?",lab))
