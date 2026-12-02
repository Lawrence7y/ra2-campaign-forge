# R291-A · GameMode 字面量 0x83efd0 全语料引用闭包与 game-mode 表消费者定位

## 0. 取证口径

单例只读 _r281_lead/insn.tsv（1392706 行，sha256 3677ef4c1fca87923c6cc41a）与 ra2bench/gamemd.exe（sha256 73201cc021497c9567742f71）字节窗口。未做 .text 全段线性反汇编，未使用 detail=True。

注意：本次精确匹配按操作数全文匹配 0x83efd0；0x43b09d 的字节 e83efd0800 与 0x5ca3fd 的 e83efd0e00 是 call 相对位移，操作数分别是 0x4cade0/0x6ba140，不构成对字面量的引用，已排除。

## 1. 字面量引用闭包（全部 6 处，均为 push）

| 地址 | 原始字节 | 反汇编 | 类别 | 宿主函数入口 |
|---|---|---|---|---|
| 0x697f31 | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x697f10 |
| 0x698413 | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x6980c0 |
| 0x698fa6 | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x698f90 |
| 0x6991b1 | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x6990a0 |
| 0x699822 | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x6994f0 |
| 0x69a62b | 68d0ef8300 | push 0x83efd0 | PUSH_LITERAL | 0x69a3b0 |

除 0x698413 外还有 5 处：0x697f31、0x698fa6、0x6991b1、0x699822、0x69a62b。全部是 push 字面量，无 cmp/其他用途。

## 2. 宿主函数清单

### 宿主 0x697f10 ~ 0x698ca6（946 条，引用站点 0x697f31）

push 字面量（ASCII 解码）：

- 0x697f31  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x697f40  68c4ef8300  push 0x83efc4  ascii=ScenIndex
- 0x697f5e  68e8328300  push 0x8332e8  ascii=GameSpeed
- 0x697f7d  68384e8200  push 0x824e38  ascii=Credits
- 0x697f9a  686cd08300  push 0x83d06c  ascii=UnitCount
- 0x697fb4  68a8cf8300  push 0x83cfa8  ascii=ShortGame
- 0x697fd3  6894cf8300  push 0x83cf94  ascii=SuperWeaponsAllowed
- 0x697ff0  6884cf8300  push 0x83cf84  ascii=BuildOffAlly
- 0x69800a  68b8ef8300  push 0x83efb8  ascii=MCVRepacks
- 0x698029  68a8ef8300  push 0x83efa8  ascii=CratesAppear
- 0x698041  689cef8300  push 0x83ef9c  ascii=Slot%02d
- 0x698153  6844648200  push 0x826444  ascii=RA2MD.INI
- 0x69816a  68e2040000  push 0x4e2  ascii=<unmapped>
- 0x69816f  6838648200  push 0x826438  ascii=PortBase
- 0x698174  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698185  689cf18300  push 0x83f19c  ascii=ForcePortBase
- 0x69818a  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69819f  6800800000  push 0x8000  ascii=<unmapped>
- 0x6981c1  6820648200  push 0x826420  ascii=PortPool
- 0x6981c6  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6981e8  68e8a28200  push 0x82a2e8  ascii=SendDelay
- 0x6981ed  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6981fe  68d4a28200  push 0x82a2d4  ascii=PortNumberOverride
- 0x698203  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698219  6890f18300  push 0x83f190  ascii=PhoneIndex
- 0x69821e  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69823c  6884f18300  push 0x83f184  ascii=CheckHeap
- 0x698241  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698263  6870f18300  push 0x83f170  ascii=WOLLimitResolution
- 0x698268  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698279  6860f18300  push 0x83f160  ascii=LastNickSlot
- 0x69827e  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69829a  6a14  push 0x14  ascii=<unmapped>
- 0x69829d  68ee040000  push 0x4ee  ascii=<unmapped>
- 0x6982a2  68b8ee8300  push 0x83eeb8  ascii=D:\ra2mdpost\Session.CPP
- 0x6982ba  6858f18300  push 0x83f158  ascii=Handle
- 0x6982bf  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6982ee  6838b18100  push 0x81b138  ascii=Color
- 0x6982f3  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69830a  6850f18300  push 0x83f150  ascii=ColorEx
- 0x69830f  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69832b  6834738100  push 0x817334  ascii=Side
- 0x698330  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69834c  6848f18300  push 0x83f148  ascii=SideEx
- 0x698351  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69836d  683cf18300  push 0x83f13c  ascii=WOLTaunts
- 0x698372  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69838e  6830f18300  push 0x83f130  ascii=LANTaunts
- 0x698393  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6983ae  6820f18300  push 0x83f120  ascii=WOLScrollText
- 0x6983b3  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6983d0  6810f18300  push 0x83f110  ascii=LANScrollText
- 0x6983d5  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698413  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x698418  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698441  6804f18300  push 0x83f104  ascii=Skirmish
- 0x698446  68c0708800  push 0x8870c0  ascii=t
- 0x69845a  6800f18300  push 0x83f100  ascii=LAN
- 0x69845f  68c0708800  push 0x8870c0  ascii=t
- 0x698473  68f4f08300  push 0x83f0f4  ascii=WonlinePref
- 0x698478  68c0708800  push 0x8870c0  ascii=t
- 0x69848e  6a3f  push 0x3f  ascii=<unmapped>
- 0x698499  68e8f08300  push 0x83f0e8  ascii=ModemName
- 0x69849e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6984e7  68d0f08300  push 0x83f0d0  ascii=Port
- 0x6984ec  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6984fd  68ccf08300  push 0x83f0cc  ascii=IRQ
- 0x698502  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698519  68c4f08300  push 0x83f0c4  ascii=Baud
- 0x69851e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698535  68b8f08300  push 0x83f0b8  ascii=Compression
- 0x69853a  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698551  68a8f08300  push 0x83f0a8  ascii=ErrorCorrection
- 0x698556  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69857b  685ced8300  push 0x83ed5c  ascii=T
- 0x698580  689cf08300  push 0x83f09c  ascii=DialMethod
- 0x698585  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6985de  688cf08300  push 0x83f08c  ascii=InitStringIndex
- 0x6985e3  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6985ef  6878f08300  push 0x83f078  ascii=CallWaitStringIndex
- 0x6985f4  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698615  6a10  push 0x10  ascii=<unmapped>
- 0x698618  68649f8800  push 0x889f64  ascii=�
- 0x69861d  6868f08300  push 0x83f068  ascii=CallWaitString
- 0x698622  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69865b  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x69867c  6a29  push 0x29  ascii=<unmapped>
- 0x698690  6a29  push 0x29  ascii=<unmapped>
- 0x698696  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x6986a9  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x698711  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x69873d  68b0000000  push 0xb0  ascii=<unmapped>
- 0x698759  6800040000  push 0x400  ascii=<unmapped>
- 0x698761  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x698771  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x698787  6830268300  push 0x832630  ascii=|
- 0x6987b6  6830268300  push 0x832630  ascii=|
- 0x698801  6830268300  push 0x832630  ascii=|
- 0x698814  68d45b8200  push 0x825bd4  ascii=%x
- 0x698826  6830268300  push 0x832630  ascii=|
- 0x69884f  6830268300  push 0x832630  ascii=|
- 0x698872  6830268300  push 0x832630  ascii=|
- 0x698895  6830268300  push 0x832630  ascii=|
- 0x6988b8  6830268300  push 0x832630  ascii=|
- 0x698930  6830268300  push 0x832630  ascii=|
- 0x698958  6830268300  push 0x832630  ascii=|
- 0x698980  6830268300  push 0x832630  ascii=|
- 0x698a37  68ffffff7f  push 0x7fffffff  ascii=<unmapped>
- 0x698a3c  6848f08300  push 0x83f048  ascii=Frame
- 0x698a41  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698a5d  6a50  push 0x50  ascii=<unmapped>
- 0x698a60  6838f08300  push 0x83f038  ascii=NONE
- 0x698a65  6814438200  push 0x824314  ascii=Type
- 0x698a6a  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698a80  682cf08300  push 0x83f02c  ascii=AIRCRAFT
- 0x698aa8  6824f08300  push 0x83f024  ascii=ANIM
- 0x698ad0  6818f08300  push 0x83f018  ascii=BUILDING
- 0x698af5  6810f08300  push 0x83f010  ascii=BULLET
- 0x698b1a  6804f08300  push 0x83f004  ascii=INFANTRY
- 0x698b3f  68fcef8300  push 0x83effc  ascii=UNIT
- 0x698b6e  6a50  push 0x50  ascii=<unmapped>
- 0x698b71  68acbf8200  push 0x82bfac  ascii=0
- 0x698b76  68f4ef8300  push 0x83eff4  ascii=Coord
- 0x698b7b  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698ba0  68b0898100  push 0x8189b0  ascii=%d,%d,%d
- 0x698bb5  68ecef8300  push 0x83efec  ascii=Target
- 0x698bba  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698bcd  6a50  push 0x50  ascii=<unmapped>
- 0x698bd3  68e8ef8300  push 0x83efe8  ascii=0,0
- 0x698be3  68f8738100  push 0x8173f8  ascii=Cell
- 0x698be8  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698c0e  6800c08100  push 0x81c000  ascii=%d,%d
- 0x698c55  68ffffff7f  push 0x7fffffff  ascii=<unmapped>
- 0x698c5a  68dcef8300  push 0x83efdc  ascii=PrintCRC
- 0x698c5f  6840f08300  push 0x83f040  ascii=SyncBug

直接 call 目标：

- 0x697f1f  e8dcebe8ff  call 0x526b00
- 0x697f24  e8e7def3ff  call 0x5d5e10
- 0x697f39  e892f7e8ff  call 0x5276d0
- 0x697f4a  e881f7e8ff  call 0x5276d0
- 0x697f66  e865f7e8ff  call 0x5276d0
- 0x697f83  e848f7e8ff  call 0x5276d0
- 0x697fa0  e82bf7e8ff  call 0x5276d0
- 0x697fbc  e82f16e9ff  call 0x5295f0
- 0x697fd9  e81216e9ff  call 0x5295f0
- 0x697ff6  e8f515e9ff  call 0x5295f0
- 0x698012  e8d915e9ff  call 0x5295f0
- 0x69802f  e8bc15e9ff  call 0x5295f0
- 0x698047  e8a80e1300  call 0x7c8ef4
- 0x69808a  e8b1f3ddff  call 0x477440
- 0x6980d6  e815a2fdff  call 0x6722f0
- 0x6980f1  e8470a1300  call 0x7c8b3d
- 0x698131  e8070a1300  call 0x7c8b3d
- 0x69815c  e88fb8ddff  call 0x4739f0
- 0x69817e  e84df5e8ff  call 0x5276d0
- 0x69819a  e831f5e8ff  call 0x5276d0
- 0x6981b1  e82a46fcff  call 0x65c7e0
- 0x6981cb  e800f5e8ff  call 0x5276d0
- 0x6981e1  e8ea11f4ff  call 0x5d93d0
- 0x6981f7  e8f413e9ff  call 0x5295f0
- 0x698212  e8b9f4e8ff  call 0x5276d0
- 0x698235  e896f4e8ff  call 0x5276d0
- 0x698251  e87af4e8ff  call 0x5276d0
- 0x698272  e87913e9ff  call 0x5295f0
- 0x69828e  e83df4e8ff  call 0x5276d0
- 0x6982b4  e8a7cb0900  call 0x734e60
- 0x6982c9  e8320ce9ff  call 0x528f00
- 0x6982dd  e8aecd0900  call 0x735090
- 0x6982f8  e8d3f3e8ff  call 0x5276d0
- 0x698319  e8b2f3e8ff  call 0x5276d0
- 0x69833a  e801d2ddff  call 0x475540
- 0x69835b  e870f3e8ff  call 0x5276d0
- 0x69837c  e86f12e9ff  call 0x5295f0
- 0x69839d  e84e12e9ff  call 0x5295f0
- 0x6983be  e82d12e9ff  call 0x5295f0
- 0x6983df  e80c12e9ff  call 0x5295f0
- 0x698422  e8a9f2e8ff  call 0x5276d0
- 0x698429  e802dbf3ff  call 0x5d5f30
- 0x698435  e8d6d9f3ff  call 0x5d5e10
- 0x698451  e8bafaffff  call 0x697f10
- 0x69846a  e8a1faffff  call 0x697f10
- 0x698483  e888faffff  call 0x697f10
- 0x6984a8  e86305e9ff  call 0x528a10
- 0x6984f6  e8d5f1e8ff  call 0x5276d0
- 0x698512  e8b9f1e8ff  call 0x5276d0
- 0x69852e  e89df1e8ff  call 0x5276d0
- 0x69854a  e881f1e8ff  call 0x5276d0
- 0x698566  e865f1e8ff  call 0x5276d0
- 0x69858f  e87c04e9ff  call 0x528a10
- 0x6985a6  e875071300  call 0x7c8d20
- 0x6985e8  e8e3f0e8ff  call 0x5276d0
- 0x698604  e8c7f0e8ff  call 0x5276d0
- 0x69862c  e8df03e9ff  call 0x528a10
- 0x698665  e8f6e2e8ff  call 0x526960
- 0x69867e  e894071300  call 0x7c8e17
- 0x6986a3  e818e6e8ff  call 0x526cc0
- 0x6986b3  e85803e9ff  call 0x528a10
- 0x6986b9  e806491400  call 0x7dcfc4
- 0x698724  e837e2e8ff  call 0x526960
- 0x698744  e8ce061300  call 0x7c8e17
- 0x69876b  e850e5e8ff  call 0x526cc0
- 0x69877b  e89002e9ff  call 0x528a10
- 0x69878d  e830151300  call 0x7c9cc2
- 0x6987a2  e8b9c80900  call 0x735060
- 0x6987a8  e829551400  call 0x7ddcd6
- 0x6987bc  e801151300  call 0x7c9cc2
- 0x6987ee  e8d1471400  call 0x7dcfc4
- 0x698807  e8b6141300  call 0x7c9cc2
- 0x69881a  e8111d1300  call 0x7ca530
- 0x69882c  e891141300  call 0x7c9cc2
- 0x698839  e8bf131300  call 0x7c9bfd
- 0x698855  e868141300  call 0x7c9cc2
- 0x698862  e896131300  call 0x7c9bfd
- 0x698878  e845141300  call 0x7c9cc2
- 0x698885  e873131300  call 0x7c9bfd
- 0x69889b  e822141300  call 0x7c9cc2
- 0x6988a8  e850131300  call 0x7c9bfd
- 0x6988be  e8ff131300  call 0x7c9cc2
- 0x698902  e819041300  call 0x7c8d20
- 0x698937  e886131300  call 0x7c9cc2
- 0x698944  e8b4121300  call 0x7c9bfd
- 0x69895f  e85e131300  call 0x7c9cc2
- 0x69896c  e88c121300  call 0x7c9bfd
- 0x698987  e836131300  call 0x7c9cc2
- 0x698a4b  e880ece8ff  call 0x5276d0
- 0x698a74  e897ffe8ff  call 0x528a10
- 0x698a86  e895021300  call 0x7c8d20
- 0x698aae  e86d021300  call 0x7c8d20
- 0x698ad6  e845021300  call 0x7c8d20
- 0x698afb  e820021300  call 0x7c8d20
- 0x698b20  e8fb011300  call 0x7c8d20
- 0x698b45  e8d6011300  call 0x7c8d20
- 0x698b85  e886fee8ff  call 0x528a10
- 0x698ba6  e885191300  call 0x7ca530
- 0x698bbf  e80cebe8ff  call 0x5276d0
- 0x698bf8  e813fee8ff  call 0x528a10
- 0x698c14  e817191300  call 0x7ca530
- 0x698c4a  e851cbecff  call 0x5657a0
- 0x698c69  e862eae8ff  call 0x5276d0
- 0x698c88  e8c321daff  call 0x43ae50
- 0x698c99  e8e28ed9ff  call 0x431b80

0xa8b238 / [ebp+4] 站点：

- 无

### 宿主 0x6980c0 ~ 0x698ca6（810 条，引用站点 0x698413）

push 字面量（ASCII 解码）：

- 0x698153  6844648200  push 0x826444  ascii=RA2MD.INI
- 0x69816a  68e2040000  push 0x4e2  ascii=<unmapped>
- 0x69816f  6838648200  push 0x826438  ascii=PortBase
- 0x698174  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698185  689cf18300  push 0x83f19c  ascii=ForcePortBase
- 0x69818a  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69819f  6800800000  push 0x8000  ascii=<unmapped>
- 0x6981c1  6820648200  push 0x826420  ascii=PortPool
- 0x6981c6  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6981e8  68e8a28200  push 0x82a2e8  ascii=SendDelay
- 0x6981ed  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6981fe  68d4a28200  push 0x82a2d4  ascii=PortNumberOverride
- 0x698203  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698219  6890f18300  push 0x83f190  ascii=PhoneIndex
- 0x69821e  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69823c  6884f18300  push 0x83f184  ascii=CheckHeap
- 0x698241  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698263  6870f18300  push 0x83f170  ascii=WOLLimitResolution
- 0x698268  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698279  6860f18300  push 0x83f160  ascii=LastNickSlot
- 0x69827e  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69829a  6a14  push 0x14  ascii=<unmapped>
- 0x69829d  68ee040000  push 0x4ee  ascii=<unmapped>
- 0x6982a2  68b8ee8300  push 0x83eeb8  ascii=D:\ra2mdpost\Session.CPP
- 0x6982ba  6858f18300  push 0x83f158  ascii=Handle
- 0x6982bf  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6982ee  6838b18100  push 0x81b138  ascii=Color
- 0x6982f3  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69830a  6850f18300  push 0x83f150  ascii=ColorEx
- 0x69830f  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69832b  6834738100  push 0x817334  ascii=Side
- 0x698330  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69834c  6848f18300  push 0x83f148  ascii=SideEx
- 0x698351  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69836d  683cf18300  push 0x83f13c  ascii=WOLTaunts
- 0x698372  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69838e  6830f18300  push 0x83f130  ascii=LANTaunts
- 0x698393  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6983ae  6820f18300  push 0x83f120  ascii=WOLScrollText
- 0x6983b3  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6983d0  6810f18300  push 0x83f110  ascii=LANScrollText
- 0x6983d5  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698413  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x698418  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x698441  6804f18300  push 0x83f104  ascii=Skirmish
- 0x698446  68c0708800  push 0x8870c0  ascii=t
- 0x69845a  6800f18300  push 0x83f100  ascii=LAN
- 0x69845f  68c0708800  push 0x8870c0  ascii=t
- 0x698473  68f4f08300  push 0x83f0f4  ascii=WonlinePref
- 0x698478  68c0708800  push 0x8870c0  ascii=t
- 0x69848e  6a3f  push 0x3f  ascii=<unmapped>
- 0x698499  68e8f08300  push 0x83f0e8  ascii=ModemName
- 0x69849e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6984e7  68d0f08300  push 0x83f0d0  ascii=Port
- 0x6984ec  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6984fd  68ccf08300  push 0x83f0cc  ascii=IRQ
- 0x698502  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698519  68c4f08300  push 0x83f0c4  ascii=Baud
- 0x69851e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698535  68b8f08300  push 0x83f0b8  ascii=Compression
- 0x69853a  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698551  68a8f08300  push 0x83f0a8  ascii=ErrorCorrection
- 0x698556  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69857b  685ced8300  push 0x83ed5c  ascii=T
- 0x698580  689cf08300  push 0x83f09c  ascii=DialMethod
- 0x698585  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6985de  688cf08300  push 0x83f08c  ascii=InitStringIndex
- 0x6985e3  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6985ef  6878f08300  push 0x83f078  ascii=CallWaitStringIndex
- 0x6985f4  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x698615  6a10  push 0x10  ascii=<unmapped>
- 0x698618  68649f8800  push 0x889f64  ascii=�
- 0x69861d  6868f08300  push 0x83f068  ascii=CallWaitString
- 0x698622  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69865b  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x69867c  6a29  push 0x29  ascii=<unmapped>
- 0x698690  6a29  push 0x29  ascii=<unmapped>
- 0x698696  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x6986a9  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x698711  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x69873d  68b0000000  push 0xb0  ascii=<unmapped>
- 0x698759  6800040000  push 0x400  ascii=<unmapped>
- 0x698761  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x698771  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x698787  6830268300  push 0x832630  ascii=|
- 0x6987b6  6830268300  push 0x832630  ascii=|
- 0x698801  6830268300  push 0x832630  ascii=|
- 0x698814  68d45b8200  push 0x825bd4  ascii=%x
- 0x698826  6830268300  push 0x832630  ascii=|
- 0x69884f  6830268300  push 0x832630  ascii=|
- 0x698872  6830268300  push 0x832630  ascii=|
- 0x698895  6830268300  push 0x832630  ascii=|
- 0x6988b8  6830268300  push 0x832630  ascii=|
- 0x698930  6830268300  push 0x832630  ascii=|
- 0x698958  6830268300  push 0x832630  ascii=|
- 0x698980  6830268300  push 0x832630  ascii=|
- 0x698a37  68ffffff7f  push 0x7fffffff  ascii=<unmapped>
- 0x698a3c  6848f08300  push 0x83f048  ascii=Frame
- 0x698a41  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698a5d  6a50  push 0x50  ascii=<unmapped>
- 0x698a60  6838f08300  push 0x83f038  ascii=NONE
- 0x698a65  6814438200  push 0x824314  ascii=Type
- 0x698a6a  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698a80  682cf08300  push 0x83f02c  ascii=AIRCRAFT
- 0x698aa8  6824f08300  push 0x83f024  ascii=ANIM
- 0x698ad0  6818f08300  push 0x83f018  ascii=BUILDING
- 0x698af5  6810f08300  push 0x83f010  ascii=BULLET
- 0x698b1a  6804f08300  push 0x83f004  ascii=INFANTRY
- 0x698b3f  68fcef8300  push 0x83effc  ascii=UNIT
- 0x698b6e  6a50  push 0x50  ascii=<unmapped>
- 0x698b71  68acbf8200  push 0x82bfac  ascii=0
- 0x698b76  68f4ef8300  push 0x83eff4  ascii=Coord
- 0x698b7b  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698ba0  68b0898100  push 0x8189b0  ascii=%d,%d,%d
- 0x698bb5  68ecef8300  push 0x83efec  ascii=Target
- 0x698bba  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698bcd  6a50  push 0x50  ascii=<unmapped>
- 0x698bd3  68e8ef8300  push 0x83efe8  ascii=0,0
- 0x698be3  68f8738100  push 0x8173f8  ascii=Cell
- 0x698be8  6840f08300  push 0x83f040  ascii=SyncBug
- 0x698c0e  6800c08100  push 0x81c000  ascii=%d,%d
- 0x698c55  68ffffff7f  push 0x7fffffff  ascii=<unmapped>
- 0x698c5a  68dcef8300  push 0x83efdc  ascii=PrintCRC
- 0x698c5f  6840f08300  push 0x83f040  ascii=SyncBug

直接 call 目标：

- 0x6980d6  e815a2fdff  call 0x6722f0
- 0x6980f1  e8470a1300  call 0x7c8b3d
- 0x698131  e8070a1300  call 0x7c8b3d
- 0x69815c  e88fb8ddff  call 0x4739f0
- 0x69817e  e84df5e8ff  call 0x5276d0
- 0x69819a  e831f5e8ff  call 0x5276d0
- 0x6981b1  e82a46fcff  call 0x65c7e0
- 0x6981cb  e800f5e8ff  call 0x5276d0
- 0x6981e1  e8ea11f4ff  call 0x5d93d0
- 0x6981f7  e8f413e9ff  call 0x5295f0
- 0x698212  e8b9f4e8ff  call 0x5276d0
- 0x698235  e896f4e8ff  call 0x5276d0
- 0x698251  e87af4e8ff  call 0x5276d0
- 0x698272  e87913e9ff  call 0x5295f0
- 0x69828e  e83df4e8ff  call 0x5276d0
- 0x6982b4  e8a7cb0900  call 0x734e60
- 0x6982c9  e8320ce9ff  call 0x528f00
- 0x6982dd  e8aecd0900  call 0x735090
- 0x6982f8  e8d3f3e8ff  call 0x5276d0
- 0x698319  e8b2f3e8ff  call 0x5276d0
- 0x69833a  e801d2ddff  call 0x475540
- 0x69835b  e870f3e8ff  call 0x5276d0
- 0x69837c  e86f12e9ff  call 0x5295f0
- 0x69839d  e84e12e9ff  call 0x5295f0
- 0x6983be  e82d12e9ff  call 0x5295f0
- 0x6983df  e80c12e9ff  call 0x5295f0
- 0x698422  e8a9f2e8ff  call 0x5276d0
- 0x698429  e802dbf3ff  call 0x5d5f30
- 0x698435  e8d6d9f3ff  call 0x5d5e10
- 0x698451  e8bafaffff  call 0x697f10
- 0x69846a  e8a1faffff  call 0x697f10
- 0x698483  e888faffff  call 0x697f10
- 0x6984a8  e86305e9ff  call 0x528a10
- 0x6984f6  e8d5f1e8ff  call 0x5276d0
- 0x698512  e8b9f1e8ff  call 0x5276d0
- 0x69852e  e89df1e8ff  call 0x5276d0
- 0x69854a  e881f1e8ff  call 0x5276d0
- 0x698566  e865f1e8ff  call 0x5276d0
- 0x69858f  e87c04e9ff  call 0x528a10
- 0x6985a6  e875071300  call 0x7c8d20
- 0x6985e8  e8e3f0e8ff  call 0x5276d0
- 0x698604  e8c7f0e8ff  call 0x5276d0
- 0x69862c  e8df03e9ff  call 0x528a10
- 0x698665  e8f6e2e8ff  call 0x526960
- 0x69867e  e894071300  call 0x7c8e17
- 0x6986a3  e818e6e8ff  call 0x526cc0
- 0x6986b3  e85803e9ff  call 0x528a10
- 0x6986b9  e806491400  call 0x7dcfc4
- 0x698724  e837e2e8ff  call 0x526960
- 0x698744  e8ce061300  call 0x7c8e17
- 0x69876b  e850e5e8ff  call 0x526cc0
- 0x69877b  e89002e9ff  call 0x528a10
- 0x69878d  e830151300  call 0x7c9cc2
- 0x6987a2  e8b9c80900  call 0x735060
- 0x6987a8  e829551400  call 0x7ddcd6
- 0x6987bc  e801151300  call 0x7c9cc2
- 0x6987ee  e8d1471400  call 0x7dcfc4
- 0x698807  e8b6141300  call 0x7c9cc2
- 0x69881a  e8111d1300  call 0x7ca530
- 0x69882c  e891141300  call 0x7c9cc2
- 0x698839  e8bf131300  call 0x7c9bfd
- 0x698855  e868141300  call 0x7c9cc2
- 0x698862  e896131300  call 0x7c9bfd
- 0x698878  e845141300  call 0x7c9cc2
- 0x698885  e873131300  call 0x7c9bfd
- 0x69889b  e822141300  call 0x7c9cc2
- 0x6988a8  e850131300  call 0x7c9bfd
- 0x6988be  e8ff131300  call 0x7c9cc2
- 0x698902  e819041300  call 0x7c8d20
- 0x698937  e886131300  call 0x7c9cc2
- 0x698944  e8b4121300  call 0x7c9bfd
- 0x69895f  e85e131300  call 0x7c9cc2
- 0x69896c  e88c121300  call 0x7c9bfd
- 0x698987  e836131300  call 0x7c9cc2
- 0x698a4b  e880ece8ff  call 0x5276d0
- 0x698a74  e897ffe8ff  call 0x528a10
- 0x698a86  e895021300  call 0x7c8d20
- 0x698aae  e86d021300  call 0x7c8d20
- 0x698ad6  e845021300  call 0x7c8d20
- 0x698afb  e820021300  call 0x7c8d20
- 0x698b20  e8fb011300  call 0x7c8d20
- 0x698b45  e8d6011300  call 0x7c8d20
- 0x698b85  e886fee8ff  call 0x528a10
- 0x698ba6  e885191300  call 0x7ca530
- 0x698bbf  e80cebe8ff  call 0x5276d0
- 0x698bf8  e813fee8ff  call 0x528a10
- 0x698c14  e817191300  call 0x7ca530
- 0x698c4a  e851cbecff  call 0x5657a0
- 0x698c69  e862eae8ff  call 0x5276d0
- 0x698c88  e8c321daff  call 0x43ae50
- 0x698c99  e8e28ed9ff  call 0x431b80

0xa8b238 / [ebp+4] 站点：

- 无

### 宿主 0x698f90 ~ 0x699097（102 条，引用站点 0x698fa6）

push 字面量（ASCII 解码）：

- 0x698fa6  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x698fb9  68c4ef8300  push 0x83efc4  ascii=ScenIndex
- 0x698fcc  68e8328300  push 0x8332e8  ascii=GameSpeed
- 0x698fdf  68384e8200  push 0x824e38  ascii=Credits
- 0x698ff2  686cd08300  push 0x83d06c  ascii=UnitCount
- 0x699005  68a8cf8300  push 0x83cfa8  ascii=ShortGame
- 0x699016  6894cf8300  push 0x83cf94  ascii=SuperWeaponsAllowed
- 0x699025  6884cf8300  push 0x83cf84  ascii=BuildOffAlly
- 0x699038  68b8ef8300  push 0x83efb8  ascii=MCVRepacks
- 0x699049  68a8ef8300  push 0x83efa8  ascii=CratesAppear
- 0x699061  689cef8300  push 0x83ef9c  ascii=Slot%02d

直接 call 目标：

- 0x698fae  e80de6e8ff  call 0x5275c0
- 0x698fc1  e8fae5e8ff  call 0x5275c0
- 0x698fd4  e8e7e5e8ff  call 0x5275c0
- 0x698fe7  e8d4e5e8ff  call 0x5275c0
- 0x698ffa  e8c1e5e8ff  call 0x5275c0
- 0x69900b  e85005e9ff  call 0x529560
- 0x69901c  e83f05e9ff  call 0x529560
- 0x69902d  e82e05e9ff  call 0x529560
- 0x69903e  e81d05e9ff  call 0x529560
- 0x69904f  e80c05e9ff  call 0x529560
- 0x699067  e888fe1200  call 0x7c8ef4
- 0x699082  e889e4ddff  call 0x477510

0xa8b238 / [ebp+4] 站点：

- 无

### 宿主 0x6990a0 ~ 0x699447（248 条，引用站点 0x6991b1）

push 字面量（ASCII 解码）：

- 0x6990ab  6844648200  push 0x826444  ascii=RA2MD.INI
- 0x6990c2  6890f18300  push 0x83f190  ascii=PhoneIndex
- 0x6990c7  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6990dd  6870f18300  push 0x83f170  ascii=WOLLimitResolution
- 0x6990e2  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6990fa  6860f18300  push 0x83f160  ascii=LastNickSlot
- 0x6990ff  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69911a  6858f18300  push 0x83f158  ascii=Handle
- 0x69911f  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x699137  6838b18100  push 0x81b138  ascii=Color
- 0x69913c  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x699154  6850f18300  push 0x83f150  ascii=ColorEx
- 0x699159  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x699174  6834738100  push 0x817334  ascii=Side
- 0x699179  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x69918c  6848f18300  push 0x83f148  ascii=SideEx
- 0x699191  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6991b1  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x6991b6  682c648200  push 0x82642c  ascii=MultiPlayer
- 0x6991c5  6804f18300  push 0x83f104  ascii=Skirmish
- 0x6991ca  68c0708800  push 0x8870c0  ascii=t
- 0x6991da  6800f18300  push 0x83f100  ascii=LAN
- 0x6991df  68c0708800  push 0x8870c0  ascii=t
- 0x6991ef  68f4f08300  push 0x83f0f4  ascii=WonlinePref
- 0x6991f4  68c0708800  push 0x8870c0  ascii=t
- 0x699206  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699221  6868f08300  push 0x83f068  ascii=CallWaitString
- 0x699226  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699239  6878f08300  push 0x83f078  ascii=CallWaitStringIndex
- 0x69923e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699256  688cf08300  push 0x83f08c  ascii=InitStringIndex
- 0x69925b  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69927d  689cf08300  push 0x83f09c  ascii=DialMethod
- 0x699282  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699295  68c4f08300  push 0x83f0c4  ascii=Baud
- 0x69929a  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6992b2  68ccf08300  push 0x83f0cc  ascii=IRQ
- 0x6992b7  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6992cf  68d0f08300  push 0x83f0d0  ascii=Port
- 0x6992d4  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x6992ec  68b8f08300  push 0x83f0b8  ascii=Compression
- 0x6992f1  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699309  68a8f08300  push 0x83f0a8  ascii=ErrorCorrection
- 0x69930e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x699329  68e8f08300  push 0x83f0e8  ascii=ModemName
- 0x69932e  68d8f08300  push 0x83f0d8  ascii=SerialDefaults
- 0x69933a  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x699360  688c898100  push 0x81898c  ascii=%03d
- 0x69937a  685cf08300  push 0x83f05c  ascii=InitStrings
- 0x699396  6850f08300  push 0x83f050  ascii=PhoneBook
- 0x6993f0  6884f38300  push 0x83f384  ascii=%s|%s|%x|%d|%d|%d|%d|%s|%d|%d|%s
- 0x6993fd  688c898100  push 0x81898c  ascii=%03d
- 0x699412  6850f08300  push 0x83f050  ascii=PhoneBook

直接 call 目标：

- 0x6990b4  e8c739fcff  call 0x65ca80
- 0x6990d1  e8eae4e8ff  call 0x5275c0
- 0x6990ec  e86f04e9ff  call 0x529560
- 0x699109  e8b2e4e8ff  call 0x5275c0
- 0x699114  e807c00900  call 0x735120
- 0x699129  e8d2fce8ff  call 0x528e00
- 0x699146  e875e4e8ff  call 0x5275c0
- 0x699163  e858e4e8ff  call 0x5275c0
- 0x69917e  e88dc4ddff  call 0x475610
- 0x69919b  e820e4e8ff  call 0x5275c0
- 0x6991c0  e8fbe3e8ff  call 0x5275c0
- 0x6991d5  e8b6fdffff  call 0x698f90
- 0x6991ea  e8a1fdffff  call 0x698f90
- 0x6991ff  e88cfdffff  call 0x698f90
- 0x699210  e8abc5e8ff  call 0x5257c0
- 0x69922b  e830f4e8ff  call 0x528660
- 0x699248  e873e3e8ff  call 0x5275c0
- 0x699265  e856e3e8ff  call 0x5275c0
- 0x699287  e8d4f3e8ff  call 0x528660
- 0x6992a4  e817e3e8ff  call 0x5275c0
- 0x6992c1  e8fae2e8ff  call 0x5275c0
- 0x6992de  e8dde2e8ff  call 0x5275c0
- 0x6992fb  e8c0e2e8ff  call 0x5275c0
- 0x699318  e8a3e2e8ff  call 0x5275c0
- 0x699333  e828f3e8ff  call 0x528660
- 0x699344  e877c4e8ff  call 0x5257c0
- 0x699384  e8d7f2e8ff  call 0x528660
- 0x6993a0  e81bc4e8ff  call 0x5257c0
- 0x69941c  e83ff2e8ff  call 0x528660
- 0x699430  e8fbafddff  call 0x474430
- 0x699439  e8c235fcff  call 0x65ca00

0xa8b238 / [ebp+4] 站点：

- 无

### 宿主 0x6994f0 ~ 0x69a2f2（1012 条，引用站点 0x699822）

push 字面量（ASCII 解码）：

- 0x699597  6888f48300  push 0x83f488  ascii=[Basic]
- 0x6995ae  6884f48300  push 0x83f484  ascii=\n[
- 0x6995dc  684cf48300  push 0x83f44c  ascii=Read first %d%% of file looking for [Basic] sect
- 0x699657  6840f48300  push 0x83f440  ascii=[Digest]
- 0x69968e  6808f48300  push 0x83f408  ascii=Read last  %d%% of file looking for [Digest] sec
- 0x6997d6  68fcf38300  push 0x83f3fc  ascii=MinPlayers
- 0x6997db  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x6997f8  68f0f38300  push 0x83f3f0  ascii=MaxPlayers
- 0x6997fd  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x699815  6800010000  push 0x100  ascii=<unmapped>
- 0x69981d  68649f8800  push 0x889f64  ascii=�
- 0x699822  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x699827  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x699846  6a40  push 0x40  ascii=<unmapped>
- 0x699849  6884928200  push 0x829284  ascii=No Name
- 0x69984e  6854788100  push 0x817854  ascii=Name
- 0x699853  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x699876  6a20  push 0x20  ascii=<unmapped>
- 0x699879  68e4f38300  push 0x83f3e4  ascii=No Digest
- 0x69987e  6898188300  push 0x831898  ascii=1
- 0x699883  68e0bf8100  push 0x81bfe0  ascii=Digest
- 0x69989c  685cdc8300  push 0x83dc5c  ascii=Official
- 0x6998a1  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x6998d4  68bcf38300  push 0x83f3bc  ascii=MPR %s (%d/%d): official: %d, desc: %s\n
- 0x6998e6  68a8f38300  push 0x83f3a8  ascii=		GameModes: %s\n
- 0x6999d9  6820f58300  push 0x83f520  ascii=MISSIONSMD.PKT
- 0x699a08  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699a2d  6a40  push 0x40  ascii=<unmapped>
- 0x699a30  68649f8800  push 0x889f64  ascii=�
- 0x699a36  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699a45  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699a57  68bc010000  push 0x1bc  ascii=<unmapped>
- 0x699ae1  680cf58300  push 0x83f50c  ascii=*.PKT
- 0x699b2d  6820f58300  push 0x83f520  ascii=MISSIONSMD.PKT
- 0x699b5d  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699b7e  6a40  push 0x40  ascii=<unmapped>
- 0x699b81  68649f8800  push 0x889f64  ascii=�
- 0x699b87  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699b96  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699ba8  68bc010000  push 0x1bc  ascii=<unmapped>
- 0x699c58  6804f58300  push 0x83f504  ascii=*.YRO
- 0x699cb8  68f4f48300  push 0x83f4f4  ascii=MISSIONS.YRO
- 0x699cce  6a28  push 0x28  ascii=<unmapped>
- 0x699ce0  6880698800  push 0x886980  ascii=�Jl
- 0x699de3  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699e0a  6a40  push 0x40  ascii=<unmapped>
- 0x699e0d  68649f8800  push 0x889f64  ascii=�
- 0x699e13  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699e22  6814f58300  push 0x83f514  ascii=MultiMaps
- 0x699e38  68bc010000  push 0x1bc  ascii=<unmapped>
- 0x699e79  6a29  push 0x29  ascii=<unmapped>
- 0x699e7f  6a28  push 0x28  ascii=<unmapped>
- 0x699e88  68dcf48300  push 0x83f4dc  ascii=%
- 0x699e99  6a28  push 0x28  ascii=<unmapped>
- 0x699ea2  68ccf48300  push 0x83f4cc  ascii=%
- 0x699ed5  683c088200  push 0x82083c  ascii= 
- 0x699f13  6a2c  push 0x2c  ascii=<unmapped>
- 0x699f25  681d0b0000  push 0xb1d  ascii=<unmapped>
- 0x699f2a  68b8ee8300  push 0x83eeb8  ascii=D:\ra2mdpost\Session.CPP
- 0x699fa2  6898f48300  push 0x83f498  ascii=Can't see .pkt inside .yro!\n
- 0x69a002  6890f48300  push 0x83f490  ascii=*.YRM
- 0x69a05d  6a40  push 0x40  ascii=<unmapped>
- 0x69a060  6884928200  push 0x829284  ascii=No Name
- 0x69a065  6854788100  push 0x817854  ascii=Name
- 0x69a06a  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x69a07f  6a20  push 0x20  ascii=<unmapped>
- 0x69a082  68e4f38300  push 0x83f3e4  ascii=No Digest
- 0x69a087  6898188300  push 0x831898  ascii=1
- 0x69a08c  68e0bf8100  push 0x81bfe0  ascii=Digest
- 0x69a0b1  685cdc8300  push 0x83dc5c  ascii=Official
- 0x69a0b6  689cbf8200  push 0x82bf9c  ascii=Basic
- 0x69a101  68bc010000  push 0x1bc  ascii=<unmapped>

直接 call 目标：

- 0x699507  e8e4a4ddff  call 0x4739f0
- 0x699513  e838a7ddff  call 0x473c50
- 0x699526  e8e5a7ddff  call 0x473d10
- 0x69953e  e8bda6ddff  call 0x473c00
- 0x699560  e8d8f51200  call 0x7c8b3d
- 0x69956c  e8a6f81200  call 0x7c8e17
- 0x699584  e817a6ddff  call 0x473ba0
- 0x69958f  e87ca5ddff  call 0x473b10
- 0x69959d  e80e0f1300  call 0x7ca4b0
- 0x6995b4  e8f70e1300  call 0x7ca4b0
- 0x6995ce  e86af51200  call 0x7c8b3d
- 0x6995e4  e8f7d2d6ff  call 0x4068e0
- 0x6995f9  e802a6ddff  call 0x473c00
- 0x69961b  e81df51200  call 0x7c8b3d
- 0x699627  e8ebf71200  call 0x7c8e17
- 0x699644  e857a5ddff  call 0x473ba0
- 0x69964f  e8bca4ddff  call 0x473b10
- 0x69965d  e84e0e1300  call 0x7ca4b0
- 0x69967a  e8bef41200  call 0x7c8b3d
- 0x699680  e8b8f41200  call 0x7c8b3d
- 0x699693  e848d2d6ff  call 0x4068e0
- 0x6996b0  e82b52e0ff  call 0x49e8e0
- 0x6996bc  e84f53e0ff  call 0x49ea10
- 0x699703  e8f815daff  call 0x43ad00
- 0x69972b  e8f0abddff  call 0x474320
- 0x699745  e89651e0ff  call 0x49e8e0
- 0x699751  e8ba52e0ff  call 0x49ea10
- 0x699798  e86315daff  call 0x43ad00
- 0x6997c0  e85babddff  call 0x474320
- 0x6997e0  e8ebdee8ff  call 0x5276d0
- 0x699802  e8c9dee8ff  call 0x5276d0
- 0x699833  e8d8f1e8ff  call 0x528a10
- 0x699858  e8b3f1e8ff  call 0x528a10
- 0x69986a  e8f1b70900  call 0x735060
- 0x69988f  e87cf1e8ff  call 0x528a10
- 0x6998a6  e845fde8ff  call 0x5295f0
- 0x6998d9  e802d0d6ff  call 0x4068e0
- 0x6998eb  e8f0cfd6ff  call 0x4068e0
- 0x6998f1  e847f21200  call 0x7c8b3d
- 0x6998f7  e841f21200  call 0x7c8b3d
- 0x699906  e84515daff  call 0x43ae50
- 0x699912  e839ff0200  call 0x6c9850
- 0x69991e  e8cdbde8ff  call 0x5256f0
- 0x69992a  e82115daff  call 0x43ae50
- 0x699936  e815ff0200  call 0x6c9850
- 0x699942  e8a9bde8ff  call 0x5256f0
- 0x69995a  e8f114daff  call 0x43ae50
- 0x69996b  e81082d9ff  call 0x431b80
- 0x69999a  e84113e9ff  call 0x52ace0
- 0x6999e2  e809a0ddff  call 0x4739f0
- 0x6999ec  e85fa2ddff  call 0x473c50
- 0x699a03  e808c0e8ff  call 0x525a10
- 0x699a11  e84acfe8ff  call 0x526960
- 0x699a3f  e87cd2e8ff  call 0x526cc0
- 0x699a4e  e8bdefe8ff  call 0x528a10
- 0x699a5c  e8b6f31200  call 0x7c8e17
- 0x699a77  e834090000  call 0x69a3b0
- 0x699acb  e8f0bce8ff  call 0x5257c0
- 0x699ad4  e807a2ddff  call 0x473ce0
- 0x699b33  e8e8f11200  call 0x7c8d20
- 0x699b48  e873a4ddff  call 0x473fc0
- 0x699b58  e8b3bee8ff  call 0x525a10
- 0x699b66  e8f5cde8ff  call 0x526960
- 0x699b90  e82bd1e8ff  call 0x526cc0
- 0x699b9f  e86ceee8ff  call 0x528a10
- 0x699bad  e865f21200  call 0x7c8e17
- 0x699bc8  e8e3070000  call 0x69a3b0
- 0x699c42  e879bbe8ff  call 0x5257c0
- 0x699c4b  e890a0ddff  call 0x473ce0
- 0x699c78  e833f4ddff  call 0x4790b0
- 0x699cbe  e85df01200  call 0x7c8d20
- 0x699cd0  e842f11200  call 0x7c8e17
- 0x699ce8  e8339ff1ff  call 0x5b3c20
- 0x699d67  e864f41200  call 0x7c91d0
- 0x699dbb  e800a2ddff  call 0x473fc0
- 0x699dc7  e8849eddff  call 0x473c50
- 0x699dde  e82dbce8ff  call 0x525a10
- 0x699dec  e86fcbe8ff  call 0x526960
- 0x699e1c  e89fcee8ff  call 0x526cc0
- 0x699e2b  e8e0ebe8ff  call 0x528a10
- 0x699e3d  e8d5ef1200  call 0x7c8e17
- 0x699e5c  e84f050000  call 0x69a3b0
- 0x699e8e  e8d1061300  call 0x7ca564
- 0x699ea8  e8b7061300  call 0x7ca564
- 0x699eb1  e84f051300  call 0x7ca405
- 0x699ec1  e8c3051300  call 0x7ca489
- 0x699edb  e824161300  call 0x7cb504
- 0x699ef9  e806161300  call 0x7cb504
- 0x699f17  e806051300  call 0x7ca422
- 0x699f36  e825af0900  call 0x734e60
- 0x699f3d  e847051300  call 0x7ca489
- 0x699f9b  e820b8e8ff  call 0x5257c0
- 0x699fa7  e834c9d6ff  call 0x4068e0
- 0x699fd0  e8dbf0ddff  call 0x4790b0
- 0x699fe7  e8d4b7e8ff  call 0x5257c0
- 0x699ff0  e8eb9cddff  call 0x473ce0
- 0x69a073  e898e9e8ff  call 0x528a10
- 0x69a095  e876e9e8ff  call 0x528a10
- 0x69a0aa  e8b1af0900  call 0x735060
- 0x69a0bf  e82cf5e8ff  call 0x5295f0
- 0x69a0fc  e8eff3ffff  call 0x6994f0
- 0x69a106  e80ced1200  call 0x7c8e17
- 0x69a13c  e83f080000  call 0x69a980
- 0x69a1c1  e88a0cdaff  call 0x43ae50
- 0x69a1d2  e8a979d9ff  call 0x431b80
- 0x69a1db  e810b5e8ff  call 0x5256f0
- 0x69a21b  e8e0280000  call 0x69cb00
- 0x69a23d  e8fbe81200  call 0x7c8b3d
- 0x69a258  e8e0e81200  call 0x7c8b3d
- 0x69a290  e8a8e81200  call 0x7c8b3d
- 0x69a2cc  e86ce81200  call 0x7c8b3d

0xa8b238 / [ebp+4] 站点：

- 无

### 宿主 0x69a3b0 ~ 0x69ac26（643 条，引用站点 0x69a62b）

push 字面量（ASCII 解码）：

- 0x69a4ec  6848f68300  push 0x83f648  ascii=DescriptionText
- 0x69a507  6a2c  push 0x2c  ascii=<unmapped>
- 0x69a512  68649f8800  push 0x889f64  ascii=�
- 0x69a517  6848f68300  push 0x83f648  ascii=DescriptionText
- 0x69a532  68a4b18100  push 0x81b1a4  ascii=Description
- 0x69a548  68fcf38300  push 0x83f3fc  ascii=MinPlayers
- 0x69a560  68f0f38300  push 0x83f3f0  ascii=MaxPlayers
- 0x69a574  6880000000  push 0x80  ascii=<unmapped>
- 0x69a57a  68649f8800  push 0x889f64  ascii=�
- 0x69a57f  68d4b18100  push 0x81b1d4  ascii=CD
- 0x69a59d  68707f8100  push 0x817f70  ascii=,
- 0x69a601  68707f8100  push 0x817f70  ascii=,
- 0x69a61d  68649f8800  push 0x889f64  ascii=�
- 0x69a62b  68d0ef8300  push 0x83efd0  ascii=GameMode
- 0x69a69c  68707f8100  push 0x817f70  ascii=,
- 0x69a6b6  68140a8300  push 0x830a14  ascii= 
- 0x69a6db  68140a8300  push 0x830a14  ascii= 
- 0x69a759  68707f8100  push 0x817f70  ascii=,
- 0x69a798  6808f68300  push 0x83f608  ascii=Unable to locate scenario %s - No digest info wi
- 0x69a7d8  6a64  push 0x64  ascii=<unmapped>
- 0x69a7fd  6840f48300  push 0x83f440  ascii=[Digest]
- 0x69a84b  6a64  push 0x64  ascii=<unmapped>
- 0x69a8a7  6880000000  push 0x80  ascii=<unmapped>
- 0x69a8ae  6898188300  push 0x831898  ascii=1
- 0x69a8b3  68e0bf8100  push 0x81bfe0  ascii=Digest
- 0x69a8d6  6a20  push 0x20  ascii=<unmapped>
- 0x69a9db  6804010000  push 0x104  ascii=<unmapped>
- 0x69aa27  6a2c  push 0x2c  ascii=<unmapped>
- 0x69aa3b  681d0b0000  push 0xb1d  ascii=<unmapped>
- 0x69aa40  68b8ee8300  push 0x83eeb8  ascii=D:\ra2mdpost\Session.CPP
- 0x69aa63  6a20  push 0x20  ascii=<unmapped>
- 0x69ab47  68707f8100  push 0x817f70  ascii=,
- 0x69ab5e  68140a8300  push 0x830a14  ascii= 
- 0x69ab83  68140a8300  push 0x830a14  ascii= 
- 0x69abf7  68707f8100  push 0x817f70  ascii=,

直接 call 目标：

- 0x69a3c8  e8a3330000  call 0x69d770
- 0x69a3ef  e8cc330000  call 0x69d7c0
- 0x69a4d2  e839c3e8ff  call 0x526810
- 0x69a4f4  e817c6e8ff  call 0x526b10
- 0x69a51d  e8eee4e8ff  call 0x528a10
- 0x69a52a  e831ab0900  call 0x735060
- 0x69a53a  e821ece8ff  call 0x529160
- 0x69a54e  e87dd1e8ff  call 0x5276d0
- 0x69a568  e863d1e8ff  call 0x5276d0
- 0x69a58d  e87ee4e8ff  call 0x528a10
- 0x69a5a3  e81af71200  call 0x7c9cc2
- 0x69a5b5  e843f61200  call 0x7c9bfd
- 0x69a608  e8b5f61200  call 0x7c9cc2
- 0x69a618  e803a01100  call 0x7b4620
- 0x69a626  e805a01100  call 0x7b4630
- 0x69a634  e8f79f1100  call 0x7b4630
- 0x69a63e  e8ed9f1100  call 0x7b4630
- 0x69a659  e8a2e5e8ff  call 0x528c00
- 0x69a669  e882a01100  call 0x7b46f0
- 0x69a672  e879a01100  call 0x7b46f0
- 0x69a67b  e870a01100  call 0x7b46f0
- 0x69a690  e88b9f1100  call 0x7b4620
- 0x69a6a6  e865b81100  call 0x7b5f10
- 0x69a6bf  e86c9f1100  call 0x7b4630
- 0x69a6cd  e8feaa1100  call 0x7b51d0
- 0x69a6d6  e815a01100  call 0x7b46f0
- 0x69a6e4  e8479f1100  call 0x7b4630
- 0x69a6f2  e839ab1100  call 0x7b5230
- 0x69a6fb  e8f09f1100  call 0x7b46f0
- 0x69a74b  e8f0a11100  call 0x7b4940
- 0x69a75f  e8acb71100  call 0x7b5f10
- 0x69a773  e8789f1100  call 0x7b46f0
- 0x69a784  e86792ddff  call 0x4739f0
- 0x69a78e  e8bd94ddff  call 0x473c50
- 0x69a79d  e83ec1d6ff  call 0x4068e0
- 0x69a7b0  e85b95ddff  call 0x473d10
- 0x69a7c5  e8d693ddff  call 0x473ba0
- 0x69a7e8  e82393ddff  call 0x473b10
- 0x69a7f1  e8ea94ddff  call 0x473ce0
- 0x69a803  e8a8fc1200  call 0x7ca4b0
- 0x69a828  e8b304e9ff  call 0x52ace0
- 0x69a83f  e8cc41e0ff  call 0x49ea10
- 0x69a87c  e87f04daff  call 0x43ad00
- 0x69a89b  e8809addff  call 0x474320
- 0x69a8bf  e84ce1e8ff  call 0x528a10
- 0x69a8e0  e8ebe81200  call 0x7c91d0
- 0x69a91d  e82e05daff  call 0x43ae50
- 0x69a926  e825ef0200  call 0x6c9850
- 0x69a932  e8b9ade8ff  call 0x5256f0
- 0x69a94d  e8fe04daff  call 0x43ae50
- 0x69a95e  e81d72d9ff  call 0x431b80
- 0x69a967  e8849d1100  call 0x7b46f0
- 0x69a997  e8d42d0000  call 0x69d770
- 0x69a9bd  e8fe2d0000  call 0x69d7c0
- 0x69a9e5  e8e6e71200  call 0x7c91d0
- 0x69aa2b  e8f2f91200  call 0x7ca422
- 0x69aa4c  e80fa40900  call 0x734e60
- 0x69aa53  e831fa1200  call 0x7ca489
- 0x69aa6d  e85ee71200  call 0x7c91d0
- 0x69ab1f  e80c9b1100  call 0x7b4630
- 0x69ab28  e883a91100  call 0x7b54b0
- 0x69ab39  e8e29a1100  call 0x7b4620
- 0x69ab4e  e8bdb31100  call 0x7b5f10
- 0x69ab67  e8c49a1100  call 0x7b4630
- 0x69ab75  e856a61100  call 0x7b51d0
- 0x69ab7e  e86d9b1100  call 0x7b46f0
- 0x69ab8c  e89f9a1100  call 0x7b4630
- 0x69ab9a  e891a61100  call 0x7b5230
- 0x69aba3  e8489b1100  call 0x7b46f0
- 0x69abe9  e8529d1100  call 0x7b4940
- 0x69abfd  e80eb31100  call 0x7b5f10
- 0x69ac11  e8da9a1100  call 0x7b46f0
- 0x69ac1a  e8d19a1100  call 0x7b46f0

0xa8b238 / [ebp+4] 站点：

- 无

0x698413 宿主内关键序列（原始字节 + 反汇编）：

- 0x698405  8b8d88010000  mov ecx, dword ptr [ebp + 0x188]
- 0x69840b  6a01  push 1
- 0x69840d  898d78010000  mov dword ptr [ebp + 0x178], ecx
- 0x698413  68d0ef8300  push 0x83efd0
- 0x698418  682c648200  push 0x82642c
- 0x69841d  b9c0708800  mov ecx, 0x8870c0
- 0x698422  e8a9f2e8ff  call 0x5276d0
- 0x698427  8bc8  mov ecx, eax
- 0x698429  e802dbf3ff  call 0x5d5f30
- 0x69842e  85c0  test eax, eax
- 0x698430  894504  mov dword ptr [ebp + 4], eax
- 0x698433  7508  jne 0x69843d
- 0x698435  e8d6d9f3ff  call 0x5d5e10
- 0x69843a  894504  mov dword ptr [ebp + 4], eax
- 0x69843d  6a06  push 6

0x5d5f30 表匹配核心：5d5f3d bf20ed7e00 mov edi,0x7eed20；5d5fe3 8b04a8 mov eax,[eax+ebp*4]；5d5fe6 394828 cmp [eax+0x28],ecx；5d5fe9 7408 je 0x5d5ff3。

0x5d5e10 是单例 vector 的 Items[0] 回退路径：5d5ec7 a1a4fdab00 mov eax,[0xabfda4]；5d5ecd 8b00 mov eax,[eax]；5d5ecf c3 ret。

## 3. game-mode 表消费者（直接调用者）

### 0x5d5f30 — 16 个直接调用者（jmp 引用 0，已排除）

| 调用者 | 字节 | 反汇编 | 宿主入口 |
|---|---|---|---|
| 0x5e2f86 | e8a52fffff | call 0x5d5f30 | 0x5e2f80 |
| 0x5e465e | e8cd18ffff | call 0x5d5f30 | 0x5e4388 |
| 0x5e4669 | e8c218ffff | call 0x5d5f30 | 0x5e4388 |
| 0x5e4690 | e89b18ffff | call 0x5d5f30 | 0x5e4388 |
| 0x5e46be | e86d18ffff | call 0x5d5f30 | 0x5e4388 |
| 0x5e4779 | e8b217ffff | call 0x5d5f30 | 0x5e4760 |
| 0x5e4784 | e8a717ffff | call 0x5d5f30 | 0x5e4760 |
| 0x5e47b0 | e87b17ffff | call 0x5d5f30 | 0x5e4760 |
| 0x5e514d | e8de0dffff | call 0x5d5f30 | 0x5e4bff |
| 0x5e5426 | e8050bffff | call 0x5d5f30 | 0x5e4bff |
| 0x5e6eb3 | e878f0feff | call 0x5d5f30 | 0x5e6ea6 |
| 0x5ed5d5 | e85689feff | call 0x5d5f30 | 0x5ed5a0 |
| 0x5ed61a | e81189feff | call 0x5d5f30 | 0x5ed5a0 |
| 0x679dbb | e870c1f5ff | call 0x5d5f30 | 0x679d90 |
| 0x698429 | e802dbf3ff | call 0x5d5f30 | 0x6980c0 |
| 0x6ada90 | e89b84f2ff | call 0x5d5f30 | 0x6ada21 |

### 0x5d5e10 — 15 个直接调用者（jmp 引用 1，已排除）

| 调用者 | 字节 | 反汇编 | 宿主入口 |
|---|---|---|---|
| 0x5e6ec0 | e84beffeff | call 0x5d5e10 | 0x5e6ea6 |
| 0x5ed5c1 | e84a88feff | call 0x5d5e10 | 0x5ed5a0 |
| 0x5ed5e0 | e82b88feff | call 0x5d5e10 | 0x5ed5a0 |
| 0x5ed608 | e80388feff | call 0x5d5e10 | 0x5ed5a0 |
| 0x5ed623 | e8e887feff | call 0x5d5e10 | 0x5ed5a0 |
| 0x5ed6b9 | e85287feff | call 0x5d5e10 | 0x5ed5a0 |
| 0x697f24 | e8e7def3ff | call 0x5d5e10 | 0x697f10 |
| 0x698435 | e8d6d9f3ff | call 0x5d5e10 | 0x6980c0 |
| 0x6ad346 | e8c58af2ff | call 0x5d5e10 | 0x6ad346 |
| 0x6aeadd | e82e73f2ff | call 0x5d5e10 | 0x6ae6e0 |
| 0x6aeb77 | e89472f2ff | call 0x5d5e10 | 0x6ae6e0 |
| 0x789e72 | e899bfe4ff | call 0x5d5e10 | 0x789c3e |
| 0x791279 | e8924be4ff | call 0x5d5e10 | 0x791225 |
| 0x792954 | e8b734e4ff | call 0x5d5e10 | 0x7928f9 |
| 0x7a6081 | e88afde2ff | call 0x5d5e10 | 0x7a5df4 |

详细逐调用者字面量见 a_e3_callers.txt。

断言：这些调用者全部落在单例对象方法集地址带（0x5e2xxx-0x5ed6xx、0x679xxx、0x697xxx-0x698xxx、0x6adxxx-0x6aexxx、0x789xxx-0x792xxx、0x7a6xxx），因此两个方法只从单例对象方法集调用。

## 4. 单例 0xa8b238 +0x04 偏移统计

直接访问 [0xa8b238+4]：0 处；间接访问（mov reg,[0xa8b238] 后 [reg+4]）：34 处。逐条见 a_e4_plus4.txt。

R294 字段偏移并集 = {0, 0x15c, 0x160, 0x174, 0x178, 0x688, 0x2840, 0x284c, 0x292c, 0x3074, 0x30d8}。0x04 不在该并集中，属于新发现的偏移。
读写分布（按指令形式推断）：读=30，写/调用=4。

重要区分：全语料大量出现的 833d38b2a80004 cmp dword ptr [0xa8b238],4 是把单例指针值与枚举 4 比较，不是读取对象 +0x04 字段；不能计入 +0x04 访问。单例指针写入 4 的站点 52dd61 c70538b2a80004000000 mov dword ptr [0xa8b238],4 同理。

## 5. 反控

- 0x83efd1 立即数引用计数 = 0（预期 0）。
- 0x83efcf 立即数引用计数 = 0（预期 0）。
- 0x83efd0 解析 ASCII = GameMode，精确等于 GameMode。
- push 0x83efd0 计数 = 6，引用总计数 = 6，自洽。

## 自测

PASS=13 FAIL=0
- PASS tsv_sha256 — 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
- PASS exe_sha256 — 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
- PASS literal_ref_count_6 — count=6
- PASS all_refs_push — push=6 total=6
- PASS ascii_exact_GameMode — 'GameMode'
- PASS negative_83efd1_zero — count=0
- PASS negative_83efcf_zero — count=0
- PASS load_site_present — ['0x697f31', '0x698413', '0x698fa6', '0x6991b1', '0x699822', '0x69a62b']
- PASS caller_set_5d5f30_nonempty — count=16
- PASS caller_set_5d5e10_nonempty — count=15
- PASS indirect_offset4_seen — indirect=34
- PASS r294_offset4_not_in_union — [0, 348, 352, 372, 376, 1672, 10304, 10316, 10540, 12404, 12504]
- PASS all_callers_in_singleton_method_set — callers=31

取证脚本 _r291/a_analyze.py，证据 _r291/a_e1_literals.txt、a_e2_hosts.txt、a_e3_callers.txt、a_e4_plus4.txt、a_e5_controls.txt。

运行耗时 33.2 秒。
