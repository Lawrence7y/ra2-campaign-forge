# R340 Card A: 0x7cd80f static references and 0x7cd83f to 0x7cd868 initialization chain

Static-only forensics. No gamemd.exe launch, no dynamic inference, no full-text detail disassembly.

R340 CARD A / STATIC FORENSICS / ONE-SHOT COLLECTOR
== 1. INPUTS ==
insn.tsv: /home/t628/projects/ra2-campaign-forge/_r281_lead/insn.tsv
insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE: /home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
PE image base: 0x400000
.text VA: 0x401000 ; virtual size: 0x3df38d ; raw size: 0x3e0000 ; raw ptr: 0x1000

insn.tsv physical lines: 1392706 ; parsed rows: 1392706 ; parse failures: 0

== 2. CORPUS SEARCH: ADDRESS COLUMN + DECODED TEXT + RAW BYTES ==
-- needle 0x7cd80f --
  line 1365157 addr 0x7cd80f bytes 55 text push ebp dir=n/a reps=address-column
hit count for 0x7cd80f: 1 (address-column, decoded-text, raw-bytes-LE all searched)

-- needle 0x7cd810 --
  line 1365158 addr 0x7cd810 bytes 8bec text mov ebp, esp dir=n/a reps=address-column
hit count for 0x7cd810: 1 (address-column, decoded-text, raw-bytes-LE all searched)

-- needle 0x7cd83f --
  line 1365173 addr 0x7cd83f bytes 8915d481b700 text mov dword ptr [0xb781d4], edx dir=n/a reps=address-column
hit count for 0x7cd83f: 1 (address-column, decoded-text, raw-bytes-LE all searched)

-- needle 0x7cd868 --
  line 1365183 addr 0x7cd868 bytes e8441e0000 text call 0x7cf6b1 dir=n/a reps=address-column
hit count for 0x7cd868: 1 (address-column, decoded-text, raw-bytes-LE all searched)

== 3. WINDOW 0x7cd800..0x7cd890: 16-BYTE BLOCKS + SINGLE-POINT DISASM ==
VA 0x7cd800 off 0x3cd800 raw 83380075dd2b4424105f5e5bd1f8c355
  0x7cd800 833800       cmp      dword ptr [eax], 0 [-]
  0x7cd803 75dd         jne      0x7cd7e2 [-]
  0x7cd805 2b442410     sub      eax, dword ptr [esp + 0x10] [-]
  0x7cd809 5f           pop      edi [-]
  0x7cd80a 5e           pop      esi [-]
  0x7cd80b 5b           pop      ebx [-]
  0x7cd80c d1f8         sar      eax, 1 [-]
  0x7cd80e c3           ret       [RET]
  0x7cd80f 55           push     ebp [PUSH]
VA 0x7cd810 off 0x3cd810 raw 8bec6aff6898977f0068d4c17c0064a1
  0x7cd810 8bec         mov      ebp, esp [-]
  0x7cd812 6aff         push     -1 [PUSH]
  0x7cd814 6898977f00   push     0x7f9798 [PUSH]
  0x7cd819 68d4c17c00   push     0x7cc1d4 [PUSH]
VA 0x7cd820 off 0x3cd820 raw 00000000506489250000000083ec5853
  0x7cd820 0000         add      byte ptr [eax], al [-]
  0x7cd822 0000         add      byte ptr [eax], al [-]
  0x7cd824 50           push     eax [PUSH]
  0x7cd825 64892500000000 mov      dword ptr fs:[0], esp [-]
  0x7cd82c 83ec58       sub      esp, 0x58 [-]
  0x7cd82f 53           push     ebx [PUSH]
VA 0x7cd830 off 0x3cd830 raw 56578965e8ff1588127e0033d28ad489
  0x7cd830 56           push     esi [PUSH]
  0x7cd831 57           push     edi [PUSH]
  0x7cd832 8965e8       mov      dword ptr [ebp - 0x18], esp [-]
  0x7cd835 ff1588127e00 call     dword ptr [0x7e1288] [CALL]
  0x7cd83b 33d2         xor      edx, edx [-]
  0x7cd83d 8ad4         mov      dl, ah [-]
VA 0x7cd840 off 0x3cd840 raw 15d481b7008bc881e1ff000000890dd0
  0x7cd840 15d481b700   adc      eax, 0xb781d4 [-]
  0x7cd845 8bc8         mov      ecx, eax [-]
  0x7cd847 81e1ff000000 and      ecx, 0xff [-]
VA 0x7cd850 off 0x3cd850 raw 81b700c1e10803ca890dcc81b700c1e8
  0x7cd850 81b700c1e10803ca890d xor      dword ptr [edi + 0x8e1c100], 0xd89ca03 [-]
  0x7cd85a cc           int3      [-]
VA 0x7cd860 off 0x3cd860 raw 10a3c881b7006a01e8441e00005985c0
  0x7cd860 10a3c881b700 adc      byte ptr [ebx + 0xb781c8], ah [-]
  0x7cd866 6a01         push     1 [PUSH]
  0x7cd868 e8441e0000   call     0x7cf6b1 [CALL]
  0x7cd86d 59           pop      ecx [-]
  0x7cd86e 85c0         test     eax, eax [-]
VA 0x7cd870 off 0x3cd870 raw 75086a1ce8c300000059e8073b000085
  0x7cd870 7508         jne      0x7cd87a [-]
  0x7cd872 6a1c         push     0x1c [PUSH]
  0x7cd874 e8c3000000   call     0x7cd93c [CALL]
  0x7cd879 59           pop      ecx [-]
  0x7cd87a e8073b0000   call     0x7d1386 [CALL]
VA 0x7cd880 off 0x3cd880 raw c075086a10e8b20000005933f68975fc
  0x7cd880 c075086a     sal      byte ptr [ebp + 8], 0x6a [-]
  0x7cd884 10e8         adc      al, ch [-]
  0x7cd886 b200         mov      dl, 0 [-]
  0x7cd888 0000         add      byte ptr [eax], al [-]
  0x7cd88a 59           pop      ecx [-]
  0x7cd88b 33f6         xor      esi, esi [-]
  0x7cd88d 8975fc       mov      dword ptr [ebp - 4], esi [-]
-- corpus rows in window --
  line 1365150 0x7cd803 75dd jne 0x7cd7e2 
  line 1365151 0x7cd805 2b442410 sub eax, dword ptr [esp + 0x10] 
  line 1365152 0x7cd809 5f pop edi 
  line 1365153 0x7cd80a 5e pop esi 
  line 1365154 0x7cd80b 5b pop ebx 
  line 1365155 0x7cd80c d1f8 sar eax, 1 
  line 1365156 0x7cd80e c3 ret  
  line 1365157 0x7cd80f 55 push ebp 
  line 1365158 0x7cd810 8bec mov ebp, esp 
  line 1365159 0x7cd812 6aff push -1 
  line 1365160 0x7cd814 6898977f00 push 0x7f9798 
  line 1365161 0x7cd819 68d4c17c00 push 0x7cc1d4 
  line 1365162 0x7cd81e 64a100000000 mov eax, dword ptr fs:[0] 
  line 1365163 0x7cd824 50 push eax 
  line 1365164 0x7cd825 64892500000000 mov dword ptr fs:[0], esp 
  line 1365165 0x7cd82c 83ec58 sub esp, 0x58 
  line 1365166 0x7cd82f 53 push ebx 
  line 1365167 0x7cd830 56 push esi 
  line 1365168 0x7cd831 57 push edi 
  line 1365169 0x7cd832 8965e8 mov dword ptr [ebp - 0x18], esp 
  line 1365170 0x7cd835 ff1588127e00 call dword ptr [0x7e1288] 
  line 1365171 0x7cd83b 33d2 xor edx, edx 
  line 1365172 0x7cd83d 8ad4 mov dl, ah 
  line 1365173 0x7cd83f 8915d481b700 mov dword ptr [0xb781d4], edx 
  line 1365174 0x7cd845 8bc8 mov ecx, eax 
  line 1365175 0x7cd847 81e1ff000000 and ecx, 0xff 
  line 1365176 0x7cd84d 890dd081b700 mov dword ptr [0xb781d0], ecx 
  line 1365177 0x7cd853 c1e108 shl ecx, 8 
  line 1365178 0x7cd856 03ca add ecx, edx 
  line 1365179 0x7cd858 890dcc81b700 mov dword ptr [0xb781cc], ecx 
  line 1365180 0x7cd85e c1e810 shr eax, 0x10 
  line 1365181 0x7cd861 a3c881b700 mov dword ptr [0xb781c8], eax 
  line 1365182 0x7cd866 6a01 push 1 
  line 1365183 0x7cd868 e8441e0000 call 0x7cf6b1 
  line 1365184 0x7cd86d 59 pop ecx 
  line 1365185 0x7cd86e 85c0 test eax, eax 
  line 1365186 0x7cd870 7508 jne 0x7cd87a 
  line 1365187 0x7cd872 6a1c push 0x1c 
  line 1365188 0x7cd874 e8c3000000 call 0x7cd93c 
  line 1365189 0x7cd879 59 pop ecx 
  line 1365190 0x7cd87a e8073b0000 call 0x7d1386 
  line 1365191 0x7cd87f 85c0 test eax, eax 
  line 1365192 0x7cd881 7508 jne 0x7cd88b 
  line 1365193 0x7cd883 6a10 push 0x10 
  line 1365194 0x7cd885 e8b2000000 call 0x7cd93c 
  line 1365195 0x7cd88a 59 pop ecx 
  line 1365196 0x7cd88b 33f6 xor esi, esi 
  line 1365197 0x7cd88d 8975fc mov dword ptr [ebp - 4], esi 
  line 1365198 0x7cd890 e8cf580000 call 0x7d3164 
-- minimal ret-bounded interval containing 0x7cd80f --
  start-after-previous-ret=0x7cd80f previous-ret=0x7cd80e next-ret=0x7cd90b
  0x7cd80f exact corpus instruction address present: True
  row at 0x7cd80f: line 1365157 bytes 55 push ebp
  interval-start equals 0x7cd80f: True

== 4. E8 REL32 DIRECT CALLS TO TARGETS ==
total e8 rel32 call rows in corpus: 68245
-- target 0x7cd80f: corpus direct calls 0 ; PE .text byte-scan e8 calls 0 --
  ZERO direct e8 calls in both corpus and PE .text byte scan for 0x7cd80f.

-- target 0x7cd810: corpus direct calls 0 ; PE .text byte-scan e8 calls 0 --
  ZERO direct e8 calls in both corpus and PE .text byte scan for 0x7cd810.

-- target 0x7cd83f: corpus direct calls 0 ; PE .text byte-scan e8 calls 0 --
  ZERO direct e8 calls in both corpus and PE .text byte scan for 0x7cd83f.

-- target 0x7cd868: corpus direct calls 0 ; PE .text byte-scan e8 calls 0 --
  ZERO direct e8 calls in both corpus and PE .text byte scan for 0x7cd868.

== 4b. INDIRECT CALLS INSIDE 0x7cd868 CALLER BODIES (H2 CHECK) ==
-- region start=0x7cd80f end-ret=0x7cd90b reason=no direct call; ret-bounds around 0x7cd868 itself
  indirect call rows: 4 ; register-relative vtable-slot-pattern rows: 0
    line 1365170 0x7cd835 ff1588127e00 call dword ptr [0x7e1288] vtable-slot-pattern=False
    line 1365199 0x7cd895 ff1580127e00 call dword ptr [0x7e1280] vtable-slot-pattern=False
    line 1365209 0x7cd8c0 ff1564127e00 call dword ptr [0x7e1264] vtable-slot-pattern=False
    line 1365222 0x7cd8e3 ff1540127e00 call dword ptr [0x7e1240] vtable-slot-pattern=False
total vtable-slot-pattern indirect calls in listed regions: 0

== 5. PE-WIDE LE 32-BIT CONSTANT SCAN + CORPUS OPERAND SEARCH ==
-- constant 0x7cd80f: instruction-VA ranges with raw or operand match: 0 --
-- constant 0x7cd868: instruction-VA ranges with raw or operand match: 0 --
-- constant 0x7cd80f: PE-wide LE occurrences 0 --
  corpus operand-text hits: 0

-- constant 0x7cd868: PE-wide LE occurrences 0 --
  corpus operand-text hits: 0

== 6. POSITIVE AND NEGATIVE CONTROLS ==
control VA 0x7cf6c2 file offset 0x3cf6c2
  capstone single-point: bytes ff1598127e00 mnemonic call operands dword ptr [0x7e1298]
  corpus row: line 1368010 bytes ff1598127e00 call dword ptr [0x7e1298]
control VA 0x7cf6ca file offset 0x3cf6ca
  capstone single-point: bytes a39c8bb700 mnemonic mov operands dword ptr [0xb78b9c], eax
  corpus row: line 1368012 bytes a39c8bb700 mov dword ptr [0xb78b9c], eax
corpus writes to 0xb78b9c: 1 ; sample addresses 0x7cf6ca
corpus writes to 0xb78b98: 2 ; sample addresses 0x7cf794,0x7cfe55
negative control 0x401000 first 16 bytes: 5356578bf1ba00400000e8f16000008d
contains any target address encoding: NO

== 7. DECISION INPUTS ==
0x7cd80f interval-start=True direct-e8-call=False LE-constant-count=0
0x7cd868 direct-e8-call=False LE-constant-count=0
vtable-slot-pattern indirect calls in listed regions: 0

== DECISION ==
H1 means 0x7cd80f is a normal ret-bounded function entry with a direct call or a real 32-bit address constant.
H2 means no direct call and no real address constant, but a register-relative indirect call from an object vtable slot exists inside the caller body of 0x7cd868.
H3 means statically indistinguishable; the missing evidence types are listed below.
Conclusion: H3, statically indistinguishable among the three evidence classes.
Evidence used: 0x7cd80f interval-start=True direct-call=False LE-constant-count=0; 0x7cd868 direct-call=False LE-constant-count=0; vtable-slot-pattern indirect calls=0.
Still not excluded: dynamic registration through a runtime-computed pointer; pointers constructed arithmetically rather than stored as 32-bit immediates; an address table whose bytes are transformed or located outside the scanned image constant patterns; a call target produced by a jump or tail-call instead of e8.

== REPRODUCIBLE COMMAND ==
python3 /home/t628/projects/ra2-campaign-forge/_r340/cardA/collect_A.py
The collector streams insn.tsv, reads the PE with pefile, uses capstone only on the 0x7cd800..0x7cd890 window and single control points, and performs a raw e8 byte scan over the .text section.
insn.tsv sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
Corpus search hit counts: 0x7cd80f=1, 0x7cd810=1, 0x7cd83f=1, 0x7cd868=1.
Direct-call hit counts (corpus/PE byte scan): 0x7cd80f=0/0, 0x7cd83f=0/0, 0x7cd868=0/0.
PE LE constant counts: 0x7cd80f=0, 0x7cd868=0.
Write counts to globals: 0xb78b9c=1, 0xb78b98=2.
