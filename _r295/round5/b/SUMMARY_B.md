# R295 round5 card B summary

Verdict: H2.

Function 0x5d7590 spans 0x5d7590 through the reachable ret at 0x5d7cc8, followed by padding and the next known function entry at 0x5d7cd0. The scan prefix contains 479 instructions and reachable ret VAs 0x005d7cc8.

edx is written at 0x5d759a as mov dword ptr [esp + 0x6c], edx. The textual saved slot is read once at 0x5d7655 into esi, and esi is then pushed as an opaque argument at 0x5d7662 and 0x5d76a1 before being overwritten at 0x5d76b2. No instruction inside 0x5d7590 loads a call target through the saved edx pointer.

There are 3 actual FF /2 indirect calls at 0x005d79d0 0x005d7b16 0x005d7bcc and zero literal ff1x call encodings. All three are classified NOT_FROM_SAVED_EDX by their exact source operands: [ecx] from [esp + 0x78] for 0x5d79d0, and the global registry object at 0xabfda0 for 0x5d7b16 and 0x5d7bcc.

There are 85 direct E8 calls in the function; 2 receive the saved-edx alias as a pushed argument, at 0x005d766b 0x005d76a9.

The pushed literal 0x830a18 is mapped in section .data and holds the NUL-terminated string MPModesMD.ini. The immediate 0x7e1afc stored at 0x5d75e8 does not equal any of the six mode vtables 0x007eeebc 0x007eeeb0 0x007eeea4 0x007eee98 0x007eee8c 0x007eee80.

Key numbers: corpus lines 1392706, PE sha256 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476, corpus sha256 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e, script sha256 d9a2643cfaddc5b32750c124cc7d8f3c505cc5ebd7e695e0d4608455ad201b46, stdout sha256 46df130ae074e6debd7c9f6f104a4b55ac9f8cae5c49fea4d9b9319f74720ded.

Full evidence, including prior-eight-instruction windows and all self-tests, is in cardB.txt.
