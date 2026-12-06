# R367 Card B report

## VERDICT

**H1**

## Reason

One helper entry 0x7c978a: 256-byte body decoded byte-exactly with 1 indirect call path(s) and 10 stack-argument reference(s). All 16 strict sequences target 0x7c978a with the same pop ecx; ret epilogue (['ret']). 43/43 sites have byte-exact boundaries and 8 boundary contains >=2 distinct pushed thunk values, so a single shared helper with stable stack-argument ABI is supported. H2 is rejected because no helper variant and no distinct stack offset was decoded; H3 is rejected because boundaries were located byte-exactly. 32 unique, 8 shared, 3 inconclusive (boundary located but no pushed thunk in it). No run-time object identity is claimed.

## Exact observed numbers

- gamemd.exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`
- symbols.json sha256: `4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688`
- capstone 5.0.7 / pefile 2024.8.26
- .text VA `00401000`..`007e1000`; lite windows=67; decoded instructions=1052737
- refs to 0x7b46f0: **792** = call 766 + jmp 25 + push 1 (sum_ok=True)
- fake controls: a5dee355=0, deadbeef=0
- thunks=24; distinct ecx globals=24; push sites=24
- helper calls anywhere in .text=280; unique in-window calls=27; strict sequences=16
- boundaries found=43/43; classification counts={'unique': 32, 'inconclusive': 3, 'shared': 8}
- all boolean self tests pass: True

## Artifacts

- `/home/t628/projects/ra2-campaign-forge/_r367/cardB/verify_helper_7c978a.py`
- `/home/t628/projects/ra2-campaign-forge/_r367/cardB/evidence.txt`
- `/home/t628/projects/ra2-campaign-forge/_r367/cardB/helper_7c978a.json`
- `/home/t628/projects/ra2-campaign-forge/_r367/cardB/report.md`

## Turns used

Actual turns used: 12
