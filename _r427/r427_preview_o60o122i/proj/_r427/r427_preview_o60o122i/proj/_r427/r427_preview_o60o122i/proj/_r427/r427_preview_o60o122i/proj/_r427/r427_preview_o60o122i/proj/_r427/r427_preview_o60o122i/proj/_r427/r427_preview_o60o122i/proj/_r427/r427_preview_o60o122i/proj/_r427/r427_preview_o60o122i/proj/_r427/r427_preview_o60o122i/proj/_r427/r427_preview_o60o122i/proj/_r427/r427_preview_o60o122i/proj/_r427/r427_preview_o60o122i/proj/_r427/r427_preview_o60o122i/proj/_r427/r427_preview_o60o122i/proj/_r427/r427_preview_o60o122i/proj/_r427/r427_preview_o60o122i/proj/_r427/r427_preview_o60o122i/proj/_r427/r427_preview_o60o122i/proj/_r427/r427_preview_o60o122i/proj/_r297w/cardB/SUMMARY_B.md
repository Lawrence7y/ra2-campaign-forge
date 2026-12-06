# SUMMARY_B - S297W Card B

VERDICT: H2

## Counts
TSV rows: 1392706
Target operand rows (0x7d06e8): 3
Site hit counts: 0x7c9461=1, 0x7d1063=1, 0x7d33df=1
Fake target rows (0x7d06e9): 0
Unclosed call blocks: 0

## PE anchors (ImageBase=0x400000)
0x7c9461 anchor/expected/plus1/e8/target/control=True
0x7d1063 anchor/expected/plus1/e8/target/control=True
0x7d33df anchor/expected/plus1/e8/target/control=True
All anchors e8 + expected target + plus1 differs: True

## Comparative syntactic facts
push counts in twelve-before-call: [2, 5, 4]
push operand kinds: [['memory', 'memory'], ['register', 'register', 'other', 'memory', 'register'], ['register', 'other', 'memory', 'register']]
memory test/cmp present all: True
branch reaching call all: False
add 0xf sites: ['0x7d1063', '0x7d33df']
and 0xfffffff0 sites: ['0x7d1063', '0x7d33df']

## Hashes and controls
result_sha256_over_body: bf9bad27936adde970074fcce93f8e0ce46f605f784c491e3fff2cd319d286b1
result_sha256_whole_file: 7d03d5a14a4d5e041cf7dd37db837792be419711ed77daa0863618e692a29483
tsv_sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
pe_sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
result CR count: 0
result backtick count: 0
backtick sanitizations: 0

## Turn budget
Requested: 80
Actual: 7 (Bash calls in this session; requested 80)

Files: _r297w/cardB/evidence.py, _r297w/cardB/result.txt, _r297w/cardB/SUMMARY_B.md
