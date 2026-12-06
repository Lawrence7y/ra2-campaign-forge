R306 CARD B SUMMARY

VERDICT: H1
the 0x7cfb13 walk reads 0xb78b8c at 0x7cfb63 and compares its cursor ebx with 0xb78b90 at 0x7cfdf5 inside the same ret-delimited interval (0x7cfb12,0x7cfe1b], with matching PE bytes; the 0x7cfb03 parameter write is in the preceding function

write@7cfb03 interval=(0x7cf7e7,0x7cfb12]
read@7cfb63 interval=(0x7cfb12,0x7cfe1b]
cmp@7cfdf5 interval=(0x7cfb12,0x7cfe1b]
all three in one ret-delimited interval: False
start-read and exit-cmp in one 0x7cfb13 interval: True

census: 0xb78b8c total=4 W=3 R=1 ; 0xb78b90 total=21 W=4 R=17
positive controls: 7cfb03 a3908bb700 PASS; 7cfb63 a18c8bb700 PASS; 7cfdf5 3b1d908bb700 PASS
negative control 0xb78b8d: hits=0 PASS

TSV sha256: 3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e
PE sha256: 73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476
TSV row count: 1392706
result.txt sha256: 031659b06f57f2e73b9d0a7ef08d37e3399b9320e4e3c6ac01eb62c31d6fb424

