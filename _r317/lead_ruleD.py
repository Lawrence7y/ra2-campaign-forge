from pathlib import Path
import json
DATA={
  "hashes": {
    "insn": "3677ef4c1fca87923c6cc41ad94124f76beb024eb5f655ee629ba05b3555bd6e",
    "exe": "73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476",
    "sym": "4446f4f6917a33dfd82b06f40f1548c203e75b910c3c764662094ea4fff73688"
  },
  "hash_match": {
    "insn": true,
    "exe": true,
    "sym": true
  },
  "physical_rows": 1392706,
  "malformed": 0,
  "blank": 0,
  "window_7d4870_7d48d0": [
    [
      "7d4871",
      "740e",
      "je",
      "0x7d4881"
    ],
    [
      "7d4873",
      "83fb04",
      "cmp",
      "ebx, 4"
    ],
    [
      "7d4876",
      "7409",
      "je",
      "0x7d4881"
    ],
    [
      "7d4878",
      "83fb0b",
      "cmp",
      "ebx, 0xb"
    ],
    [
      "7d487b",
      "0f85e1000000",
      "jne",
      "0x7d4962"
    ],
    [
      "7d4881",
      "e885cbffff",
      "call",
      "0x7d140b"
    ],
    [
      "7d4886",
      "8bf0",
      "mov",
      "esi, eax"
    ],
    [
      "7d4888",
      "bf20cb8700",
      "mov",
      "edi, 0x87cb20"
    ],
    [
      "7d488d",
      "397e50",
      "cmp",
      "dword ptr [esi + 0x50], edi"
    ],
    [
      "7d4890",
      "7527",
      "jne",
      "0x7d48b9"
    ],
    [
      "7d4892",
      "ff35a0cb8700",
      "push",
      "dword ptr [0x87cba0]"
    ],
    [
      "7d4898",
      "e8934bffff",
      "call",
      "0x7c9430"
    ],
    [
      "7d489d",
      "85c0",
      "test",
      "eax, eax"
    ],
    [
      "7d489f",
      "59",
      "pop",
      "ecx"
    ],
    [
      "7d48a0",
      "894650",
      "mov",
      "dword ptr [esi + 0x50], eax"
    ],
    [
      "7d48a3",
      "0f84b9000000",
      "je",
      "0x7d4962"
    ],
    [
      "7d48a9",
      "ff35a0cb8700",
      "push",
      "dword ptr [0x87cba0]"
    ],
    [
      "7d48af",
      "57",
      "push",
      "edi"
    ],
    [
      "7d48b0",
      "50",
      "push",
      "eax"
    ],
    [
      "7d48b1",
      "e86ac1ffff",
      "call",
      "0x7d0a20"
    ],
    [
      "7d48b6",
      "83c40c",
      "add",
      "esp, 0xc"
    ],
    [
      "7d48b9",
      "ff7650",
      "push",
      "dword ptr [esi + 0x50]"
    ],
    [
      "7d48bc",
      "53",
      "push",
      "ebx"
    ],
    [
      "7d48bd",
      "e8d0020000",
      "call",
      "0x7d4b92"
    ],
    [
      "7d48c2",
      "59",
      "pop",
      "ecx"
    ],
    [
      "7d48c3",
      "85c0",
      "test",
      "eax, eax"
    ],
    [
      "7d48c5",
      "59",
      "pop",
      "ecx"
    ],
    [
      "7d48c6",
      "0f8496000000",
      "je",
      "0x7d4962"
    ],
    [
      "7d48cc",
      "8b7808",
      "mov",
      "edi, dword ptr [eax + 8]"
    ],
    [
      "7d48cf",
      "395804",
      "cmp",
      "dword ptr [eax + 4], ebx"
    ]
  ],
  "tokens": {
    "87cb20": [
      [
        "7d13fc",
        "c7405020cb8700",
        "mov",
        "dword ptr [eax + 0x50], 0x87cb20"
      ],
      [
        "7d14ed",
        "3d20cb8700",
        "cmp",
        "eax, 0x87cb20"
      ],
      [
        "7d4888",
        "bf20cb8700",
        "mov",
        "edi, 0x87cb20"
      ]
    ],
    "87cba0": [
      [
        "7d4892",
        "ff35a0cb8700",
        "push",
        "dword ptr [0x87cba0]"
      ],
      [
        "7d48a9",
        "ff35a0cb8700",
        "push",
        "dword ptr [0x87cba0]"
      ]
    ],
    "87cba4": [
      [
        "7d48de",
        "8b0da4cb8700",
        "mov",
        "ecx, dword ptr [0x87cba4]"
      ],
      [
        "7d4b96",
        "8b0da4cb8700",
        "mov",
        "ecx, dword ptr [0x87cba4]"
      ],
      [
        "7d5a32",
        "8b0da4cb8700",
        "mov",
        "ecx, dword ptr [0x87cba4]"
      ]
    ],
    "7c9430": [
      [
        "4086cf",
        "e85c0d3c00",
        "call",
        "0x7c9430"
      ],
      [
        "4086ef",
        "e83c0d3c00",
        "call",
        "0x7c9430"
      ],
      [
        "409d13",
        "e818f73b00",
        "call",
        "0x7c9430"
      ],
      [
        "409d60",
        "e8cbf63b00",
        "call",
        "0x7c9430"
      ],
      [
        "433ae7",
        "e844593900",
        "call",
        "0x7c9430"
      ],
      [
        "434713",
        "e8184d3900",
        "call",
        "0x7c9430"
      ],
      [
        "4c17f8",
        "e8337c3000",
        "call",
        "0x7c9430"
      ],
      [
        "759590",
        "e89bfe0600",
        "call",
        "0x7c9430"
      ],
      [
        "75a308",
        "e823f10600",
        "call",
        "0x7c9430"
      ],
      [
        "777e55",
        "e8d6150500",
        "call",
        "0x7c9430"
      ],
      [
        "7be5eb",
        "e840ae0000",
        "call",
        "0x7c9430"
      ],
      [
        "7c97a1",
        "e88afcffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc700",
        "e82bcdffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc795",
        "e896ccffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc8b6",
        "e875cbffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cd4b3",
        "e878bfffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cda10",
        "e81bbaffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cdd9a",
        "e891b6ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cde8a",
        "e8a1b5ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d0f55",
        "e8d684ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d2bcf",
        "e85c68ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d2e0b",
        "e82066ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3172",
        "e8b962ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3206",
        "e82562ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3eff",
        "e82c55ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d464a",
        "e8e14dffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d4898",
        "e8934bffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d4e98",
        "e89345ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d52dd",
        "e84e41ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5419",
        "e81240ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5811",
        "e81a3cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5afa",
        "e83139ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5b2f",
        "e8fc38ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5bcf",
        "e85c38ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5e62",
        "e8c935ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5ec9",
        "e86235ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6769",
        "e8c22cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6795",
        "e8962cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d67ba",
        "e8712cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6af0",
        "e83b29ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6afb",
        "e83029ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6b08",
        "e82329ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6b11",
        "e81a29ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d771b",
        "e8101dffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d946b",
        "e8c0fffeff",
        "call",
        "0x7c9430"
      ],
      [
        "7daa43",
        "e8e8e9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7daa5e",
        "e8cde9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dab12",
        "e819e9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dabd8",
        "e853e8feff",
        "call",
        "0x7c9430"
      ],
      [
        "7daf87",
        "e8a4e4feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dafb2",
        "e879e4feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dd098",
        "e893c3feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dddb5",
        "e876b6feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dde27",
        "e804b6feff",
        "call",
        "0x7c9430"
      ]
    ],
    "7d0a20": [
      [
        "7c9549",
        "e8d2740000",
        "call",
        "0x7d0a20"
      ],
      [
        "7c9660",
        "e8bb730000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cc8da",
        "e841410000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cdddb",
        "e8402c0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cde0c",
        "e80f2c0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7ce014",
        "e8072a0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7ce02c",
        "e8ef290000",
        "call",
        "0x7d0a20"
      ],
      [
        "7d0fcf",
        "e84cfaffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d1013",
        "e808faffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d48b1",
        "e86ac1ffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d5edc",
        "e83fabffff",
        "call",
        "0x7d0a20"
      ]
    ],
    "7d48de": [],
    "7d4b96": [],
    "7d5a32": []
  },
  "token_counts": {
    "87cb20": 3,
    "87cba0": 2,
    "87cba4": 3,
    "7c9430": 54,
    "7d0a20": 11,
    "7d48de": 0,
    "7d4b96": 0,
    "7d5a32": 0
  },
  "xrefs": {
    "7c9430": [
      [
        "4086cf",
        "e85c0d3c00",
        "call",
        "0x7c9430"
      ],
      [
        "4086ef",
        "e83c0d3c00",
        "call",
        "0x7c9430"
      ],
      [
        "409d13",
        "e818f73b00",
        "call",
        "0x7c9430"
      ],
      [
        "409d60",
        "e8cbf63b00",
        "call",
        "0x7c9430"
      ],
      [
        "433ae7",
        "e844593900",
        "call",
        "0x7c9430"
      ],
      [
        "434713",
        "e8184d3900",
        "call",
        "0x7c9430"
      ],
      [
        "4c17f8",
        "e8337c3000",
        "call",
        "0x7c9430"
      ],
      [
        "759590",
        "e89bfe0600",
        "call",
        "0x7c9430"
      ],
      [
        "75a308",
        "e823f10600",
        "call",
        "0x7c9430"
      ],
      [
        "777e55",
        "e8d6150500",
        "call",
        "0x7c9430"
      ],
      [
        "7be5eb",
        "e840ae0000",
        "call",
        "0x7c9430"
      ],
      [
        "7c97a1",
        "e88afcffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc700",
        "e82bcdffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc795",
        "e896ccffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cc8b6",
        "e875cbffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cd4b3",
        "e878bfffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cda10",
        "e81bbaffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cdd9a",
        "e891b6ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7cde8a",
        "e8a1b5ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d0f55",
        "e8d684ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d2bcf",
        "e85c68ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d2e0b",
        "e82066ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3172",
        "e8b962ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3206",
        "e82562ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d3eff",
        "e82c55ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d464a",
        "e8e14dffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d4898",
        "e8934bffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d4e98",
        "e89345ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d52dd",
        "e84e41ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5419",
        "e81240ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5811",
        "e81a3cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5afa",
        "e83139ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5b2f",
        "e8fc38ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5bcf",
        "e85c38ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5e62",
        "e8c935ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d5ec9",
        "e86235ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6769",
        "e8c22cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6795",
        "e8962cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d67ba",
        "e8712cffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6af0",
        "e83b29ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6afb",
        "e83029ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6b08",
        "e82329ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d6b11",
        "e81a29ffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d771b",
        "e8101dffff",
        "call",
        "0x7c9430"
      ],
      [
        "7d946b",
        "e8c0fffeff",
        "call",
        "0x7c9430"
      ],
      [
        "7daa43",
        "e8e8e9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7daa5e",
        "e8cde9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dab12",
        "e819e9feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dabd8",
        "e853e8feff",
        "call",
        "0x7c9430"
      ],
      [
        "7daf87",
        "e8a4e4feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dafb2",
        "e879e4feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dd098",
        "e893c3feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dddb5",
        "e876b6feff",
        "call",
        "0x7c9430"
      ],
      [
        "7dde27",
        "e804b6feff",
        "call",
        "0x7c9430"
      ]
    ],
    "7d0a20": [
      [
        "7c9549",
        "e8d2740000",
        "call",
        "0x7d0a20"
      ],
      [
        "7c9660",
        "e8bb730000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cc8da",
        "e841410000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cdddb",
        "e8402c0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7cde0c",
        "e80f2c0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7ce014",
        "e8072a0000",
        "call",
        "0x7d0a20"
      ],
      [
        "7ce02c",
        "e8ef290000",
        "call",
        "0x7d0a20"
      ],
      [
        "7d0fcf",
        "e84cfaffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d1013",
        "e808faffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d48b1",
        "e86ac1ffff",
        "call",
        "0x7d0a20"
      ],
      [
        "7d5edc",
        "e83fabffff",
        "call",
        "0x7d0a20"
      ]
    ]
  },
  "controls": {
    "POS-A1": true,
    "POS-A2": true,
    "NEG-A1": true,
    "NEG-A2": true,
    "POS-B1": true,
    "POS-B2": "0xa",
    "NEG-B1": true,
    "NEG-B2": true
  },
  "pe_anchors": {
    "7d4888": {
      "section": ".text",
      "va": "0x7d4888",
      "fileoff": "0x3d4888",
      "bytes": "bf20cb8700397e507527ff35a0cb8700e8934bffff85c0598946500f84b90000",
      "dwords": [
        "0x87cb20bf",
        "0x507e3900",
        "0x35ff2775",
        "0x87cba0",
        "0xff4b93e8",
        "0x59c085ff",
        "0xf504689",
        "0xb984"
      ]
    },
    "7d488d": {
      "section": ".text",
      "va": "0x7d488d",
      "fileoff": "0x3d488d",
      "bytes": "397e507527ff35a0cb8700e8934bffff85c0598946500f84b9000000ff35a0cb",
      "dwords": [
        "0x75507e39",
        "0xa035ff27",
        "0xe80087cb",
        "0xffff4b93",
        "0x8959c085",
        "0x840f5046",
        "0xb9",
        "0xcba035ff"
      ]
    },
    "7d4890": {
      "section": ".text",
      "va": "0x7d4890",
      "fileoff": "0x3d4890",
      "bytes": "7527ff35a0cb8700e8934bffff85c0598946500f84b9000000ff35a0cb870057",
      "dwords": [
        "0x35ff2775",
        "0x87cba0",
        "0xff4b93e8",
        "0x59c085ff",
        "0xf504689",
        "0xb984",
        "0xa035ff00",
        "0x570087cb"
      ]
    },
    "7d4892": {
      "section": ".text",
      "va": "0x7d4892",
      "fileoff": "0x3d4892",
      "bytes": "ff35a0cb8700e8934bffff85c0598946500f84b9000000ff35a0cb87005750e8",
      "dwords": [
        "0xcba035ff",
        "0x93e80087",
        "0x85ffff4b",
        "0x468959c0",
        "0xb9840f50",
        "0xff000000",
        "0x87cba035",
        "0xe8505700"
      ]
    },
    "7d4898": {
      "section": ".text",
      "va": "0x7d4898",
      "fileoff": "0x3d4898",
      "bytes": "e8934bffff85c0598946500f84b9000000ff35a0cb87005750e86ac1ffff83c4",
      "dwords": [
        "0xff4b93e8",
        "0x59c085ff",
        "0xf504689",
        "0xb984",
        "0xa035ff00",
        "0x570087cb",
        "0xc16ae850",
        "0xc483ffff"
      ]
    },
    "7d48a0": {
      "section": ".text",
      "va": "0x7d48a0",
      "fileoff": "0x3d48a0",
      "bytes": "8946500f84b9000000ff35a0cb87005750e86ac1ffff83c40cff765053e8d002",
      "dwords": [
        "0xf504689",
        "0xb984",
        "0xa035ff00",
        "0x570087cb",
        "0xc16ae850",
        "0xc483ffff",
        "0x5076ff0c",
        "0x2d0e853"
      ]
    },
    "7d48a9": {
      "section": ".text",
      "va": "0x7d48a9",
      "fileoff": "0x3d48a9",
      "bytes": "ff35a0cb87005750e86ac1ffff83c40cff765053e8d00200005985c0590f8496",
      "dwords": [
        "0xcba035ff",
        "0x50570087",
        "0xffc16ae8",
        "0xcc483ff",
        "0x535076ff",
        "0x2d0e8",
        "0xc0855900",
        "0x96840f59"
      ]
    },
    "7d48b1": {
      "section": ".text",
      "va": "0x7d48b1",
      "fileoff": "0x3d48b1",
      "bytes": "e86ac1ffff83c40cff765053e8d00200005985c0590f84960000008b78083958",
      "dwords": [
        "0xffc16ae8",
        "0xcc483ff",
        "0x535076ff",
        "0x2d0e8",
        "0xc0855900",
        "0x96840f59",
        "0x8b000000",
        "0x58390878"
      ]
    },
    "7d48de": {
      "section": ".text",
      "va": "0x7d48de",
      "fileoff": "0x3d48de",
      "bytes": "8b0da4cb87008b565083c00c8d0c498d0c8a3bc10f83b2000000ebd56a015f57",
      "dwords": [
        "0xcba40d8b",
        "0x568b0087",
        "0xcc08350",
        "0x8d490c8d",
        "0xc13b8a0c",
        "0xb2830f",
        "0xd5eb0000",
        "0x575f016a"
      ]
    },
    "7c9430": {
      "section": ".text",
      "va": "0x7c9430",
      "fileoff": "0x3c9430",
      "bytes": "ff35c482b700ff742408e8030000005959c3837c2404e07722ff742404e81c00",
      "dwords": [
        "0x82c435ff",
        "0x74ff00b7",
        "0x3e80824",
        "0x59000000",
        "0x7c83c359",
        "0x77e00424",
        "0x2474ff22",
        "0x1ce804"
      ]
    },
    "7d0a20": {
      "section": ".text",
      "va": "0x7d0a20",
      "fileoff": "0x3d0a20",
      "bytes": "558bec57568b750c8b4d108b7d088bc18bd103c63bfe76083bf80f8278010000",
      "dwords": [
        "0x57ec8b55",
        "0xc758b56",
        "0x8b104d8b",
        "0xc18b087d",
        "0xc603d18b",
        "0x876fe3b",
        "0x820ff83b",
        "0x178"
      ]
    },
    "87cb20": {
      "section": ".data",
      "va": "0x87cb20",
      "fileoff": "0x47cb20",
      "bytes": "050000c00b000000000000001d0000c00400000000000000960000c004000000",
      "dwords": [
        "0xc0000005",
        "0xb",
        "0x0",
        "0xc000001d",
        "0x4",
        "0x0",
        "0xc0000096",
        "0x4"
      ]
    },
    "87cba0": {
      "section": ".data",
      "va": "0x87cba0",
      "fileoff": "0x47cba0",
      "bytes": "780000000a00000002000000ec9b7f0008000000c09b7f0009000000949b7f00",
      "dwords": [
        "0x78",
        "0xa",
        "0x2",
        "0x7f9bec",
        "0x8",
        "0x7f9bc0",
        "0x9",
        "0x7f9b94"
      ]
    },
    "87cb98": {
      "section": ".data",
      "va": "0x87cb98",
      "fileoff": "0x47cb98",
      "bytes": "0300000007000000780000000a00000002000000ec9b7f0008000000c09b7f00",
      "dwords": [
        "0x3",
        "0x7",
        "0x78",
        "0xa",
        "0x2",
        "0x7f9bec",
        "0x8",
        "0x7f9bc0"
      ]
    },
    "87cb9c": {
      "section": ".data",
      "va": "0x87cb9c",
      "fileoff": "0x47cb9c",
      "bytes": "07000000780000000a00000002000000ec9b7f0008000000c09b7f0009000000",
      "dwords": [
        "0x7",
        "0x78",
        "0xa",
        "0x2",
        "0x7f9bec",
        "0x8",
        "0x7f9bc0",
        "0x9"
      ]
    },
    "87cba4": {
      "section": ".data",
      "va": "0x87cba4",
      "fileoff": "0x47cba4",
      "bytes": "0a00000002000000ec9b7f0008000000c09b7f0009000000949b7f000a000000",
      "dwords": [
        "0xa",
        "0x2",
        "0x7f9bec",
        "0x8",
        "0x7f9bc0",
        "0x9",
        "0x7f9b94",
        "0xa"
      ]
    },
    "87cba8": {
      "section": ".data",
      "va": "0x87cba8",
      "fileoff": "0x47cba8",
      "bytes": "02000000ec9b7f0008000000c09b7f0009000000949b7f000a000000709b7f00",
      "dwords": [
        "0x2",
        "0x7f9bec",
        "0x8",
        "0x7f9bc0",
        "0x9",
        "0x7f9b94",
        "0xa",
        "0x7f9b70"
      ]
    },
    "7d4b92": {
      "section": ".text",
      "va": "0x7d4b92",
      "fileoff": "0x3d4b92",
      "bytes": "8b5424088b0da4cb8700568b742408397204578bc274128d3c498d3cba83c00c",
      "dwords": [
        "0x824548b",
        "0xcba40d8b",
        "0x8b560087",
        "0x39082474",
        "0x8b570472",
        "0x8d1274c2",
        "0x3c8d493c",
        "0xcc083ba"
      ]
    },
    "7d5a2e": {
      "section": ".text",
      "va": "0x7d5a2e",
      "fileoff": "0x3d5a2e",
      "bytes": "8b5424088b0da4cb8700568b7424083932578bc274118d3c498d3cba83c00c3b",
      "dwords": [
        "0x824548b",
        "0xcba40d8b",
        "0x8b560087",
        "0x39082474",
        "0xc28b5732",
        "0x3c8d1174",
        "0xba3c8d49",
        "0x3b0cc083"
      ]
    }
  },
  "writes_87cba4": [],
  "ptr_hits": [],
  "q1_verdict": "H1",
  "q2_verdict": "H2"
}
if __name__=="__main__":
 print(json.dumps(DATA,indent=2))
