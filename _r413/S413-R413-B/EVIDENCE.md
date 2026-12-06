# S413-R413-B EVIDENCE

## 1. 二进制与节校验
- exe: `/home/t628/projects/ra2-campaign-forge/ra2bench/gamemd.exe`
- exe sha256: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`  expected: `73201cc021497c9567742f718bf1dc78c22e9ae16c7e7365354b65f3fcf67476`  sha256_match: True
- .text VA: 0x401000  raw: 0x1000  SizeOfRawData: 4063232  VirtualSize: 4060045
- .text sha256: `c0368a179f6e1a0f85bf94ebeb3a3e62efc8b1a2000abe164e5e1c61714eb738`

## 2. 全 .text E8 rel32 直接调用统计
- 反汇编指令总数: 1394186
- call 0x7c5f00 直接调用数: 2029
- call 0x7c9380 直接调用数: 6
- call 0x7c5f01(错误锚点) 直接调用数: 0
- 0x7c5f00 非 E8 间接引用数: 5
- 随机化假目标 0x7cfaa5 匹配数: 0
- call 0x7c5f00 地址列表(2029个): ['0x403dd6', '0x403e6b', '0x406a16', '0x406aab', '0x40ae86', '0x40af1b', '0x40b446', '0x40b4db', '0x40c686', '0x40c71b', '0x40d096', '0x40d12b', '0x40db96', '0x40dc2b', '0x40deb6', '0x40df4b', '0x40e676', '0x40e70b', '0x40ed26', '0x40edbb', '0x40f396', '0x40f42b', '0x40fa36', '0x40facb', '0x410056', '0x4100eb', '0x410706', '0x41079b', '0x411fb8', '0x412088', '0x412756', '0x4127eb', '0x413bb6', '0x413c4b', '0x414ac2', '0x41526a', '0x415d38', '0x415d59', '0x41617c', '0x416214', '0x416723', '0x416dad', '0x41734a', '0x417524', '0x418271', '0x418d2d', '0x418fbc', '0x418fd5', '0x4198fb', '0x419914', '0x419a2e', '0x41a465', '0x41a622', '0x41a906', '0x41b0ae', '0x41b3bb', '0x41bc7e', '0x41c32e', '0x41c796', '0x41c82b', '0x41d166', '0x41d1fb', '0x41e256', '0x41e2eb', '0x41f89b', '0x41f8cd', '0x41f8ff', '0x4207e6', '0x42087b', '0x421da6', '0x421e3b', '0x42233c', '0x4223f4', '0x42240b', '0x422422', '0x422590', '0x4225d0', '0x423a4c', '0x423e2c', '0x423e39', '0x423e46', '0x423e94', '0x423ec6', '0x424046', '0x4245b2', '0x42596b', '0x425990', '0x425c7e', '0x425e70', '0x4265fc', '0x427416', '0x4274ab', '0x429106', '0x42919b', '0x429686', '0x42971b', '0x42aabf', '0x42c591', '0x42e279', '0x42e526', '0x42e5bb', '0x430096', '0x43012b', '0x430ff4', '0x431114', '0x43288d', '0x432e70', '0x435706', '0x43579b', '0x4359b6', '0x4359d6', '0x435a83', '0x435a9f', '0x435d2a', '0x435ea0', '0x435f6f', '0x435f82', '0x435f95', '0x436005', '0x436014', '0x436023', '0x4362ab', '0x436416', '0x436425', '0x4365d7', '0x4365e8', '0x4365f9', '0x436725', '0x436776', '0x436878', '0x436acf', '0x436af2', '0x436b87', '0x436ba6', '0x436d34', '0x436e18', '0x436e69', '0x436ef7', '0x438436', '0x4384cb', '0x438def', '0x439596', '0x43962b', '0x4399a8', '0x4399b2', '0x4399bc', '0x439a1a', '0x439a26', '0x439a32', '0x439a55', '0x439a8c', '0x439a98', '0x439aab', '0x439ae4', '0x439b9c', '0x439ba5', '0x439bae', '0x439bc8', '0x439bd1', '0x439bda', '0x439ee8', '0x439ef1', '0x439efa', '0x439f0d', '0x439f17', '0x439f21', '0x43a256', '0x43a2eb', '0x43b036', '0x43b0cb', '0x43b3de', '0x43b593', '0x43c9e4', '0x43cdb9', '0x43d595', '0x43de62', '0x43ea92', '0x43eae2', '0x43ec94', '0x43ecda', '0x43ee27', '0x44426c', '0x4446db', '0x444abb', '0x445ec0', '0x445ff1', '0x446001', '0x447c36', '0x447e7c', '0x4497bf', '0x4498fe', '0x4499db', '0x449a0f', '0x44a024', '0x44a25a', '0x44ad36', '0x44b487', '0x44c829', '0x44c948', '0x44d060', '0x44d280', '0x44d2ca', '0x44d354', '0x44d594', '0x44d74b', '0x44dc94', '0x44e277', '0x44e490', '0x44e4ca', '0x44e5b2', '0x44e6b1', '0x44e757', '0x44e86a', '0x44fb9a', '0x44ffb3', '0x4501e2', '0x450733', '0x450746', '0x450832', '0x450ce2', '0x450d04', '0x450db7', '0x450dc7', '0x450e19', '0x450e29', '0x452917', '0x4529b7', '0x453cc0', '0x453ccd', '0x453cd8', '0x455e17', '0x455ebf', '0x456896', '0x45699e', '0x4569b2', '0x4569dc', '0x456c39', '0x456c73', '0x456d5c', '0x456d63', '0x457445', '0x4589d1', '0x4589e4', '0x4590bf', '0x45b096', '0x45b12b', '0x45f2f7', '0x460ce4', '0x460d2d', '0x460d76', '0x460dbf', '0x465a91', '0x4661c6', '0x46625b', '0x466c0f', '0x466c97', '0x466cad', '0x466f27', '0x466f9f', '0x46720c', '0x4672ea', '0x4672f8', '0x4672ff', '0x467436', '0x467440', '0x46744a', '0x467471', '0x46747b', '0x467485', '0x4677ac', '0x4677b7', '0x4677c2', '0x4679c5', '0x467d73', '0x468046', '0x468148', '0x4681d1', '0x4687d4', '0x468827', '0x468871', '0x468894', '0x468e57', '0x469186', '0x46994f', '0x46995a', '0x469967', '0x46a653', '0x46a719', '0x46aac7', '0x46ac2c', '0x46bac6', '0x46bb5b', '0x46ca66', '0x46cafb', '0x46d216', '0x46d2ab', '0x471636', '0x4716cb', '0x473286', '0x47331b', '0x473497', '0x473636', '0x4736cb', '0x4740d6', '0x47416b', '0x474652', '0x478aa6', '0x478b3b', '0x47b246', '0x47b2db', '0x47bab0', '0x47bb4d', '0x47c48c', '0x47dee9', '0x47df27', '0x4810e8', '0x4811e7', '0x481e0e', '0x482488', '0x482580', '0x4827ec', '0x482938', '0x482a6a', '0x482e40', '0x483023', '0x48320f', '0x48438d', '0x489086', '0x48911b', '0x4891e4', '0x489220', '0x489244', '0x4892e9', '0x4893c9', '0x48959e', '0x489826', '0x489922', '0x489db0', '0x489dbb', '0x489dc6', '0x48a696', '0x48a81c', '0x48a87e', '0x48a919', '0x48a975', '0x48a9a1', '0x48ab67', '0x48abae', '0x48bd66', '0x48bdfb', '0x48c7a6', '0x48c83b', '0x48d94a', '0x48ddd6', '0x48e386', '0x48e41b', '0x49b276', '0x49b30b', '0x49f1d6', '0x49f26b', '0x49f496', '0x49f4af', '0x49fe46', '0x49fedb', '0x4a1656', '0x4a16eb', '0x4a18b5', '0x4a2256', '0x4a22eb', '0x4a4f96', '0x4a502b', '0x4a5213', '0x4a5264', '0x4a571d', '0x4a6b56', '0x4a6beb', '0x4a6d0e', '0x4a6d2f', '0x4a6d59', '0x4a6d7a', '0x4a6da4', '0x4a6dc5', '0x4a6def', '0x4a6e10', '0x4a6e2f', '0x4a6e45', '0x4a6e72', '0x4a6e93', '0x4a6ebd', '0x4a6ede', '0x4a6f08', '0x4a6f29', '0x4a6f53', '0x4a6f74', '0x4a6f9e', '0x4a6fbf', '0x4a6fe9', '0x4a700a', '0x4a7034', '0x4a7055', '0x4a707f', '0x4a70a0', '0x4a70ca', '0x4a70eb', '0x4a7115', '0x4a7136', '0x4a7160', '0x4a7184', '0x4a72ff', '0x4a8536', '0x4a85cb', '0x4aa9d6', '0x4ac48c', '0x4ae16a', '0x4ae232', '0x4af426', '0x4af4bb', '0x4b0095', '0x4b00a6', '0x4b00b7', '0x4b00ca', '0x4b00db', '0x4b107d', '0x4b1fe6', '0x4b285c', '0x4b37b3', '0x4b3a71', '0x4b3edd', '0x4b42d0', '0x4b5996', '0x4b5a2b', '0x4b5c38', '0x4b5c6c', '0x4b60ef', '0x4b6143', '0x4b6896', '0x4b692b', '0x4b87c3', '0x4b8c1e', '0x4ba4a6', '0x4ba53b', '0x4bbe0b', '0x4bbe78', '0x4bbec4', '0x4bbeef', '0x4bc7a7', '0x4bc9cb', '0x4bca64', '0x4bcc2b', '0x4bcc92', '0x4bcca4', '0x4bd0d7', '0x4bd153', '0x4bd165', '0x4bd57c', '0x4bd5f0', '0x4bd602', '0x4bda43', '0x4bdaa7', '0x4bdab9', '0x4bdf2d', '0x4bdf52', '0x4bdf77', '0x4be0c6', '0x4be116', '0x4be141', '0x4be1ae', '0x4be1fa', '0x4be225', '0x4bec45', '0x4bece1', '0x4bfe62', '0x4bfeb2', '0x4bfedd', '0x4bff44', '0x4bff90', '0x4bffbb', '0x4c1842', '0x4c1c76', '0x4c1d0b', '0x4c1fde', '0x4c2158', '0x4c3696', '0x4c372b', '0x4c4df6', '0x4c4e8b', '0x4c50f6', '0x4c518b', '0x4c5fd6', '0x4c606b', '0x4c6265', '0x4c6456', '0x4c64eb', '0x4c79cc', '0x4c7fd9', '0x4c82e6', '0x4c837b', '0x4c9796', '0x4c982b', '0x4cacba', '0x4cad0a', '0x4cad5a', '0x4cad90', '0x4cadc0', '0x4cadee', '0x4cae96', '0x4cb0ff', '0x4cb15a', '0x4cb1aa', '0x4cb22b', '0x4cb270', '0x4cb2a0', '0x4cb2df', '0x4cb32a', '0x4cb388', '0x4cb428', '0x4cb48a', '0x4cbaa6', '0x4cbb3b', '0x4cbca7', '0x4cc006', '0x4cc09b', '0x4cc4e9', '0x4cc886', '0x4cc91b', '0x4cdaca', '0x4cdae5', '0x4cddce', '0x4ce0c9', '0x4ce101', '0x4ce11e', '0x4ce519', '0x4ce532', '0x4ce7ea', '0x4cf3ac', '0x4cf4b1', '0x4cf90d', '0x4cfe39', '0x4d0656', '0x4d06eb', '0x4d3046', '0x4d30db', '0x4d3a2b', '0x4d3c34', '0x4d402e', '0x4d425f', '0x4d4579', '0x4d4c81', '0x4d4d96', '0x4d4e90', '0x4d4f79', '0x4d50c4', '0x4d5235', '0x4d5592', '0x4d59da', '0x4d5bc8', '0x4d5c89', '0x4d5e7b', '0x4d5f1c', '0x4d6054', '0x4d607a', '0x4d6200', '0x4d6524', '0x4d6b16', '0x4d6e5f', '0x4d7035', '0x4d7129', '0x4d88e0', '0x4d947c', '0x4d9f47', '0x4da4b4', '0x4da60a', '0x4db1db', '0x4db200', '0x4db213', '0x4dbb35', '0x4dbb78', '0x4dbcb9', '0x4dd4c6', '0x4dd58c', '0x4dd666', '0x4dd735', '0x4de0d6', '0x4de1aa', '0x4dfb1d', '0x4dfc30', '0x4dfd5d', '0x4dfec9', '0x4dfffe', '0x4e1006', '0x4e109b', '0x4e11dc', '0x4e126e', '0x4e1c06', '0x4e1c9b', '0x4e2626', '0x4e2644', '0x4e2682', '0x4e3226', '0x4e32bb', '0x4e63c6', '0x4e645b', '0x4f0fe6', '0x4f107b', '0x4f4126', '0x4f41bb', '0x4f4973', '0x4f4994', '0x4f499f', '0x4f49aa', '0x4f4ff6', '0x4f508b', '0x4f5cb3', '0x4f6368', '0x4f69c0', '0x4f69e0', '0x4f6e81', '0x4f8bc0', '0x4f8c10', '0x4f8c34', '0x4f8d2c', '0x4f8d7d', '0x4f9623', '0x4f9654', '0x4f98a0', '0x4f991c', '0x4f9993', '0x4f99c3', '0x4f9dd9', '0x4fa152', '0x4fc2b0', '0x4fc38d', '0x4fca43', '0x4fcc2c', '0x4fd3ee', '0x4fd6f1', '0x4ffcd6', '0x4ffeda', '0x4ffefb', '0x4fffe9', '0x500009', '0x5000fd', '0x50011d', '0x500494', '0x501061', '0x50106b', '0x501075', '0x501cc3', '0x501cdb', '0x501ded', '0x501e05', '0x501f17', '0x501f2f', '0x502004', '0x50201e', '0x502846', '0x502861', '0x50288c', '0x506050', '0x5063f9', '0x506628', '0x506ea8', '0x507056', '0x507163', '0x5081bf', '0x5081fe', '0x50823c', '0x50bc66', '0x50bc75', '0x50bc80', '0x50dd2b', '0x50dd95', '0x50de06', '0x50de6c', '0x50e3f3', '0x50e410', '0x510bf6', '0x510c8b', '0x5112f6', '0x51138b', '0x513b06', '0x513b9b', '0x513de7', '0x513e2b', '0x513e5d', '0x51414f', '0x514160', '0x514171', '0x514184', '0x514195', '0x514383', '0x5143d2', '0x5144b4', '0x51450a', '0x514845', '0x514860', '0x515f5f', '0x5160ca', '0x51628d', '0x51646b', '0x5166a2', '0x51676a', '0x5168e8', '0x516ac4', '0x517936', '0x5179cb', '0x517fe3', '0x519df6', '0x519e7d', '0x51a5c8', '0x51a5ee', '0x51b602', '0x51b61d', '0x51b679', '0x51b6ff', '0x51b71e', '0x51b776', '0x51ce26', '0x51d2a2', '0x51d34b', '0x51dc35', '0x51dc87', '0x51dcaa', '0x51dda0', '0x51ddf4', '0x51de19', '0x51e1ec', '0x51f516', '0x51fe72', '0x520056', '0x521494', '0x5214d3', '0x521691', '0x5225d2', '0x522f55', '0x523586', '0x52361b', '0x52b8b6', '0x52b94b', '0x53556a', '0x538ec7', '0x539206', '0x53929b', '0x539446', '0x5394db', '0x53c916', '0x53c9ab', '0x53cf26', '0x53d490', '0x53f336', '0x53f3cb', '0x53f996', '0x53fa2b', '0x5407d6', '0x54086b', '0x543216', '0x5432ab', '0x543d56', '0x543deb', '0x54ab26', '0x54abbb', '0x54bc3a', '0x54bf41', '0x54c0b1', '0x54c133', '0x54c490', '0x54cae7', '0x54cb05', '0x54d259', '0x54d46c', '0x54d49e', '0x54d575', '0x54d5cd', '0x54d5e8', '0x54ddcf', '0x54dde0', '0x54ddf1', '0x54de04', '0x54de15', '0x54e146', '0x54e1db', '0x54ed56', '0x54edeb', '0x54fca6', '0x54fd3b', '0x5503fc', '0x550b6a', '0x550c27', '0x551896', '0x55192b', '0x552946', '0x5529db', '0x554526', '0x5545bb', '0x554c3d', '0x555037', '0x555991', '0x5559b2', '0x5559c3', '0x5559e9', '0x555a2f', '0x555a41', '0x555a58', '0x555a76', '0x555a88', '0x555ca6', '0x555d3b', '0x5561ac', '0x5561d0', '0x5561f3', '0x556886', '0x55691b', '0x558646', '0x5586db', '0x55a5c6', '0x55a65b', '0x55ae46', '0x55aedb', '0x55b265', '0x55b310', '0x55b3e4', '0x55b453', '0x55b785', '0x55b7fd', '0x55caf6', '0x55cb8b', '0x55cc5a', '0x55dd21', '0x55e8e9', '0x55e946', '0x55e9b6', '0x55ebf4', '0x55ec54', '0x55ec93', '0x55ef06', '0x55f0c7', '0x55f876', '0x55f90b', '0x5603a7', '0x5603fe', '0x560455', '0x561806', '0x56189b', '0x5676e6', '0x567c00', '0x5753cc', '0x57540b', '0x5756ee', '0x57572d', '0x575a27', '0x575a66', '0x575d59', '0x575d98', '0x57b7fe', '0x583295', '0x5832e2', '0x58346b', '0x5834b0', '0x5837b0', '0x5837f7', '0x58b226', '0x58b2bb', '0x58b436', '0x58b4cb', '0x58b626', '0x58b6bb', '0x58be68', '0x58beeb', '0x58c36b', '0x58c3ff', '0x58c501', '0x58c603', '0x58cb19', '0x58d7a6', '0x58d7ed', '0x58e39d', '0x58eda9', '0x58f36f', '0x58fc02', '0x58fceb', '0x590033', '0x59011c', '0x5907ae', '0x5907e2', '0x5908ad', '0x590bce', '0x590bfd', '0x590c9b', '0x590ccb', '0x590d6a', '0x590d99', '0x590e37', '0x590e67', '0x590ff5', '0x5914c4', '0x591ace', '0x5921a6', '0x592854', '0x5948e9', '0x594955', '0x594b9b', '0x594e3b', '0x594f8d', '0x595485', '0x5954fa', '0x598082', '0x5996fb', '0x599722', '0x59a909', '0x59ab21', '0x59ad94', '0x59ae97', '0x59b011', '0x59b0ed', '0x59b26b', '0x59b4d9', '0x59b659', '0x59b862', '0x59bcd3', '0x59bd28', '0x59c15e', '0x59c172', '0x59c6fc', '0x59c72b', '0x59c7b8', '0x59c95e', '0x59cb3f', '0x59cb8e', '0x59cd76', '0x59d46a', '0x59d5d6', '0x59d625', '0x59d672', '0x59d86c', '0x59d8af', '0x59d8cd', '0x59d919', '0x59d9b0', '0x59d9bf', '0x59da42', '0x59dabd', '0x59dac9', '0x59dc25', '0x59dc30', '0x59dc4b', '0x59dc56', '0x59dcd9', '0x59dd6b', '0x59dd83', '0x59dd9e', '0x59ddb9', '0x59df72', '0x59df80', '0x59e1c8', '0x59e1dc', '0x59eb6f', '0x59ebcc', '0x59edef', '0x59ee4c', '0x5a0c74', '0x5a0cb9', '0x5a139f', '0x5a13d9', '0x5a1414', '0x5a1454', '0x5a148e', '0x5a14c9', '0x5a1509', '0x5a1543', '0x5a157e', '0x5a15be', '0x5a15f8', '0x5a1633', '0x5a1673', '0x5a16ad', '0x5a16e8', '0x5a1a9b', '0x5a1b4c', '0x5a24b4', '0x5a252f', '0x5a2575', '0x5a259e', '0x5a2603', '0x5a2801', '0x5a2bb4', '0x5a2c38', '0x5a33af', '0x5a33d3', '0x5a366e', '0x5a3b7a', '0x5a3baa', '0x5a3bda', '0x5a3d2e', '0x5a3e09', '0x5a3ee5', '0x5a3f61', '0x5a4089', '0x5a4110', '0x5a4177', '0x5a41fa', '0x5a423d', '0x5a43c2', '0x5a443d', '0x5a449d', '0x5a459b', '0x5a483e', '0x5a5042', '0x5a52fb', '0x5a59ac', '0x5a59db', '0x5a5c8a', '0x5a5d98', '0x5a5f8e', '0x5a6487', '0x5a658d', '0x5a6695', '0x5a673e', '0x5a6962', '0x5a69b4', '0x5a6a7b', '0x5a6ae2', '0x5a6fb9', '0x5a7206', '0x5a79f7', '0x5a7a91', '0x5a8104', '0x5a8176', '0x5a8312', '0x5a846b', '0x5a850e', '0x5a8536', '0x5a8762', '0x5a87b4', '0x5a885c', '0x5a8884', '0x5a8907', '0x5a8a26', '0x5a8fad', '0x5a9044', '0x5a9087', '0x5a9318', '0x5a9351', '0x5a936c', '0x5a9462', '0x5a949b', '0x5a94b3', '0x5a95df', '0x5a9665', '0x5a96d8', '0x5adc16', '0x5adcab', '0x5afdd6', '0x5afe6b', '0x5b0292', '0x5b0a94', '0x5b0cba', '0x5b0d6d', '0x5b10e1', '0x5b11d5', '0x5b1511', '0x5b1605', '0x5b1626', '0x5b1c96', '0x5b1d2b', '0x5b1ff6', '0x5b208b', '0x5b2163', '0x5b22cd', '0x5b22d8', '0x5b22e1', '0x5b2342', '0x5b2374', '0x5b237f', '0x5b2388', '0x5b24b9', '0x5b24fe', '0x5b25e7', '0x5b2662', '0x5b266d', '0x5b2676', '0x5b2a83', '0x5b2c86', '0x5b2d1b', '0x5b48b6', '0x5b494b', '0x5b76e6', '0x5b777b', '0x5bc086', '0x5bc11b', '0x5bd8d6', '0x5bd96b', '0x5bebc6', '0x5bec5b', '0x5bef24', '0x5bf001', '0x5bf6d6', '0x5bf76b', '0x5c11e6', '0x5c127b', '0x5c37c9', '0x5c37f6', '0x5c5be6', '0x5c5c7b', '0x5c5f86', '0x5c601b', '0x5c92e6', '0x5c937b', '0x5c9606', '0x5c969b', '0x5ca516', '0x5ca5ab', '0x5cad16', '0x5cadab', '0x5cb286', '0x5cb31b', '0x5cca9b', '0x5cccab', '0x5ce130', '0x5ce228', '0x5d269f', '0x5d38d6', '0x5d396b', '0x5d59a6', '0x5d5a3b', '0x5d6b06', '0x5d8b56', '0x5d8beb', '0x5d8e76', '0x5d8f0b', '0x5da5c6', '0x5da65b', '0x5da822', '0x5dade6', '0x5dae7b', '0x5e2526', '0x5e25bb', '0x5ee853', '0x5ee95e', '0x5ef3e6', '0x5ef47b', '0x5f0250', '0x5f036e', '0x5f14c6', '0x5f155b', '0x5f37e6', '0x5f387b', '0x5f3e0e', '0x5f3fe0', '0x5f55b3', '0x5f5ca6', '0x5f63e6', '0x5f64ad', '0x5f689d', '0x5f690b', '0x5f6ed6', '0x5f6f6b', '0x5fa1c6', '0x5fa25b', '0x5fa4c9', '0x5fa4e4', '0x5fa539', '0x5fa5b9', '0x5fa5ce', '0x5fa9eb', '0x5faa4b', '0x5faa60', '0x5faac0', '0x5faadb', '0x5fb184', '0x5fb1cd', '0x5fb1e2', '0x5fb22b', '0x5fb246', '0x5fb317', '0x5fc266', '0x5fc2fb', '0x5fe156', '0x5fe1eb', '0x5ff0b6', '0x5ff14b', '0x5ff692', '0x600436', '0x6004cb', '0x61c839', '0x629076', '0x62910b', '0x629b13', '0x629b2a', '0x629f4b', '0x629f62', '0x62a1d7', '0x62a1f6', '0x62b4c6', '0x62b55b', '0x62b987', '0x62b9a9', '0x62ba44', '0x62bec4', '0x62bece', '0x62bed8', '0x62bef5', '0x62beff', '0x62bf09', '0x62c45e', '0x62c46d', '0x62c47c', '0x62c772', '0x62c77c', '0x62c786', '0x62c7a7', '0x62c7b1', '0x62c7bb', '0x62ca3f', '0x62ca49', '0x62ca53', '0x62cb8d', '0x62cb9e', '0x62cbab', '0x62cda3', '0x62d1ac', '0x62d1e1', '0x62d215', '0x62d330', '0x62d343', '0x62d460', '0x62db36', '0x62dbcb', '0x62e314', '0x62f069', '0x62f2c7', '0x62f2f1', '0x62f33e', '0x62f58e', '0x62f599', '0x62f5a4', '0x62fac3', '0x62fb2e', '0x62fb51', '0x62fcb2', '0x630a96', '0x630b2b', '0x6334c6', '0x63355b', '0x63d5ad', '0x63d683', '0x63f5b6', '0x63f64b', '0x63f8c3', '0x63f930', '0x63fab4', '0x63fac8', '0x63fada', '0x63fb08', '0x64036a', '0x6405e6', '0x64067b', '0x642886', '0x64291b', '0x64354c', '0x643c88', '0x643cff', '0x643d99', '0x643e35', '0x643fa6', '0x64403b', '0x644ae6', '0x644b7b', '0x646b76', '0x646c0b', '0x64a68e', '0x64a6cd', '0x64d4a0', '0x64d4b4', '0x64d660', '0x64d674', '0x64e4a2', '0x650dbc', '0x650fac', '0x6511ff', '0x652168', '0x652776', '0x65280b', '0x6548f7', '0x65491a', '0x654a0e', '0x654a33', '0x654a64', '0x654a87', '0x654af9', '0x654b20', '0x654b65', '0x654b9b', '0x654d2f', '0x654d48', '0x654d61', '0x6550f8', '0x65511d', '0x655181', '0x655199', '0x655820', '0x655848', '0x655ce8', '0x655cfe', '0x656412', '0x656446', '0x6564aa', '0x656696', '0x6566be', '0x6566d6', '0x6566fe', '0x656860', '0x656878', '0x656f9d', '0x656fc8', '0x65702c', '0x65705c', '0x65706f', '0x657094', '0x658f76', '0x65900b', '0x65929b', '0x6592f4', '0x65979d', '0x659a3c', '0x659b23', '0x659b6c', '0x659bb9', '0x659c02', '0x659c0d', '0x659c69', '0x659c7a', '0x659c89', '0x659e93', '0x659f3a', '0x659fa4', '0x65a036', '0x65a07f', '0x65a0ce', '0x65a117', '0x65a122', '0x65a17e', '0x65a18f', '0x65a19e', '0x65a636', '0x65a6cb', '0x65b046', '0x65b0db', '0x65b541', '0x65b695', '0x65b6bd', '0x65b6e7', '0x65b70f', '0x65b98a', '0x65bab8', '0x65bc65', '0x65bdf8', '0x65d7b6', '0x65d84b', '0x65f426', '0x65f4bb', '0x65f896', '0x65f92b', '0x65fafc', '0x65fe7a', '0x6604e7', '0x66078d', '0x660798', '0x661096', '0x6610fe', '0x66114c', '0x661173', '0x6611e7', '0x66123e', '0x66127d', '0x6612a3', '0x661da6', '0x661e3b', '0x662026', '0x662084', '0x6620a0', '0x6620c4', '0x662199', '0x6629ba', '0x662a99', '0x662c2a', '0x662c82', '0x662e2d', '0x662e72', '0x662ed0', '0x662eec', '0x662f22', '0x66311f', '0x66317d', '0x663195', '0x6631c2', '0x6636e6', '0x66377b', '0x664c06', '0x664c9b', '0x66b6b1', '0x66b6fa', '0x66b743', '0x671174', '0x6712c9', '0x671483', '0x67163c', '0x671e7c', '0x67c596', '0x67c62b', '0x683166', '0x6831fb', '0x686a6b', '0x688ab9', '0x68a846', '0x68a88c', '0x68a8c6', '0x68a900', '0x68a93a', '0x68a974', '0x68a9ae', '0x68a9e8', '0x68aa22', '0x68aa5c', '0x68aa96', '0x68aad0', '0x68aaf8', '0x68ab32', '0x68ab6c', '0x68aba6', '0x68abe0', '0x68ac1a', '0x68ac54', '0x68ac8e', '0x68b8d1', '0x68b91d', '0x68b934', '0x68c440', '0x68c463', '0x68c595', '0x68c5b8', '0x68cc26', '0x68ccbb', '0x68eef1', '0x6912a6', '0x69133b', '0x692146', '0x6921db', '0x692d2f', '0x692e25', '0x693652', '0x693668', '0x6936ed', '0x693703', '0x69376d', '0x693781', '0x693a56', '0x693aeb', '0x6955d6', '0x69566b', '0x696e16', '0x696eab', '0x69af6f', '0x69b0b5', '0x69eb36', '0x69ebcb', '0x69f7a5', '0x69f7b6', '0x69f7c7', '0x69f7da', '0x69f7eb', '0x6a074d', '0x6a1629', '0x6a1eac', '0x6a2e02', '0x6a30c0', '0x6a352c', '0x6a38fc', '0x6a4456', '0x6a44eb', '0x6a4b16', '0x6a4bab', '0x6ab8d5', '0x6aca66', '0x6acafb', '0x6af006', '0x6af09b', '0x6b013c', '0x6b0197', '0x6b1aa1', '0x6b1c74', '0x6b1c91', '0x6b1cbd', '0x6b1cd3', '0x6b1d74', '0x6b1d8f', '0x6b1e0a', '0x6b1e25', '0x6b1e94', '0x6b1eaf', '0x6b1f07', '0x6b1f22', '0x6b2296', '0x6b232b', '0x6b4936', '0x6b49cb', '0x6b5166', '0x6b51fb', '0x6b63af', '0x6b6417', '0x6b6471', '0x6b6af6', '0x6b6b8b', '0x6b89e6', '0x6b8a7b', '0x6bb166', '0x6bb1fb', '0x6c69b6', '0x6c6a4b', '0x6c8d76', '0x6c8e0b', '0x6c94e6', '0x6c957b', '0x6c9637', '0x6c9668', '0x6cad06', '0x6cad9b', '0x6cb9ab', '0x6cba23', '0x6cc04e', '0x6cc0af', '0x6cc21e', '0x6ce476', '0x6ce50b', '0x6ced86', '0x6cfaa6', '0x6cfb3b', '0x6d1926', '0x6d19bb', '0x6d1fbf', '0x6d20b9', '0x6d20c4', '0x6d2113', '0x6d2135', '0x6d21f2', '0x6d230d', '0x6d2318', '0x6d23cd', '0x6d23d8', '0x6d24ee', '0x6d4886', '0x6d48a9', '0x6d660e', '0x6d6619', '0x6d670a', '0x6d6715', '0x6d6d94', '0x6d6d9f', '0x6d7268', '0x6d7273', '0x6d75e4', '0x6d75ef', '0x6d7945', '0x6d7950', '0x6d7c83', '0x6d7c8e', '0x6d7d51', '0x6d7d5c', '0x6d82de', '0x6d82e9', '0x6d8bcf', '0x6d8bda', '0x6d8d21', '0x6d8e31', '0x6d8e3e', '0x6d8ea1', '0x6d8ef6', '0x6d9721', '0x6d9c87', '0x6d9e15', '0x6da477', '0x6db0a5', '0x6dbc83', '0x6dbca4', '0x6dc094', '0x6dc182', '0x6dce66', '0x6dcefb', '0x6de0fb', '0x6e0db3', '0x6e4c46', '0x6e4cdb', '0x6e59c6', '0x6e5a5b', '0x6e6936', '0x6e69cb', '0x6e7d66', '0x6e7dfb', '0x6e8976', '0x6e8a0b', '0x6ea251', '0x6eb11c', '0x6ec0a3', '0x6ec2ce', '0x6ecd52', '0x6eeda4', '0x6eee1a', '0x6ef03c', '0x6ef0ba', '0x6ef886', '0x6ef8df', '0x6ef8fa', '0x6efb45', '0x6efba7', '0x6efbc2', '0x6f0566', '0x6f05fb', '0x6f0c67', '0x6f2996', '0x6f2a2b', '0x6f3d01', '0x6f3d0e', '0x6f3d19', '0x6f3ed8', '0x6f3ee5', '0x6f3ef0', '0x6f47d7', '0x6f47f4', '0x6f4886', '0x6f4908', '0x6f4943', '0x6f65e0', '0x6f6985', '0x6f7090', '0x6f70ba', '0x6f7203', '0x6f73df', '0x6f744a', '0x6f75ed', '0x6f7752', '0x6f80cd', '0x6f815f', '0x6f870b', '0x6f891a', '0x6f8dc5', '0x6fb9ef', '0x6fd0cf', '0x6fd145', '0x6fd1a6', '0x6fd1ea', '0x6fdb00', '0x6fdbdd', '0x6fdc51', '0x6fdc82', '0x6fdcf9', '0x6fe34d', '0x6fe3d8', '0x6fe400', '0x6fe430', '0x6fe455', '0x6fe532', '0x6fe722', '0x6fe77b', '0x6fe7c7', '0x6fe7e9', '0x6fe85d', '0x6fe8a9', '0x6fe8c8', '0x6fe933', '0x6fe9d2', '0x6fe9f6', '0x6feb16', '0x6fecf7', '0x6fee53', '0x6fee9c', '0x6feedf', '0x6ff5e6', '0x70127f', '0x7012a9', '0x701961', '0x7019d1', '0x701b47', '0x701e5c', '0x701eee', '0x701f09', '0x702af9', '0x703a8f', '0x705114', '0x7071b5', '0x707536', '0x708795', '0x708d25', '0x709eac', '0x709f01', '0x70a267', '0x70a297', '0x70ae64', '0x70aeec', '0x70b00b', '0x70b09f', '0x70bdac', '0x70be07', '0x70be20', '0x70be66', '0x70bf0a', '0x70d01c', '0x70d08f', '0x70d655', '0x70d6f7', '0x70d71f', '0x7109d6', '0x710a6b', '0x711f41', '0x711fc0', '0x711fe7', '0x712005', '0x71202c', '0x712107', '0x717944', '0x717ee6', '0x717f7b', '0x7194a7', '0x71a2b6', '0x71a34b', '0x71a827', '0x71b696', '0x71b72b', '0x71d486', '0x71d51b', '0x71e506', '0x71e59b', '0x71ee40', '0x720326', '0x7203bb', '0x720e67', '0x721526', '0x7215bb', '0x72248a', '0x722cce', '0x722f46', '0x723b86', '0x723c1b', '0x7251b6', '0x72524b', '0x725e86', '0x725f1b', '0x726b66', '0x726bfb', '0x727eb6', '0x727f4b', '0x7288e6', '0x72897b', '0x728c6c', '0x728fe3', '0x729260', '0x7292ba', '0x729527', '0x729850', '0x72989d', '0x7298be', '0x72995a', '0x729a60', '0x729df3', '0x729f66', '0x729fbc', '0x72a346', '0x72a3db', '0x72a7a6', '0x72a83b', '0x730876', '0x73090b', '0x734526', '0x7345bb', '0x735276', '0x73530b', '0x735a8e', '0x735c9c', '0x735cbb', '0x735d13', '0x735d9d', '0x735dbc', '0x735e14', '0x7387b0', '0x73993e', '0x73d18e', '0x73d1b1', '0x73d599', '0x73de4a', '0x73e299', '0x73e346', '0x73e482', '0x73ec03', '0x73eccb', '0x73ee35', '0x73ef87', '0x73f069', '0x73f98a', '0x73fa0b', '0x740a2f', '0x740f54', '0x74227c', '0x7435f0', '0x743856', '0x7438da', '0x7439a1', '0x743dac', '0x74414d', '0x746244', '0x746fd6', '0x74706b', '0x749296', '0x74932b', '0x749570', '0x7495b0', '0x749617', '0x7496a5', '0x74975a', '0x74976e', '0x749782', '0x7497c9', '0x74a169', '0x74a178', '0x74a187', '0x74a74e', '0x74a75d', '0x74a77e', '0x74ac66', '0x74acfb', '0x74c286', '0x74c31b', '0x74d14f', '0x74d16a', '0x74e7b7', '0x750206', '0x75029b', '0x75053f', '0x750989', '0x750a5b', '0x750bca', '0x750be8', '0x750d24', '0x750dc6', '0x752116', '0x7521ab', '0x754442', '0x754456', '0x7544d1', '0x7544ec', '0x754655', '0x754668', '0x7546c1', '0x7546d9', '0x754a06', '0x754a9b', '0x755b0b', '0x7566a2', '0x7566c2', '0x7566e2', '0x7566fd', '0x756721', '0x756752', '0x75676a', '0x756788', '0x7567a6', '0x7567c7', '0x7567e7', '0x756805', '0x7568cc', '0x7568e8', '0x7568f7', '0x756905', '0x756925', '0x75695a', '0x756972', '0x75698e', '0x7586bf', '0x758845', '0x759086', '0x75911b', '0x75a996', '0x75aa2b', '0x75af7b', '0x75b998', '0x75bc81', '0x75bd68', '0x75c01c', '0x75c0a9', '0x75c0c6', '0x75cd86', '0x75ce1b', '0x75e836', '0x75e8cb', '0x75f05f', '0x75f0ab', '0x75f0f4', '0x75f565', '0x75f57a', '0x75f591', '0x75f5e2', '0x75f5f7', '0x76119d', '0x7611b5', '0x7611cd', '0x7613ca', '0x7613e2', '0x7613fa', '0x7614e5', '0x7614fd', '0x761515', '0x761a0b', '0x761a29', '0x761a47', '0x761a96', '0x761aab', '0x761ac0', '0x761b11', '0x761e99', '0x761eac', '0x761eb9', '0x761ed8', '0x761ee7', '0x761ef4', '0x761f15', '0x761f24', '0x761f31', '0x761f4c', '0x761f5b', '0x761f68', '0x76243b', '0x762459', '0x762477', '0x7624c6', '0x7624db', '0x7624f0', '0x7625a5', '0x762637', '0x76291a', '0x76292d', '0x76293a', '0x762959', '0x762968', '0x762975', '0x762996', '0x7629a5', '0x7629b2', '0x7629cd', '0x7629dc', '0x7629e9', '0x762b35', '0x762b8a', '0x762c1e', '0x762ddc', '0x762df5', '0x762e29', '0x762e42', '0x762ed5', '0x762eee', '0x762f23', '0x762f3c', '0x762fca', '0x762fe3', '0x763017', '0x763030', '0x763065', '0x76307e', '0x763111', '0x76312a', '0x76315f', '0x763178', '0x7631ad', '0x7631c6', '0x763476', '0x76350b', '0x764926', '0x7649bb', '0x765e66', '0x765efb', '0x767206', '0x76729b', '0x767a06', '0x767a9b', '0x767d96', '0x767e2b', '0x76a996', '0x76aa2b', '0x76bd96', '0x76be2b', '0x76c196', '0x76c22b', '0x76f376', '0x76f40b', '0x76f816', '0x76f8ab', '0x770176', '0x77020b', '0x771b56', '0x771beb', '0x773356', '0x7733eb', '0x7761e7', '0x7772c6', '0x77735b', '0x7785e6', '0x77867b', '0x77b186', '0x77b21b', '0x77b786', '0x77b81b', '0x78a66a', '0x78a8a5', '0x78ab76', '0x78aba3', '0x7a9331', '0x7a9360', '0x7a9648', '0x7a9944', '0x7aa66b', '0x7aa776', '0x7af1a6', '0x7af23b', '0x7b0c96', '0x7b0d2b', '0x7b18c6', '0x7b195b', '0x7b2c96', '0x7b2d2b', '0x7bc533', '0x7bc542', '0x7bc54e', '0x7bc559']
- call 0x7c9380 地址列表: ['0x408585', '0x7208dc', '0x7ce869', '0x7d277a', '0x7d47ce', '0x7ddacc']
- 间接引用样例(前10): [(4309932, 'jmp', '0x7c5f00'), (4750546, 'jmp', '0x7c5f00'), (4987761, 'jmp', '0x7c5f00'), (7413495, 'jmp', '0x7c5f00'), (7667928, 'jmp', '0x7c5f00')]

## 3. 0x7c5f00 各调用点上下文与形态
- 0x403dd6 bytes=e825213c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    403dac: nop 
    403dad: nop 
    403dae: nop 
    403daf: nop 
    403db0: fld qword ptr [0x87e190]
    403db6: fsub qword ptr [0x87e1a8]
    403dbc: sub esp, 8
    403dbf: fstp qword ptr [esp]
    403dc2: call 0x4cad50
    403dc7: fmul qword ptr [0x87e1a0]
    403dcd: add esp, 8
    403dd0: fmul qword ptr [0x7e1738]
- 0x403e6b bytes=e890203c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    403e48: add esp, 0xc
    403e4b: ret 
    403e4c: nop 
    403e4d: nop 
    403e4e: nop 
    403e4f: nop 
    403e50: push ecx
    403e51: mov eax, dword ptr [0x87e288]
    403e56: lea ecx, [eax*4]
    403e5d: mov dword ptr [esp], ecx
    403e61: fild dword ptr [esp]
    403e65: fadd qword ptr [0x7e1738]
- 0x406a16 bytes=e8e5f43b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4069ec: nop 
    4069ed: nop 
    4069ee: nop 
    4069ef: nop 
    4069f0: fld qword ptr [0x87e2b8]
    4069f6: fsub qword ptr [0x87e4d0]
    4069fc: sub esp, 8
    4069ff: fstp qword ptr [esp]
    406a02: call 0x4cad50
    406a07: fmul qword ptr [0x87e448]
    406a0d: add esp, 8
    406a10: fmul qword ptr [0x7e1738]
- 0x406aab bytes=e850f43b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    406a88: add esp, 0xc
    406a8b: ret 
    406a8c: nop 
    406a8d: nop 
    406a8e: nop 
    406a8f: nop 
    406a90: push ecx
    406a91: mov eax, dword ptr [0x87e720]
    406a96: lea ecx, [eax*4]
    406a9d: mov dword ptr [esp], ecx
    406aa1: fild dword ptr [esp]
    406aa5: fadd qword ptr [0x7e1738]
- 0x40ae86 bytes=e875b03b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40ae5c: nop 
    40ae5d: nop 
    40ae5e: nop 
    40ae5f: nop 
    40ae60: fld qword ptr [0x87e8b0]
    40ae66: fsub qword ptr [0x87f558]
    40ae6c: sub esp, 8
    40ae6f: fstp qword ptr [esp]
    40ae72: call 0x4cad50
    40ae77: fmul qword ptr [0x87f550]
    40ae7d: add esp, 8
    40ae80: fmul qword ptr [0x7e1738]
- 0x40af1b bytes=e8e0af3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40aef8: add esp, 0xc
    40aefb: ret 
    40aefc: nop 
    40aefd: nop 
    40aefe: nop 
    40aeff: nop 
    40af00: push ecx
    40af01: mov eax, dword ptr [0x87f5a8]
    40af06: lea ecx, [eax*4]
    40af0d: mov dword ptr [esp], ecx
    40af11: fild dword ptr [esp]
    40af15: fadd qword ptr [0x7e1738]
- 0x40b446 bytes=e8b5aa3b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40b41c: nop 
    40b41d: nop 
    40b41e: nop 
    40b41f: nop 
    40b420: fld qword ptr [0x87f5b0]
    40b426: fsub qword ptr [0x87f5c8]
    40b42c: sub esp, 8
    40b42f: fstp qword ptr [esp]
    40b432: call 0x4cad50
    40b437: fmul qword ptr [0x87f5c0]
    40b43d: add esp, 8
    40b440: fmul qword ptr [0x7e1738]
- 0x40b4db bytes=e820aa3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40b4b8: add esp, 0xc
    40b4bb: ret 
    40b4bc: nop 
    40b4bd: nop 
    40b4be: nop 
    40b4bf: nop 
    40b4c0: push ecx
    40b4c1: mov eax, dword ptr [0x87f650]
    40b4c6: lea ecx, [eax*4]
    40b4cd: mov dword ptr [esp], ecx
    40b4d1: fild dword ptr [esp]
    40b4d5: fadd qword ptr [0x7e1738]
- 0x40c686 bytes=e875983b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40c65c: nop 
    40c65d: nop 
    40c65e: nop 
    40c65f: nop 
    40c660: fld qword ptr [0x87f6d8]
    40c666: fsub qword ptr [0x87f700]
    40c66c: sub esp, 8
    40c66f: fstp qword ptr [esp]
    40c672: call 0x4cad50
    40c677: fmul qword ptr [0x87f6f8]
    40c67d: add esp, 8
    40c680: fmul qword ptr [0x7e1738]
- 0x40c71b bytes=e8e0973b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40c6f8: add esp, 0xc
    40c6fb: ret 
    40c6fc: nop 
    40c6fd: nop 
    40c6fe: nop 
    40c6ff: nop 
    40c700: push ecx
    40c701: mov eax, dword ptr [0x87f768]
    40c706: lea ecx, [eax*4]
    40c70d: mov dword ptr [esp], ecx
    40c711: fild dword ptr [esp]
    40c715: fadd qword ptr [0x7e1738]
- 0x40d096 bytes=e8658e3b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40d06c: nop 
    40d06d: nop 
    40d06e: nop 
    40d06f: nop 
    40d070: fld qword ptr [0x87f790]
    40d076: fsub qword ptr [0x87f7c0]
    40d07c: sub esp, 8
    40d07f: fstp qword ptr [esp]
    40d082: call 0x4cad50
    40d087: fmul qword ptr [0x87f7b0]
    40d08d: add esp, 8
    40d090: fmul qword ptr [0x7e1738]
- 0x40d12b bytes=e8d08d3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40d108: add esp, 0xc
    40d10b: ret 
    40d10c: nop 
    40d10d: nop 
    40d10e: nop 
    40d10f: nop 
    40d110: push ecx
    40d111: mov eax, dword ptr [0x884d80]
    40d116: lea ecx, [eax*4]
    40d11d: mov dword ptr [esp], ecx
    40d121: fild dword ptr [esp]
    40d125: fadd qword ptr [0x7e1738]
- 0x40db96 bytes=e865833b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40db6c: nop 
    40db6d: nop 
    40db6e: nop 
    40db6f: nop 
    40db70: fld qword ptr [0x886fc0]
    40db76: fsub qword ptr [0x886fe8]
    40db7c: sub esp, 8
    40db7f: fstp qword ptr [esp]
    40db82: call 0x4cad50
    40db87: fmul qword ptr [0x886fe0]
    40db8d: add esp, 8
    40db90: fmul qword ptr [0x7e1738]
- 0x40dc2b bytes=e8d0823b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40dc08: add esp, 0xc
    40dc0b: ret 
    40dc0c: nop 
    40dc0d: nop 
    40dc0e: nop 
    40dc0f: nop 
    40dc10: push ecx
    40dc11: mov eax, dword ptr [0x887038]
    40dc16: lea ecx, [eax*4]
    40dc1d: mov dword ptr [esp], ecx
    40dc21: fild dword ptr [esp]
    40dc25: fadd qword ptr [0x7e1738]
- 0x40deb6 bytes=e845803b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40de8c: nop 
    40de8d: nop 
    40de8e: nop 
    40de8f: nop 
    40de90: fld qword ptr [0x887040]
    40de96: fsub qword ptr [0x8870b0]
    40de9c: sub esp, 8
    40de9f: fstp qword ptr [esp]
    40dea2: call 0x4cad50
    40dea7: fmul qword ptr [0x887050]
    40dead: add esp, 8
    40deb0: fmul qword ptr [0x7e1738]
- 0x40df4b bytes=e8b07f3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40df28: add esp, 0xc
    40df2b: ret 
    40df2c: nop 
    40df2d: nop 
    40df2e: nop 
    40df2f: nop 
    40df30: push ecx
    40df31: mov eax, dword ptr [0x887270]
    40df36: lea ecx, [eax*4]
    40df3d: mov dword ptr [esp], ecx
    40df41: fild dword ptr [esp]
    40df45: fadd qword ptr [0x7e1738]
- 0x40e676 bytes=e885783b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40e64c: nop 
    40e64d: nop 
    40e64e: nop 
    40e64f: nop 
    40e650: fld qword ptr [0x887278]
    40e656: fsub qword ptr [0x887290]
    40e65c: sub esp, 8
    40e65f: fstp qword ptr [esp]
    40e662: call 0x4cad50
    40e667: fmul qword ptr [0x887288]
    40e66d: add esp, 8
    40e670: fmul qword ptr [0x7e1738]
- 0x40e70b bytes=e8f0773b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40e6e8: add esp, 0xc
    40e6eb: ret 
    40e6ec: nop 
    40e6ed: nop 
    40e6ee: nop 
    40e6ef: nop 
    40e6f0: push ecx
    40e6f1: mov eax, dword ptr [0x8872f8]
    40e6f6: lea ecx, [eax*4]
    40e6fd: mov dword ptr [esp], ecx
    40e701: fild dword ptr [esp]
    40e705: fadd qword ptr [0x7e1738]
- 0x40ed26 bytes=e8d5713b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40ecfc: nop 
    40ecfd: nop 
    40ecfe: nop 
    40ecff: nop 
    40ed00: fld qword ptr [0x887370]
    40ed06: fsub qword ptr [0x8873b0]
    40ed0c: sub esp, 8
    40ed0f: fstp qword ptr [esp]
    40ed12: call 0x4cad50
    40ed17: fmul qword ptr [0x8873a8]
    40ed1d: add esp, 8
    40ed20: fmul qword ptr [0x7e1738]
- 0x40edbb bytes=e840713b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40ed98: add esp, 0xc
    40ed9b: ret 
    40ed9c: nop 
    40ed9d: nop 
    40ed9e: nop 
    40ed9f: nop 
    40eda0: push ecx
    40eda1: mov eax, dword ptr [0x887400]
    40eda6: lea ecx, [eax*4]
    40edad: mov dword ptr [esp], ecx
    40edb1: fild dword ptr [esp]
    40edb5: fadd qword ptr [0x7e1738]
- 0x40f396 bytes=e8656b3b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40f36c: nop 
    40f36d: nop 
    40f36e: nop 
    40f36f: nop 
    40f370: fld qword ptr [0x887480]
    40f376: fsub qword ptr [0x887498]
    40f37c: sub esp, 8
    40f37f: fstp qword ptr [esp]
    40f382: call 0x4cad50
    40f387: fmul qword ptr [0x887490]
    40f38d: add esp, 8
    40f390: fmul qword ptr [0x7e1738]
- 0x40f42b bytes=e8d06a3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40f408: add esp, 0xc
    40f40b: ret 
    40f40c: nop 
    40f40d: nop 
    40f40e: nop 
    40f40f: nop 
    40f410: push ecx
    40f411: mov eax, dword ptr [0x887500]
    40f416: lea ecx, [eax*4]
    40f41d: mov dword ptr [esp], ecx
    40f421: fild dword ptr [esp]
    40f425: fadd qword ptr [0x7e1738]
- 0x40fa36 bytes=e8c5643b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    40fa0c: nop 
    40fa0d: nop 
    40fa0e: nop 
    40fa0f: nop 
    40fa10: fld qword ptr [0x887508]
    40fa16: fsub qword ptr [0x887520]
    40fa1c: sub esp, 8
    40fa1f: fstp qword ptr [esp]
    40fa22: call 0x4cad50
    40fa27: fmul qword ptr [0x887518]
    40fa2d: add esp, 8
    40fa30: fmul qword ptr [0x7e1738]
- 0x40facb bytes=e830643b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    40faa8: add esp, 0xc
    40faab: ret 
    40faac: nop 
    40faad: nop 
    40faae: nop 
    40faaf: nop 
    40fab0: push ecx
    40fab1: mov eax, dword ptr [0x887590]
    40fab6: lea ecx, [eax*4]
    40fabd: mov dword ptr [esp], ecx
    40fac1: fild dword ptr [esp]
    40fac5: fadd qword ptr [0x7e1738]
- 0x410056 bytes=e8a55e3b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    41002c: nop 
    41002d: nop 
    41002e: nop 
    41002f: nop 
    410030: fld qword ptr [0x887648]
    410036: fsub qword ptr [0x887670]
    41003c: sub esp, 8
    41003f: fstp qword ptr [esp]
    410042: call 0x4cad50
    410047: fmul qword ptr [0x887668]
    41004d: add esp, 8
    410050: fmul qword ptr [0x7e1738]
- 0x4100eb bytes=e8105e3b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4100c8: add esp, 0xc
    4100cb: ret 
    4100cc: nop 
    4100cd: nop 
    4100ce: nop 
    4100cf: nop 
    4100d0: push ecx
    4100d1: mov eax, dword ptr [0x8876c0]
    4100d6: lea ecx, [eax*4]
    4100dd: mov dword ptr [esp], ecx
    4100e1: fild dword ptr [esp]
    4100e5: fadd qword ptr [0x7e1738]
- 0x410706 bytes=e8f5573b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4106dc: nop 
    4106dd: nop 
    4106de: nop 
    4106df: nop 
    4106e0: fld qword ptr [0x8876c8]
    4106e6: fsub qword ptr [0x8876e0]
    4106ec: sub esp, 8
    4106ef: fstp qword ptr [esp]
    4106f2: call 0x4cad50
    4106f7: fmul qword ptr [0x8876d8]
    4106fd: add esp, 8
    410700: fmul qword ptr [0x7e1738]
- 0x41079b bytes=e860573b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    410778: add esp, 0xc
    41077b: ret 
    41077c: nop 
    41077d: nop 
    41077e: nop 
    41077f: nop 
    410780: push ecx
    410781: mov eax, dword ptr [0x887730]
    410786: lea ecx, [eax*4]
    41078d: mov dword ptr [esp], ecx
    410791: fild dword ptr [esp]
    410795: fadd qword ptr [0x7e1738]
- 0x411fb8 bytes=e8433f3b00 call 0x7c5f00 形态=[fld] 前序(12条):
    411f8b: call dword ptr [0x88776c]
    411f91: mov eax, dword ptr [edi]
    411f93: add esp, 8
    411f96: mov dword ptr [esi + 0x44], ebp
    411f99: mov dword ptr [esi + 0x9c], ebp
    411f9f: mov dword ptr [esi + 0x94], ebp
    411fa5: mov ecx, dword ptr [eax]
    411fa7: push ebp
    411fa8: push eax
    411fa9: call dword ptr [ecx + 0x34]
    411fac: fld dword ptr [0xa8eb9c]
    411fb2: fmul dword ptr [0x7e2220]
- 0x412088 bytes=e8733e3b00 call 0x7c5f00 形态=[fld] 前序(12条):
    412054: mov edx, dword ptr [ebp + 4]
    412057: mov dword ptr [esp + 0x24], 0
    41205f: mov dword ptr [esp + 0x20], edx
    412063: fild qword ptr [esp + 0x20]
    412067: fld dword ptr [0xa8eb9c]
    41206d: fmul dword ptr [0x7e2224]
    412073: fcompp 
    412075: fnstsw ax
    412077: test ah, 0x40
    41207a: jne 0x4120aa
    41207c: fld dword ptr [0xa8eb9c]
    412082: fmul dword ptr [0x7e2220]
- 0x412756 bytes=e8a5373b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    41272c: nop 
    41272d: nop 
    41272e: nop 
    41272f: nop 
    412730: fld qword ptr [0x887838]
    412736: fsub qword ptr [0x887860]
    41273c: sub esp, 8
    41273f: fstp qword ptr [esp]
    412742: call 0x4cad50
    412747: fmul qword ptr [0x887858]
    41274d: add esp, 8
    412750: fmul qword ptr [0x7e1738]
- 0x4127eb bytes=e810373b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4127c8: add esp, 0xc
    4127cb: ret 
    4127cc: nop 
    4127cd: nop 
    4127ce: nop 
    4127cf: nop 
    4127d0: push ecx
    4127d1: mov eax, dword ptr [0x889e48]
    4127d6: lea ecx, [eax*4]
    4127dd: mov dword ptr [esp], ecx
    4127e1: fild dword ptr [esp]
    4127e5: fadd qword ptr [0x7e1738]
- 0x413bb6 bytes=e845233b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    413b8c: nop 
    413b8d: nop 
    413b8e: nop 
    413b8f: nop 
    413b90: fld qword ptr [0x889e50]
    413b96: fsub qword ptr [0x889e78]
    413b9c: sub esp, 8
    413b9f: fstp qword ptr [esp]
    413ba2: call 0x4cad50
    413ba7: fmul qword ptr [0x889e70]
    413bad: add esp, 8
    413bb0: fmul qword ptr [0x7e1738]
- 0x413c4b bytes=e8b0223b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    413c28: add esp, 0xc
    413c2b: ret 
    413c2c: nop 
    413c2d: nop 
    413c2e: nop 
    413c2f: nop 
    413c30: push ecx
    413c31: mov eax, dword ptr [0x889ec8]
    413c36: lea ecx, [eax*4]
    413c3d: mov dword ptr [esp], ecx
    413c41: fild dword ptr [esp]
    413c45: fadd qword ptr [0x7e1738]
- 0x414ac2 bytes=e839143b00 call 0x7c5f00 形态=[fld] 前序(12条):
    414a9c: push -1
    414a9e: push esi
    414a9f: call 0x6ea870
    414aa4: mov eax, dword ptr [esi]
    414aa6: push 1
    414aa8: push 0
    414aaa: mov ecx, esi
    414aac: call dword ptr [eax + 0x484]
    414ab2: mov ecx, esi
    414ab4: call 0x5b3a00
    414ab9: fld qword ptr [eax + 0x10]
    414abc: fmul qword ptr [0x7e27f8]
- 0x41526a bytes=e8910c3b00 call 0x7c5f00 形态=[fld] 前序(12条):
    41523f: call dword ptr [eax + 0x48]
    415242: cmp edi, dword ptr [eax]
    415244: jne 0x415290
    415246: cmp ebp, dword ptr [eax + 4]
    415249: jne 0x415290
    41524b: cmp ebx, dword ptr [eax + 8]
    41524e: jne 0x415290
    415250: mov dword ptr [esi + 0xbc], 3
    41525a: mov ecx, esi
    41525c: call 0x5b3a00
    415261: fld qword ptr [eax + 0x10]
    415264: fmul qword ptr [0x7e27f8]
- 0x415d38 bytes=e8c3013b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    415d09: fild dword ptr [esp + 0x10]
    415d0d: fmul qword ptr [0x7e2810]
    415d13: fstp qword ptr [esp + 0x18]
    415d17: fild dword ptr [esp + 0x28]
    415d1b: mov ebp, dword ptr [esp + 0x1c]
    415d1f: mov edx, dword ptr [esp + 0x18]
    415d23: push ebp
    415d24: push edx
    415d25: fstp qword ptr [esp + 0x18]
    415d29: call 0x4cacb0
    415d2e: fmul qword ptr [0x7e2808]
    415d34: fsubr qword ptr [esp + 0x18]
- 0x415d59 bytes=e8a2013b00 call 0x7c5f00 形态=[none] 前序(12条):
    415d29: call 0x4cacb0
    415d2e: fmul qword ptr [0x7e2808]
    415d34: fsubr qword ptr [esp + 0x18]
    415d38: call 0x7c5f00
    415d3d: mov dword ptr [esp + 0x18], eax
    415d41: mov eax, dword ptr [esp + 0x20]
    415d45: push ebp
    415d46: push eax
    415d47: call 0x4cad00
    415d4c: fmul qword ptr [0x7e2808]
    415d52: add esp, 0x10
    415d55: fiadd dword ptr [esp + 0x24]
- 0x41617c bytes=e87ffd3a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    416148: mov edx, dword ptr [esp + 0x64]
    41614c: fstp qword ptr [esp + 0x80]
    416153: fld qword ptr [esp + 0x60]
    416157: fchs 
    416159: fstp qword ptr [esp]
    41615c: mov dword ptr [esp + 0x70], eax
    416160: mov dword ptr [esp + 0x74], ecx
    416164: mov dword ptr [esp + 0x7c], edx
    416168: call 0x4cae30
    41616d: fsub qword ptr [0x7e2820]
    416173: add esp, 0x10
    416176: fmul qword ptr [0x7e2818]
- 0x416214 bytes=e8e7fc3a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4161e8: fstp qword ptr [esi + 8]
    4161eb: call 0x41c350
    4161f0: mov ecx, dword ptr [esp + 0x74]
    4161f4: mov edx, dword ptr [esp + 0x70]
    4161f8: sub esp, 8
    4161fb: fstp qword ptr [esp]
    4161fe: push ecx
    4161ff: push edx
    416200: call 0x4cae30
    416205: fsub qword ptr [0x7e2820]
    41620b: add esp, 0x10
    41620e: fmul qword ptr [0x7e2818]
- 0x416723 bytes=e8d8f73a00 call 0x7c5f00 形态=[fld] 前序(12条):
    4166fb: mov eax, dword ptr [esi + 0x5a4]
    416701: test eax, eax
    416703: jne 0x416748
    416705: mov eax, dword ptr [esi]
    416707: push 1
    416709: push 0
    41670b: mov ecx, esi
    41670d: call dword ptr [eax + 0x484]
    416713: mov ecx, esi
    416715: call 0x5b3a00
    41671a: fld qword ptr [eax + 0x10]
    41671d: fmul qword ptr [0x7e27f8]
- 0x416dad bytes=e84ef13a00 call 0x7c5f00 形态=[fld] 前序(12条):
    416d82: push 0x817edc
    416d87: call 0x4068e0
    416d8c: add esp, 4
    416d8f: mov eax, dword ptr [esi]
    416d91: push 1
    416d93: push 0
    416d95: mov ecx, esi
    416d97: call dword ptr [eax + 0x484]
    416d9d: mov ecx, esi
    416d9f: call 0x5b3a00
    416da4: fld qword ptr [eax + 0x10]
    416da7: fmul qword ptr [0x7e27f8]
- 0x41734a bytes=e8b1eb3a00 call 0x7c5f00 形态=[fld] 前序(12条):
    417322: mov eax, dword ptr [esi + 0x5a4]
    417328: test eax, eax
    41732a: jne 0x41736f
    41732c: mov eax, dword ptr [esi]
    41732e: push 1
    417330: push 0
    417332: mov ecx, esi
    417334: call dword ptr [eax + 0x484]
    41733a: mov ecx, esi
    41733c: call 0x5b3a00
    417341: fld qword ptr [eax + 0x10]
    417344: fmul qword ptr [0x7e27f8]
- 0x417524 bytes=e8d7e93a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    417503: fild dword ptr [esp + 0x30]
    417507: mov dword ptr [esp + 0x38], ebp
    41750b: fld st(0)
    41750d: fmul st(1)
    41750f: fld st(2)
    417511: fmul st(3)
    417513: faddp st(1)
    417515: fstp qword ptr [esp]
    417518: fstp st(0)
    41751a: fstp st(0)
    41751c: call 0x4cac40
    417521: add esp, 8
- 0x418271 bytes=e88adc3a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    418246: fild dword ptr [edi]
    418248: sub esp, 8
    41824b: sub esp, 8
    41824e: fisub dword ptr [eax]
    418250: fstp qword ptr [esp + 8]
    418254: fild dword ptr [eax + 4]
    418257: fisub dword ptr [edi + 4]
    41825a: fstp qword ptr [esp]
    41825d: call 0x4cae30
    418262: fsub qword ptr [0x7e2820]
    418268: add esp, 0x10
    41826b: fmul qword ptr [0x7e2818]
- 0x418d2d bytes=e8ced13a00 call 0x7c5f00 形态=[fld] 前序(12条):
    418d07: mov eax, 1
    418d0c: pop edi
    418d0d: pop esi
    418d0e: pop ebp
    418d0f: pop ebx
    418d10: add esp, 0xc8
    418d16: ret 
    418d17: mov dword ptr [esi + 0xbc], ebp
    418d1d: mov ecx, esi
    418d1f: call 0x5b3a00
    418d24: fld qword ptr [eax + 0x10]
    418d27: fmul qword ptr [0x7e27f8]
- 0x418fbc bytes=e83fcf3a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    418f8d: sub edx, 0x3fff
    418f93: mov dword ptr [esp + 0x20], edx
    418f97: fild dword ptr [esp + 0x20]
    418f9b: fmul qword ptr [0x7e2810]
    418fa1: fstp qword ptr [esp + 0x20]
    418fa5: mov esi, dword ptr [esp + 0x24]
    418fa9: mov edi, dword ptr [esp + 0x20]
    418fad: push esi
    418fae: push edi
    418faf: call 0x4cacb0
    418fb4: fmul qword ptr [esp + 0x38]
    418fb8: fsubr qword ptr [esp + 0x40]
- 0x418fd5 bytes=e826cf3a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    418fae: push edi
    418faf: call 0x4cacb0
    418fb4: fmul qword ptr [esp + 0x38]
    418fb8: fsubr qword ptr [esp + 0x40]
    418fbc: call 0x7c5f00
    418fc1: push esi
    418fc2: push edi
    418fc3: mov ebx, eax
    418fc5: call 0x4cad00
    418fca: fmul qword ptr [esp + 0x40]
    418fce: add esp, 0x10
    418fd1: fadd qword ptr [esp + 0x40]
- 0x4198fb bytes=e800c63a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4198cc: sub edx, 0x3fff
    4198d2: mov dword ptr [esp + 0x30], edx
    4198d6: fild dword ptr [esp + 0x30]
    4198da: fmul qword ptr [0x7e2810]
    4198e0: fstp qword ptr [esp + 0x30]
    4198e4: mov edi, dword ptr [esp + 0x34]
    4198e8: mov ebx, dword ptr [esp + 0x30]
    4198ec: push edi
    4198ed: push ebx
    4198ee: call 0x4cacb0
    4198f3: fmul qword ptr [esp + 0x50]
    4198f7: fsubr qword ptr [esp + 0x58]
- 0x419914 bytes=e8e7c53a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4198ed: push ebx
    4198ee: call 0x4cacb0
    4198f3: fmul qword ptr [esp + 0x50]
    4198f7: fsubr qword ptr [esp + 0x58]
    4198fb: call 0x7c5f00
    419900: push edi
    419901: push ebx
    419902: mov esi, eax
    419904: call 0x4cad00
    419909: fmul qword ptr [esp + 0x58]
    41990d: add esp, 0x10
    419910: fadd qword ptr [esp + 0x60]
- 0x419a2e bytes=e8cdc43a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    419a0e: fild dword ptr [esp + 0x40]
    419a12: fld st(0)
    419a14: fmul st(1)
    419a16: fld st(2)
    419a18: fmul st(3)
    419a1a: sub esp, 8
    419a1d: faddp st(1)
    419a1f: fstp qword ptr [esp]
    419a22: fstp st(0)
    419a24: fstp st(0)
    419a26: call 0x4cac40
    419a2b: add esp, 8
- 0x41a465 bytes=e896ba3a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    41a448: fld st(2)
    41a44a: fmul st(3)
    41a44c: faddp st(1)
    41a44e: fld st(3)
    41a450: fmul st(4)
    41a452: faddp st(1)
    41a454: fstp qword ptr [esp]
    41a457: fstp st(0)
    41a459: fstp st(0)
    41a45b: fstp st(0)
    41a45d: call 0x4cac40
    41a462: add esp, 8
- 0x41a622 bytes=e8d9b83a00 call 0x7c5f00 形态=[fld] 前序(12条):
    41a5f9: test eax, eax
    41a5fb: je 0x41a612
    41a5fd: mov eax, dword ptr [esi]
    41a5ff: push 0
    41a601: push 2
    41a603: mov ecx, esi
    41a605: mov byte ptr [esi + 0x6d4], 1
    41a60c: call dword ptr [eax + 0x1e8]
    41a612: mov ecx, esi
    41a614: call 0x5b3a00
    41a619: fld qword ptr [eax + 0x10]
    41a61c: fmul qword ptr [0x7e27f8]
- 0x41a906 bytes=e8f5b53a00 call 0x7c5f00 形态=[fld] 前序(12条):
    41a8e2: call 0x50b730
    41a8e7: test al, al
    41a8e9: je 0x41a929
    41a8eb: mov edx, dword ptr [esi]
    41a8ed: mov ecx, esi
    41a8ef: call dword ptr [edx + 0x54]
    41a8f2: test al, al
    41a8f4: jne 0x41a929
    41a8f6: mov ecx, esi
    41a8f8: call 0x5b3a00
    41a8fd: fld qword ptr [eax + 0x10]
    41a900: fmul qword ptr [0x7e27f8]
- 0x41b0ae bytes=e84dae3a00 call 0x7c5f00 形态=[none] 前序(12条):
    41b089: movsx edx, word ptr [eax + 2]
    41b08d: mov eax, dword ptr [esi]
    41b08f: lea ecx, [esp + 0x3c]
    41b093: push edx
    41b094: push ecx
    41b095: mov ecx, esi
    41b097: call dword ptr [eax + 0x1b8]
    41b09d: movsx edx, word ptr [eax]
    41b0a0: push edx
    41b0a1: mov ecx, esi
    41b0a3: call 0x5f5c60
    41b0a8: fmul qword ptr [0x7e1710]
- 0x41b3bb bytes=e840ab3a00 call 0x7c5f00 形态=[none] 前序(12条):
    41b391: mov edx, dword ptr [esi]
    41b393: lea eax, [esp + 0x28]
    41b397: push edi
    41b398: push eax
    41b399: mov ecx, esi
    41b39b: call dword ptr [edx + 0xd8]
    41b3a1: test al, al
    41b3a3: je 0x41b400
    41b3a5: fild dword ptr [esp + 0x20]
    41b3a9: mov edi, dword ptr [esi + 0x6c4]
    41b3af: fimul dword ptr [edi + 0xa0]
    41b3b5: fmul qword ptr [0x7e1740]
- 0x41bc7e bytes=e87da23a00 call 0x7c5f00 形态=[none] 前序(12条):
    41bc55: test al, al
    41bc57: je 0x41bc62
    41bc59: mov eax, dword ptr [esi + 0x64]
    41bc5c: mov dword ptr [esp + 8], eax
    41bc60: jmp 0x41bc72
    41bc62: mov ecx, dword ptr [esi + 0x6bc]
    41bc68: mov edx, dword ptr [ecx + 0xa0]
    41bc6e: mov dword ptr [esp + 8], edx
    41bc72: fild dword ptr [esp + 8]
    41bc76: push ebx
    41bc77: push ebp
    41bc78: fmul dword ptr [edi + 0xf64]
- 0x41c32e bytes=e8cd9b3a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    41c307: fstp qword ptr [esp + 0xc]
    41c30b: mov eax, dword ptr [esp + 0x10]
    41c30f: mov ecx, dword ptr [esp + 0xc]
    41c313: push eax
    41c314: mov eax, dword ptr [esi + 0x10]
    41c317: push ecx
    41c318: push edx
    41c319: push eax
    41c31a: call 0x4cae30
    41c31f: fsub qword ptr [0x7e2820]
    41c325: add esp, 0x18
    41c328: fmul qword ptr [0x7e2818]
- 0x41c796 bytes=e865973a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    41c76c: nop 
    41c76d: nop 
    41c76e: nop 
    41c76f: nop 
    41c770: fld qword ptr [0x889ed0]
    41c776: fsub qword ptr [0x889ef8]
    41c77c: sub esp, 8
    41c77f: fstp qword ptr [esp]
    41c782: call 0x4cad50
    41c787: fmul qword ptr [0x889ef0]
    41c78d: add esp, 8
    41c790: fmul qword ptr [0x7e1738]
- 0x41c82b bytes=e8d0963a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    41c808: add esp, 0xc
    41c80b: ret 
    41c80c: nop 
    41c80d: nop 
    41c80e: nop 
    41c80f: nop 
    41c810: push ecx
    41c811: mov eax, dword ptr [0x889f58]
    41c816: lea ecx, [eax*4]
    41c81d: mov dword ptr [esp], ecx
    41c821: fild dword ptr [esp]
    41c825: fadd qword ptr [0x7e1738]
- 0x41d166 bytes=e8958d3a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    41d13c: nop 
    41d13d: nop 
    41d13e: nop 
    41d13f: nop 
    41d140: fld qword ptr [0x889f68]
    41d146: fsub qword ptr [0x889f90]
    41d14c: sub esp, 8
    41d14f: fstp qword ptr [esp]
    41d152: call 0x4cad50
    41d157: fmul qword ptr [0x889f88]
    41d15d: add esp, 8
    41d160: fmul qword ptr [0x7e1738]
- 0x41d1fb bytes=e8008d3a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    41d1d8: add esp, 0xc
    41d1db: ret 
    41d1dc: nop 
    41d1dd: nop 
    41d1de: nop 
    41d1df: nop 
    41d1e0: push ecx
    41d1e1: mov eax, dword ptr [0x889ff8]
    41d1e6: lea ecx, [eax*4]
    41d1ed: mov dword ptr [esp], ecx
    41d1f1: fild dword ptr [esp]
    41d1f5: fadd qword ptr [0x7e1738]
- 0x41e256 bytes=e8a57c3a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    41e22c: nop 
    41e22d: nop 
    41e22e: nop 
    41e22f: nop 
    41e230: fld qword ptr [0x88a000]
    41e236: fsub qword ptr [0x88a028]
    41e23c: sub esp, 8
    41e23f: fstp qword ptr [esp]
    41e242: call 0x4cad50
    41e247: fmul qword ptr [0x88a020]
    41e24d: add esp, 8
    41e250: fmul qword ptr [0x7e1738]
- 0x41e2eb bytes=e8107c3a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    41e2c8: add esp, 0xc
    41e2cb: ret 
    41e2cc: nop 
    41e2cd: nop 
    41e2ce: nop 
    41e2cf: nop 
    41e2d0: push ecx
    41e2d1: mov eax, dword ptr [0x88a078]
    41e2d6: lea ecx, [eax*4]
    41e2dd: mov dword ptr [esp], ecx
    41e2e1: fild dword ptr [esp]
    41e2e5: fadd qword ptr [0x7e1738]
- 0x41f89b bytes=e860663a00 call 0x7c5f00 形态=[none] 前序(12条):
    41f87b: inc edi
    41f87c: cmp al, bl
    41f87e: jne 0x41f81e
    41f880: push 0x817f70
    41f885: push ebx
    41f886: call 0x7c9cc2
    41f88b: add esp, 8
    41f88e: cmp eax, ebx
    41f890: je 0x41f8b2
    41f892: push eax
    41f893: call 0x7c9d66
    41f898: add esp, 4
- 0x41f8cd bytes=e82e663a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    41f8a4: mov dword ptr [esp + 0x18], ebx
    41f8a8: fild qword ptr [esp + 0x14]
    41f8ac: fstp qword ptr [ebp + 0xb8]
    41f8b2: push 0x817f70
    41f8b7: push ebx
    41f8b8: call 0x7c9cc2
    41f8bd: add esp, 8
    41f8c0: cmp eax, ebx
    41f8c2: je 0x41f8e4
    41f8c4: push eax
    41f8c5: call 0x7c9d66
    41f8ca: add esp, 4
- 0x41f8ff bytes=e8fc653a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    41f8d6: mov dword ptr [esp + 0x18], ebx
    41f8da: fild qword ptr [esp + 0x14]
    41f8de: fstp qword ptr [ebp + 0xc0]
    41f8e4: push 0x817f70
    41f8e9: push ebx
    41f8ea: call 0x7c9cc2
    41f8ef: add esp, 8
    41f8f2: cmp eax, ebx
    41f8f4: je 0x41f916
    41f8f6: push eax
    41f8f7: call 0x7c9d66
    41f8fc: add esp, 4
- 0x4207e6 bytes=e815573a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4207bc: nop 
    4207bd: nop 
    4207be: nop 
    4207bf: nop 
    4207c0: fld qword ptr [0x88a0a0]
    4207c6: fsub qword ptr [0x88a0c8]
    4207cc: sub esp, 8
    4207cf: fstp qword ptr [esp]
    4207d2: call 0x4cad50
    4207d7: fmul qword ptr [0x88a0c0]
    4207dd: add esp, 8
    4207e0: fmul qword ptr [0x7e1738]
- 0x42087b bytes=e880563a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    420858: add esp, 0xc
    42085b: ret 
    42085c: nop 
    42085d: nop 
    42085e: nop 
    42085f: nop 
    420860: push ecx
    420861: mov eax, dword ptr [0x89a130]
    420866: lea ecx, [eax*4]
    42086d: mov dword ptr [esp], ecx
    420871: fild dword ptr [esp]
    420875: fadd qword ptr [0x7e1738]
- 0x421da6 bytes=e855413a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    421d7c: nop 
    421d7d: nop 
    421d7e: nop 
    421d7f: nop 
    421d80: fld qword ptr [0x89a138]
    421d86: fsub qword ptr [0x89a168]
    421d8c: sub esp, 8
    421d8f: fstp qword ptr [esp]
    421d92: call 0x4cad50
    421d97: fmul qword ptr [0x89a158]
    421d9d: add esp, 8
    421da0: fmul qword ptr [0x7e1738]
- 0x421e3b bytes=e8c0403a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    421e18: add esp, 0xc
    421e1b: ret 
    421e1c: nop 
    421e1d: nop 
    421e1e: nop 
    421e1f: nop 
    421e20: push ecx
    421e21: mov eax, dword ptr [0x89a1c0]
    421e26: lea ecx, [eax*4]
    421e2d: mov dword ptr [esp], ecx
    421e31: fild dword ptr [esp]
    421e35: fadd qword ptr [0x7e1738]
- 0x42233c bytes=e8bf3b3a00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4222ff: mov edx, dword ptr [0xa8b230]
    422305: lea ecx, [edx + 0x218]
    42230b: call 0x65c780
    422310: mov dword ptr [esp + 0xc], eax
    422314: mov eax, dword ptr [0xa8b230]
    422319: lea ecx, [eax + 0x218]
    42231f: call 0x65c780
    422324: mov dword ptr [esp + 0x10], eax
    422328: mov eax, dword ptr [esi + 0xc8]
    42232e: fld qword ptr [eax + 0x318]
    422334: fld qword ptr [eax + 0x328]
    42233a: fadd st(0), st(0)
- 0x4223f4 bytes=e8073b3a00 call 0x7c5f00 形态=[fld] 前序(12条):
    4223d3: cdq 
    4223d4: xor eax, edx
    4223d6: sub eax, edx
    4223d8: mov edx, 0x46
    4223dd: sub edx, eax
    4223df: mov eax, dword ptr [ebp + 0xc]
    4223e2: mov dword ptr [esp + 0x10], edx
    4223e6: fild dword ptr [esp + 0x10]
    4223ea: fild dword ptr [eax]
    4223ec: fld st(1)
    4223ee: fmul dword ptr [esp + 0x18]
    4223f2: fsubp st(1)
- 0x42240b bytes=e8f03a3a00 call 0x7c5f00 形态=[fld] 前序(12条):
    4223e6: fild dword ptr [esp + 0x10]
    4223ea: fild dword ptr [eax]
    4223ec: fld st(1)
    4223ee: fmul dword ptr [esp + 0x18]
    4223f2: fsubp st(1)
    4223f4: call 0x7c5f00
    4223f9: mov ecx, dword ptr [ebp + 0xc]
    4223fc: mov dword ptr [esp + 0x30], eax
    422400: fild dword ptr [ecx + 4]
    422403: fld st(1)
    422405: fmul dword ptr [esp + 0x1c]
    422409: fsubp st(1)
- 0x422422 bytes=e8d93a3a00 call 0x7c5f00 形态=[fld] 前序(12条):
    4223fc: mov dword ptr [esp + 0x30], eax
    422400: fild dword ptr [ecx + 4]
    422403: fld st(1)
    422405: fmul dword ptr [esp + 0x1c]
    422409: fsubp st(1)
    42240b: call 0x7c5f00
    422410: mov edx, dword ptr [ebp + 0xc]
    422413: mov dword ptr [esp + 0x34], eax
    422417: fild dword ptr [edx + 8]
    42241a: fxch st(1)
    42241c: fmul dword ptr [esp + 0x20]
    422420: fsubp st(1)
- 0x422590 bytes=e86b393a00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    422557: mov ebx, eax
    422559: mov eax, dword ptr [0xa8b230]
    42255e: lea ecx, [eax + 0x218]
    422564: call 0x65c780
    422569: mov ecx, dword ptr [0xa8b230]
    42256f: mov dword ptr [esp + 0x10], eax
    422573: add ecx, 0x218
    422579: call 0x65c780
    42257e: mov edi, dword ptr [esi + 0xc8]
    422584: mov dword ptr [esp + 0xc], eax
    422588: fld qword ptr [edi + 0x328]
    42258e: fadd st(0), st(0)
- 0x4225d0 bytes=e82b393a00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4225a5: idiv ecx
    4225a7: mov eax, ebx
    4225a9: mov dword ptr [esp + 0x10], edx
    4225ad: fild dword ptr [esp + 0x10]
    4225b1: cdq 
    4225b2: fsub qword ptr [edi + 0x328]
    4225b8: fld qword ptr [edi + 0x320]
    4225be: fsub qword ptr [edi + 0x318]
    4225c4: mov ebx, eax
    4225c6: xor ebx, edx
    4225c8: fadd qword ptr [0x7e1718]
    4225ce: sub ebx, edx
- 0x423a4c bytes=e8af243a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423a29: mov ebx, dword ptr [ebp + 0xc8]
    423a2f: xor esi, edx
    423a31: mov eax, ecx
    423a33: sub esi, edx
    423a35: cdq 
    423a36: xor eax, edx
    423a38: sub eax, edx
    423a3a: add esi, eax
    423a3c: mov eax, dword ptr [ebx + 0x334]
    423a42: cmp esi, eax
    423a44: jg 0x423a83
    423a46: fld qword ptr [ebx + 0x2a8]
- 0x423e2c bytes=e8cf203a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423e06: mov ecx, dword ptr [eax]
    423e08: mov dword ptr [esp + 0x2c], ecx
    423e0c: mov edx, dword ptr [eax + 4]
    423e0f: mov dword ptr [esp + 0x30], edx
    423e13: mov eax, dword ptr [eax + 8]
    423e16: mov dword ptr [esp + 0x34], eax
    423e1a: call 0x7c8e17
    423e1f: mov edi, eax
    423e21: add esp, 4
    423e24: test edi, edi
    423e26: je 0x423e75
    423e28: fld dword ptr [esp + 0x28]
- 0x423e39 bytes=e8c2203a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423e0f: mov dword ptr [esp + 0x30], edx
    423e13: mov eax, dword ptr [eax + 8]
    423e16: mov dword ptr [esp + 0x34], eax
    423e1a: call 0x7c8e17
    423e1f: mov edi, eax
    423e21: add esp, 4
    423e24: test edi, edi
    423e26: je 0x423e75
    423e28: fld dword ptr [esp + 0x28]
    423e2c: call 0x7c5f00
    423e31: fld dword ptr [esp + 0x2c]
    423e35: mov dword ptr [esp + 0x3c], eax
- 0x423e46 bytes=e8b5203a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423e1a: call 0x7c8e17
    423e1f: mov edi, eax
    423e21: add esp, 4
    423e24: test edi, edi
    423e26: je 0x423e75
    423e28: fld dword ptr [esp + 0x28]
    423e2c: call 0x7c5f00
    423e31: fld dword ptr [esp + 0x2c]
    423e35: mov dword ptr [esp + 0x3c], eax
    423e39: call 0x7c5f00
    423e3e: fld dword ptr [esp + 0x30]
    423e42: mov dword ptr [esp + 0x40], eax
- 0x423e94 bytes=e867203a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423e6c: push ecx
    423e6d: push eax
    423e6e: mov ecx, edi
    423e70: call 0x421ea0
    423e75: mov eax, dword ptr [esi + 0xc8]
    423e7b: push 0
    423e7d: push 1
    423e7f: lea edi, [esi + 0x128]
    423e85: mov ecx, dword ptr [eax + 0x330]
    423e8b: fld qword ptr [eax + 0x2a8]
    423e91: push ecx
    423e92: push 0
- 0x423ec6 bytes=e835203a00 call 0x7c5f00 形态=[fld] 前序(12条):
    423e9d: mov ecx, edi
    423e9f: push edx
    423ea0: mov ebp, eax
    423ea2: call 0x4399a0
    423ea7: mov ecx, eax
    423ea9: mov edx, ebp
    423eab: call 0x489280
    423eb0: mov eax, dword ptr [esi + 0xc8]
    423eb6: push 0
    423eb8: push 0
    423eba: fld qword ptr [eax + 0x2a8]
    423ec0: mov ebp, dword ptr [eax + 0x330]
- 0x424046 bytes=e8b51e3a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    424022: fmul st(1)
    424024: fstp qword ptr [esp + 0x28]
    424028: fstp st(0)
    42402a: fild dword ptr [esp + 0x18]
    42402e: sub esp, 8
    424031: fld st(0)
    424033: fmul st(1)
    424035: fadd qword ptr [esp + 0x30]
    424039: fstp qword ptr [esp]
    42403c: fstp st(0)
    42403e: call 0x4cac40
    424043: add esp, 8
- 0x4245b2 bytes=e849193a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    424575: fld qword ptr [ecx + 0x2a8]
    42457b: fadd qword ptr [esi + 0x188]
    424581: fstp qword ptr [esi + 0x188]
    424587: fld qword ptr [esi + 0x188]
    42458d: fcomp qword ptr [0x7e1718]
    424593: fnstsw ax
    424595: test ah, 1
    424598: jne 0x42465d
    42459e: mov al, byte ptr [esi + 0x198]
    4245a4: test al, al
    4245a6: jne 0x42465d
    4245ac: fld qword ptr [esi + 0x188]
- 0x42596b bytes=e890053a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    42593c: fild dword ptr [esp + 0x10]
    425940: fmul qword ptr [0x7e2810]
    425946: fstp qword ptr [esp + 0x18]
    42594a: fild dword ptr [esp + 0x34]
    42594e: mov eax, dword ptr [esp + 0x1c]
    425952: mov ecx, dword ptr [esp + 0x18]
    425956: push eax
    425957: push ecx
    425958: fstp qword ptr [esp + 0x18]
    42595c: call 0x4cacb0
    425961: fmul qword ptr [0x7e3578]
    425967: fsubr qword ptr [esp + 0x18]
- 0x425990 bytes=e86b053a00 call 0x7c5f00 形态=[none] 前序(12条):
    425961: fmul qword ptr [0x7e3578]
    425967: fsubr qword ptr [esp + 0x18]
    42596b: call 0x7c5f00
    425970: mov edx, dword ptr [esp + 0x24]
    425974: mov dword ptr [esp + 0x18], eax
    425978: mov eax, dword ptr [esp + 0x20]
    42597c: push edx
    42597d: push eax
    42597e: call 0x4cad00
    425983: fmul qword ptr [0x7e3578]
    425989: add esp, 0x10
    42598c: fiadd dword ptr [esp + 0x30]
- 0x425c7e bytes=e87d023a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    425c4f: fild dword ptr [esp + 0x10]
    425c53: sub esp, 8
    425c56: sub esp, 8
    425c59: fisub dword ptr [esp + 0x28]
    425c5d: fstp qword ptr [esp + 8]
    425c61: fild dword ptr [eax + 4]
    425c64: fisub dword ptr [edi + 4]
    425c67: fstp qword ptr [esp]
    425c6a: call 0x4cae30
    425c6f: fsub qword ptr [0x7e2820]
    425c75: add esp, 0x10
    425c78: fmul qword ptr [0x7e2818]
- 0x425e70 bytes=e88b003a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    425e50: fild dword ptr [esp + 0x34]
    425e54: sub esp, 8
    425e57: fld st(0)
    425e59: fmul st(1)
    425e5b: fld st(2)
    425e5d: fmul st(3)
    425e5f: faddp st(1)
    425e61: fstp qword ptr [esp]
    425e64: fstp st(0)
    425e66: fstp st(0)
    425e68: call 0x4cac40
    425e6d: add esp, 8
- 0x4265fc bytes=e8fff83900 call 0x7c5f00 形态=[fstp] 前序(12条):
    4265d1: fild dword ptr [ecx]
    4265d3: sub esp, 8
    4265d6: sub esp, 8
    4265d9: fisub dword ptr [eax]
    4265db: fstp qword ptr [esp + 8]
    4265df: fild dword ptr [eax + 4]
    4265e2: fisub dword ptr [ecx + 4]
    4265e5: fstp qword ptr [esp]
    4265e8: call 0x4cae30
    4265ed: fsub qword ptr [0x7e2820]
    4265f3: add esp, 0x10
    4265f6: fmul qword ptr [0x7e2818]
- 0x427416 bytes=e8e5ea3900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4273ec: nop 
    4273ed: nop 
    4273ee: nop 
    4273ef: nop 
    4273f0: fld qword ptr [0x89a1d8]
    4273f6: fsub qword ptr [0x89a200]
    4273fc: sub esp, 8
    4273ff: fstp qword ptr [esp]
    427402: call 0x4cad50
    427407: fmul qword ptr [0x89a1f8]
    42740d: add esp, 8
    427410: fmul qword ptr [0x7e1738]
- 0x4274ab bytes=e850ea3900 call 0x7c5f00 形态=[fadd] 前序(12条):
    427488: add esp, 0xc
    42748b: ret 
    42748c: nop 
    42748d: nop 
    42748e: nop 
    42748f: nop 
    427490: push ecx
    427491: mov eax, dword ptr [0x89a250]
    427496: lea ecx, [eax*4]
    42749d: mov dword ptr [esp], ecx
    4274a1: fild dword ptr [esp]
    4274a5: fadd qword ptr [0x7e1738]
- 0x429106 bytes=e8f5cd3900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4290dc: nop 
    4290dd: nop 
    4290de: nop 
    4290df: nop 
    4290e0: fld qword ptr [0x89a258]
    4290e6: fsub qword ptr [0x89a280]
    4290ec: sub esp, 8
    4290ef: fstp qword ptr [esp]
    4290f2: call 0x4cad50
    4290f7: fmul qword ptr [0x89a278]
    4290fd: add esp, 8
    429100: fmul qword ptr [0x7e1738]
- 0x42919b bytes=e860cd3900 call 0x7c5f00 形态=[fadd] 前序(12条):
    429178: add esp, 0xc
    42917b: ret 
    42917c: nop 
    42917d: nop 
    42917e: nop 
    42917f: nop 
    429180: push ecx
    429181: mov eax, dword ptr [0x89a2d0]
    429186: lea ecx, [eax*4]
    42918d: mov dword ptr [esp], ecx
    429191: fild dword ptr [esp]
    429195: fadd qword ptr [0x7e1738]
- 0x429686 bytes=e875c83900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    42965c: nop 
    42965d: nop 
    42965e: nop 
    42965f: nop 
    429660: fld qword ptr [0x89a2f8]
    429666: fsub qword ptr [0x89c288]
    42966c: sub esp, 8
    42966f: fstp qword ptr [esp]
    429672: call 0x4cad50
    429677: fmul qword ptr [0x89c280]
    42967d: add esp, 8
    429680: fmul qword ptr [0x7e1738]
- 0x42971b bytes=e8e0c73900 call 0x7c5f00 形态=[fadd] 前序(12条):
    4296f8: add esp, 0xc
    4296fb: ret 
    4296fc: nop 
    4296fd: nop 
    4296fe: nop 
    4296ff: nop 
    429700: push ecx
    429701: mov eax, dword ptr [0x89c2d8]
    429706: lea ecx, [eax*4]
    42970d: mov dword ptr [esp], ecx
    429711: fild dword ptr [esp]
    429715: fadd qword ptr [0x7e1738]
- 0x42aabf bytes=e83cb43900 call 0x7c5f00 形态=[fld] 前序(12条):
    42aa9c: mov dl, al
    42aa9e: push 0x42abf0
    42aaa3: or dl, 1
    42aaa6: mov byte ptr [0x89a300], dl
    42aaac: call 0x7c978a
    42aab1: add esp, 4
    42aab4: push ebx
    42aab5: push ebp
    42aab6: push esi
    42aab7: mov esi, dword ptr [esp + 0x1c]
    42aabb: push edi
    42aabc: fld dword ptr [esi + 8]
- 0x42c591 bytes=e86a993900 call 0x7c5f00 形态=[none] 前序(12条):
    42c56b: mov eax, dword ptr [esp + 0x48]
    42c56f: mov ecx, dword ptr [esp + 0x38]
    42c573: mov edx, dword ptr [esp + 0x40]
    42c577: push ebx
    42c578: push eax
    42c579: push ecx
    42c57a: push edx
    42c57b: mov ecx, 0x87f7e8
    42c580: call 0x585f40
    42c585: mov dword ptr [esp + 0x18], eax
    42c589: fild dword ptr [esp + 0x18]
    42c58d: fmul qword ptr [esp + 0x60]
- 0x42e279 bytes=e8827c3900 call 0x7c5f00 形态=[none] 前序(12条):
    42e253: inc ecx
    42e254: sub eax, 2
    42e257: mov dword ptr [esp + 0x10], edx
    42e25b: mov dword ptr [esp + 0x14], ecx
    42e25f: mov dword ptr [esp + 0x18], eax
    42e263: sub ebx, 2
    42e266: cmp edi, ebp
    42e268: mov dword ptr [esp + 0x1c], eax
    42e26c: jg 0x42e272
    42e26e: mov dword ptr [esp + 0x1c], ebx
    42e272: fild dword ptr [esp + 0x1c]
    42e276: fmul qword ptr [esi + 0x20]
- 0x42e526 bytes=e8d5793900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    42e4fc: nop 
    42e4fd: nop 
    42e4fe: nop 
    42e4ff: nop 
    42e500: fld qword ptr [0x89c2f8]
    42e506: fsub qword ptr [0x89c320]
    42e50c: sub esp, 8
    42e50f: fstp qword ptr [esp]
    42e512: call 0x4cad50
    42e517: fmul qword ptr [0x89c318]
    42e51d: add esp, 8
    42e520: fmul qword ptr [0x7e1738]
- 0x42e5bb bytes=e840793900 call 0x7c5f00 形态=[fadd] 前序(12条):
    42e598: add esp, 0xc
    42e59b: ret 
    42e59c: nop 
    42e59d: nop 
    42e59e: nop 
    42e59f: nop 
    42e5a0: push ecx
    42e5a1: mov eax, dword ptr [0x89c370]
    42e5a6: lea ecx, [eax*4]
    42e5ad: mov dword ptr [esp], ecx
    42e5b1: fild dword ptr [esp]
    42e5b5: fadd qword ptr [0x7e1738]
- 0x430096 bytes=e8655e3900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    43006c: nop 
    43006d: nop 
    43006e: nop 
    43006f: nop 
    430070: fld qword ptr [0x89c378]
    430076: fsub qword ptr [0x89c3a0]
    43007c: sub esp, 8
    43007f: fstp qword ptr [esp]
    430082: call 0x4cad50
    430087: fmul qword ptr [0x89c398]
    43008d: add esp, 8
    430090: fmul qword ptr [0x7e1738]
- 0x43012b bytes=e8d05d3900 call 0x7c5f00 形态=[fadd] 前序(12条):
    430108: add esp, 0xc
    43010b: ret 
    43010c: nop 
    43010d: nop 
    43010e: nop 
    43010f: nop 
    430110: push ecx
    430111: mov eax, dword ptr [0x89c470]
    430116: lea ecx, [eax*4]
    43011d: mov dword ptr [esp], ecx
    430121: fild dword ptr [esp]
    430125: fadd qword ptr [0x7e1738]
- 0x430ff4 bytes=e8074f3900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    430fd7: fld st(2)
    430fd9: fmul st(3)
    430fdb: faddp st(1)
    430fdd: fld st(3)
    430fdf: fmul st(4)
    430fe1: faddp st(1)
    430fe3: fstp qword ptr [esp]
    430fe6: fstp st(0)
    430fe8: fstp st(0)
    430fea: fstp st(0)
    430fec: call 0x4cac40
    430ff1: add esp, 8
- 0x431114 bytes=e8e74d3900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4310f7: fld st(2)
    4310f9: fmul st(3)
    4310fb: faddp st(1)
    4310fd: fld st(3)
    4310ff: fmul st(4)
    431101: faddp st(1)
    431103: fstp qword ptr [esp]
    431106: fstp st(0)
    431108: fstp st(0)
    43110a: fstp st(0)
    43110c: call 0x4cac40
    431111: add esp, 8
- 0x43288d bytes=e86e363900 call 0x7c5f00 形态=[fld] 前序(12条):
    432868: add esp, 8
    43286b: xor al, al
    43286d: pop edi
    43286e: pop esi
    43286f: pop ebp
    432870: pop ebx
    432871: add esp, 0x68
    432874: ret 4
    432877: mov eax, dword ptr [0xa8eb9c]
    43287c: mov dword ptr [0x89c490], eax
    432881: fld dword ptr [0x89c490]
    432887: fmul dword ptr [0x7e3a70]
- 0x432e70 bytes=e88b303900 call 0x7c5f00 形态=[fld] 前序(12条):
    432e46: fcomp dword ptr [0xa8eb9c]
    432e4c: sub esp, 0x10
    432e4f: push ebx
    432e50: push esi
    432e51: fnstsw ax
    432e53: mov esi, ecx
    432e55: test ah, 0x40
    432e58: jne 0x432e80
    432e5a: mov eax, dword ptr [0xa8eb9c]
    432e5f: mov dword ptr [0x89c490], eax
    432e64: fld dword ptr [0x89c490]
    432e6a: fmul dword ptr [0x7e3a70]
- 0x435706 bytes=e8f5073900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4356dc: nop 
    4356dd: nop 
    4356de: nop 
    4356df: nop 
    4356e0: fld qword ptr [0x89c4d8]
    4356e6: fsub qword ptr [0x89c500]
    4356ec: sub esp, 8
    4356ef: fstp qword ptr [esp]
    4356f2: call 0x4cad50
    4356f7: fmul qword ptr [0x89c4f8]
    4356fd: add esp, 8
    435700: fmul qword ptr [0x7e1738]
- 0x43579b bytes=e860073900 call 0x7c5f00 形态=[fadd] 前序(12条):
    435778: add esp, 0xc
    43577b: ret 
    43577c: nop 
    43577d: nop 
    43577e: nop 
    43577f: nop 
    435780: push ecx
    435781: mov eax, dword ptr [0x89c550]
    435786: lea ecx, [eax*4]
    43578d: mov dword ptr [esp], ecx
    435791: fild dword ptr [esp]
    435795: fadd qword ptr [0x7e1738]
- 0x4359b6 bytes=e845053900 call 0x7c5f00 形态=[fstp] 前序(12条):
    43598c: fild dword ptr [esp + 0x1c]
    435990: mov eax, dword ptr [esp + 0x18]
    435994: mov ecx, dword ptr [esp + 0x14]
    435998: push eax
    435999: push ecx
    43599a: fstp qword ptr [esp + 0x24]
    43599e: fild dword ptr [esp + 0x4c]
    4359a2: fstp qword ptr [esp + 0x3c]
    4359a6: call 0x4cacb0
    4359ab: fmul qword ptr [esp + 0x24]
    4359af: add esp, 8
    4359b2: fsubr qword ptr [esp + 0x34]
- 0x4359d6 bytes=e825053900 call 0x7c5f00 形态=[none] 前序(12条):
    4359af: add esp, 8
    4359b2: fsubr qword ptr [esp + 0x34]
    4359b6: call 0x7c5f00
    4359bb: mov edx, dword ptr [esp + 0x18]
    4359bf: push eax
    4359c0: mov eax, dword ptr [esp + 0x18]
    4359c4: push edx
    4359c5: push eax
    4359c6: call 0x4cad00
    4359cb: fmul qword ptr [esp + 0x28]
    4359cf: add esp, 8
    4359d2: fiadd dword ptr [esp + 0x44]
- 0x435a83 bytes=e878043900 call 0x7c5f00 形态=[fstp] 前序(12条):
    435a5c: mov eax, dword ptr [esp + 0x20]
    435a60: push edi
    435a61: mov edi, dword ptr [esp + 0x28]
    435a65: fstp qword ptr [esp + 0x1c]
    435a69: fild dword ptr [esp + 0x44]
    435a6d: push edi
    435a6e: push eax
    435a6f: fstp qword ptr [esp + 0x3c]
    435a73: call 0x4cacb0
    435a78: fmul qword ptr [esp + 0x24]
    435a7c: add esp, 8
    435a7f: fsubr qword ptr [esp + 0x34]
- 0x435a9f bytes=e85c043900 call 0x7c5f00 形态=[none] 前序(12条):
    435a78: fmul qword ptr [esp + 0x24]
    435a7c: add esp, 8
    435a7f: fsubr qword ptr [esp + 0x34]
    435a83: call 0x7c5f00
    435a88: mov ecx, dword ptr [esp + 0x24]
    435a8c: push eax
    435a8d: push edi
    435a8e: push ecx
    435a8f: call 0x4cad00
    435a94: fmul qword ptr [esp + 0x28]
    435a98: add esp, 8
    435a9b: fiadd dword ptr [esp + 0x44]
- 0x435d2a bytes=e8d1013900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    435d0d: fld st(2)
    435d0f: fmul st(3)
    435d11: faddp st(1)
    435d13: fld st(3)
    435d15: fmul st(4)
    435d17: faddp st(1)
    435d19: fstp qword ptr [esp]
    435d1c: fstp st(0)
    435d1e: fstp st(0)
    435d20: fstp st(0)
    435d22: call 0x4cac40
    435d27: add esp, 8
- 0x435ea0 bytes=e85b003900 call 0x7c5f00 形态=[none] 前序(12条):
    435e70: lea ecx, [esp + 0x18]
    435e74: mov edx, dword ptr [eax + 4]
    435e77: mov dword ptr [esp + 0x1c], edx
    435e7b: mov eax, dword ptr [eax + 8]
    435e7e: mov dword ptr [esp + 0x20], eax
    435e82: call 0x41c380
    435e87: mov ecx, esi
    435e89: mov dword ptr [esp + 0x14], eax
    435e8d: call 0x436e80
    435e92: mov dword ptr [esp + 0x10], eax
    435e96: fild dword ptr [esp + 0x10]
    435e9a: fmul qword ptr [0x7e3a98]
- 0x435f6f bytes=e88cff3800 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    435f42: fild dword ptr [esp + 0x14]
    435f46: fstp dword ptr [esp + 0x70]
    435f4a: call 0x5afb80
    435f4f: mov ecx, dword ptr [eax]
    435f51: fild dword ptr [esp + 0x28]
    435f55: mov edx, dword ptr [eax + 4]
    435f58: mov dword ptr [esp + 0x18], ecx
    435f5c: mov dword ptr [esp + 0x1c], edx
    435f60: fst dword ptr [esp + 0x14]
    435f64: fadd dword ptr [esp + 0x18]
    435f68: mov eax, dword ptr [eax + 8]
    435f6b: mov dword ptr [esp + 0x20], eax
- 0x435f82 bytes=e879ff3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    435f55: mov edx, dword ptr [eax + 4]
    435f58: mov dword ptr [esp + 0x18], ecx
    435f5c: mov dword ptr [esp + 0x1c], edx
    435f60: fst dword ptr [esp + 0x14]
    435f64: fadd dword ptr [esp + 0x18]
    435f68: mov eax, dword ptr [eax + 8]
    435f6b: mov dword ptr [esp + 0x20], eax
    435f6f: call 0x7c5f00
    435f74: fild dword ptr [esp + 0x2c]
    435f78: mov ebp, eax
    435f7a: fst dword ptr [esp + 0x58]
    435f7e: fadd dword ptr [esp + 0x1c]
- 0x435f95 bytes=e866ff3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    435f68: mov eax, dword ptr [eax + 8]
    435f6b: mov dword ptr [esp + 0x20], eax
    435f6f: call 0x7c5f00
    435f74: fild dword ptr [esp + 0x2c]
    435f78: mov ebp, eax
    435f7a: fst dword ptr [esp + 0x58]
    435f7e: fadd dword ptr [esp + 0x1c]
    435f82: call 0x7c5f00
    435f87: fild dword ptr [esp + 0x30]
    435f8b: mov esi, eax
    435f8d: fst dword ptr [esp + 0x10]
    435f91: fadd dword ptr [esp + 0x20]
- 0x436005 bytes=e8f6fe3800 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    435fd5: lea edx, [esp + 0xa4]
    435fdc: push ecx
    435fdd: lea ecx, [esp + 0x98]
    435fe4: call 0x5afb80
    435fe9: mov edx, dword ptr [eax]
    435feb: fld dword ptr [esp + 0x14]
    435fef: mov ecx, dword ptr [eax + 4]
    435ff2: mov dword ptr [esp + 0x18], edx
    435ff6: mov dword ptr [esp + 0x1c], ecx
    435ffa: mov edx, dword ptr [eax + 8]
    435ffd: mov dword ptr [esp + 0x20], edx
    436001: fadd dword ptr [esp + 0x18]
- 0x436014 bytes=e8e7fe3800 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    435fe9: mov edx, dword ptr [eax]
    435feb: fld dword ptr [esp + 0x14]
    435fef: mov ecx, dword ptr [eax + 4]
    435ff2: mov dword ptr [esp + 0x18], edx
    435ff6: mov dword ptr [esp + 0x1c], ecx
    435ffa: mov edx, dword ptr [eax + 8]
    435ffd: mov dword ptr [esp + 0x20], edx
    436001: fadd dword ptr [esp + 0x18]
    436005: call 0x7c5f00
    43600a: fld dword ptr [esp + 0x58]
    43600e: fadd dword ptr [esp + 0x1c]
    436012: mov esi, eax
- 0x436023 bytes=e8d8fe3800 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    435ff6: mov dword ptr [esp + 0x1c], ecx
    435ffa: mov edx, dword ptr [eax + 8]
    435ffd: mov dword ptr [esp + 0x20], edx
    436001: fadd dword ptr [esp + 0x18]
    436005: call 0x7c5f00
    43600a: fld dword ptr [esp + 0x58]
    43600e: fadd dword ptr [esp + 0x1c]
    436012: mov esi, eax
    436014: call 0x7c5f00
    436019: fld dword ptr [esp + 0x10]
    43601d: fadd dword ptr [esp + 0x20]
    436021: mov ebp, eax
- 0x4362ab bytes=e850fc3800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43628e: fld st(2)
    436290: fmul st(3)
    436292: faddp st(1)
    436294: fld st(3)
    436296: fmul st(4)
    436298: faddp st(1)
    43629a: fstp qword ptr [esp]
    43629d: fstp st(0)
    43629f: fstp st(0)
    4362a1: fstp st(0)
    4362a3: call 0x4cac40
    4362a8: add esp, 8
- 0x436416 bytes=e8e5fa3800 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    4363e9: fstp dword ptr [esp + 0x24]
    4363ed: fild dword ptr [esp + 0x18]
    4363f1: fstp dword ptr [esp + 0x28]
    4363f5: call 0x5afb80
    4363fa: mov ecx, dword ptr [eax]
    4363fc: fild dword ptr [esp + 0x28]
    436400: mov dword ptr [esp + 0x1c], ecx
    436404: mov edx, dword ptr [eax + 4]
    436407: mov dword ptr [esp + 0x20], edx
    43640b: fadd dword ptr [esp + 0x1c]
    43640f: mov eax, dword ptr [eax + 8]
    436412: mov dword ptr [esp + 0x24], eax
- 0x436425 bytes=e8d6fa3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    4363fa: mov ecx, dword ptr [eax]
    4363fc: fild dword ptr [esp + 0x28]
    436400: mov dword ptr [esp + 0x1c], ecx
    436404: mov edx, dword ptr [eax + 4]
    436407: mov dword ptr [esp + 0x20], edx
    43640b: fadd dword ptr [esp + 0x1c]
    43640f: mov eax, dword ptr [eax + 8]
    436412: mov dword ptr [esp + 0x24], eax
    436416: call 0x7c5f00
    43641b: fild dword ptr [esp + 0x2c]
    43641f: mov esi, eax
    436421: fadd dword ptr [esp + 0x20]
- 0x4365d7 bytes=e824f93800 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    4365a8: fstp dword ptr [esp + 0x24]
    4365ac: fild dword ptr [esp + 0x18]
    4365b0: fstp dword ptr [esp + 0x28]
    4365b4: call 0x5afb80
    4365b9: mov edx, dword ptr [eax]
    4365bb: fild dword ptr [edi + 0xb8]
    4365c1: mov dword ptr [esp + 0x1c], edx
    4365c5: mov ecx, dword ptr [eax + 4]
    4365c8: mov dword ptr [esp + 0x20], ecx
    4365cc: fadd dword ptr [esp + 0x1c]
    4365d0: mov edx, dword ptr [eax + 8]
    4365d3: mov dword ptr [esp + 0x24], edx
- 0x4365e8 bytes=e813f93800 call 0x7c5f00 形态=[fadd] 前序(12条):
    4365b9: mov edx, dword ptr [eax]
    4365bb: fild dword ptr [edi + 0xb8]
    4365c1: mov dword ptr [esp + 0x1c], edx
    4365c5: mov ecx, dword ptr [eax + 4]
    4365c8: mov dword ptr [esp + 0x20], ecx
    4365cc: fadd dword ptr [esp + 0x1c]
    4365d0: mov edx, dword ptr [eax + 8]
    4365d3: mov dword ptr [esp + 0x24], edx
    4365d7: call 0x7c5f00
    4365dc: fild dword ptr [edi + 0xbc]
    4365e2: mov esi, eax
    4365e4: fadd dword ptr [esp + 0x20]
- 0x4365f9 bytes=e802f93800 call 0x7c5f00 形态=[fadd] 前序(12条):
    4365c8: mov dword ptr [esp + 0x20], ecx
    4365cc: fadd dword ptr [esp + 0x1c]
    4365d0: mov edx, dword ptr [eax + 8]
    4365d3: mov dword ptr [esp + 0x24], edx
    4365d7: call 0x7c5f00
    4365dc: fild dword ptr [edi + 0xbc]
    4365e2: mov esi, eax
    4365e4: fadd dword ptr [esp + 0x20]
    4365e8: call 0x7c5f00
    4365ed: fild dword ptr [edi + 0xc0]
    4365f3: mov ebx, eax
    4365f5: fadd dword ptr [esp + 0x24]
- 0x436725 bytes=e8d6f73800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    436708: fld st(2)
    43670a: fmul st(3)
    43670c: faddp st(1)
    43670e: fld st(3)
    436710: fmul st(4)
    436712: faddp st(1)
    436714: fstp qword ptr [esp]
    436717: fstp st(0)
    436719: fstp st(0)
    43671b: fstp st(0)
    43671d: call 0x4cac40
    436722: add esp, 8
- 0x436776 bytes=e885f73800 call 0x7c5f00 形态=[none] 前序(12条):
    436755: mov ecx, edx
    436757: mov eax, ebx
    436759: sar ecx, 2
    43675c: mov edx, ecx
    43675e: sub eax, esi
    436760: shr edx, 0x1f
    436763: add ecx, edx
    436765: cdq 
    436766: idiv ecx
    436768: mov dword ptr [esp + 0x34], eax
    43676c: fild dword ptr [esp + 0x34]
    436770: fmul qword ptr [0x7e3a98]
- 0x436878 bytes=e883f63800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43685b: fld st(2)
    43685d: fmul st(3)
    43685f: faddp st(1)
    436861: fld st(3)
    436863: fmul st(4)
    436865: faddp st(1)
    436867: fstp qword ptr [esp]
    43686a: fstp st(0)
    43686c: fstp st(0)
    43686e: fstp st(0)
    436870: call 0x4cac40
    436875: add esp, 8
- 0x436acf bytes=e82cf43800 call 0x7c5f00 形态=[fstp] 前序(12条):
    436aa4: fstp qword ptr [esp + 0x10]
    436aa8: fild dword ptr [esp + 0x18]
    436aac: mov edx, dword ptr [esp + 0x14]
    436ab0: mov eax, dword ptr [esp + 0x10]
    436ab4: push edx
    436ab5: push eax
    436ab6: fstp qword ptr [esp + 0x38]
    436aba: fild dword ptr [esp + 0x44]
    436abe: fstp qword ptr [esp + 0x20]
    436ac2: call 0x4cacb0
    436ac7: fmul qword ptr [esp + 0x38]
    436acb: fsubr qword ptr [esp + 0x20]
- 0x436af2 bytes=e809f43800 call 0x7c5f00 形态=[none] 前序(12条):
    436ac7: fmul qword ptr [esp + 0x38]
    436acb: fsubr qword ptr [esp + 0x20]
    436acf: call 0x7c5f00
    436ad4: mov ecx, dword ptr [esp + 0x1c]
    436ad8: mov edx, dword ptr [esp + 0x18]
    436adc: push ecx
    436add: push edx
    436ade: mov dword ptr [esp + 0x28], eax
    436ae2: call 0x4cad00
    436ae7: fmul qword ptr [esp + 0x40]
    436aeb: add esp, 0x10
    436aee: fiadd dword ptr [esp + 0x38]
- 0x436b87 bytes=e874f33800 call 0x7c5f00 形态=[fstp] 前序(12条):
    436b5c: fstp qword ptr [esp + 0x10]
    436b60: fild dword ptr [esp + 0x18]
    436b64: fstp qword ptr [esp + 0x30]
    436b68: fild dword ptr [esp + 0x3c]
    436b6c: fstp qword ptr [esp + 0x20]
    436b70: mov ebx, dword ptr [esp + 0x14]
    436b74: mov eax, dword ptr [esp + 0x10]
    436b78: push ebx
    436b79: push eax
    436b7a: call 0x4cacb0
    436b7f: fmul qword ptr [esp + 0x38]
    436b83: fsubr qword ptr [esp + 0x28]
- 0x436ba6 bytes=e855f33800 call 0x7c5f00 形态=[none] 前序(12条):
    436b7a: call 0x4cacb0
    436b7f: fmul qword ptr [esp + 0x38]
    436b83: fsubr qword ptr [esp + 0x28]
    436b87: call 0x7c5f00
    436b8c: mov ecx, dword ptr [esp + 0x18]
    436b90: push ebx
    436b91: push ecx
    436b92: mov dword ptr [esp + 0x30], eax
    436b96: call 0x4cad00
    436b9b: fmul qword ptr [esp + 0x40]
    436b9f: add esp, 0x10
    436ba2: fiadd dword ptr [esp + 0x38]
- 0x436d34 bytes=e8c7f13800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    436d17: fld st(2)
    436d19: fmul st(3)
    436d1b: faddp st(1)
    436d1d: fld st(3)
    436d1f: fmul st(4)
    436d21: faddp st(1)
    436d23: fstp qword ptr [esp]
    436d26: fstp st(0)
    436d28: fstp st(0)
    436d2a: fstp st(0)
    436d2c: call 0x4cac40
    436d31: add esp, 8
- 0x436e18 bytes=e8e3f03800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    436dfb: fld st(2)
    436dfd: fmul st(3)
    436dff: faddp st(1)
    436e01: fld st(3)
    436e03: fmul st(4)
    436e05: faddp st(1)
    436e07: fstp qword ptr [esp]
    436e0a: fstp st(0)
    436e0c: fstp st(0)
    436e0e: fstp st(0)
    436e10: call 0x4cac40
    436e15: add esp, 8
- 0x436e69 bytes=e892f03800 call 0x7c5f00 形态=[none] 前序(12条):
    436e48: mov ecx, edx
    436e4a: sar ecx, 2
    436e4d: mov eax, ecx
    436e4f: shr eax, 0x1f
    436e52: add ecx, eax
    436e54: mov eax, edi
    436e56: sub eax, esi
    436e58: cdq 
    436e59: idiv ecx
    436e5b: mov dword ptr [esp + 0xc], eax
    436e5f: fild dword ptr [esp + 0xc]
    436e63: fmul qword ptr [0x7e3a98]
- 0x436ef7 bytes=e804f03800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    436eda: fld st(2)
    436edc: fmul st(3)
    436ede: faddp st(1)
    436ee0: fld st(3)
    436ee2: fmul st(4)
    436ee4: faddp st(1)
    436ee6: fstp qword ptr [esp]
    436ee9: fstp st(0)
    436eeb: fstp st(0)
    436eed: fstp st(0)
    436eef: call 0x4cac40
    436ef4: add esp, 8
- 0x438436 bytes=e8c5da3800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    43840c: nop 
    43840d: nop 
    43840e: nop 
    43840f: nop 
    438410: fld qword ptr [0x89c680]
    438416: fsub qword ptr [0x89c6a8]
    43841c: sub esp, 8
    43841f: fstp qword ptr [esp]
    438422: call 0x4cad50
    438427: fmul qword ptr [0x89c6a0]
    43842d: add esp, 8
    438430: fmul qword ptr [0x7e1738]
- 0x4384cb bytes=e830da3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    4384a8: add esp, 0xc
    4384ab: ret 
    4384ac: nop 
    4384ad: nop 
    4384ae: nop 
    4384af: nop 
    4384b0: push ecx
    4384b1: mov eax, dword ptr [0x89c6f8]
    4384b6: lea ecx, [eax*4]
    4384bd: mov dword ptr [esp], ecx
    4384c1: fild dword ptr [esp]
    4384c5: fadd qword ptr [0x7e1738]
- 0x438def bytes=e80cd13800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    438dd2: fld st(2)
    438dd4: fmul st(3)
    438dd6: faddp st(1)
    438dd8: fld st(3)
    438dda: fmul st(4)
    438ddc: faddp st(1)
    438dde: fstp qword ptr [esp]
    438de1: fstp st(0)
    438de3: fstp st(0)
    438de5: fstp st(0)
    438de7: call 0x4cac40
    438dec: add esp, 8
- 0x439596 bytes=e865c93800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    43956c: nop 
    43956d: nop 
    43956e: nop 
    43956f: nop 
    439570: fld qword ptr [0x89c700]
    439576: fsub qword ptr [0x89c728]
    43957c: sub esp, 8
    43957f: fstp qword ptr [esp]
    439582: call 0x4cad50
    439587: fmul qword ptr [0x89c720]
    43958d: add esp, 8
    439590: fmul qword ptr [0x7e1738]
- 0x43962b bytes=e8d0c83800 call 0x7c5f00 形态=[fadd] 前序(12条):
    439608: add esp, 0xc
    43960b: ret 
    43960c: nop 
    43960d: nop 
    43960e: nop 
    43960f: nop 
    439610: push ecx
    439611: mov eax, dword ptr [0x89c778]
    439616: lea ecx, [eax*4]
    43961d: mov dword ptr [esp], ecx
    439621: fild dword ptr [esp]
    439625: fadd qword ptr [0x7e1738]
- 0x4399a8 bytes=e853c53800 call 0x7c5f00 形态=[fld] 前序(12条):
    439999: nop 
    43999a: nop 
    43999b: nop 
    43999c: nop 
    43999d: nop 
    43999e: nop 
    43999f: nop 
    4399a0: push ebx
    4399a1: push esi
    4399a2: mov esi, ecx
    4399a4: push edi
    4399a5: fld dword ptr [esi + 0x18]
- 0x4399b2 bytes=e849c53800 call 0x7c5f00 形态=[fld] 前序(12条):
    43999c: nop 
    43999d: nop 
    43999e: nop 
    43999f: nop 
    4399a0: push ebx
    4399a1: push esi
    4399a2: mov esi, ecx
    4399a4: push edi
    4399a5: fld dword ptr [esi + 0x18]
    4399a8: call 0x7c5f00
    4399ad: fld dword ptr [esi + 0x1c]
    4399b0: mov edi, eax
- 0x4399bc bytes=e83fc53800 call 0x7c5f00 形态=[fld] 前序(12条):
    43999f: nop 
    4399a0: push ebx
    4399a1: push esi
    4399a2: mov esi, ecx
    4399a4: push edi
    4399a5: fld dword ptr [esi + 0x18]
    4399a8: call 0x7c5f00
    4399ad: fld dword ptr [esi + 0x1c]
    4399b0: mov edi, eax
    4399b2: call 0x7c5f00
    4399b7: fld dword ptr [esi + 0x20]
    4399ba: mov ebx, eax
- 0x439a1a bytes=e8e1c43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a09: nop 
    439a0a: nop 
    439a0b: nop 
    439a0c: nop 
    439a0d: nop 
    439a0e: nop 
    439a0f: nop 
    439a10: sub esp, 0x1c
    439a13: push esi
    439a14: mov esi, ecx
    439a16: push edi
    439a17: fld dword ptr [esi + 0x18]
- 0x439a26 bytes=e8d5c43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a0c: nop 
    439a0d: nop 
    439a0e: nop 
    439a0f: nop 
    439a10: sub esp, 0x1c
    439a13: push esi
    439a14: mov esi, ecx
    439a16: push edi
    439a17: fld dword ptr [esi + 0x18]
    439a1a: call 0x7c5f00
    439a1f: fld dword ptr [esi + 0x1c]
    439a22: mov dword ptr [esp + 0x18], eax
- 0x439a32 bytes=e8c9c43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a0f: nop 
    439a10: sub esp, 0x1c
    439a13: push esi
    439a14: mov esi, ecx
    439a16: push edi
    439a17: fld dword ptr [esi + 0x18]
    439a1a: call 0x7c5f00
    439a1f: fld dword ptr [esi + 0x1c]
    439a22: mov dword ptr [esp + 0x18], eax
    439a26: call 0x7c5f00
    439a2b: fld dword ptr [esi + 0x20]
    439a2e: mov dword ptr [esp + 0x1c], eax
- 0x439a55 bytes=e8a6c43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a26: call 0x7c5f00
    439a2b: fld dword ptr [esi + 0x20]
    439a2e: mov dword ptr [esp + 0x1c], eax
    439a32: call 0x7c5f00
    439a37: mov dword ptr [esp + 0x20], eax
    439a3b: lea eax, [esp + 0x18]
    439a3f: push eax
    439a40: mov ecx, 0x87f7e8
    439a45: call 0x578080
    439a4a: mov dword ptr [esp + 8], eax
    439a4e: fild dword ptr [esp + 8]
    439a52: fsubr dword ptr [esi + 0x20]
- 0x439a8c bytes=e86fc43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a61: mov ecx, 0x87f7e8
    439a66: mov dword ptr [esp + 0xc], edi
    439a6a: call 0x565730
    439a6f: mov ecx, dword ptr [eax + 0x140]
    439a75: test ch, 1
    439a78: je 0x439a89
    439a7a: mov eax, dword ptr [0x89c76c]
    439a7f: cmp edi, eax
    439a81: jl 0x439a89
    439a83: sub edi, eax
    439a85: mov dword ptr [esp + 8], edi
    439a89: fld dword ptr [esi + 0x24]
- 0x439a98 bytes=e863c43800 call 0x7c5f00 形态=[fld] 前序(12条):
    439a6f: mov ecx, dword ptr [eax + 0x140]
    439a75: test ch, 1
    439a78: je 0x439a89
    439a7a: mov eax, dword ptr [0x89c76c]
    439a7f: cmp edi, eax
    439a81: jl 0x439a89
    439a83: sub edi, eax
    439a85: mov dword ptr [esp + 8], edi
    439a89: fld dword ptr [esi + 0x24]
    439a8c: call 0x7c5f00
    439a91: fld dword ptr [esi + 0x28]
    439a94: mov dword ptr [esp + 0xc], eax
- 0x439aab bytes=e850c43800 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    439a81: jl 0x439a89
    439a83: sub edi, eax
    439a85: mov dword ptr [esp + 8], edi
    439a89: fld dword ptr [esi + 0x24]
    439a8c: call 0x7c5f00
    439a91: fld dword ptr [esi + 0x28]
    439a94: mov dword ptr [esp + 0xc], eax
    439a98: call 0x7c5f00
    439a9d: fild dword ptr [esp + 8]
    439aa1: mov dword ptr [esp + 0x10], eax
    439aa5: fmul qword ptr [esi + 8]
    439aa8: fadd dword ptr [esi + 0x2c]
- 0x439ae4 bytes=e817c43800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    439ac7: fld st(2)
    439ac9: fmul st(3)
    439acb: faddp st(1)
    439acd: fld st(3)
    439acf: fmul st(4)
    439ad1: faddp st(1)
    439ad3: fstp qword ptr [esp]
    439ad6: fstp st(0)
    439ad8: fstp st(0)
    439ada: fstp st(0)
    439adc: call 0x4cac40
    439ae1: add esp, 8
- 0x439b9c bytes=e85fc33800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    439b80: test ah, 0x41
    439b83: jne 0x439b96
    439b85: fld st(0)
    439b87: fdivrp st(1)
    439b89: push ecx
    439b8a: mov ecx, ebx
    439b8c: fstp dword ptr [esp]
    439b8f: call 0x43a0d0
    439b94: jmp 0x439b98
    439b96: fstp st(0)
    439b98: fld dword ptr [ebp + 8]
    439b9b: push edi
- 0x439ba5 bytes=e856c33800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    439b87: fdivrp st(1)
    439b89: push ecx
    439b8a: mov ecx, ebx
    439b8c: fstp dword ptr [esp]
    439b8f: call 0x43a0d0
    439b94: jmp 0x439b98
    439b96: fstp st(0)
    439b98: fld dword ptr [ebp + 8]
    439b9b: push edi
    439b9c: call 0x7c5f00
    439ba1: fld dword ptr [ebp + 4]
    439ba4: push eax
- 0x439bae bytes=e84dc33800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    439b8c: fstp dword ptr [esp]
    439b8f: call 0x43a0d0
    439b94: jmp 0x439b98
    439b96: fstp st(0)
    439b98: fld dword ptr [ebp + 8]
    439b9b: push edi
    439b9c: call 0x7c5f00
    439ba1: fld dword ptr [ebp + 4]
    439ba4: push eax
    439ba5: call 0x7c5f00
    439baa: fld dword ptr [ebp]
    439bad: push eax
- 0x439bc8 bytes=e833c33800 call 0x7c5f00 形态=[fld] 前序(12条):
    439ba4: push eax
    439ba5: call 0x7c5f00
    439baa: fld dword ptr [ebp]
    439bad: push eax
    439bae: call 0x7c5f00
    439bb3: push eax
    439bb4: lea ecx, [esp + 0x60]
    439bb8: call 0x437090
    439bbd: push ebx
    439bbe: mov ecx, ebp
    439bc0: call 0x43a100
    439bc5: fld dword ptr [ebp + 8]
- 0x439bd1 bytes=e82ac33800 call 0x7c5f00 形态=[fld] 前序(12条):
    439bad: push eax
    439bae: call 0x7c5f00
    439bb3: push eax
    439bb4: lea ecx, [esp + 0x60]
    439bb8: call 0x437090
    439bbd: push ebx
    439bbe: mov ecx, ebp
    439bc0: call 0x43a100
    439bc5: fld dword ptr [ebp + 8]
    439bc8: call 0x7c5f00
    439bcd: fld dword ptr [ebp + 4]
    439bd0: push eax
- 0x439bda bytes=e821c33800 call 0x7c5f00 形态=[fld] 前序(12条):
    439bb4: lea ecx, [esp + 0x60]
    439bb8: call 0x437090
    439bbd: push ebx
    439bbe: mov ecx, ebp
    439bc0: call 0x43a100
    439bc5: fld dword ptr [ebp + 8]
    439bc8: call 0x7c5f00
    439bcd: fld dword ptr [ebp + 4]
    439bd0: push eax
    439bd1: call 0x7c5f00
    439bd6: fld dword ptr [ebp]
    439bd9: push eax
- 0x439ee8 bytes=e813c03800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    439ec5: mov dword ptr [eax], ecx
    439ec7: mov ecx, esi
    439ec9: call 0x645d00
    439ece: fld dword ptr [eax]
    439ed0: fchs 
    439ed2: fstp dword ptr [esp + 0x14]
    439ed6: push 2
    439ed8: mov ecx, esi
    439eda: call 0x645d00
    439edf: mov edx, dword ptr [esp + 0x14]
    439ee3: mov dword ptr [eax], edx
    439ee5: fld dword ptr [edi + 0x20]
- 0x439ef1 bytes=e80ac03800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    439ece: fld dword ptr [eax]
    439ed0: fchs 
    439ed2: fstp dword ptr [esp + 0x14]
    439ed6: push 2
    439ed8: mov ecx, esi
    439eda: call 0x645d00
    439edf: mov edx, dword ptr [esp + 0x14]
    439ee3: mov dword ptr [eax], edx
    439ee5: fld dword ptr [edi + 0x20]
    439ee8: call 0x7c5f00
    439eed: fld dword ptr [edi + 0x1c]
    439ef0: push eax
- 0x439efa bytes=e801c03800 call 0x7c5f00 形态=[fld] 前序(12条):
    439ed6: push 2
    439ed8: mov ecx, esi
    439eda: call 0x645d00
    439edf: mov edx, dword ptr [esp + 0x14]
    439ee3: mov dword ptr [eax], edx
    439ee5: fld dword ptr [edi + 0x20]
    439ee8: call 0x7c5f00
    439eed: fld dword ptr [edi + 0x1c]
    439ef0: push eax
    439ef1: call 0x7c5f00
    439ef6: fld dword ptr [ebp]
    439ef9: push eax
- 0x439f0d bytes=e8eebf3800 call 0x7c5f00 形态=[fld] 前序(12条):
    439ee5: fld dword ptr [edi + 0x20]
    439ee8: call 0x7c5f00
    439eed: fld dword ptr [edi + 0x1c]
    439ef0: push eax
    439ef1: call 0x7c5f00
    439ef6: fld dword ptr [ebp]
    439ef9: push eax
    439efa: call 0x7c5f00
    439eff: push eax
    439f00: lea ecx, [esp + 0x54]
    439f04: call 0x41c230
    439f09: fld dword ptr [esp + 0x38]
- 0x439f17 bytes=e8e4bf3800 call 0x7c5f00 形态=[fld] 前序(12条):
    439ef0: push eax
    439ef1: call 0x7c5f00
    439ef6: fld dword ptr [ebp]
    439ef9: push eax
    439efa: call 0x7c5f00
    439eff: push eax
    439f00: lea ecx, [esp + 0x54]
    439f04: call 0x41c230
    439f09: fld dword ptr [esp + 0x38]
    439f0d: call 0x7c5f00
    439f12: fld dword ptr [esp + 0x34]
    439f16: push eax
- 0x439f21 bytes=e8dabf3800 call 0x7c5f00 形态=[fld] 前序(12条):
    439ef9: push eax
    439efa: call 0x7c5f00
    439eff: push eax
    439f00: lea ecx, [esp + 0x54]
    439f04: call 0x41c230
    439f09: fld dword ptr [esp + 0x38]
    439f0d: call 0x7c5f00
    439f12: fld dword ptr [esp + 0x34]
    439f16: push eax
    439f17: call 0x7c5f00
    439f1c: fld dword ptr [esp + 0x34]
    439f20: push eax
- 0x43a256 bytes=e8a5bc3800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    43a22c: nop 
    43a22d: nop 
    43a22e: nop 
    43a22f: nop 
    43a230: fld qword ptr [0x89c780]
    43a236: fsub qword ptr [0x89c798]
    43a23c: sub esp, 8
    43a23f: fstp qword ptr [esp]
    43a242: call 0x4cad50
    43a247: fmul qword ptr [0x89c790]
    43a24d: add esp, 8
    43a250: fmul qword ptr [0x7e1738]
- 0x43a2eb bytes=e810bc3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    43a2c8: add esp, 0xc
    43a2cb: ret 
    43a2cc: nop 
    43a2cd: nop 
    43a2ce: nop 
    43a2cf: nop 
    43a2d0: push ecx
    43a2d1: mov eax, dword ptr [0x89c7e8]
    43a2d6: lea ecx, [eax*4]
    43a2dd: mov dword ptr [esp], ecx
    43a2e1: fild dword ptr [esp]
    43a2e5: fadd qword ptr [0x7e1738]
- 0x43b036 bytes=e8c5ae3800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    43b00c: nop 
    43b00d: nop 
    43b00e: nop 
    43b00f: nop 
    43b010: fld qword ptr [0x89c7f8]
    43b016: fsub qword ptr [0x89c830]
    43b01c: sub esp, 8
    43b01f: fstp qword ptr [esp]
    43b022: call 0x4cad50
    43b027: fmul qword ptr [0x89c820]
    43b02d: add esp, 8
    43b030: fmul qword ptr [0x7e1738]
- 0x43b0cb bytes=e830ae3800 call 0x7c5f00 形态=[fadd] 前序(12条):
    43b0a8: add esp, 0xc
    43b0ab: ret 
    43b0ac: nop 
    43b0ad: nop 
    43b0ae: nop 
    43b0af: nop 
    43b0b0: push ecx
    43b0b1: mov eax, dword ptr [0x89c888]
    43b0b6: lea ecx, [eax*4]
    43b0bd: mov dword ptr [esp], ecx
    43b0c1: fild dword ptr [esp]
    43b0c5: fadd qword ptr [0x7e1738]
- 0x43b3de bytes=e81dab3800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43b3c1: fld st(2)
    43b3c3: fmul st(3)
    43b3c5: faddp st(1)
    43b3c7: fld st(3)
    43b3c9: fmul st(4)
    43b3cb: faddp st(1)
    43b3cd: fstp qword ptr [esp]
    43b3d0: fstp st(0)
    43b3d2: fstp st(0)
    43b3d4: fstp st(0)
    43b3d6: call 0x4cac40
    43b3db: add esp, 8
- 0x43b593 bytes=e868a93800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43b576: fld st(2)
    43b578: fmul st(3)
    43b57a: faddp st(1)
    43b57c: fld st(3)
    43b57e: fmul st(4)
    43b580: faddp st(1)
    43b582: fstp qword ptr [esp]
    43b585: fstp st(0)
    43b587: fstp st(0)
    43b589: fstp st(0)
    43b58b: call 0x4cac40
    43b590: add esp, 8
- 0x43c9e4 bytes=e817953800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43c9c7: fld st(2)
    43c9c9: fmul st(3)
    43c9cb: faddp st(1)
    43c9cd: fld st(3)
    43c9cf: fmul st(4)
    43c9d1: faddp st(1)
    43c9d3: fstp qword ptr [esp]
    43c9d6: fstp st(0)
    43c9d8: fstp st(0)
    43c9da: fstp st(0)
    43c9dc: call 0x4cac40
    43c9e1: add esp, 8
- 0x43cdb9 bytes=e842913800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43cd9c: fld st(2)
    43cd9e: fmul st(3)
    43cda0: faddp st(1)
    43cda2: fld st(3)
    43cda4: fmul st(4)
    43cda6: faddp st(1)
    43cda8: fstp qword ptr [esp]
    43cdab: fstp st(0)
    43cdad: fstp st(0)
    43cdaf: fstp st(0)
    43cdb1: call 0x4cac40
    43cdb6: add esp, 8
- 0x43d595 bytes=e866893800 call 0x7c5f00 形态=[none] 前序(12条):
    43d568: mov ecx, ebp
    43d56a: call 0x4a5130
    43d56f: test al, al
    43d571: jne 0x43d582
    43d573: mov ecx, ebp
    43d575: call 0x4a51b0
    43d57a: test al, al
    43d57c: je 0x43d692
    43d582: mov ecx, ebp
    43d584: call 0x4a52f0
    43d589: mov ecx, dword ptr [esi + 0x520]
    43d58f: fimul dword ptr [ecx + 0x16f8]
- 0x43de62 bytes=e899803800 call 0x7c5f00 形态=[none] 前序(12条):
    43de35: mov ecx, ebx
    43de37: call 0x4a5130
    43de3c: test al, al
    43de3e: jne 0x43de4f
    43de40: mov ecx, ebx
    43de42: call 0x4a51b0
    43de47: test al, al
    43de49: je 0x43df5a
    43de4f: mov ecx, ebx
    43de51: call 0x4a52f0
    43de56: mov edx, dword ptr [ebp + 0x520]
    43de5c: fimul dword ptr [edx + 0xf00]
- 0x43ea92 bytes=e869743800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    43ea75: fld st(2)
    43ea77: fmul st(3)
    43ea79: faddp st(1)
    43ea7b: fld st(3)
    43ea7d: fmul st(4)
    43ea7f: faddp st(1)
    43ea81: fstp qword ptr [esp]
    43ea84: fstp st(0)
    43ea86: fstp st(0)
    43ea88: fstp st(0)
    43ea8a: call 0x4cac40
    43ea8f: add esp, 8
- 0x43eae2 bytes=e819743800 call 0x7c5f00 形态=[none] 前序(12条):
    43eaaf: test ah, 0x41
    43eab2: jne 0x43eac4
    43eab4: mov dword ptr [esp + 0x18], 0
    43eabc: mov dword ptr [esp + 0x1c], 0x3ff00000
    43eac4: mov edx, dword ptr [esp + 0x1c]
    43eac8: mov eax, dword ptr [esp + 0x18]
    43eacc: push edx
    43eacd: push eax
    43eace: call 0x4cad80
    43ead3: fmul qword ptr [0x7e4418]
    43ead9: add esp, 8
    43eadc: fmul qword ptr [0x7e4410]
- 0x43ec94 bytes=e867723800 call 0x7c5f00 形态=[fstp] 前序(12条):
    43ec70: push eax
    43ec71: sub esp, 8
    43ec74: fstp qword ptr [esp + 0x24]
    43ec78: fild dword ptr [ecx + 0x16b8]
    43ec7e: mov edx, dword ptr [esp + 0x28]
    43ec82: mov eax, dword ptr [esp + 0x24]
    43ec86: fstp qword ptr [esp]
    43ec89: push edi
    43ec8a: push edx
    43ec8b: push eax
    43ec8c: call 0x4cac40
    43ec91: add esp, 8
- 0x43ecda bytes=e821723800 call 0x7c5f00 形态=[fstp] 前序(12条):
    43ecb6: mov eax, dword ptr [esp + 0x1c]
    43ecba: lea ecx, [esp + 0x10]
    43ecbe: fild dword ptr [edx + 0x16b8]
    43ecc4: push ecx
    43ecc5: mov ecx, dword ptr [esp + 0x1c]
    43ecc9: sub esp, 8
    43eccc: fstp qword ptr [esp]
    43eccf: push edi
    43ecd0: push eax
    43ecd1: push ecx
    43ecd2: call 0x4cac40
    43ecd7: add esp, 8
- 0x43ee27 bytes=e8d4703800 call 0x7c5f00 形态=[fstp] 前序(12条):
    43edf6: mov dword ptr [esp + 0x34], ecx
    43edfa: sub esp, 8
    43edfd: fild dword ptr [esp + 0x3c]
    43ee01: fisub dword ptr [esp + 0x28]
    43ee05: fstp qword ptr [esp + 8]
    43ee09: fild dword ptr [esp + 0x2c]
    43ee0d: fisub dword ptr [eax + 4]
    43ee10: fstp qword ptr [esp]
    43ee13: call 0x4cae30
    43ee18: fsub qword ptr [0x7e2820]
    43ee1e: add esp, 0x10
    43ee21: fmul qword ptr [0x7e2818]
- 0x44426c bytes=e88f1c3800 call 0x7c5f00 形态=[fstp] 前序(12条):
    44423d: fsubp st(1)
    44423f: mov dword ptr [esp + 0x30], edx
    444243: fstp qword ptr [esp + 8]
    444247: fild dword ptr [esp + 0x30]
    44424b: mov dword ptr [esp + 0x30], eax
    44424f: fild dword ptr [esp + 0x30]
    444253: fsubp st(1)
    444255: fstp qword ptr [esp]
    444258: call 0x4cae30
    44425d: fsub qword ptr [0x7e2820]
    444263: add esp, 0x10
    444266: fmul qword ptr [0x7e2818]
- 0x4446db bytes=e820183800 call 0x7c5f00 形态=[fstp] 前序(12条):
    4446ab: sub esp, 8
    4446ae: mov dword ptr [esp + 0x28], ecx
    4446b2: sub esp, 8
    4446b5: fisub dword ptr [esp + 0x30]
    4446b9: fstp qword ptr [esp + 8]
    4446bd: fild dword ptr [eax + 4]
    4446c0: fisub dword ptr [esp + 0x58]
    4446c4: fstp qword ptr [esp]
    4446c7: call 0x4cae30
    4446cc: fsub qword ptr [0x7e2820]
    4446d2: add esp, 0x10
    4446d5: fmul qword ptr [0x7e2818]
- 0x444abb bytes=e840143800 call 0x7c5f00 形态=[fstp] 前序(12条):
    444a8b: sub esp, 8
    444a8e: mov dword ptr [esp + 0x4c], ecx
    444a92: sub esp, 8
    444a95: fisub dword ptr [esp + 0x54]
    444a99: fstp qword ptr [esp + 8]
    444a9d: fild dword ptr [eax + 4]
    444aa0: fisub dword ptr [esp + 0x34]
    444aa4: fstp qword ptr [esp]
    444aa7: call 0x4cae30
    444aac: fsub qword ptr [0x7e2820]
    444ab2: add esp, 0x10
    444ab5: fmul qword ptr [0x7e2818]
- 0x445ec0 bytes=e83b003800 call 0x7c5f00 形态=[fstp] 前序(12条):
    445e91: fild dword ptr [esp + 8]
    445e95: sub esp, 8
    445e98: sub esp, 8
    445e9b: fisub dword ptr [esp + 0x1c]
    445e9f: fstp qword ptr [esp + 8]
    445ea3: fild dword ptr [eax + 4]
    445ea6: fisub dword ptr [edi + 4]
    445ea9: fstp qword ptr [esp]
    445eac: call 0x4cae30
    445eb1: fsub qword ptr [0x7e2820]
    445eb7: add esp, 0x10
    445eba: fmul qword ptr [0x7e2818]
- 0x445ff1 bytes=e80aff3700 call 0x7c5f00 形态=[none] 前序(12条):
    445fc1: mov edx, dword ptr [esp + 0x20]
    445fc5: mov dword ptr [edi + 4], edx
    445fc8: mov dword ptr [edi + 8], ecx
    445fcb: or edi, 0xffffffff
    445fce: test al, al
    445fd0: jne 0x4467d0
    445fd6: mov al, byte ptr [esi + 0x16bb]
    445fdc: test al, al
    445fde: je 0x446183
    445fe4: lea esi, [ebp + 0x33c]
    445fea: mov ecx, esi
    445fec: call 0x6c9650
- 0x446001 bytes=e8fafe3700 call 0x7c5f00 形态=[none] 前序(12条):
    445fd0: jne 0x4467d0
    445fd6: mov al, byte ptr [esi + 0x16bb]
    445fdc: test al, al
    445fde: je 0x446183
    445fe4: lea esi, [ebp + 0x33c]
    445fea: mov ecx, esi
    445fec: call 0x6c9650
    445ff1: call 0x7c5f00
    445ff6: test eax, eax
    445ff8: je 0x446016
    445ffa: mov ecx, esi
    445ffc: call 0x6c9650
- 0x447c36 bytes=e8c5e23700 call 0x7c5f00 形态=[fstp] 前序(12条):
    447c07: fild dword ptr [esp + 0x44]
    447c0b: sub esp, 8
    447c0e: sub esp, 8
    447c11: fisub dword ptr [esp + 0x18]
    447c15: fstp qword ptr [esp + 8]
    447c19: fild dword ptr [eax + 4]
    447c1c: fisub dword ptr [edi + 4]
    447c1f: fstp qword ptr [esp]
    447c22: call 0x4cae30
    447c27: fsub qword ptr [0x7e2820]
    447c2d: add esp, 0x10
    447c30: fmul qword ptr [0x7e2818]
- 0x447e7c bytes=e87fe03700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    447e5f: fld st(2)
    447e61: fmul st(3)
    447e63: faddp st(1)
    447e65: fld st(3)
    447e67: fmul st(4)
    447e69: faddp st(1)
    447e6b: fstp qword ptr [esp]
    447e6e: fstp st(0)
    447e70: fstp st(0)
    447e72: fstp st(0)
    447e74: call 0x4cac40
    447e79: add esp, 8
- 0x4497bf bytes=e83cc73700 call 0x7c5f00 形态=[fld] 前序(12条):
    4497a2: mov eax, 1
    4497a7: pop edi
    4497a8: pop esi
    4497a9: pop ebp
    4497aa: pop ebx
    4497ab: mov esp, ebp
    4497ad: pop ebp
    4497ae: ret 
    4497af: mov ecx, esi
    4497b1: call 0x5b3a00
    4497b6: fld qword ptr [eax + 0x18]
    4497b9: fmul qword ptr [0x7e27f8]
- 0x4498fe bytes=e8fdc53700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4498e1: fld st(2)
    4498e3: fmul st(3)
    4498e5: faddp st(1)
    4498e7: fld st(3)
    4498e9: fmul st(4)
    4498eb: faddp st(1)
    4498ed: fstp qword ptr [esp]
    4498f0: fstp st(0)
    4498f2: fstp st(0)
    4498f4: fstp st(0)
    4498f6: call 0x4cac40
    4498fb: add esp, 8
- 0x4499db bytes=e820c53700 call 0x7c5f00 形态=[fld] 前序(12条):
    4499af: push 0
    4499b1: push 0x14
    4499b3: mov ecx, esi
    4499b5: call dword ptr [eax + 0x1e8]
    4499bb: mov ecx, dword ptr [esi + 0x520]
    4499c1: mov al, byte ptr [ecx + 0x16a9]
    4499c7: mov ecx, esi
    4499c9: test al, al
    4499cb: je 0x449a01
    4499cd: call 0x5b3a00
    4499d2: fld qword ptr [eax + 0x10]
    4499d5: fmul qword ptr [0x7e27f8]
- 0x449a0f bytes=e8ecc43700 call 0x7c5f00 形态=[fld] 前序(12条):
    4499f2: call 0x65c7e0
    4499f7: add eax, esi
    4499f9: pop edi
    4499fa: pop esi
    4499fb: pop ebp
    4499fc: pop ebx
    4499fd: mov esp, ebp
    4499ff: pop ebp
    449a00: ret 
    449a01: call 0x5b3a00
    449a06: fld qword ptr [eax + 0x10]
    449a09: fmul qword ptr [0x7e27f8]
- 0x44a024 bytes=e8d7be3700 call 0x7c5f00 形态=[none] 前序(12条):
    449ffa: push eax
    449ffb: lea eax, [esp + 0x1c]
    449fff: mov ecx, ebx
    44a001: push eax
    44a002: call dword ptr [edx + 0xd8]
    44a008: test al, al
    44a00a: je 0x44a16b
    44a010: mov edx, dword ptr [ebx]
    44a012: mov ecx, ebx
    44a014: call dword ptr [edx + 0x88]
    44a01a: fild dword ptr [eax + 0xa0]
    44a020: fmul qword ptr [esp + 0x24]
- 0x44a25a bytes=e8a1bc3700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44a23a: call 0x6c9820
    44a23f: mov esi, eax
    44a241: cmp esi, -1
    44a244: je 0x44a287
    44a246: push esi
    44a247: push esi
    44a248: mov ecx, edi
    44a24a: call 0x6c9680
    44a24f: push ecx
    44a250: mov ecx, edi
    44a252: fstp dword ptr [esp]
    44a255: call 0x6c96b0
- 0x44ad36 bytes=e8c5b13700 call 0x7c5f00 形态=[fld] 前序(12条):
    44ad07: mov cl, byte ptr [eax + 0x16b8]
    44ad0d: test cl, cl
    44ad0f: je 0x44af86
    44ad15: mov ecx, dword ptr [esi + 0xbc]
    44ad1b: sub ecx, ebx
    44ad1d: je 0x44ae44
    44ad23: dec ecx
    44ad24: je 0x44ad5a
    44ad26: mov ecx, esi
    44ad28: call 0x5b3a00
    44ad2d: fld qword ptr [eax + 0x18]
    44ad30: fmul qword ptr [0x7e27f8]
- 0x44b487 bytes=e874aa3700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    44b462: fld st(0)
    44b464: fmul st(1)
    44b466: fld qword ptr [esp + 0x20]
    44b46a: fmul qword ptr [esp + 0x20]
    44b46e: faddp st(1)
    44b470: fld qword ptr [esp + 0x38]
    44b474: fmul qword ptr [esp + 0x38]
    44b478: faddp st(1)
    44b47a: fstp qword ptr [esp]
    44b47d: fstp st(0)
    44b47f: call 0x4cac40
    44b484: add esp, 8
- 0x44c829 bytes=e8d2963700 call 0x7c5f00 形态=[fld] 前序(12条):
    44c806: mov edx, dword ptr [ebx]
    44c808: call dword ptr [edx + 0x58]
    44c80b: mov eax, dword ptr [esp + 0x14]
    44c80f: test eax, eax
    44c811: je 0x44c819
    44c813: mov ecx, dword ptr [eax]
    44c815: push eax
    44c816: call dword ptr [ecx + 8]
    44c819: mov ecx, ebp
    44c81b: call 0x5b3a00
    44c820: fld qword ptr [eax + 0x10]
    44c823: fmul qword ptr [0x7e27f8]
- 0x44c948 bytes=e8b3953700 call 0x7c5f00 形态=[fld] 前序(12条):
    44c918: mov ecx, esi
    44c91a: call dword ptr [edx + 0x334]
    44c920: mov eax, dword ptr [ebp + 0xe8]
    44c926: inc ebx
    44c927: cmp ebx, eax
    44c929: jl 0x44c859
    44c92f: mov al, byte ptr [esp + 0x13]
    44c933: test al, al
    44c935: je 0x44c955
    44c937: mov eax, dword ptr [0x8871e0]
    44c93c: fld qword ptr [eax + 0x1508]
    44c942: fmul qword ptr [0x7e27f8]
- 0x44d060 bytes=e89b8e3700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44d02b: movsx edx, word ptr [eax + 2]
    44d02f: fisub dword ptr [esp + 0x58]
    44d033: shl edx, 8
    44d036: add edx, 0x80
    44d03c: mov dword ptr [esp + 0x7c], edx
    44d040: fstp qword ptr [esp + 8]
    44d044: fild dword ptr [esp + 0x5c]
    44d048: fisub dword ptr [esp + 0x7c]
    44d04c: fstp qword ptr [esp]
    44d04f: call 0x4cae30
    44d054: fsub qword ptr [0x7e2820]
    44d05a: fmul qword ptr [0x7e2818]
- 0x44d280 bytes=e87b8c3700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44d25c: push eax
    44d25d: sub esp, 8
    44d260: fstp qword ptr [esp + 0x3c]
    44d264: fild dword ptr [ecx + 0x16b8]
    44d26a: mov edx, dword ptr [esp + 0x40]
    44d26e: mov eax, dword ptr [esp + 0x3c]
    44d272: fstp qword ptr [esp]
    44d275: push ebx
    44d276: push edx
    44d277: push eax
    44d278: call 0x4cac40
    44d27d: add esp, 8
- 0x44d2ca bytes=e8318c3700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44d2a6: mov eax, dword ptr [esp + 0x34]
    44d2aa: lea ecx, [esp + 0x14]
    44d2ae: fild dword ptr [edx + 0x16b8]
    44d2b4: push ecx
    44d2b5: mov ecx, dword ptr [esp + 0x34]
    44d2b9: sub esp, 8
    44d2bc: fstp qword ptr [esp]
    44d2bf: push ebx
    44d2c0: push eax
    44d2c1: push ecx
    44d2c2: call 0x4cac40
    44d2c7: add esp, 8
- 0x44d354 bytes=e8a78b3700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44d32b: mov edx, dword ptr [esp + 0x34]
    44d32f: fstp qword ptr [esp + 0x50]
    44d333: mov eax, dword ptr [esp + 0x54]
    44d337: mov ecx, dword ptr [esp + 0x50]
    44d33b: push eax
    44d33c: mov eax, dword ptr [esp + 0x34]
    44d340: push ecx
    44d341: push edx
    44d342: push eax
    44d343: call 0x4cae30
    44d348: fsub qword ptr [0x7e2820]
    44d34e: fmul qword ptr [0x7e2818]
- 0x44d594 bytes=e867893700 call 0x7c5f00 形态=[fld] 前序(12条):
    44d577: mov eax, 0x3c
    44d57c: pop edi
    44d57d: pop esi
    44d57e: pop ebp
    44d57f: pop ebx
    44d580: mov esp, ebp
    44d582: pop ebp
    44d583: ret 
    44d584: mov ecx, esi
    44d586: call 0x5b3a00
    44d58b: fld qword ptr [eax + 0x10]
    44d58e: fmul qword ptr [0x7e27f8]
- 0x44d74b bytes=e8b0873700 call 0x7c5f00 形态=[fstp] 前序(12条):
    44d71f: mov al, byte ptr [esi + 0x16bc]
    44d725: test al, al
    44d727: je 0x44d755
    44d729: mov ecx, dword ptr [ecx + 0x21c]
    44d72f: call 0x4f9750
    44d734: mov eax, dword ptr [esi]
    44d736: mov ecx, esi
    44d738: fstp qword ptr [esp + 8]
    44d73c: call dword ptr [eax + 0x74]
    44d73f: mov dword ptr [esp + 4], eax
    44d743: fild dword ptr [esp + 4]
    44d747: fmul qword ptr [esp + 8]
- 0x44dc94 bytes=e867823700 call 0x7c5f00 形态=[fld] 前序(12条):
    44dc65: mov byte ptr [eax + 0x5778], 1
    44dc6c: jmp 0x44dc84
    44dc6e: push esi
    44dc6f: lea ecx, [ebp + 0x114]
    44dc75: call 0x4733a0
    44dc7a: mov edx, dword ptr [esi]
    44dc7c: mov ecx, esi
    44dc7e: call dword ptr [edx + 0x11c]
    44dc84: mov ecx, ebp
    44dc86: call 0x5b3a00
    44dc8b: fld qword ptr [eax + 0x10]
    44dc8e: fmul qword ptr [0x7e27f8]
- 0x44e277 bytes=e8847c3700 call 0x7c5f00 形态=[fld] 前序(12条):
    44e24e: test al, al
    44e250: je 0x44e267
    44e252: mov eax, dword ptr [ebp]
    44e255: push 1
    44e257: push edi
    44e258: mov ecx, ebp
    44e25a: call dword ptr [eax + 0x484]
    44e260: mov byte ptr [ebp + 0x80], 1
    44e267: mov ecx, ebp
    44e269: call 0x5b3a00
    44e26e: fld qword ptr [eax + 0x10]
    44e271: fmul qword ptr [0x7e27f8]
- 0x44e490 bytes=e86b7a3700 call 0x7c5f00 形态=[fld] 前序(12条):
    44e45b: mov ecx, dword ptr [esi + 0xbc]
    44e461: cmp ecx, 4
    44e464: ja 0x44e4ba
    44e466: jmp dword ptr [ecx*4 + 0x44e798]
    44e46d: lea edi, [esi + 0x350]
    44e473: mov ecx, edi
    44e475: call 0x4a51b0
    44e47a: test al, al
    44e47c: je 0x44e4ee
    44e47e: mov eax, dword ptr [esi + 0x520]
    44e484: fld qword ptr [eax + 0xe28]
    44e48a: fmul qword ptr [0x7e27f8]
- 0x44e4ca bytes=e8317a3700 call 0x7c5f00 形态=[fld] 前序(12条):
    44e495: mov ecx, dword ptr [0xa8ed84]
    44e49b: lea edx, [esi + 0x604]
    44e4a1: mov dword ptr [esi + 0xbc], 2
    44e4ab: mov dword ptr [edx], ecx
    44e4ad: mov ecx, dword ptr [esp + 0x20]
    44e4b1: mov dword ptr [edx + 4], ecx
    44e4b4: mov dword ptr [edx + 8], eax
    44e4b7: mov dword ptr [edx + 0xc], eax
    44e4ba: mov ecx, esi
    44e4bc: call 0x5b3a00
    44e4c1: fld qword ptr [eax + 0x10]
    44e4c4: fmul qword ptr [0x7e27f8]
- 0x44e5b2 bytes=e849793700 call 0x7c5f00 形态=[fld] 前序(12条):
    44e579: mov edx, dword ptr [eax + 4]
    44e57c: mov dword ptr [ecx + 4], edx
    44e57f: mov edx, dword ptr [eax + 8]
    44e582: mov eax, dword ptr [eax + 0xc]
    44e585: mov dword ptr [ecx + 8], edx
    44e588: mov dword ptr [ecx + 0xc], eax
    44e58b: mov ecx, dword ptr [0x887324]
    44e591: call 0x6d2790
    44e596: mov ecx, dword ptr [esi + 0x520]
    44e59c: mov dword ptr [esi + 0xbc], 1
    44e5a6: fld qword ptr [ecx + 0xe28]
    44e5ac: fmul qword ptr [0x7e27f8]
- 0x44e6b1 bytes=e84a783700 call 0x7c5f00 形态=[fld] 前序(12条):
    44e673: mov dword ptr [esp + 8], edi
    44e677: fild dword ptr [esp + 8]
    44e67b: fidiv dword ptr [esp + 0xc]
    44e67f: fcomp qword ptr [0x7e1718]
    44e685: fnstsw ax
    44e687: test ah, 0x40
    44e68a: je 0x44e4ba
    44e690: mov dword ptr [esi + 0xbc], 3
    44e69a: jmp 0x44e4ba
    44e69f: mov ecx, dword ptr [esi + 0x520]
    44e6a5: fld qword ptr [ecx + 0xe28]
    44e6ab: fmul qword ptr [0x7e27f8]
- 0x44e757 bytes=e8a4773700 call 0x7c5f00 形态=[none] 前序(12条):
    44e72e: mov ecx, edi
    44e730: call 0x4a5130
    44e735: test al, al
    44e737: jne 0x44e744
    44e739: mov ecx, edi
    44e73b: call 0x4a51b0
    44e740: test al, al
    44e742: je 0x44e774
    44e744: mov ecx, edi
    44e746: call 0x4a52f0
    44e74b: mov eax, dword ptr [esi + 0x520]
    44e751: fimul dword ptr [eax + 0x16f8]
- 0x44e86a bytes=e891763700 call 0x7c5f00 形态=[none] 前序(12条):
    44e847: add ecx, 4
    44e84a: dec edx
    44e84b: jne 0x44e83b
    44e84d: mov dword ptr [esp + 8], edi
    44e851: test edi, edi
    44e853: jle 0x44e873
    44e855: mov al, byte ptr [esi + 0x660]
    44e85b: test al, al
    44e85d: je 0x44e873
    44e85f: mov ecx, esi
    44e861: call 0x5f5c60
    44e866: fimul dword ptr [esp + 8]
- 0x44fb9a bytes=e861633700 call 0x7c5f00 形态=[none] 前序(12条):
    44fb61: mov byte ptr [esi + 0x6ca], cl
    44fb67: mov ecx, dword ptr [esp + 0x18]
    44fb6b: mov eax, 0x100
    44fb70: mov byte ptr [esi + 0x6cb], dl
    44fb76: cmp ecx, eax
    44fb78: mov byte ptr [esi + 0x6c9], bl
    44fb7e: jl 0x44fb84
    44fb80: mov dword ptr [esp + 0x18], eax
    44fb84: fild dword ptr [esp + 0x18]
    44fb88: mov edi, dword ptr [esi + 0x520]
    44fb8e: fmul qword ptr [0x7e1740]
    44fb94: fimul dword ptr [edi + 0xa0]
- 0x44ffb3 bytes=e8485f3700 call 0x7c5f00 形态=[fadd] 前序(12条):
    44ff8c: mov eax, dword ptr [esi]
    44ff8e: lea ecx, [esp + 0x34]
    44ff92: push edx
    44ff93: push ecx
    44ff94: mov ecx, esi
    44ff96: call dword ptr [eax + 0x1b8]
    44ff9c: movsx edx, word ptr [eax]
    44ff9f: push edx
    44ffa0: mov ecx, esi
    44ffa2: call 0x5f5c60
    44ffa7: fmul qword ptr [0x7e1710]
    44ffad: fadd qword ptr [0x7e1738]
- 0x4501e2 bytes=e8195d3700 call 0x7c5f00 形态=[fld] 前序(12条):
    4501af: call 0x4ca1a0
    4501b4: mov ecx, dword ptr [esi + 0x524]
    4501ba: cmp ecx, ebx
    4501bc: je 0x450242
    4501c2: mov edx, dword ptr [ecx]
    4501c4: push 1
    4501c6: call dword ptr [edx + 0x20]
    4501c9: jmp 0x450242
    4501cb: mov eax, dword ptr [0x8871e0]
    4501d0: mov edi, dword ptr [0xa8ed84]
    4501d6: fld qword ptr [eax + 0x5f8]
    4501dc: fmul qword ptr [0x7e27f8]
- 0x450733 bytes=e8c8573700 call 0x7c5f00 形态=[fld] 前序(12条):
    4506fb: push 1
    4506fd: mov ecx, esi
    4506ff: mov byte ptr [edx + 0x245], 1
    450706: mov eax, dword ptr [esi]
    450708: call dword ptr [eax + 0x19c]
    45070e: mov ecx, dword ptr [esi + 0x21c]
    450714: call 0x50b730
    450719: test al, al
    45071b: jne 0x450813
    450721: mov edi, dword ptr [esi + 0x21c]
    450727: fld qword ptr [edi + 0x1c0]
    45072d: fmul qword ptr [0x7e44b8]
- 0x450746 bytes=e8b5573700 call 0x7c5f00 形态=[fld] 前序(12条):
    450708: call dword ptr [eax + 0x19c]
    45070e: mov ecx, dword ptr [esi + 0x21c]
    450714: call 0x50b730
    450719: test al, al
    45071b: jne 0x450813
    450721: mov edi, dword ptr [esi + 0x21c]
    450727: fld qword ptr [edi + 0x1c0]
    45072d: fmul qword ptr [0x7e44b8]
    450733: call 0x7c5f00
    450738: fld qword ptr [edi + 0x1c0]
    45073e: fmul qword ptr [0x7e44b0]
    450744: mov ebp, eax
- 0x450832 bytes=e8c9563700 call 0x7c5f00 形态=[fld] 前序(12条):
    450802: test ah, 1
    450805: je 0x450813
    450807: mov edx, dword ptr [esi]
    450809: push 1
    45080b: mov ecx, esi
    45080d: call dword ptr [edx + 0x1a0]
    450813: mov al, byte ptr [esi + 0x6e8]
    450819: test al, al
    45081b: je 0x4509bb
    450821: mov eax, dword ptr [0x8871e0]
    450826: fld qword ptr [eax + 0x16e0]
    45082c: fmul qword ptr [0x7e27f8]
- 0x450ce2 bytes=e819523700 call 0x7c5f00 形态=[none] 前序(12条):
    450cb0: mov ecx, esi
    450cb2: call 0x451890
    450cb7: mov ecx, dword ptr [esi + 0x520]
    450cbd: mov al, byte ptr [ecx + 0x16a8]
    450cc3: test al, al
    450cc5: je 0x450d96
    450ccb: mov edx, dword ptr [ecx + 0x800]
    450cd1: xor eax, eax
    450cd3: test edx, edx
    450cd5: jle 0x450d1b
    450cd7: lea ecx, [esi + 0x33c]
    450cdd: call 0x6c9650
- 0x450d04 bytes=e8f7513700 call 0x7c5f00 形态=[fadd] 前序(12条):
    450cd1: xor eax, eax
    450cd3: test edx, edx
    450cd5: jle 0x450d1b
    450cd7: lea ecx, [esi + 0x33c]
    450cdd: call 0x6c9650
    450ce2: call 0x7c5f00
    450ce7: mov edx, dword ptr [esi + 0x520]
    450ced: shl eax, 2
    450cf0: mov dword ptr [esp + 0x10], eax
    450cf4: fild dword ptr [esp + 0x10]
    450cf8: fidiv dword ptr [edx + 0x800]
    450cfe: fadd qword ptr [0x7e1738]
- 0x450db7 bytes=e844513700 call 0x7c5f00 形态=[none] 前序(12条):
    450d89: test eax, eax
    450d8b: je 0x450d96
    450d8d: push 0xa
    450d8f: mov ecx, esi
    450d91: call 0x451e40
    450d96: mov edx, dword ptr [esi + 0x520]
    450d9c: mov al, byte ptr [edx + 0x16bb]
    450da2: test al, al
    450da4: je 0x450f9e
    450daa: lea edi, [esi + 0x33c]
    450db0: mov ecx, edi
    450db2: call 0x6c9650
- 0x450dc7 bytes=e834513700 call 0x7c5f00 形态=[none] 前序(12条):
    450d96: mov edx, dword ptr [esi + 0x520]
    450d9c: mov al, byte ptr [edx + 0x16bb]
    450da2: test al, al
    450da4: je 0x450f9e
    450daa: lea edi, [esi + 0x33c]
    450db0: mov ecx, edi
    450db2: call 0x6c9650
    450db7: call 0x7c5f00
    450dbc: test eax, eax
    450dbe: je 0x450ddc
    450dc0: mov ecx, edi
    450dc2: call 0x6c9650
- 0x450e19 bytes=e8e2503700 call 0x7c5f00 形态=[none] 前序(12条):
    450dfa: jmp 0x450e0b
    450dfc: cmp ecx, 1
    450dff: jl 0x450e05
    450e01: push 4
    450e03: jmp 0x450e0b
    450e05: test ecx, ecx
    450e07: jl 0x450e12
    450e09: push 3
    450e0b: mov ecx, esi
    450e0d: call 0x451e40
    450e12: mov ecx, edi
    450e14: call 0x6c9650
- 0x450e29 bytes=e8d2503700 call 0x7c5f00 形态=[none] 前序(12条):
    450e05: test ecx, ecx
    450e07: jl 0x450e12
    450e09: push 3
    450e0b: mov ecx, esi
    450e0d: call 0x451e40
    450e12: mov ecx, edi
    450e14: call 0x6c9650
    450e19: call 0x7c5f00
    450e1e: test eax, eax
    450e20: je 0x450e3e
    450e22: mov ecx, edi
    450e24: call 0x6c9650
- 0x452917 bytes=e8e4353700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4528fa: fld st(2)
    4528fc: fmul st(3)
    4528fe: faddp st(1)
    452900: fld st(3)
    452902: fmul st(4)
    452904: faddp st(1)
    452906: fstp qword ptr [esp]
    452909: fstp st(0)
    45290b: fstp st(0)
    45290d: fstp st(0)
    45290f: call 0x4cac40
    452914: add esp, 8
- 0x4529b7 bytes=e844353700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    45299a: fld st(2)
    45299c: fmul st(3)
    45299e: faddp st(1)
    4529a0: fld st(3)
    4529a2: fmul st(4)
    4529a4: faddp st(1)
    4529a6: fstp qword ptr [esp]
    4529a9: fstp st(0)
    4529ab: fstp st(0)
    4529ad: fstp st(0)
    4529af: call 0x4cac40
    4529b4: add esp, 8
- 0x453cc0 bytes=e83b223700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    453c94: fstp dword ptr [esp + 0x34]
    453c98: call 0x458810
    453c9d: mov edx, eax
    453c9f: lea ecx, [esp + 0x34]
    453ca3: call 0x5afb80
    453ca8: mov edx, dword ptr [eax]
    453caa: mov dword ptr [esp + 0x18], edx
    453cae: mov ecx, dword ptr [eax + 4]
    453cb1: fld dword ptr [esp + 0x18]
    453cb5: mov edx, dword ptr [eax + 8]
    453cb8: mov dword ptr [esp + 0x1c], ecx
    453cbc: mov dword ptr [esp + 0x20], edx
- 0x453ccd bytes=e82e223700 call 0x7c5f00 形态=[fld] 前序(12条):
    453ca3: call 0x5afb80
    453ca8: mov edx, dword ptr [eax]
    453caa: mov dword ptr [esp + 0x18], edx
    453cae: mov ecx, dword ptr [eax + 4]
    453cb1: fld dword ptr [esp + 0x18]
    453cb5: mov edx, dword ptr [eax + 8]
    453cb8: mov dword ptr [esp + 0x1c], ecx
    453cbc: mov dword ptr [esp + 0x20], edx
    453cc0: call 0x7c5f00
    453cc5: fld dword ptr [esp + 0x1c]
    453cc9: fchs 
    453ccb: mov ebx, eax
- 0x453cd8 bytes=e823223700 call 0x7c5f00 形态=[fld] 前序(12条):
    453cae: mov ecx, dword ptr [eax + 4]
    453cb1: fld dword ptr [esp + 0x18]
    453cb5: mov edx, dword ptr [eax + 8]
    453cb8: mov dword ptr [esp + 0x1c], ecx
    453cbc: mov dword ptr [esp + 0x20], edx
    453cc0: call 0x7c5f00
    453cc5: fld dword ptr [esp + 0x1c]
    453cc9: fchs 
    453ccb: mov ebx, eax
    453ccd: call 0x7c5f00
    453cd2: fld dword ptr [esp + 0x20]
    453cd6: mov ebp, eax
- 0x455e17 bytes=e8e4003700 call 0x7c5f00 形态=[fld] 前序(12条):
    455de7: mov edi, edx
    455de9: xor ebx, ebx
    455deb: mov dword ptr [esp + 0x18], edi
    455def: test al, cl
    455df1: mov dword ptr [esp + 0x24], esi
    455df5: mov dword ptr [esp + 0x20], ebx
    455df9: mov dword ptr [esp + 0x14], 0x7fffffff
    455e01: jne 0x455e21
    455e03: fld qword ptr [0x89c820]
    455e09: fmul qword ptr [0x7e44c8]
    455e0f: or cl, al
    455e11: mov byte ptr [0x89c828], cl
- 0x455ebf bytes=e83c003700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    455ea2: fld st(2)
    455ea4: fmul st(3)
    455ea6: faddp st(1)
    455ea8: fld st(3)
    455eaa: fmul st(4)
    455eac: faddp st(1)
    455eae: fstp qword ptr [esp]
    455eb1: fstp st(0)
    455eb3: fstp st(0)
    455eb5: fstp st(0)
    455eb7: call 0x4cac40
    455ebc: add esp, 8
- 0x456896 bytes=e865f63600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    456865: mov dword ptr [ecx + 8], eax
    456868: xor cl, cl
    45686a: call 0x456980
    45686f: fild dword ptr [esp + 8]
    456873: push 0x40000000
    456878: push 0
    45687a: fadd qword ptr [0x7e1738]
    456880: fstp qword ptr [esp + 0x10]
    456884: call 0x4cac40
    456889: fdivr qword ptr [esp + 0x10]
    45688d: add esp, 8
    456890: fmul qword ptr [0x7e1728]
- 0x45699e bytes=e85df53600 call 0x7c5f00 形态=[fld] 前序(12条):
    456981: mov ebp, esp
    456983: and esp, 0xfffffff8
    456986: sub esp, 0x7c
    456989: mov al, byte ptr [ebp + 0x20]
    45698c: push ebx
    45698d: fld dword ptr [ebp + 0x18]
    456990: push esi
    456991: push edi
    456992: test al, al
    456994: mov byte ptr [esp + 0xe], dl
    456998: mov byte ptr [esp + 0xf], cl
    45699c: je 0x4569ab
- 0x4569b2 bytes=e849f53600 call 0x7c5f00 形态=[none] 前序(12条):
    456990: push esi
    456991: push edi
    456992: test al, al
    456994: mov byte ptr [esp + 0xe], dl
    456998: mov byte ptr [esp + 0xf], cl
    45699c: je 0x4569ab
    45699e: call 0x7c5f00
    4569a3: mov dword ptr [esp + 0x14], eax
    4569a7: fild dword ptr [esp + 0x14]
    4569ab: mov al, byte ptr [ebp + 0x1c]
    4569ae: test al, al
    4569b0: je 0x4569b9
- 0x4569dc bytes=e81ff53600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    4569ae: test al, al
    4569b0: je 0x4569b9
    4569b2: call 0x7c5f00
    4569b7: jmp 0x4569e1
    4569b9: fadd qword ptr [0x7e1738]
    4569bf: push 0x40000000
    4569c4: push 0
    4569c6: fstp qword ptr [esp + 0x70]
    4569ca: call 0x4cac40
    4569cf: fdivr qword ptr [esp + 0x70]
    4569d3: add esp, 8
    4569d6: fmul qword ptr [0x7e1728]
- 0x456c39 bytes=e8c2f23600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    456c06: mov ebx, 0x818cc8
    456c0b: fstp qword ptr [esp + 0x38]
    456c0f: fild dword ptr [esp + 0x18]
    456c13: fstp qword ptr [esp + 0x30]
    456c17: mov ecx, dword ptr [0xa8ed84]
    456c1d: mov edx, dword ptr [esp + 0x14]
    456c21: add ecx, edx
    456c23: mov dword ptr [esp + 0x18], ecx
    456c27: fild dword ptr [esp + 0x18]
    456c2b: fmul qword ptr [0x7e44e8]
    456c31: fld st(0)
    456c33: fmul qword ptr [0x7e44e0]
- 0x456c73 bytes=e888f23600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    456c4c: fsubr st(1)
    456c4e: fstp qword ptr [esp + 0x18]
    456c52: fstp st(0)
    456c54: fld qword ptr [esp + 0x18]
    456c58: fsub qword ptr [0x7e2820]
    456c5e: fabs 
    456c60: fcomp qword ptr [0x7e3818]
    456c66: fnstsw ax
    456c68: test ah, 1
    456c6b: je 0x456c8a
    456c6d: fld qword ptr [esp + 0x30]
    456c71: fchs 
- 0x456d5c bytes=e89ff13600 call 0x7c5f00 形态=[fld] 前序(12条):
    456d39: fld qword ptr [esp + 0x50]
    456d3d: fchs 
    456d3f: jmp 0x456d45
    456d41: fld qword ptr [esp + 0x50]
    456d45: fld qword ptr [esp + 0x18]
    456d49: fcomp qword ptr [0x7e44d0]
    456d4f: fnstsw ax
    456d51: test ah, 1
    456d54: je 0x456d5c
    456d56: fxch st(1)
    456d58: fchs 
    456d5a: fxch st(1)
- 0x456d63 bytes=e898f13600 call 0x7c5f00 形态=[fld] 前序(12条):
    456d3f: jmp 0x456d45
    456d41: fld qword ptr [esp + 0x50]
    456d45: fld qword ptr [esp + 0x18]
    456d49: fcomp qword ptr [0x7e44d0]
    456d4f: fnstsw ax
    456d51: test ah, 1
    456d54: je 0x456d5c
    456d56: fxch st(1)
    456d58: fchs 
    456d5a: fxch st(1)
    456d5c: call 0x7c5f00
    456d61: mov esi, eax
- 0x457445 bytes=e8b6ea3600 call 0x7c5f00 形态=[none] 前序(12条):
    457414: mov eax, dword ptr [ecx + 0x800]
    45741a: test eax, eax
    45741c: jle 0x4574b0
    457422: mov eax, dword ptr [ebp + 0x21c]
    457428: add eax, 0x24
    45742b: push eax
    45742c: mov ecx, dword ptr [eax]
    45742e: call dword ptr [ecx + 0x18]
    457431: mov edx, dword ptr [0x8871e0]
    457437: mov dword ptr [esp + 0x18], eax
    45743b: fild dword ptr [esp + 0x18]
    45743f: fmul dword ptr [edx + 0xd68]
- 0x4589d1 bytes=e82ad53600 call 0x7c5f00 形态=[none] 前序(12条):
    4589b4: mov edi, eax
    4589b6: rep movsd dword ptr es:[edi], dword ptr [esi]
    4589b8: pop edi
    4589b9: pop esi
    4589ba: add esp, 0x38
    4589bd: ret 4
    4589c0: push esi
    4589c1: mov esi, ecx
    4589c3: push edi
    4589c4: lea edi, [esi + 0x33c]
    4589ca: mov ecx, edi
    4589cc: call 0x6c9650
- 0x4589e4 bytes=e817d53600 call 0x7c5f00 形态=[none] 前序(12条):
    4589c3: push edi
    4589c4: lea edi, [esi + 0x33c]
    4589ca: mov ecx, edi
    4589cc: call 0x6c9650
    4589d1: call 0x7c5f00
    4589d6: test eax, eax
    4589d8: jne 0x4589dd
    4589da: pop edi
    4589db: pop esi
    4589dc: ret 
    4589dd: mov ecx, edi
    4589df: call 0x6c9650
- 0x4590bf bytes=e83cce3600 call 0x7c5f00 形态=[fstp] 前序(12条):
    459090: fild dword ptr [esp + 0x1c]
    459094: sub esp, 8
    459097: sub esp, 8
    45909a: fisub dword ptr [esp + 0x28]
    45909e: fstp qword ptr [esp + 8]
    4590a2: fild dword ptr [eax + 4]
    4590a5: fisub dword ptr [edi + 4]
    4590a8: fstp qword ptr [esp]
    4590ab: call 0x4cae30
    4590b0: fsub qword ptr [0x7e2820]
    4590b6: add esp, 0x10
    4590b9: fmul qword ptr [0x7e2818]
- 0x45b096 bytes=e865ae3600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    45b06c: nop 
    45b06d: nop 
    45b06e: nop 
    45b06f: nop 
    45b070: fld qword ptr [0x89c898]
    45b076: fsub qword ptr [0x89c8c0]
    45b07c: sub esp, 8
    45b07f: fstp qword ptr [esp]
    45b082: call 0x4cad50
    45b087: fmul qword ptr [0x89c8b8]
    45b08d: add esp, 8
    45b090: fmul qword ptr [0x7e1738]
- 0x45b12b bytes=e8d0ad3600 call 0x7c5f00 形态=[fadd] 前序(12条):
    45b108: add esp, 0xc
    45b10b: ret 
    45b10c: nop 
    45b10d: nop 
    45b10e: nop 
    45b10f: nop 
    45b110: push ecx
    45b111: mov eax, dword ptr [0x89ddb8]
    45b116: lea ecx, [eax*4]
    45b11d: mov dword ptr [esp], ecx
    45b121: fild dword ptr [esp]
    45b125: fadd qword ptr [0x7e1738]
- 0x45f2f7 bytes=e8046c3600 call 0x7c5f00 形态=[fld] 前序(12条):
    45f2ca: cmp al, bl
    45f2cc: mov dword ptr [esp + 0x10], esi
    45f2d0: je 0x45f2dd
    45f2d2: mov esi, dword ptr [ebp + 0x16f8]
    45f2d8: inc esi
    45f2d9: mov dword ptr [esp + 0x10], esi
    45f2dd: cmp esi, ebx
    45f2df: jle 0x45f2fe
    45f2e1: mov ecx, dword ptr [0x8871e0]
    45f2e7: fld qword ptr [ecx + 0x1518]
    45f2ed: fmul qword ptr [0x7e27f8]
    45f2f3: fidiv dword ptr [esp + 0x10]
- 0x460ce4 bytes=e817523600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    460cb9: mov eax, edx
    460cbb: mov ecx, esi
    460cbd: shr eax, 0x1f
    460cc0: add edx, eax
    460cc2: mov dword ptr [esp + 0x28], edx
    460cc6: fild dword ptr [esp + 0x28]
    460cca: fstp qword ptr [esp]
    460ccd: push 0x81a91c
    460cd2: push ebx
    460cd3: call 0x5283d0
    460cd8: fmul qword ptr [0x7e4658]
    460cde: fadd qword ptr [0x7e3860]
- 0x460d2d bytes=e8ce513600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    460d02: mov ecx, edx
    460d04: shr ecx, 0x1f
    460d07: add edx, ecx
    460d09: mov ecx, esi
    460d0b: mov dword ptr [esp + 0x28], edx
    460d0f: fild dword ptr [esp + 0x28]
    460d13: fstp qword ptr [esp]
    460d16: push 0x81a90c
    460d1b: push ebx
    460d1c: call 0x5283d0
    460d21: fmul qword ptr [0x7e4658]
    460d27: fadd qword ptr [0x7e3860]
- 0x460d76 bytes=e885513600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    460d4b: mov eax, edx
    460d4d: mov ecx, esi
    460d4f: shr eax, 0x1f
    460d52: add edx, eax
    460d54: mov dword ptr [esp + 0x28], edx
    460d58: fild dword ptr [esp + 0x28]
    460d5c: fstp qword ptr [esp]
    460d5f: push 0x81a8fc
    460d64: push ebx
    460d65: call 0x5283d0
    460d6a: fmul qword ptr [0x7e4658]
    460d70: fadd qword ptr [0x7e3860]
- 0x460dbf bytes=e83c513600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    460d93: shr ecx, 0x1f
    460d96: add edx, ecx
    460d98: sub esp, 8
    460d9b: mov dword ptr [esp + 0x28], edx
    460d9f: fild dword ptr [esp + 0x28]
    460da3: fstp qword ptr [esp]
    460da6: push 0x81a8ec
    460dab: push ebx
    460dac: mov ecx, esi
    460dae: call 0x5283d0
    460db3: fmul qword ptr [0x7e4658]
    460db9: fadd qword ptr [0x7e3860]
- 0x465a91 bytes=e86a043600 call 0x7c5f00 形态=[fld] 前序(12条):
    465a64: test al, al
    465a66: mov dword ptr [esp + 8], edi
    465a6a: je 0x465a77
    465a6c: mov edi, dword ptr [esi + 0x16f8]
    465a72: inc edi
    465a73: mov dword ptr [esp + 8], edi
    465a77: test edi, edi
    465a79: jle 0x465a98
    465a7b: mov ecx, dword ptr [0x8871e0]
    465a81: fld qword ptr [ecx + 0x1518]
    465a87: fmul qword ptr [0x7e27f8]
    465a8d: fidiv dword ptr [esp + 8]
- 0x4661c6 bytes=e835fd3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46619c: nop 
    46619d: nop 
    46619e: nop 
    46619f: nop 
    4661a0: fld qword ptr [0x89ddd8]
    4661a6: fsub qword ptr [0x89de00]
    4661ac: sub esp, 8
    4661af: fstp qword ptr [esp]
    4661b2: call 0x4cad50
    4661b7: fmul qword ptr [0x89ddf8]
    4661bd: add esp, 8
    4661c0: fmul qword ptr [0x7e1738]
- 0x46625b bytes=e8a0fc3500 call 0x7c5f00 形态=[fadd] 前序(12条):
    466238: add esp, 0xc
    46623b: ret 
    46623c: nop 
    46623d: nop 
    46623e: nop 
    46623f: nop 
    466240: push ecx
    466241: mov eax, dword ptr [0x89de70]
    466246: lea ecx, [eax*4]
    46624d: mov dword ptr [esp], ecx
    466251: fild dword ptr [esp]
    466255: fadd qword ptr [0x7e1738]
- 0x466c0f bytes=e8ecf23500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    466bdc: fild dword ptr [esp + 0x18]
    466be0: fmul qword ptr [0x7e48f8]
    466be6: fmul qword ptr [0x7e3cc0]
    466bec: fstp qword ptr [esp]
    466bef: call 0x4cacb0
    466bf4: fmul qword ptr [esi]
    466bf6: fld qword ptr [esi]
    466bf8: fadd qword ptr [0x7e1718]
    466bfe: mov edx, dword ptr [ebp + 0xac]
    466c04: add esp, 8
    466c07: faddp st(1)
    466c09: fimul dword ptr [edx + 0x2dc]
- 0x466c97 bytes=e864f23500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    466c7a: fld st(2)
    466c7c: fmul st(3)
    466c7e: faddp st(1)
    466c80: fld st(3)
    466c82: fmul st(4)
    466c84: faddp st(1)
    466c86: fstp qword ptr [esp]
    466c89: fstp st(0)
    466c8b: fstp st(0)
    466c8d: fstp st(0)
    466c8f: call 0x4cac40
    466c94: add esp, 8
- 0x466cad bytes=e84ef23500 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    466c84: faddp st(1)
    466c86: fstp qword ptr [esp]
    466c89: fstp st(0)
    466c8b: fstp st(0)
    466c8d: fstp st(0)
    466c8f: call 0x4cac40
    466c94: add esp, 8
    466c97: call 0x7c5f00
    466c9c: cmp eax, 0x100
    466ca1: jge 0x466cb4
    466ca3: fild dword ptr [esp + 0x10]
    466ca7: fmul qword ptr [0x7e48f0]
- 0x466f27 bytes=e8d4ef3500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    466f0a: fld st(2)
    466f0c: fmul st(3)
    466f0e: faddp st(1)
    466f10: fld st(3)
    466f12: fmul st(4)
    466f14: faddp st(1)
    466f16: fstp qword ptr [esp]
    466f19: fstp st(0)
    466f1b: fstp st(0)
    466f1d: fstp st(0)
    466f1f: call 0x4cac40
    466f24: add esp, 8
- 0x466f9f bytes=e85cef3500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    466f82: fld st(2)
    466f84: fmul st(3)
    466f86: faddp st(1)
    466f88: fld st(3)
    466f8a: fmul st(4)
    466f8c: faddp st(1)
    466f8e: fstp qword ptr [esp]
    466f91: fstp st(0)
    466f93: fstp st(0)
    466f95: fstp st(0)
    466f97: call 0x4cac40
    466f9c: add esp, 8
- 0x46720c bytes=e8efec3500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4671ee: fmul st(3)
    4671f0: sub esp, 8
    4671f3: faddp st(1)
    4671f5: fld st(3)
    4671f7: fmul st(4)
    4671f9: faddp st(1)
    4671fb: fstp qword ptr [esp]
    4671fe: fstp st(0)
    467200: fstp st(0)
    467202: fstp st(0)
    467204: call 0x4cac40
    467209: add esp, 8
- 0x4672ea bytes=e811ec3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4672b4: fstp qword ptr [ebx + 0x10]
    4672b7: mov eax, ebx
    4672b9: fld qword ptr [ebx + 0x10]
    4672bc: mov ecx, dword ptr [eax]
    4672be: mov dword ptr [esp + 0xcc], ecx
    4672c5: mov edx, dword ptr [eax + 4]
    4672c8: mov dword ptr [esp + 0xd0], edx
    4672cf: mov ecx, dword ptr [eax + 8]
    4672d2: fld qword ptr [esp + 0xcc]
    4672d9: mov edx, dword ptr [eax + 0xc]
    4672dc: mov dword ptr [esp + 0xd4], ecx
    4672e3: mov dword ptr [esp + 0xd8], edx
- 0x4672f8 bytes=e803ec3500 call 0x7c5f00 形态=[fld] 前序(12条):
    4672bc: mov ecx, dword ptr [eax]
    4672be: mov dword ptr [esp + 0xcc], ecx
    4672c5: mov edx, dword ptr [eax + 4]
    4672c8: mov dword ptr [esp + 0xd0], edx
    4672cf: mov ecx, dword ptr [eax + 8]
    4672d2: fld qword ptr [esp + 0xcc]
    4672d9: mov edx, dword ptr [eax + 0xc]
    4672dc: mov dword ptr [esp + 0xd4], ecx
    4672e3: mov dword ptr [esp + 0xd8], edx
    4672ea: call 0x7c5f00
    4672ef: fld qword ptr [esp + 0xd4]
    4672f6: mov esi, eax
- 0x4672ff bytes=e8fceb3500 call 0x7c5f00 形态=[fld] 前序(12条):
    4672c5: mov edx, dword ptr [eax + 4]
    4672c8: mov dword ptr [esp + 0xd0], edx
    4672cf: mov ecx, dword ptr [eax + 8]
    4672d2: fld qword ptr [esp + 0xcc]
    4672d9: mov edx, dword ptr [eax + 0xc]
    4672dc: mov dword ptr [esp + 0xd4], ecx
    4672e3: mov dword ptr [esp + 0xd8], edx
    4672ea: call 0x7c5f00
    4672ef: fld qword ptr [esp + 0xd4]
    4672f6: mov esi, eax
    4672f8: call 0x7c5f00
    4672fd: mov edi, eax
- 0x467436 bytes=e8c5ea3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4673fd: jmp 0x4677d3
    467402: fld qword ptr [esp + 0xa0]
    467409: mov edx, dword ptr [eax + 0x2c8]
    46740f: mov eax, dword ptr [eax + 0x2cc]
    467415: fsub st(1)
    467417: mov ecx, dword ptr [ebp + 0xb0]
    46741d: mov dword ptr [esp + 0x50], edx
    467421: mov dword ptr [esp + 0x64], ecx
    467425: mov dword ptr [esp + 0x54], eax
    467429: fstp qword ptr [esp + 0xa0]
    467430: fstp st(0)
    467432: fld qword ptr [esp + 0x78]
- 0x467440 bytes=e8bbea3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46740f: mov eax, dword ptr [eax + 0x2cc]
    467415: fsub st(1)
    467417: mov ecx, dword ptr [ebp + 0xb0]
    46741d: mov dword ptr [esp + 0x50], edx
    467421: mov dword ptr [esp + 0x64], ecx
    467425: mov dword ptr [esp + 0x54], eax
    467429: fstp qword ptr [esp + 0xa0]
    467430: fstp st(0)
    467432: fld qword ptr [esp + 0x78]
    467436: call 0x7c5f00
    46743b: fld qword ptr [esp + 0x70]
    46743f: push eax
- 0x46744a bytes=e8b1ea3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46741d: mov dword ptr [esp + 0x50], edx
    467421: mov dword ptr [esp + 0x64], ecx
    467425: mov dword ptr [esp + 0x54], eax
    467429: fstp qword ptr [esp + 0xa0]
    467430: fstp st(0)
    467432: fld qword ptr [esp + 0x78]
    467436: call 0x7c5f00
    46743b: fld qword ptr [esp + 0x70]
    46743f: push eax
    467440: call 0x7c5f00
    467445: fld qword ptr [esp + 0x6c]
    467449: push eax
- 0x467471 bytes=e88aea3500 call 0x7c5f00 形态=[fld] 前序(12条):
    467440: call 0x7c5f00
    467445: fld qword ptr [esp + 0x6c]
    467449: push eax
    46744a: call 0x7c5f00
    46744f: push eax
    467450: lea ecx, [esp + 0xb4]
    467457: call 0x41c230
    46745c: lea ecx, [esp + 0x90]
    467463: push ecx
    467464: lea ecx, [esp + 0x6c]
    467468: call 0x46b960
    46746d: fld qword ptr [esp + 0x78]
- 0x46747b bytes=e880ea3500 call 0x7c5f00 形态=[fld] 前序(12条):
    46744a: call 0x7c5f00
    46744f: push eax
    467450: lea ecx, [esp + 0xb4]
    467457: call 0x41c230
    46745c: lea ecx, [esp + 0x90]
    467463: push ecx
    467464: lea ecx, [esp + 0x6c]
    467468: call 0x46b960
    46746d: fld qword ptr [esp + 0x78]
    467471: call 0x7c5f00
    467476: fld qword ptr [esp + 0x70]
    46747a: push eax
- 0x467485 bytes=e876ea3500 call 0x7c5f00 形态=[fld] 前序(12条):
    467457: call 0x41c230
    46745c: lea ecx, [esp + 0x90]
    467463: push ecx
    467464: lea ecx, [esp + 0x6c]
    467468: call 0x46b960
    46746d: fld qword ptr [esp + 0x78]
    467471: call 0x7c5f00
    467476: fld qword ptr [esp + 0x70]
    46747a: push eax
    46747b: call 0x7c5f00
    467480: fld qword ptr [esp + 0x6c]
    467484: push eax
- 0x4677ac bytes=e84fe73500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46777e: fild dword ptr [esp + 0x60]
    467782: jmp 0x467797
    467784: mov al, byte ptr [esp + 0x16]
    467788: test al, al
    46778a: je 0x4677a8
    46778c: add edi, -0x14
    46778f: mov dword ptr [esp + 0x10], edi
    467793: fild dword ptr [esp + 0x10]
    467797: fstp qword ptr [esp + 0x78]
    46779b: mov dword ptr [esp + 0x20], 1
    4677a3: mov byte ptr [esp + 0x18], 1
    4677a8: fld qword ptr [esp + 0x68]
- 0x4677b7 bytes=e844e73500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    467788: test al, al
    46778a: je 0x4677a8
    46778c: add edi, -0x14
    46778f: mov dword ptr [esp + 0x10], edi
    467793: fild dword ptr [esp + 0x10]
    467797: fstp qword ptr [esp + 0x78]
    46779b: mov dword ptr [esp + 0x20], 1
    4677a3: mov byte ptr [esp + 0x18], 1
    4677a8: fld qword ptr [esp + 0x68]
    4677ac: call 0x7c5f00
    4677b1: fld qword ptr [esp + 0x70]
    4677b5: mov esi, eax
- 0x4677c2 bytes=e839e73500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46778f: mov dword ptr [esp + 0x10], edi
    467793: fild dword ptr [esp + 0x10]
    467797: fstp qword ptr [esp + 0x78]
    46779b: mov dword ptr [esp + 0x20], 1
    4677a3: mov byte ptr [esp + 0x18], 1
    4677a8: fld qword ptr [esp + 0x68]
    4677ac: call 0x7c5f00
    4677b1: fld qword ptr [esp + 0x70]
    4677b5: mov esi, eax
    4677b7: call 0x7c5f00
    4677bc: fld qword ptr [esp + 0x78]
    4677c0: mov edi, eax
- 0x4679c5 bytes=e836e53500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4679a8: fld st(2)
    4679aa: fmul st(3)
    4679ac: faddp st(1)
    4679ae: fld st(3)
    4679b0: fmul st(4)
    4679b2: faddp st(1)
    4679b4: fstp qword ptr [esp]
    4679b7: fstp st(0)
    4679b9: fstp st(0)
    4679bb: fstp st(0)
    4679bd: call 0x4cac40
    4679c2: add esp, 8
- 0x467d73 bytes=e888e13500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    467d56: fld st(2)
    467d58: fmul st(3)
    467d5a: faddp st(1)
    467d5c: fld st(3)
    467d5e: fmul st(4)
    467d60: faddp st(1)
    467d62: fstp qword ptr [esp]
    467d65: fstp st(0)
    467d67: fstp st(0)
    467d69: fstp st(0)
    467d6b: call 0x4cac40
    467d70: add esp, 8
- 0x468046 bytes=e8b5de3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    468016: mov edx, dword ptr [esi + 0xec]
    46801c: mov eax, dword ptr [esi + 0xe8]
    468022: fld qword ptr [esi + 0xf0]
    468028: push edx
    468029: push eax
    46802a: sub esp, 8
    46802d: fchs 
    46802f: fstp qword ptr [esp]
    468032: call 0x4cae30
    468037: fsub qword ptr [0x7e2820]
    46803d: add esp, 0x10
    468040: fmul qword ptr [0x7e2818]
- 0x468148 bytes=e8b3dd3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    468116: call 0x5ae860
    46811b: mov eax, dword ptr [esi + 0xec]
    468121: mov ecx, dword ptr [esi + 0xe8]
    468127: fld qword ptr [esi + 0xf0]
    46812d: push eax
    46812e: push ecx
    46812f: sub esp, 8
    468132: fchs 
    468134: fstp qword ptr [esp]
    468137: call 0x4cae30
    46813c: fsub qword ptr [0x7e2820]
    468142: fmul qword ptr [0x7e2818]
- 0x4681d1 bytes=e82add3500 call 0x7c5f00 形态=[fstp] 前序(12条):
    4681a4: mov edx, dword ptr [esi + 0xfc]
    4681aa: fstp qword ptr [esp + 0x18]
    4681ae: mov eax, dword ptr [esp + 0x1c]
    4681b2: mov ecx, dword ptr [esp + 0x18]
    4681b6: push eax
    4681b7: mov eax, dword ptr [esi + 0xf8]
    4681bd: push ecx
    4681be: push edx
    4681bf: push eax
    4681c0: call 0x4cae30
    4681c5: fsub qword ptr [0x7e2820]
    4681cb: fmul qword ptr [0x7e2818]
- 0x4687d4 bytes=e827d73500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4687a5: mov ecx, dword ptr [0x8871e0]
    4687ab: mov edx, dword ptr [0xa8b230]
    4687b1: add esp, 8
    4687b4: mov eax, dword ptr [ecx + 0x1734]
    4687ba: lea ecx, [edx + 0x218]
    4687c0: shl eax, 1
    4687c2: push eax
    4687c3: push 0
    4687c5: fstp dword ptr [esp + 0x18]
    4687c9: call 0x65c7e0
    4687ce: fld dword ptr [esp + 0x10]
    4687d2: mov esi, eax
- 0x468827 bytes=e8d4d63500 call 0x7c5f00 形态=[none] 前序(12条):
    4687eb: mov edx, dword ptr [0xa8b230]
    4687f1: push 0x7ffffffe
    4687f6: push 0
    4687f8: lea ecx, [edx + 0x218]
    4687fe: mov dword ptr [esp + 0x24], eax
    468802: call 0x65c7e0
    468807: mov dword ptr [esp + 0x10], eax
    46880b: fild dword ptr [esp + 0x10]
    46880f: fmul qword ptr [0x7e3570]
    468815: fmul qword ptr [0x7e3cc0]
    46881b: fsub qword ptr [0x7e2820]
    468821: fmul qword ptr [0x7e2818]
- 0x468871 bytes=e88ad63500 call 0x7c5f00 形态=[fstp] 前序(12条):
    468846: fstp qword ptr [esp + 0x10]
    46884a: fild dword ptr [esp + 0x48]
    46884e: mov ecx, dword ptr [esp + 0x14]
    468852: push ecx
    468853: fstp qword ptr [esp + 0x34]
    468857: fild dword ptr [esp + 0x20]
    46885b: fstp qword ptr [esp + 0x24]
    46885f: mov edx, dword ptr [esp + 0x14]
    468863: push edx
    468864: call 0x4cacb0
    468869: fmul qword ptr [esp + 0x28]
    46886d: fsubr qword ptr [esp + 0x38]
- 0x468894 bytes=e867d63500 call 0x7c5f00 形态=[none] 前序(12条):
    468869: fmul qword ptr [esp + 0x28]
    46886d: fsubr qword ptr [esp + 0x38]
    468871: call 0x7c5f00
    468876: mov ecx, dword ptr [esp + 0x18]
    46887a: mov dword ptr [esp + 0x24], eax
    46887e: mov eax, dword ptr [esp + 0x1c]
    468882: push eax
    468883: push ecx
    468884: call 0x4cad00
    468889: fmul qword ptr [esp + 0x30]
    46888d: add esp, 0x10
    468890: fiadd dword ptr [esp + 0x44]
- 0x468e57 bytes=e8a4d03500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    468e3a: fld st(2)
    468e3c: fmul st(3)
    468e3e: faddp st(1)
    468e40: fld st(3)
    468e42: fmul st(4)
    468e44: faddp st(1)
    468e46: fstp qword ptr [esp]
    468e49: fstp st(0)
    468e4b: fstp st(0)
    468e4d: fstp st(0)
    468e4f: call 0x4cac40
    468e54: add esp, 8
- 0x469186 bytes=e875cd3500 call 0x7c5f00 形态=[fld] 前序(12条):
    469156: and edx, 0xff
    46915c: add eax, edx
    46915e: sar eax, 8
    469161: mov word ptr [esp + 0x18], ax
    469166: mov eax, dword ptr [ebx + 4]
    469169: cdq 
    46916a: and edx, 0xff
    469170: add eax, edx
    469172: sar eax, 8
    469175: mov word ptr [esp + 0x1a], ax
    46917a: mov eax, dword ptr [ecx + 0xac]
    469180: fld dword ptr [eax + 0x124]
- 0x46994f bytes=e8acc53500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46991b: mov dword ptr [esp + 0x74], eax
    46991f: fstp st(0)
    469921: mov dword ptr [esp + 0x78], ecx
    469925: fld dword ptr [esp + 0x74]
    469929: fmul dword ptr [0x7e37b8]
    46992f: fld dword ptr [esp + 0x78]
    469933: fmul dword ptr [0x7e37b8]
    469939: mov dword ptr [esp + 0x7c], edx
    46993d: fstp dword ptr [esp + 0x24]
    469941: fld dword ptr [esp + 0x7c]
    469945: fmul dword ptr [0x7e37b8]
    46994b: fstp dword ptr [esp + 0x28]
- 0x46995a bytes=e8a1c53500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    469925: fld dword ptr [esp + 0x74]
    469929: fmul dword ptr [0x7e37b8]
    46992f: fld dword ptr [esp + 0x78]
    469933: fmul dword ptr [0x7e37b8]
    469939: mov dword ptr [esp + 0x7c], edx
    46993d: fstp dword ptr [esp + 0x24]
    469941: fld dword ptr [esp + 0x7c]
    469945: fmul dword ptr [0x7e37b8]
    46994b: fstp dword ptr [esp + 0x28]
    46994f: call 0x7c5f00
    469954: fld dword ptr [esp + 0x24]
    469958: mov ebx, eax
- 0x469967 bytes=e894c53500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    469933: fmul dword ptr [0x7e37b8]
    469939: mov dword ptr [esp + 0x7c], edx
    46993d: fstp dword ptr [esp + 0x24]
    469941: fld dword ptr [esp + 0x7c]
    469945: fmul dword ptr [0x7e37b8]
    46994b: fstp dword ptr [esp + 0x28]
    46994f: call 0x7c5f00
    469954: fld dword ptr [esp + 0x24]
    469958: mov ebx, eax
    46995a: call 0x7c5f00
    46995f: fld dword ptr [esp + 0x28]
    469963: mov dword ptr [esp + 0x78], eax
- 0x46a653 bytes=e8a8b83500 call 0x7c5f00 形态=[fstp] 前序(12条):
    46a61c: mov dword ptr [esp + 0x38], ecx
    46a620: sub esp, 8
    46a623: fild dword ptr [esp + 0x40]
    46a627: fisub dword ptr [esp + 0x94]
    46a62e: fstp qword ptr [esp + 8]
    46a632: fild dword ptr [esp + 0x98]
    46a639: fisub dword ptr [eax + 4]
    46a63c: fstp qword ptr [esp]
    46a63f: call 0x4cae30
    46a644: fsub qword ptr [0x7e2820]
    46a64a: add esp, 0x10
    46a64d: fmul qword ptr [0x7e2818]
- 0x46a719 bytes=e8e2b73500 call 0x7c5f00 形态=[fstp] 前序(12条):
    46a6ec: fstp qword ptr [esp + 0x1c]
    46a6f0: call 0x41c350
    46a6f5: mov ecx, dword ptr [esp + 0x28]
    46a6f9: mov edx, dword ptr [esp + 0x24]
    46a6fd: sub esp, 8
    46a700: fstp qword ptr [esp]
    46a703: push ecx
    46a704: push edx
    46a705: call 0x4cae30
    46a70a: fsub qword ptr [0x7e2820]
    46a710: add esp, 0x10
    46a713: fmul qword ptr [0x7e2818]
- 0x46aac7 bytes=e834b43500 call 0x7c5f00 形态=[fstp] 前序(12条):
    46aa96: mov dword ptr [esp + 0x40], edx
    46aa9a: sub esp, 8
    46aa9d: fild dword ptr [esp + 0x48]
    46aaa1: fisub dword ptr [esp + 0x64]
    46aaa5: fstp qword ptr [esp + 8]
    46aaa9: fild dword ptr [esp + 0x68]
    46aaad: fisub dword ptr [eax + 4]
    46aab0: fstp qword ptr [esp]
    46aab3: call 0x4cae30
    46aab8: fsub qword ptr [0x7e2820]
    46aabe: add esp, 0x10
    46aac1: fmul qword ptr [0x7e2818]
- 0x46ac2c bytes=e8cfb23500 call 0x7c5f00 形态=[fstp] 前序(12条):
    46ac00: fstp qword ptr [esp + 0x24]
    46ac04: fstp st(0)
    46ac06: call 0x41c350
    46ac0b: mov eax, dword ptr [esp + 0x28]
    46ac0f: mov ecx, dword ptr [esp + 0x24]
    46ac13: sub esp, 8
    46ac16: fstp qword ptr [esp]
    46ac19: push eax
    46ac1a: push ecx
    46ac1b: call 0x4cae30
    46ac20: fsub qword ptr [0x7e2820]
    46ac26: fmul qword ptr [0x7e2818]
- 0x46bac6 bytes=e835a43500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46ba9c: nop 
    46ba9d: nop 
    46ba9e: nop 
    46ba9f: nop 
    46baa0: fld qword ptr [0x89de78]
    46baa6: fsub qword ptr [0x89dea0]
    46baac: sub esp, 8
    46baaf: fstp qword ptr [esp]
    46bab2: call 0x4cad50
    46bab7: fmul qword ptr [0x89de98]
    46babd: add esp, 8
    46bac0: fmul qword ptr [0x7e1738]
- 0x46bb5b bytes=e8a0a33500 call 0x7c5f00 形态=[fadd] 前序(12条):
    46bb38: add esp, 0xc
    46bb3b: ret 
    46bb3c: nop 
    46bb3d: nop 
    46bb3e: nop 
    46bb3f: nop 
    46bb40: push ecx
    46bb41: mov eax, dword ptr [0x89def0]
    46bb46: lea ecx, [eax*4]
    46bb4d: mov dword ptr [esp], ecx
    46bb51: fild dword ptr [esp]
    46bb55: fadd qword ptr [0x7e1738]
- 0x46ca66 bytes=e895943500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46ca3c: nop 
    46ca3d: nop 
    46ca3e: nop 
    46ca3f: nop 
    46ca40: fld qword ptr [0x89def8]
    46ca46: fsub qword ptr [0x89df10]
    46ca4c: sub esp, 8
    46ca4f: fstp qword ptr [esp]
    46ca52: call 0x4cad50
    46ca57: fmul qword ptr [0x89df08]
    46ca5d: add esp, 8
    46ca60: fmul qword ptr [0x7e1738]
- 0x46cafb bytes=e800943500 call 0x7c5f00 形态=[fadd] 前序(12条):
    46cad8: add esp, 0xc
    46cadb: ret 
    46cadc: nop 
    46cadd: nop 
    46cade: nop 
    46cadf: nop 
    46cae0: push ecx
    46cae1: mov eax, dword ptr [0x89df60]
    46cae6: lea ecx, [eax*4]
    46caed: mov dword ptr [esp], ecx
    46caf1: fild dword ptr [esp]
    46caf5: fadd qword ptr [0x7e1738]
- 0x46d216 bytes=e8e58c3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    46d1ec: nop 
    46d1ed: nop 
    46d1ee: nop 
    46d1ef: nop 
    46d1f0: fld qword ptr [0x89df68]
    46d1f6: fsub qword ptr [0x89dfb0]
    46d1fc: sub esp, 8
    46d1ff: fstp qword ptr [esp]
    46d202: call 0x4cad50
    46d207: fmul qword ptr [0x89dfa8]
    46d20d: add esp, 8
    46d210: fmul qword ptr [0x7e1738]
- 0x46d2ab bytes=e8508c3500 call 0x7c5f00 形态=[fadd] 前序(12条):
    46d288: add esp, 0xc
    46d28b: ret 
    46d28c: nop 
    46d28d: nop 
    46d28e: nop 
    46d28f: nop 
    46d290: push ecx
    46d291: mov eax, dword ptr [0x89e048]
    46d296: lea ecx, [eax*4]
    46d29d: mov dword ptr [esp], ecx
    46d2a1: fild dword ptr [esp]
    46d2a5: fadd qword ptr [0x7e1738]
- 0x471636 bytes=e8c5483500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    47160c: nop 
    47160d: nop 
    47160e: nop 
    47160f: nop 
    471610: fld qword ptr [0x89e0e8]
    471616: fsub qword ptr [0x89e128]
    47161c: sub esp, 8
    47161f: fstp qword ptr [esp]
    471622: call 0x4cad50
    471627: fmul qword ptr [0x89e120]
    47162d: add esp, 8
    471630: fmul qword ptr [0x7e1738]
- 0x4716cb bytes=e830483500 call 0x7c5f00 形态=[fadd] 前序(12条):
    4716a8: add esp, 0xc
    4716ab: ret 
    4716ac: nop 
    4716ad: nop 
    4716ae: nop 
    4716af: nop 
    4716b0: push ecx
    4716b1: mov eax, dword ptr [0x89e178]
    4716b6: lea ecx, [eax*4]
    4716bd: mov dword ptr [esp], ecx
    4716c1: fild dword ptr [esp]
    4716c5: fadd qword ptr [0x7e1738]
- 0x473286 bytes=e8752c3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    47325c: nop 
    47325d: nop 
    47325e: nop 
    47325f: nop 
    473260: fld qword ptr [0x89e180]
    473266: fsub qword ptr [0x89e1a8]
    47326c: sub esp, 8
    47326f: fstp qword ptr [esp]
    473272: call 0x4cad50
    473277: fmul qword ptr [0x89e1a0]
    47327d: add esp, 8
    473280: fmul qword ptr [0x7e1738]
- 0x47331b bytes=e8e02b3500 call 0x7c5f00 形态=[fadd] 前序(12条):
    4732f8: add esp, 0xc
    4732fb: ret 
    4732fc: nop 
    4732fd: nop 
    4732fe: nop 
    4732ff: nop 
    473300: push ecx
    473301: mov eax, dword ptr [0x89e1f8]
    473306: lea ecx, [eax*4]
    47330d: mov dword ptr [esp], ecx
    473311: fild dword ptr [esp]
    473315: fadd qword ptr [0x7e1738]
- 0x473497 bytes=e8642a3500 call 0x7c5f00 形态=[fadd] 前序(12条):
    473475: test esi, esi
    473477: je 0x4734a8
    473479: xor edi, edi
    47347b: test ebx, ebx
    47347d: jle 0x4734a8
    47347f: test esi, esi
    473481: je 0x4734a8
    473483: mov eax, dword ptr [esi]
    473485: mov ecx, esi
    473487: call dword ptr [eax + 0x84]
    47348d: fild dword ptr [esp + 0xc]
    473491: fadd qword ptr [eax + 0x380]
- 0x473636 bytes=e8c5283500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    47360c: nop 
    47360d: nop 
    47360e: nop 
    47360f: nop 
    473610: fld qword ptr [0x89e200]
    473616: fsub qword ptr [0x89e228]
    47361c: sub esp, 8
    47361f: fstp qword ptr [esp]
    473622: call 0x4cad50
    473627: fmul qword ptr [0x89e220]
    47362d: add esp, 8
    473630: fmul qword ptr [0x7e1738]
- 0x4736cb bytes=e830283500 call 0x7c5f00 形态=[fadd] 前序(12条):
    4736a8: add esp, 0xc
    4736ab: ret 
    4736ac: nop 
    4736ad: nop 
    4736ae: nop 
    4736af: nop 
    4736b0: push ecx
    4736b1: mov eax, dword ptr [0x89e278]
    4736b6: lea ecx, [eax*4]
    4736bd: mov dword ptr [esp], ecx
    4736c1: fild dword ptr [esp]
    4736c5: fadd qword ptr [0x7e1738]
- 0x4740d6 bytes=e8251e3500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4740ac: nop 
    4740ad: nop 
    4740ae: nop 
    4740af: nop 
    4740b0: fld qword ptr [0x89e290]
    4740b6: fsub qword ptr [0x89e2b8]
    4740bc: sub esp, 8
    4740bf: fstp qword ptr [esp]
    4740c2: call 0x4cad50
    4740c7: fmul qword ptr [0x89e2b0]
    4740cd: add esp, 8
    4740d0: fmul qword ptr [0x7e1738]
- 0x47416b bytes=e8901d3500 call 0x7c5f00 形态=[fadd] 前序(12条):
    474148: add esp, 0xc
    47414b: ret 
    47414c: nop 
    47414d: nop 
    47414e: nop 
    47414f: nop 
    474150: push ecx
    474151: mov eax, dword ptr [0x89e308]
    474156: lea ecx, [eax*4]
    47415d: mov dword ptr [esp], ecx
    474161: fild dword ptr [esp]
    474165: fadd qword ptr [0x7e1738]
- 0x474652 bytes=e8a9183500 call 0x7c5f00 形态=[fstp] 前序(12条):
    47462d: push 0
    47462f: push eax
    474630: push edx
    474631: call 0x5283d0
    474636: fcom qword ptr [0x7e4900]
    47463c: fnstsw ax
    47463e: test ah, 0x40
    474641: je 0x47464c
    474643: fstp st(0)
    474645: mov eax, dword ptr [esp + 0xc]
    474649: ret 0xc
    47464c: fmul qword ptr [0x7e1710]
- 0x478aa6 bytes=e855d43400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    478a7c: nop 
    478a7d: nop 
    478a7e: nop 
    478a7f: nop 
    478a80: fld qword ptr [0x89e310]
    478a86: fsub qword ptr [0x89e338]
    478a8c: sub esp, 8
    478a8f: fstp qword ptr [esp]
    478a92: call 0x4cad50
    478a97: fmul qword ptr [0x89e330]
    478a9d: add esp, 8
    478aa0: fmul qword ptr [0x7e1738]
- 0x478b3b bytes=e8c0d33400 call 0x7c5f00 形态=[fadd] 前序(12条):
    478b18: add esp, 0xc
    478b1b: ret 
    478b1c: nop 
    478b1d: nop 
    478b1e: nop 
    478b1f: nop 
    478b20: push ecx
    478b21: mov eax, dword ptr [0x89e388]
    478b26: lea ecx, [eax*4]
    478b2d: mov dword ptr [esp], ecx
    478b31: fild dword ptr [esp]
    478b35: fadd qword ptr [0x7e1738]
- 0x47b246 bytes=e8b5ac3400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    47b21c: nop 
    47b21d: nop 
    47b21e: nop 
    47b21f: nop 
    47b220: fld qword ptr [0x89e728]
    47b226: fsub qword ptr [0x89e758]
    47b22c: sub esp, 8
    47b22f: fstp qword ptr [esp]
    47b232: call 0x4cad50
    47b237: fmul qword ptr [0x89e750]
    47b23d: add esp, 8
    47b240: fmul qword ptr [0x7e1738]
- 0x47b2db bytes=e820ac3400 call 0x7c5f00 形态=[fadd] 前序(12条):
    47b2b8: add esp, 0xc
    47b2bb: ret 
    47b2bc: nop 
    47b2bd: nop 
    47b2be: nop 
    47b2bf: nop 
    47b2c0: push ecx
    47b2c1: mov eax, dword ptr [0x89e7c0]
    47b2c6: lea ecx, [eax*4]
    47b2cd: mov dword ptr [esp], ecx
    47b2d1: fild dword ptr [esp]
    47b2d5: fadd qword ptr [0x7e1738]
- 0x47bab0 bytes=e84ba43400 call 0x7c5f00 形态=[fadd] 前序(12条):
    47ba5b: mov dword ptr [0x81cbf8], 0
    47ba65: mov dword ptr [0x81cbfc], 0
    47ba6f: mov dword ptr [0x81cc00], 0
    47ba79: mov dword ptr [0x81cc04], 0
    47ba83: mov dword ptr [0x81cc0c], edx
    47ba89: mov dword ptr [0x81cc18], eax
    47ba8e: mov dword ptr [0x81cc1c], ecx
    47ba94: movsx edx, byte ptr [esi + 0x11b]
    47ba9b: imul edx, dword ptr [0x89e7c0]
    47baa2: mov dword ptr [esp + 4], edx
    47baa6: fild dword ptr [esp + 4]
    47baaa: fadd qword ptr [0x7e1738]
- 0x47bb4d bytes=e8aea33400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    47bb25: test ah, 1
    47bb28: je 0x47bb32
    47bb2a: fstp st(0)
    47bb2c: fld qword ptr [0x7e2800]
    47bb32: fcom qword ptr [ecx + 0x81c918]
    47bb38: fnstsw ax
    47bb3a: test ah, 0x41
    47bb3d: jne 0x47bb47
    47bb3f: fstp st(0)
    47bb41: fld qword ptr [ecx + 0x81c918]
    47bb47: fild dword ptr [esp + 8]
    47bb4b: fadd st(1)
- 0x47c48c bytes=e86f9a3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    47c46b: fild dword ptr [esp + 0x28]
    47c46f: fild dword ptr [esp + 0x24]
    47c473: fld st(0)
    47c475: fmul st(1)
    47c477: fld st(2)
    47c479: fmul st(3)
    47c47b: faddp st(1)
    47c47d: fstp qword ptr [esp]
    47c480: fstp st(0)
    47c482: fstp st(0)
    47c484: call 0x4cac40
    47c489: add esp, 8
- 0x47dee9 bytes=e812803400 call 0x7c5f00 形态=[none] 前序(12条):
    47deb1: add eax, 0x80
    47deb6: mov dword ptr [esp + 0x18], ecx
    47deba: push 0
    47debc: lea ecx, [edx + 0x218]
    47dec2: mov dword ptr [esp + 0x18], eax
    47dec6: call 0x65c7e0
    47decb: mov dword ptr [esp + 8], eax
    47decf: fild dword ptr [esp + 8]
    47ded3: fmul qword ptr [0x7e3570]
    47ded9: fsub qword ptr [0x7e1738]
    47dedf: fmul qword ptr [0x7e4f50]
    47dee5: fiadd dword ptr [esp + 0xc]
- 0x47df27 bytes=e8d47f3400 call 0x7c5f00 形态=[none] 前序(12条):
    47deee: mov dword ptr [esp + 0xc], eax
    47def2: mov eax, dword ptr [0xa8b230]
    47def7: push 0x7ffffffe
    47defc: push 0
    47defe: lea ecx, [eax + 0x218]
    47df04: call 0x65c7e0
    47df09: mov dword ptr [esp + 8], eax
    47df0d: fild dword ptr [esp + 8]
    47df11: fmul qword ptr [0x7e3570]
    47df17: fsub qword ptr [0x7e1738]
    47df1d: fmul qword ptr [0x7e4f50]
    47df23: fiadd dword ptr [esp + 0x10]
- 0x4810e8 bytes=e8134e3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4810c7: fild dword ptr [esp + 0x14]
    4810cb: fild dword ptr [esp + 0x10]
    4810cf: fld st(0)
    4810d1: fmul st(1)
    4810d3: fld st(2)
    4810d5: fmul st(3)
    4810d7: faddp st(1)
    4810d9: fstp qword ptr [esp]
    4810dc: fstp st(0)
    4810de: fstp st(0)
    4810e0: call 0x4cac40
    4810e5: add esp, 8
- 0x4811e7 bytes=e8144d3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4811c9: fild dword ptr [eax]
    4811cb: sub esp, 8
    4811ce: fld st(0)
    4811d0: fmul st(1)
    4811d2: fld st(2)
    4811d4: fmul st(3)
    4811d6: faddp st(1)
    4811d8: fstp qword ptr [esp]
    4811db: fstp st(0)
    4811dd: fstp st(0)
    4811df: call 0x4cac40
    4811e4: add esp, 8
- 0x481e0e bytes=e8ed403400 call 0x7c5f00 形态=[fld] 前序(12条):
    481de0: jmp dword ptr [edx*4 + 0x4833c4]
    481de7: movsx eax, word ptr [esi + 0x26]
    481deb: movsx ecx, word ptr [esi + 0x24]
    481def: push eax
    481df0: push ecx
    481df1: push 0x81d080
    481df6: call 0x4068e0
    481dfb: add esp, 0xc
    481dfe: mov ecx, 0x81d07c
    481e03: call 0x75e4a0
    481e08: fld qword ptr [esp + 0x20]
    481e0c: mov ebx, eax
- 0x482488 bytes=e8733a3400 call 0x7c5f00 形态=[fld] 前序(12条):
    482463: xor ebx, ebx
    482465: movsx eax, word ptr [esi + 0x26]
    482469: movsx ecx, word ptr [esi + 0x24]
    48246d: push eax
    48246e: push ecx
    48246f: push 0x81cfd0
    482474: call 0x4068e0
    482479: mov edi, dword ptr [esp + 0x20]
    48247d: add esp, 0xc
    482480: cmp edi, ebx
    482482: jne 0x4824a7
    482484: fld qword ptr [esp + 0x20]
- 0x482580 bytes=e87b393400 call 0x7c5f00 形态=[fld] 前序(12条):
    482551: push 0
    482553: mov ecx, dword ptr [eax + 0x1e4]
    482559: lea edx, [esp + 0x80]
    482560: jmp 0x4832f0
    482565: movsx ecx, word ptr [esi + 0x26]
    482569: movsx edx, word ptr [esi + 0x24]
    48256d: push ecx
    48256e: push edx
    48256f: push 0x81cfac
    482574: call 0x4068e0
    482579: fld qword ptr [esp + 0x2c]
    48257d: add esp, 0xc
- 0x4827ec bytes=e80f373400 call 0x7c5f00 形态=[fld] 前序(12条):
    4827c9: push 0
    4827cb: push 0
    4827cd: push 0x600
    4827d2: push 1
    4827d4: lea ecx, [esp + 0x80]
    4827db: push 0
    4827dd: push ecx
    4827de: mov ecx, dword ptr [edx]
    4827e0: push ecx
    4827e1: mov ecx, eax
    4827e3: call 0x421ea0
    4827e8: fld qword ptr [esp + 0x20]
- 0x482938 bytes=e8c3353400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    48291b: fld st(2)
    48291d: fmul st(3)
    48291f: faddp st(1)
    482921: fld st(3)
    482923: fmul st(4)
    482925: faddp st(1)
    482927: fstp qword ptr [esp]
    48292a: fstp st(0)
    48292c: fstp st(0)
    48292e: fstp st(0)
    482930: call 0x4cac40
    482935: add esp, 8
- 0x482a6a bytes=e891343400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    482a4d: fld st(2)
    482a4f: fmul st(3)
    482a51: faddp st(1)
    482a53: fld st(3)
    482a55: fmul st(4)
    482a57: faddp st(1)
    482a59: fstp qword ptr [esp]
    482a5c: fstp st(0)
    482a5e: fstp st(0)
    482a60: fstp st(0)
    482a62: call 0x4cac40
    482a67: add esp, 8
- 0x482e40 bytes=e8bb303400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    482e23: fld st(2)
    482e25: fmul st(3)
    482e27: faddp st(1)
    482e29: fld st(3)
    482e2b: fmul st(4)
    482e2d: faddp st(1)
    482e2f: fstp qword ptr [esp]
    482e32: fstp st(0)
    482e34: fstp st(0)
    482e36: fstp st(0)
    482e38: call 0x4cac40
    482e3d: add esp, 8
- 0x483023 bytes=e8d82e3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    483006: fld st(2)
    483008: fmul st(3)
    48300a: faddp st(1)
    48300c: fld st(3)
    48300e: fmul st(4)
    483010: faddp st(1)
    483012: fstp qword ptr [esp]
    483015: fstp st(0)
    483017: fstp st(0)
    483019: fstp st(0)
    48301b: call 0x4cac40
    483020: add esp, 8
- 0x48320f bytes=e8ec2c3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4831f2: fld st(2)
    4831f4: fmul st(3)
    4831f6: faddp st(1)
    4831f8: fld st(3)
    4831fa: fmul st(4)
    4831fc: faddp st(1)
    4831fe: fstp qword ptr [esp]
    483201: fstp st(0)
    483203: fstp st(0)
    483205: fstp st(0)
    483207: call 0x4cac40
    48320c: add esp, 8
- 0x48438d bytes=e86e1b3400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    48436d: mov edx, dword ptr [eax + 8]
    484370: mov dword ptr [esp + 0x40], edx
    484374: fld st(0)
    484376: fmul st(1)
    484378: fld st(2)
    48437a: fmul st(3)
    48437c: faddp st(1)
    48437e: fstp qword ptr [esp]
    484381: fstp st(0)
    484383: fstp st(0)
    484385: call 0x4cac40
    48438a: add esp, 8
- 0x489086 bytes=e875ce3300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    48905c: nop 
    48905d: nop 
    48905e: nop 
    48905f: nop 
    489060: fld qword ptr [0x89e7f8]
    489066: fsub qword ptr [0x89e820]
    48906c: sub esp, 8
    48906f: fstp qword ptr [esp]
    489072: call 0x4cad50
    489077: fmul qword ptr [0x89e818]
    48907d: add esp, 8
    489080: fmul qword ptr [0x7e1738]
- 0x48911b bytes=e8e0cd3300 call 0x7c5f00 形态=[fadd] 前序(12条):
    4890f8: add esp, 0xc
    4890fb: ret 
    4890fc: nop 
    4890fd: nop 
    4890fe: nop 
    4890ff: nop 
    489100: push ecx
    489101: mov eax, dword ptr [0x89e870]
    489106: lea ecx, [eax*4]
    48910d: mov dword ptr [esp], ecx
    489111: fild dword ptr [esp]
    489115: fadd qword ptr [0x7e1738]
- 0x4891e4 bytes=e817cd3300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4891b9: setge al
    4891bc: dec eax
    4891bd: and eax, esi
    4891bf: pop esi
    4891c0: add esp, 0xc
    4891c3: ret 8
    4891c6: fild dword ptr [esp + 0xc]
    4891ca: fst dword ptr [esp + 8]
    4891ce: fmul dword ptr [edi + 0x12c]
    4891d4: fstp dword ptr [esp + 0xc]
    4891d8: fld dword ptr [edi + 0x124]
    4891de: fmul dword ptr [0x7e2224]
- 0x489220 bytes=e8dbcc3300 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4891f9: test ah, 0x40
    4891fc: jne 0x489227
    4891fe: test ecx, ecx
    489200: je 0x489227
    489202: mov eax, dword ptr [esp + 0x1c]
    489206: fld dword ptr [esp + 8]
    48920a: fsub dword ptr [esp + 0xc]
    48920e: sub ecx, eax
    489210: mov dword ptr [esp + 0x1c], ecx
    489214: fimul dword ptr [esp + 0x1c]
    489218: fidiv dword ptr [esp + 0x10]
    48921c: fadd dword ptr [esp + 0xc]
- 0x489244 bytes=e8b7cc3300 call 0x7c5f00 形态=[fadd] 前序(12条):
    48921c: fadd dword ptr [esp + 0xc]
    489220: call 0x7c5f00
    489225: mov esi, eax
    489227: xor ecx, ecx
    489229: mov edx, dword ptr [esp + 0x18]
    48922d: test esi, esi
    48922f: setle cl
    489232: dec ecx
    489233: and ecx, esi
    489235: mov dword ptr [esp + 0x1c], ecx
    489239: fild dword ptr [esp + 0x1c]
    48923d: fmul qword ptr [edi + edx*8 + 0xa0]
- 0x4892e9 bytes=e812cc3300 call 0x7c5f00 形态=[fld] 前序(12条):
    4892aa: mov dword ptr [esp + 0x38], 0x7e5170
    4892b2: mov dword ptr [esp + 0x4c], 0xa
    4892ba: mov dword ptr [esp + 0x48], ebx
    4892be: je 0x48a4b7
    4892c4: mov eax, dword ptr [0xa8b230]
    4892c9: test byte ptr [eax], 0x20
    4892cc: jne 0x48a4b7
    4892d2: mov esi, dword ptr [ebp + 0xc]
    4892d5: cmp esi, ebx
    4892d7: je 0x48a4b7
    4892dd: fld dword ptr [esi + 0x124]
    4892e3: fmul dword ptr [0x7e2224]
- 0x4893c9 bytes=e832cb3300 call 0x7c5f00 形态=[fld] 前序(12条):
    48938a: lea eax, [esp + 0x98]
    489391: shl edx, 8
    489394: mov dword ptr [esp + 0x98], ecx
    48939b: add edx, 0x80
    4893a1: push eax
    4893a2: mov ecx, 0x87f7e8
    4893a7: mov dword ptr [esp + 0xa0], edx
    4893ae: mov dword ptr [esp + 0xa4], ebx
    4893b5: call 0x578080
    4893ba: cmp eax, dword ptr [edi + 8]
    4893bd: jge 0x48955e
    4893c3: fld dword ptr [esi + 0x124]
- 0x48959e bytes=e85dc93300 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    489578: mov ecx, eax
    48957a: mov eax, dword ptr [0x89e864]
    48957f: cdq 
    489580: sub eax, edx
    489582: sar eax, 1
    489584: add ecx, eax
    489586: mov eax, dword ptr [edi + 8]
    489589: cmp eax, ecx
    48958b: jle 0x489592
    48958d: mov byte ptr [esp + 0x1e], 1
    489592: fld dword ptr [esi + 0x124]
    489598: fadd qword ptr [0x7e5160]
- 0x489826 bytes=e8d5c63300 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    489809: fld st(2)
    48980b: fmul st(3)
    48980d: faddp st(1)
    48980f: fld st(3)
    489811: fmul st(4)
    489813: faddp st(1)
    489815: fstp qword ptr [esp]
    489818: fstp st(0)
    48981a: fstp st(0)
    48981c: fstp st(0)
    48981e: call 0x4cac40
    489823: add esp, 8
- 0x489922 bytes=e8d9c53300 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    489904: fmul st(3)
    489906: sub esp, 8
    489909: faddp st(1)
    48990b: fld st(3)
    48990d: fmul st(4)
    48990f: faddp st(1)
    489911: fstp qword ptr [esp]
    489914: fstp st(0)
    489916: fstp st(0)
    489918: fstp st(0)
    48991a: call 0x4cac40
    48991f: add esp, 8
- 0x489db0 bytes=e84bc13300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    489d79: fmul dword ptr [0x7e37b8]
    489d7f: mov eax, dword ptr [esp + 0x5c]
    489d83: mov dword ptr [esp + 0x50], eax
    489d87: fstp dword ptr [esp + 0x60]
    489d8b: fld dword ptr [esp + 0x84]
    489d92: fmul dword ptr [0x7e37b8]
    489d98: mov ecx, dword ptr [esp + 0x60]
    489d9c: mov dword ptr [esp + 0x54], ecx
    489da0: fstp dword ptr [esp + 0x64]
    489da4: mov edx, dword ptr [esp + 0x64]
    489da8: fld dword ptr [esp + 0x5c]
    489dac: mov dword ptr [esp + 0x58], edx
- 0x489dbb bytes=e840c13300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    489d87: fstp dword ptr [esp + 0x60]
    489d8b: fld dword ptr [esp + 0x84]
    489d92: fmul dword ptr [0x7e37b8]
    489d98: mov ecx, dword ptr [esp + 0x60]
    489d9c: mov dword ptr [esp + 0x54], ecx
    489da0: fstp dword ptr [esp + 0x64]
    489da4: mov edx, dword ptr [esp + 0x64]
    489da8: fld dword ptr [esp + 0x5c]
    489dac: mov dword ptr [esp + 0x58], edx
    489db0: call 0x7c5f00
    489db5: fld dword ptr [esp + 0x60]
    489db9: mov edi, eax
- 0x489dc6 bytes=e835c13300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    489d98: mov ecx, dword ptr [esp + 0x60]
    489d9c: mov dword ptr [esp + 0x54], ecx
    489da0: fstp dword ptr [esp + 0x64]
    489da4: mov edx, dword ptr [esp + 0x64]
    489da8: fld dword ptr [esp + 0x5c]
    489dac: mov dword ptr [esp + 0x58], edx
    489db0: call 0x7c5f00
    489db5: fld dword ptr [esp + 0x60]
    489db9: mov edi, eax
    489dbb: call 0x7c5f00
    489dc0: fld dword ptr [esp + 0x64]
    489dc4: mov ebx, eax
- 0x48a696 bytes=e865b83300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    48a668: fld dword ptr [edi + 0x13c]
    48a66e: fcom dword ptr [0x7e1748]
    48a674: fnstsw ax
    48a676: test ah, 0x41
    48a679: jne 0x48a69f
    48a67b: fcom dword ptr [0x7e2ac8]
    48a681: fnstsw ax
    48a683: test ah, 0x41
    48a686: jne 0x48a690
    48a688: fstp st(0)
    48a68a: fld dword ptr [0x7e2ac8]
    48a690: fmul dword ptr [0x7e518c]
- 0x48a81c bytes=e8dfb63300 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    48a7fb: fild dword ptr [esp + 0x44]
    48a7ff: fild dword ptr [esp + 0x40]
    48a803: fld st(0)
    48a805: fmul st(1)
    48a807: fld st(2)
    48a809: fmul st(3)
    48a80b: faddp st(1)
    48a80d: fstp qword ptr [esp]
    48a810: fstp st(0)
    48a812: fstp st(0)
    48a814: call 0x4cac40
    48a819: add esp, 8
- 0x48a87e bytes=e87db63300 call 0x7c5f00 形态=[none] 前序(12条):
    48a857: shl ecx, 8
    48a85a: add eax, 0x80
    48a85f: add ecx, 0x80
    48a865: mov dword ptr [esp + 0x48], eax
    48a869: mov eax, dword ptr [edx + 8]
    48a86c: mov edx, dword ptr [ebp + 0xc]
    48a86f: mov dword ptr [esp + 0x4c], ecx
    48a873: mov ecx, dword ptr [ebp + 0x10]
    48a876: push 1
    48a878: push ecx
    48a879: mov dword ptr [esp + 0x58], eax
    48a87d: push edx
- 0x48a919 bytes=e8e2b53300 call 0x7c5f00 形态=[fld] 前序(12条):
    48a8f2: push ecx
    48a8f3: push edx
    48a8f4: mov edx, esi
    48a8f6: mov cl, bl
    48a8f8: call 0x48a9d0
    48a8fd: test al, al
    48a8ff: je 0x48a9c1
    48a905: test bl, bl
    48a907: je 0x48a939
    48a909: fld qword ptr [esp + 0x24]
    48a90d: fsub qword ptr [0x7e2820]
    48a913: fmul qword ptr [0x7e2818]
- 0x48a975 bytes=e886b53300 call 0x7c5f00 形态=[fld] 前序(12条):
    48a94b: mov edx, esi
    48a94d: xor cl, cl
    48a94f: call 0x48a9d0
    48a954: fld qword ptr [esp + 0x10]
    48a958: fcomp qword ptr [esp + 0x24]
    48a95c: fld qword ptr [esp + 0x24]
    48a960: fnstsw ax
    48a962: test ah, 1
    48a965: je 0x48a995
    48a967: fchs 
    48a969: fsub qword ptr [0x7e2820]
    48a96f: fmul qword ptr [0x7e2818]
- 0x48a9a1 bytes=e85ab53300 call 0x7c5f00 形态=[none] 前序(12条):
    48a97e: mov word ptr [esp + 0x20], ax
    48a983: mov eax, dword ptr [esp + 0x20]
    48a987: pop edi
    48a988: pop esi
    48a989: mov dword ptr [edx], eax
    48a98b: pop ebp
    48a98c: mov al, 1
    48a98e: pop ebx
    48a98f: add esp, 8
    48a992: ret 0x14
    48a995: fsub qword ptr [0x7e2820]
    48a99b: fmul qword ptr [0x7e2818]
- 0x48ab67 bytes=e894b33300 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    48ab39: xor cl, cl
    48ab3b: call 0x48a9d0
    48ab40: test al, al
    48ab42: je 0x48ab80
    48ab44: fld qword ptr [esp + 8]
    48ab48: fcom qword ptr [0x7e2800]
    48ab4e: fnstsw ax
    48ab50: test ah, 1
    48ab53: je 0x48ab5b
    48ab55: fadd qword ptr [0x7e3cc0]
    48ab5b: fsub qword ptr [0x7e2820]
    48ab61: fmul qword ptr [0x7e2818]
- 0x48abae bytes=e84db33300 call 0x7c5f00 形态=[fstp] 前序(12条):
    48ab8c: nop 
    48ab8d: nop 
    48ab8e: nop 
    48ab8f: nop 
    48ab90: push ecx
    48ab91: mov dword ptr [esp], ecx
    48ab95: sub esp, 8
    48ab98: fild dword ptr [esp + 8]
    48ab9c: fmul qword ptr [esp + 0x10]
    48aba0: fmul qword ptr [0x7e5190]
    48aba6: fstp qword ptr [esp]
    48aba9: call 0x4cac40
- 0x48bd66 bytes=e895a13300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    48bd3c: nop 
    48bd3d: nop 
    48bd3e: nop 
    48bd3f: nop 
    48bd40: fld qword ptr [0x89e898]
    48bd46: fsub qword ptr [0x89e8c0]
    48bd4c: sub esp, 8
    48bd4f: fstp qword ptr [esp]
    48bd52: call 0x4cad50
    48bd57: fmul qword ptr [0x89e8b8]
    48bd5d: add esp, 8
    48bd60: fmul qword ptr [0x7e1738]
- 0x48bdfb bytes=e800a13300 call 0x7c5f00 形态=[fadd] 前序(12条):
    48bdd8: add esp, 0xc
    48bddb: ret 
    48bddc: nop 
    48bddd: nop 
    48bdde: nop 
    48bddf: nop 
    48bde0: push ecx
    48bde1: mov eax, dword ptr [0x89e910]
    48bde6: lea ecx, [eax*4]
    48bded: mov dword ptr [esp], ecx
    48bdf1: fild dword ptr [esp]
    48bdf5: fadd qword ptr [0x7e1738]
- 0x48c7a6 bytes=e855973300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    48c77c: nop 
    48c77d: nop 
    48c77e: nop 
    48c77f: nop 
    48c780: fld qword ptr [0x89e918]
    48c786: fsub qword ptr [0x89e958]
    48c78c: sub esp, 8
    48c78f: fstp qword ptr [esp]
    48c792: call 0x4cad50
    48c797: fmul qword ptr [0x89e948]
    48c79d: add esp, 8
    48c7a0: fmul qword ptr [0x7e1738]
- 0x48c83b bytes=e8c0963300 call 0x7c5f00 形态=[fadd] 前序(12条):
    48c818: add esp, 0xc
    48c81b: ret 
    48c81c: nop 
    48c81d: nop 
    48c81e: nop 
    48c81f: nop 
    48c820: push ecx
    48c821: mov eax, dword ptr [0x89e9a8]
    48c826: lea ecx, [eax*4]
    48c82d: mov dword ptr [esp], ecx
    48c831: fild dword ptr [esp]
    48c835: fadd qword ptr [0x7e1738]
- 0x48d94a bytes=e8b1853300 call 0x7c5f00 形态=[fld] 前序(12条):
    48d915: call 0x663d60
    48d91a: test byte ptr [0xa8d667], al
    48d920: setne al
    48d923: test al, al
    48d925: je 0x48dad3
    48d92b: mov ecx, 0xa8d63c
    48d930: call 0x735120
    48d935: mov esi, eax
    48d937: mov eax, dword ptr [0x8871e0]
    48d93c: push 0
    48d93e: fld qword ptr [eax + 0x14c0]
    48d944: fmul qword ptr [0x7e27f8]
- 0x48ddd6 bytes=e825813300 call 0x7c5f00 形态=[none] 前序(12条):
    48dda8: jne 0x48ddc2
    48ddaa: push 0
    48ddac: call dword ptr [0x7e1200]
    48ddb2: push eax
    48ddb3: push 0x81d7bc
    48ddb8: call 0x4068e0
    48ddbd: add esp, 0xc
    48ddc0: jmp 0x48de1a
    48ddc2: fild dword ptr [esp + 0x18]
    48ddc6: fmul qword ptr [0x7e51f8]
    48ddcc: fiadd dword ptr [esp + 0x14]
    48ddd0: fmul qword ptr [0x7e51f0]
- 0x48e386 bytes=e8757b3300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    48e35c: nop 
    48e35d: nop 
    48e35e: nop 
    48e35f: nop 
    48e360: fld qword ptr [0x89e9b8]
    48e366: fsub qword ptr [0x89e9e0]
    48e36c: sub esp, 8
    48e36f: fstp qword ptr [esp]
    48e372: call 0x4cad50
    48e377: fmul qword ptr [0x89e9d8]
    48e37d: add esp, 8
    48e380: fmul qword ptr [0x7e1738]
- 0x48e41b bytes=e8e07a3300 call 0x7c5f00 形态=[fadd] 前序(12条):
    48e3f8: add esp, 0xc
    48e3fb: ret 
    48e3fc: nop 
    48e3fd: nop 
    48e3fe: nop 
    48e3ff: nop 
    48e400: push ecx
    48e401: mov eax, dword ptr [0x89ec20]
    48e406: lea ecx, [eax*4]
    48e40d: mov dword ptr [esp], ecx
    48e411: fild dword ptr [esp]
    48e415: fadd qword ptr [0x7e1738]
- 0x49b276 bytes=e885ac3200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    49b24c: nop 
    49b24d: nop 
    49b24e: nop 
    49b24f: nop 
    49b250: fld qword ptr [0x89f580]
    49b256: fsub qword ptr [0x89f5a8]
    49b25c: sub esp, 8
    49b25f: fstp qword ptr [esp]
    49b262: call 0x4cad50
    49b267: fmul qword ptr [0x89f5a0]
    49b26d: add esp, 8
    49b270: fmul qword ptr [0x7e1738]
- 0x49b30b bytes=e8f0ab3200 call 0x7c5f00 形态=[fadd] 前序(12条):
    49b2e8: add esp, 0xc
    49b2eb: ret 
    49b2ec: nop 
    49b2ed: nop 
    49b2ee: nop 
    49b2ef: nop 
    49b2f0: push ecx
    49b2f1: mov eax, dword ptr [0x89f678]
    49b2f6: lea ecx, [eax*4]
    49b2fd: mov dword ptr [esp], ecx
    49b301: fild dword ptr [esp]
    49b305: fadd qword ptr [0x7e1738]
- 0x49f1d6 bytes=e8256d3200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    49f1ac: nop 
    49f1ad: nop 
    49f1ae: nop 
    49f1af: nop 
    49f1b0: fld qword ptr [0x89f680]
    49f1b6: fsub qword ptr [0x89f6c8]
    49f1bc: sub esp, 8
    49f1bf: fstp qword ptr [esp]
    49f1c2: call 0x4cad50
    49f1c7: fmul qword ptr [0x89f6c0]
    49f1cd: add esp, 8
    49f1d0: fmul qword ptr [0x7e1738]
- 0x49f26b bytes=e8906c3200 call 0x7c5f00 形态=[fadd] 前序(12条):
    49f248: add esp, 0xc
    49f24b: ret 
    49f24c: nop 
    49f24d: nop 
    49f24e: nop 
    49f24f: nop 
    49f250: push ecx
    49f251: mov eax, dword ptr [0x89f758]
    49f256: lea ecx, [eax*4]
    49f25d: mov dword ptr [esp], ecx
    49f261: fild dword ptr [esp]
    49f265: fadd qword ptr [0x7e1738]
- 0x49f496 bytes=e8656a3200 call 0x7c5f00 形态=[fstp] 前序(12条):
    49f46c: fstp qword ptr [esp + 0x10]
    49f470: fild dword ptr [esp + 0x34]
    49f474: mov ebx, dword ptr [esp + 0x14]
    49f478: mov ebp, dword ptr [esp + 0x10]
    49f47c: push ebx
    49f47d: push ebp
    49f47e: fstp qword ptr [esp + 0x28]
    49f482: fild dword ptr [esi + 4]
    49f485: fstp qword ptr [esp + 0x30]
    49f489: call 0x4cacb0
    49f48e: fmul qword ptr [esp + 0x28]
    49f492: fsubr qword ptr [esp + 0x30]
- 0x49f4af bytes=e84c6a3200 call 0x7c5f00 形态=[fstp] 前序(12条):
    49f485: fstp qword ptr [esp + 0x30]
    49f489: call 0x4cacb0
    49f48e: fmul qword ptr [esp + 0x28]
    49f492: fsubr qword ptr [esp + 0x30]
    49f496: call 0x7c5f00
    49f49b: push ebx
    49f49c: push ebp
    49f49d: mov dword ptr [esp + 0x44], eax
    49f4a1: call 0x4cad00
    49f4a6: fmul qword ptr [esp + 0x30]
    49f4aa: add esp, 0x10
    49f4ad: fiadd dword ptr [esi]
- 0x49fe46 bytes=e8b5603200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    49fe1c: nop 
    49fe1d: nop 
    49fe1e: nop 
    49fe1f: nop 
    49fe20: fld qword ptr [0x89f760]
    49fe26: fsub qword ptr [0x89f788]
    49fe2c: sub esp, 8
    49fe2f: fstp qword ptr [esp]
    49fe32: call 0x4cad50
    49fe37: fmul qword ptr [0x89f780]
    49fe3d: add esp, 8
    49fe40: fmul qword ptr [0x7e1738]
- 0x49fedb bytes=e820603200 call 0x7c5f00 形态=[fadd] 前序(12条):
    49feb8: add esp, 0xc
    49febb: ret 
    49febc: nop 
    49febd: nop 
    49febe: nop 
    49febf: nop 
    49fec0: push ecx
    49fec1: mov eax, dword ptr [0x89f7d8]
    49fec6: lea ecx, [eax*4]
    49fecd: mov dword ptr [esp], ecx
    49fed1: fild dword ptr [esp]
    49fed5: fadd qword ptr [0x7e1738]
- 0x4a1656 bytes=e8a5483200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a162c: nop 
    4a162d: nop 
    4a162e: nop 
    4a162f: nop 
    4a1630: fld qword ptr [0x89f7e0]
    4a1636: fsub qword ptr [0x89f808]
    4a163c: sub esp, 8
    4a163f: fstp qword ptr [esp]
    4a1642: call 0x4cad50
    4a1647: fmul qword ptr [0x89f800]
    4a164d: add esp, 8
    4a1650: fmul qword ptr [0x7e1738]
- 0x4a16eb bytes=e810483200 call 0x7c5f00 形态=[fadd] 前序(12条):
    4a16c8: add esp, 0xc
    4a16cb: ret 
    4a16cc: nop 
    4a16cd: nop 
    4a16ce: nop 
    4a16cf: nop 
    4a16d0: push ecx
    4a16d1: mov eax, dword ptr [0x89f858]
    4a16d6: lea ecx, [eax*4]
    4a16dd: mov dword ptr [esp], ecx
    4a16e1: fild dword ptr [esp]
    4a16e5: fadd qword ptr [0x7e1738]
- 0x4a18b5 bytes=e846463200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4a187e: fld qword ptr [eax + 0x1678]
    4a1884: fmul qword ptr [0x7e5d78]
    4a188a: fstp qword ptr [esp + 0x18]
    4a188e: call 0x65c7e0
    4a1893: fld qword ptr [esp + 0x18]
    4a1897: fsub qword ptr [esp + 0x10]
    4a189b: mov dword ptr [esp + 0x28], eax
    4a189f: mov edi, dword ptr [0xa8ed84]
    4a18a5: fild dword ptr [esp + 0x28]
    4a18a9: fmul qword ptr [0x7e3570]
    4a18af: fmulp st(1)
    4a18b1: fadd qword ptr [esp + 0x10]
- 0x4a2256 bytes=e8a53c3200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a222c: nop 
    4a222d: nop 
    4a222e: nop 
    4a222f: nop 
    4a2230: fld qword ptr [0x89f8e0]
    4a2236: fsub qword ptr [0x89f908]
    4a223c: sub esp, 8
    4a223f: fstp qword ptr [esp]
    4a2242: call 0x4cad50
    4a2247: fmul qword ptr [0x89f900]
    4a224d: add esp, 8
    4a2250: fmul qword ptr [0x7e1738]
- 0x4a22eb bytes=e8103c3200 call 0x7c5f00 形态=[fadd] 前序(12条):
    4a22c8: add esp, 0xc
    4a22cb: ret 
    4a22cc: nop 
    4a22cd: nop 
    4a22ce: nop 
    4a22cf: nop 
    4a22d0: push ecx
    4a22d1: mov eax, dword ptr [0x89f958]
    4a22d6: lea ecx, [eax*4]
    4a22dd: mov dword ptr [esp], ecx
    4a22e1: fild dword ptr [esp]
    4a22e5: fadd qword ptr [0x7e1738]
- 0x4a4f96 bytes=e8650f3200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a4f6c: nop 
    4a4f6d: nop 
    4a4f6e: nop 
    4a4f6f: nop 
    4a4f70: fld qword ptr [0x8a00b8]
    4a4f76: fsub qword ptr [0x8a00e0]
    4a4f7c: sub esp, 8
    4a4f7f: fstp qword ptr [esp]
    4a4f82: call 0x4cad50
    4a4f87: fmul qword ptr [0x8a00d8]
    4a4f8d: add esp, 8
    4a4f90: fmul qword ptr [0x7e1738]
- 0x4a502b bytes=e8d00e3200 call 0x7c5f00 形态=[fadd] 前序(12条):
    4a5008: add esp, 0xc
    4a500b: ret 
    4a500c: nop 
    4a500d: nop 
    4a500e: nop 
    4a500f: nop 
    4a5010: push ecx
    4a5011: mov eax, dword ptr [0x8a0130]
    4a5016: lea ecx, [eax*4]
    4a501d: mov dword ptr [esp], ecx
    4a5021: fild dword ptr [esp]
    4a5025: fadd qword ptr [0x7e1738]
- 0x4a5213 bytes=e8e80c3200 call 0x7c5f00 形态=[fld] 前序(12条):
    4a51f0: sub esp, 0x10
    4a51f3: push esi
    4a51f4: mov esi, ecx
    4a51f6: mov al, byte ptr [esi + 0x18]
    4a51f9: test al, al
    4a51fb: jne 0x4a5203
    4a51fd: cmp byte ptr [esi + 0x19], 1
    4a5201: je 0x4a5234
    4a5203: fld qword ptr [esp + 0x18]
    4a5207: fmul qword ptr [0x7e27f8]
    4a520d: mov byte ptr [esi + 0x18], 1
    4a5211: fst qword ptr [esi]
- 0x4a5264 bytes=e8970c3200 call 0x7c5f00 形态=[fld] 前序(12条):
    4a5243: push esi
    4a5244: mov esi, ecx
    4a5246: mov al, byte ptr [esi + 0x18]
    4a5249: test al, al
    4a524b: jne 0x4a5254
    4a524d: mov al, byte ptr [esi + 0x19]
    4a5250: test al, al
    4a5252: je 0x4a5285
    4a5254: fld qword ptr [esp + 0x18]
    4a5258: fmul qword ptr [0x7e27f8]
    4a525e: mov byte ptr [esi + 0x18], 1
    4a5262: fst qword ptr [esi]
- 0x4a571d bytes=e8de073200 call 0x7c5f00 形态=[fstp] 前序(12条):
    4a56eb: mov dword ptr [esp + 0x14], ecx
    4a56ef: mov dword ptr [esp + 0x1c], edx
    4a56f3: sub esp, 8
    4a56f6: fisub dword ptr [esp + 0x18]
    4a56fa: fstp qword ptr [esp + 8]
    4a56fe: fild dword ptr [esp + 0x1c]
    4a5702: fisub dword ptr [esp + 0x24]
    4a5706: fstp qword ptr [esp]
    4a5709: call 0x4cae30
    4a570e: fsub qword ptr [0x7e2820]
    4a5714: add esp, 0x10
    4a5717: fmul qword ptr [0x7e2818]
- 0x4a6b56 bytes=e8a5f33100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6b2c: nop 
    4a6b2d: nop 
    4a6b2e: nop 
    4a6b2f: nop 
    4a6b30: fld qword ptr [0x8a0200]
    4a6b36: fsub qword ptr [0x8a0240]
    4a6b3c: sub esp, 8
    4a6b3f: fstp qword ptr [esp]
    4a6b42: call 0x4cad50
    4a6b47: fmul qword ptr [0x8a0238]
    4a6b4d: add esp, 8
    4a6b50: fmul qword ptr [0x7e1738]
- 0x4a6beb bytes=e810f33100 call 0x7c5f00 形态=[fadd] 前序(12条):
    4a6bc8: add esp, 0xc
    4a6bcb: ret 
    4a6bcc: nop 
    4a6bcd: nop 
    4a6bce: nop 
    4a6bcf: nop 
    4a6bd0: push ecx
    4a6bd1: mov eax, dword ptr [0x8a0290]
    4a6bd6: lea ecx, [eax*4]
    4a6bdd: mov dword ptr [esp], ecx
    4a6be1: fild dword ptr [esp]
    4a6be5: fadd qword ptr [0x7e1738]
- 0x4a6d0e bytes=e8edf13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6ceb: nop 
    4a6cec: nop 
    4a6ced: nop 
    4a6cee: nop 
    4a6cef: nop 
    4a6cf0: fld qword ptr [0x7e5ed0]
    4a6cf6: fmul qword ptr [0x7e5f80]
    4a6cfc: push esi
    4a6cfd: sub esp, 8
    4a6d00: fstp qword ptr [esp]
    4a6d03: call 0x4cacb0
    4a6d08: fmul qword ptr [0x7e5f78]
- 0x4a6d2f bytes=e8ccf13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6cfc: push esi
    4a6cfd: sub esp, 8
    4a6d00: fstp qword ptr [esp]
    4a6d03: call 0x4cacb0
    4a6d08: fmul qword ptr [0x7e5f78]
    4a6d0e: call 0x7c5f00
    4a6d13: fld qword ptr [0x7e5ed0]
    4a6d19: fmul qword ptr [0x7e5f80]
    4a6d1f: mov esi, eax
    4a6d21: fstp qword ptr [esp]
    4a6d24: call 0x4cad00
    4a6d29: fmul qword ptr [0x7e5f78]
- 0x4a6d59 bytes=e8a2f13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6d1f: mov esi, eax
    4a6d21: fstp qword ptr [esp]
    4a6d24: call 0x4cad00
    4a6d29: fmul qword ptr [0x7e5f78]
    4a6d2f: call 0x7c5f00
    4a6d34: fld qword ptr [0x7e5ed0]
    4a6d3a: fmul qword ptr [0x7e5f70]
    4a6d40: mov dword ptr [0x8a0180], eax
    4a6d45: mov dword ptr [0x8a0184], esi
    4a6d4b: fstp qword ptr [esp]
    4a6d4e: call 0x4cacb0
    4a6d53: fmul qword ptr [0x7e5f78]
- 0x4a6d7a bytes=e881f13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6d40: mov dword ptr [0x8a0180], eax
    4a6d45: mov dword ptr [0x8a0184], esi
    4a6d4b: fstp qword ptr [esp]
    4a6d4e: call 0x4cacb0
    4a6d53: fmul qword ptr [0x7e5f78]
    4a6d59: call 0x7c5f00
    4a6d5e: fld qword ptr [0x7e5ed0]
    4a6d64: fmul qword ptr [0x7e5f70]
    4a6d6a: mov esi, eax
    4a6d6c: fstp qword ptr [esp]
    4a6d6f: call 0x4cad00
    4a6d74: fmul qword ptr [0x7e5f78]
- 0x4a6da4 bytes=e857f13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6d6a: mov esi, eax
    4a6d6c: fstp qword ptr [esp]
    4a6d6f: call 0x4cad00
    4a6d74: fmul qword ptr [0x7e5f78]
    4a6d7a: call 0x7c5f00
    4a6d7f: fld qword ptr [0x7e5ed0]
    4a6d85: fmul qword ptr [0x7e5f68]
    4a6d8b: mov dword ptr [0x8a0188], eax
    4a6d90: mov dword ptr [0x8a018c], esi
    4a6d96: fstp qword ptr [esp]
    4a6d99: call 0x4cacb0
    4a6d9e: fmul qword ptr [0x7e5f78]
- 0x4a6dc5 bytes=e836f13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6d8b: mov dword ptr [0x8a0188], eax
    4a6d90: mov dword ptr [0x8a018c], esi
    4a6d96: fstp qword ptr [esp]
    4a6d99: call 0x4cacb0
    4a6d9e: fmul qword ptr [0x7e5f78]
    4a6da4: call 0x7c5f00
    4a6da9: fld qword ptr [0x7e5ed0]
    4a6daf: fmul qword ptr [0x7e5f68]
    4a6db5: mov esi, eax
    4a6db7: fstp qword ptr [esp]
    4a6dba: call 0x4cad00
    4a6dbf: fmul qword ptr [0x7e5f78]
- 0x4a6def bytes=e80cf13100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6db5: mov esi, eax
    4a6db7: fstp qword ptr [esp]
    4a6dba: call 0x4cad00
    4a6dbf: fmul qword ptr [0x7e5f78]
    4a6dc5: call 0x7c5f00
    4a6dca: fld qword ptr [0x7e5ed0]
    4a6dd0: fmul qword ptr [0x7e5f60]
    4a6dd6: mov dword ptr [0x8a0190], eax
    4a6ddb: mov dword ptr [0x8a0194], esi
    4a6de1: fstp qword ptr [esp]
    4a6de4: call 0x4cacb0
    4a6de9: fmul qword ptr [0x7e5f78]
- 0x4a6e10 bytes=e8ebf03100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6dd6: mov dword ptr [0x8a0190], eax
    4a6ddb: mov dword ptr [0x8a0194], esi
    4a6de1: fstp qword ptr [esp]
    4a6de4: call 0x4cacb0
    4a6de9: fmul qword ptr [0x7e5f78]
    4a6def: call 0x7c5f00
    4a6df4: fld qword ptr [0x7e5ed0]
    4a6dfa: fmul qword ptr [0x7e5f60]
    4a6e00: mov esi, eax
    4a6e02: fstp qword ptr [esp]
    4a6e05: call 0x4cad00
    4a6e0a: fmul qword ptr [0x7e5f78]
- 0x4a6e2f bytes=e8ccf03100 call 0x7c5f00 形态=[fstp] 前序(12条):
    4a6dfa: fmul qword ptr [0x7e5f60]
    4a6e00: mov esi, eax
    4a6e02: fstp qword ptr [esp]
    4a6e05: call 0x4cad00
    4a6e0a: fmul qword ptr [0x7e5f78]
    4a6e10: call 0x7c5f00
    4a6e15: push 0
    4a6e17: push 0
    4a6e19: mov dword ptr [0x8a0198], eax
    4a6e1e: mov dword ptr [0x8a019c], esi
    4a6e24: call 0x4cacb0
    4a6e29: fmul qword ptr [0x7e5f78]
- 0x4a6e45 bytes=e8b6f03100 call 0x7c5f00 形态=[none] 前序(12条):
    4a6e15: push 0
    4a6e17: push 0
    4a6e19: mov dword ptr [0x8a0198], eax
    4a6e1e: mov dword ptr [0x8a019c], esi
    4a6e24: call 0x4cacb0
    4a6e29: fmul qword ptr [0x7e5f78]
    4a6e2f: call 0x7c5f00
    4a6e34: push 0
    4a6e36: push 0
    4a6e38: mov esi, eax
    4a6e3a: call 0x4cad00
    4a6e3f: fmul qword ptr [0x7e5f78]
- 0x4a6e72 bytes=e889f03100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6e38: mov esi, eax
    4a6e3a: call 0x4cad00
    4a6e3f: fmul qword ptr [0x7e5f78]
    4a6e45: call 0x7c5f00
    4a6e4a: fld qword ptr [0x7e5ed0]
    4a6e50: fmul qword ptr [0x7e5f58]
    4a6e56: add esp, 0x10
    4a6e59: mov dword ptr [0x8a01a0], eax
    4a6e5e: mov dword ptr [0x8a01a4], esi
    4a6e64: fstp qword ptr [esp]
    4a6e67: call 0x4cacb0
    4a6e6c: fmul qword ptr [0x7e5f78]
- 0x4a6e93 bytes=e868f03100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6e59: mov dword ptr [0x8a01a0], eax
    4a6e5e: mov dword ptr [0x8a01a4], esi
    4a6e64: fstp qword ptr [esp]
    4a6e67: call 0x4cacb0
    4a6e6c: fmul qword ptr [0x7e5f78]
    4a6e72: call 0x7c5f00
    4a6e77: fld qword ptr [0x7e5ed0]
    4a6e7d: fmul qword ptr [0x7e5f58]
    4a6e83: mov esi, eax
    4a6e85: fstp qword ptr [esp]
    4a6e88: call 0x4cad00
    4a6e8d: fmul qword ptr [0x7e5f78]
- 0x4a6ebd bytes=e83ef03100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6e83: mov esi, eax
    4a6e85: fstp qword ptr [esp]
    4a6e88: call 0x4cad00
    4a6e8d: fmul qword ptr [0x7e5f78]
    4a6e93: call 0x7c5f00
    4a6e98: fld qword ptr [0x7e5ed0]
    4a6e9e: fmul qword ptr [0x7e1720]
    4a6ea4: mov dword ptr [0x8a01a8], eax
    4a6ea9: mov dword ptr [0x8a01ac], esi
    4a6eaf: fstp qword ptr [esp]
    4a6eb2: call 0x4cacb0
    4a6eb7: fmul qword ptr [0x7e5f78]
- 0x4a6ede bytes=e81df03100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6ea4: mov dword ptr [0x8a01a8], eax
    4a6ea9: mov dword ptr [0x8a01ac], esi
    4a6eaf: fstp qword ptr [esp]
    4a6eb2: call 0x4cacb0
    4a6eb7: fmul qword ptr [0x7e5f78]
    4a6ebd: call 0x7c5f00
    4a6ec2: fld qword ptr [0x7e5ed0]
    4a6ec8: fmul qword ptr [0x7e1720]
    4a6ece: mov esi, eax
    4a6ed0: fstp qword ptr [esp]
    4a6ed3: call 0x4cad00
    4a6ed8: fmul qword ptr [0x7e5f78]
- 0x4a6f08 bytes=e8f3ef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6ece: mov esi, eax
    4a6ed0: fstp qword ptr [esp]
    4a6ed3: call 0x4cad00
    4a6ed8: fmul qword ptr [0x7e5f78]
    4a6ede: call 0x7c5f00
    4a6ee3: fld qword ptr [0x7e5ed0]
    4a6ee9: fmul qword ptr [0x7e5f50]
    4a6eef: mov dword ptr [0x8a01b0], eax
    4a6ef4: mov dword ptr [0x8a01b4], esi
    4a6efa: fstp qword ptr [esp]
    4a6efd: call 0x4cacb0
    4a6f02: fmul qword ptr [0x7e5f78]
- 0x4a6f29 bytes=e8d2ef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6eef: mov dword ptr [0x8a01b0], eax
    4a6ef4: mov dword ptr [0x8a01b4], esi
    4a6efa: fstp qword ptr [esp]
    4a6efd: call 0x4cacb0
    4a6f02: fmul qword ptr [0x7e5f78]
    4a6f08: call 0x7c5f00
    4a6f0d: fld qword ptr [0x7e5ed0]
    4a6f13: fmul qword ptr [0x7e5f50]
    4a6f19: mov esi, eax
    4a6f1b: fstp qword ptr [esp]
    4a6f1e: call 0x4cad00
    4a6f23: fmul qword ptr [0x7e5f78]
- 0x4a6f53 bytes=e8a8ef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6f19: mov esi, eax
    4a6f1b: fstp qword ptr [esp]
    4a6f1e: call 0x4cad00
    4a6f23: fmul qword ptr [0x7e5f78]
    4a6f29: call 0x7c5f00
    4a6f2e: fld qword ptr [0x7e5ed0]
    4a6f34: fmul qword ptr [0x7e1730]
    4a6f3a: mov dword ptr [0x8a01b8], eax
    4a6f3f: mov dword ptr [0x8a01bc], esi
    4a6f45: fstp qword ptr [esp]
    4a6f48: call 0x4cacb0
    4a6f4d: fmul qword ptr [0x7e5f78]
- 0x4a6f74 bytes=e887ef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6f3a: mov dword ptr [0x8a01b8], eax
    4a6f3f: mov dword ptr [0x8a01bc], esi
    4a6f45: fstp qword ptr [esp]
    4a6f48: call 0x4cacb0
    4a6f4d: fmul qword ptr [0x7e5f78]
    4a6f53: call 0x7c5f00
    4a6f58: fld qword ptr [0x7e5ed0]
    4a6f5e: fmul qword ptr [0x7e1730]
    4a6f64: mov esi, eax
    4a6f66: fstp qword ptr [esp]
    4a6f69: call 0x4cad00
    4a6f6e: fmul qword ptr [0x7e5f78]
- 0x4a6f9e bytes=e85def3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6f64: mov esi, eax
    4a6f66: fstp qword ptr [esp]
    4a6f69: call 0x4cad00
    4a6f6e: fmul qword ptr [0x7e5f78]
    4a6f74: call 0x7c5f00
    4a6f79: fld qword ptr [0x7e5ed0]
    4a6f7f: fmul qword ptr [0x7e5f48]
    4a6f85: mov dword ptr [0x8a01c0], eax
    4a6f8a: mov dword ptr [0x8a01c4], esi
    4a6f90: fstp qword ptr [esp]
    4a6f93: call 0x4cacb0
    4a6f98: fmul qword ptr [0x7e5f78]
- 0x4a6fbf bytes=e83cef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6f85: mov dword ptr [0x8a01c0], eax
    4a6f8a: mov dword ptr [0x8a01c4], esi
    4a6f90: fstp qword ptr [esp]
    4a6f93: call 0x4cacb0
    4a6f98: fmul qword ptr [0x7e5f78]
    4a6f9e: call 0x7c5f00
    4a6fa3: fld qword ptr [0x7e5ed0]
    4a6fa9: fmul qword ptr [0x7e5f48]
    4a6faf: mov esi, eax
    4a6fb1: fstp qword ptr [esp]
    4a6fb4: call 0x4cad00
    4a6fb9: fmul qword ptr [0x7e5f78]
- 0x4a6fe9 bytes=e812ef3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6faf: mov esi, eax
    4a6fb1: fstp qword ptr [esp]
    4a6fb4: call 0x4cad00
    4a6fb9: fmul qword ptr [0x7e5f78]
    4a6fbf: call 0x7c5f00
    4a6fc4: fld qword ptr [0x7e5ed0]
    4a6fca: fmul qword ptr [0x7e5f40]
    4a6fd0: mov dword ptr [0x8a01c8], eax
    4a6fd5: mov dword ptr [0x8a01cc], esi
    4a6fdb: fstp qword ptr [esp]
    4a6fde: call 0x4cacb0
    4a6fe3: fmul qword ptr [0x7e5f78]
- 0x4a700a bytes=e8f1ee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6fd0: mov dword ptr [0x8a01c8], eax
    4a6fd5: mov dword ptr [0x8a01cc], esi
    4a6fdb: fstp qword ptr [esp]
    4a6fde: call 0x4cacb0
    4a6fe3: fmul qword ptr [0x7e5f78]
    4a6fe9: call 0x7c5f00
    4a6fee: fld qword ptr [0x7e5ed0]
    4a6ff4: fmul qword ptr [0x7e5f40]
    4a6ffa: mov esi, eax
    4a6ffc: fstp qword ptr [esp]
    4a6fff: call 0x4cad00
    4a7004: fmul qword ptr [0x7e5f78]
- 0x4a7034 bytes=e8c7ee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a6ffa: mov esi, eax
    4a6ffc: fstp qword ptr [esp]
    4a6fff: call 0x4cad00
    4a7004: fmul qword ptr [0x7e5f78]
    4a700a: call 0x7c5f00
    4a700f: fld qword ptr [0x7e5ed0]
    4a7015: fmul qword ptr [0x7e5f38]
    4a701b: mov dword ptr [0x8a01d0], eax
    4a7020: mov dword ptr [0x8a01d4], esi
    4a7026: fstp qword ptr [esp]
    4a7029: call 0x4cacb0
    4a702e: fmul qword ptr [0x7e5f78]
- 0x4a7055 bytes=e8a6ee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a701b: mov dword ptr [0x8a01d0], eax
    4a7020: mov dword ptr [0x8a01d4], esi
    4a7026: fstp qword ptr [esp]
    4a7029: call 0x4cacb0
    4a702e: fmul qword ptr [0x7e5f78]
    4a7034: call 0x7c5f00
    4a7039: fld qword ptr [0x7e5ed0]
    4a703f: fmul qword ptr [0x7e5f38]
    4a7045: mov esi, eax
    4a7047: fstp qword ptr [esp]
    4a704a: call 0x4cad00
    4a704f: fmul qword ptr [0x7e5f78]
- 0x4a707f bytes=e87cee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a7045: mov esi, eax
    4a7047: fstp qword ptr [esp]
    4a704a: call 0x4cad00
    4a704f: fmul qword ptr [0x7e5f78]
    4a7055: call 0x7c5f00
    4a705a: fld qword ptr [0x7e5ed0]
    4a7060: fmul qword ptr [0x7e5f30]
    4a7066: mov dword ptr [0x8a01d8], eax
    4a706b: mov dword ptr [0x8a01dc], esi
    4a7071: fstp qword ptr [esp]
    4a7074: call 0x4cacb0
    4a7079: fmul qword ptr [0x7e5f78]
- 0x4a70a0 bytes=e85bee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a7066: mov dword ptr [0x8a01d8], eax
    4a706b: mov dword ptr [0x8a01dc], esi
    4a7071: fstp qword ptr [esp]
    4a7074: call 0x4cacb0
    4a7079: fmul qword ptr [0x7e5f78]
    4a707f: call 0x7c5f00
    4a7084: fld qword ptr [0x7e5ed0]
    4a708a: fmul qword ptr [0x7e5f30]
    4a7090: mov esi, eax
    4a7092: fstp qword ptr [esp]
    4a7095: call 0x4cad00
    4a709a: fmul qword ptr [0x7e5f78]
- 0x4a70ca bytes=e831ee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a7090: mov esi, eax
    4a7092: fstp qword ptr [esp]
    4a7095: call 0x4cad00
    4a709a: fmul qword ptr [0x7e5f78]
    4a70a0: call 0x7c5f00
    4a70a5: fld qword ptr [0x7e5ed0]
    4a70ab: fmul qword ptr [0x7e5f28]
    4a70b1: mov dword ptr [0x8a01e0], eax
    4a70b6: mov dword ptr [0x8a01e4], esi
    4a70bc: fstp qword ptr [esp]
    4a70bf: call 0x4cacb0
    4a70c4: fmul qword ptr [0x7e5f78]
- 0x4a70eb bytes=e810ee3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a70b1: mov dword ptr [0x8a01e0], eax
    4a70b6: mov dword ptr [0x8a01e4], esi
    4a70bc: fstp qword ptr [esp]
    4a70bf: call 0x4cacb0
    4a70c4: fmul qword ptr [0x7e5f78]
    4a70ca: call 0x7c5f00
    4a70cf: fld qword ptr [0x7e5ed0]
    4a70d5: fmul qword ptr [0x7e5f28]
    4a70db: mov esi, eax
    4a70dd: fstp qword ptr [esp]
    4a70e0: call 0x4cad00
    4a70e5: fmul qword ptr [0x7e5f78]
- 0x4a7115 bytes=e8e6ed3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a70db: mov esi, eax
    4a70dd: fstp qword ptr [esp]
    4a70e0: call 0x4cad00
    4a70e5: fmul qword ptr [0x7e5f78]
    4a70eb: call 0x7c5f00
    4a70f0: fld qword ptr [0x7e5ed0]
    4a70f6: fmul qword ptr [0x7e5f20]
    4a70fc: mov dword ptr [0x8a01e8], eax
    4a7101: mov dword ptr [0x8a01ec], esi
    4a7107: fstp qword ptr [esp]
    4a710a: call 0x4cacb0
    4a710f: fmul qword ptr [0x7e5f78]
- 0x4a7136 bytes=e8c5ed3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a70fc: mov dword ptr [0x8a01e8], eax
    4a7101: mov dword ptr [0x8a01ec], esi
    4a7107: fstp qword ptr [esp]
    4a710a: call 0x4cacb0
    4a710f: fmul qword ptr [0x7e5f78]
    4a7115: call 0x7c5f00
    4a711a: fld qword ptr [0x7e5ed0]
    4a7120: fmul qword ptr [0x7e5f20]
    4a7126: mov esi, eax
    4a7128: fstp qword ptr [esp]
    4a712b: call 0x4cad00
    4a7130: fmul qword ptr [0x7e5f78]
- 0x4a7160 bytes=e89bed3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a7126: mov esi, eax
    4a7128: fstp qword ptr [esp]
    4a712b: call 0x4cad00
    4a7130: fmul qword ptr [0x7e5f78]
    4a7136: call 0x7c5f00
    4a713b: fld qword ptr [0x7e5ed0]
    4a7141: fmul qword ptr [0x7e5f18]
    4a7147: mov dword ptr [0x8a01f0], eax
    4a714c: mov dword ptr [0x8a01f4], esi
    4a7152: fstp qword ptr [esp]
    4a7155: call 0x4cacb0
    4a715a: fmul qword ptr [0x7e5f78]
- 0x4a7184 bytes=e877ed3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a714c: mov dword ptr [0x8a01f4], esi
    4a7152: fstp qword ptr [esp]
    4a7155: call 0x4cacb0
    4a715a: fmul qword ptr [0x7e5f78]
    4a7160: call 0x7c5f00
    4a7165: fld qword ptr [0x7e5ed0]
    4a716b: fmul qword ptr [0x7e5f18]
    4a7171: mov esi, eax
    4a7173: fstp qword ptr [esp]
    4a7176: call 0x4cad00
    4a717b: fmul qword ptr [0x7e5f78]
    4a7181: add esp, 8
- 0x4a72ff bytes=e8fceb3100 call 0x7c5f00 形态=[fstp] 前序(12条):
    4a72d0: fild dword ptr [esp + 0x28]
    4a72d4: sub esp, 8
    4a72d7: sub esp, 8
    4a72da: fisub dword ptr [esp + 0x3c]
    4a72de: fstp qword ptr [esp + 8]
    4a72e2: fild dword ptr [eax + 4]
    4a72e5: fisub dword ptr [ebp + 4]
    4a72e8: fstp qword ptr [esp]
    4a72eb: call 0x4cae30
    4a72f0: fsub qword ptr [0x7e2820]
    4a72f6: add esp, 0x10
    4a72f9: fmul qword ptr [0x7e2818]
- 0x4a8536 bytes=e8c5d93100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4a850c: nop 
    4a850d: nop 
    4a850e: nop 
    4a850f: nop 
    4a8510: fld qword ptr [0x8a03d8]
    4a8516: fsub qword ptr [0x8a0408]
    4a851c: sub esp, 8
    4a851f: fstp qword ptr [esp]
    4a8522: call 0x4cad50
    4a8527: fmul qword ptr [0x8a0400]
    4a852d: add esp, 8
    4a8530: fmul qword ptr [0x7e1738]
- 0x4a85cb bytes=e830d93100 call 0x7c5f00 形态=[fadd] 前序(12条):
    4a85a8: add esp, 0xc
    4a85ab: ret 
    4a85ac: nop 
    4a85ad: nop 
    4a85ae: nop 
    4a85af: nop 
    4a85b0: push ecx
    4a85b1: mov eax, dword ptr [0x8a0740]
    4a85b6: lea ecx, [eax*4]
    4a85bd: mov dword ptr [esp], ecx
    4a85c1: fild dword ptr [esp]
    4a85c5: fadd qword ptr [0x7e1738]
- 0x4aa9d6 bytes=e825b53100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4aa9af: mov dword ptr [esp + 0x80], eax
    4aa9b6: fild dword ptr [esp + 0x80]
    4aa9bd: fld st(0)
    4aa9bf: fmul st(1)
    4aa9c1: fld st(2)
    4aa9c3: fmul st(3)
    4aa9c5: faddp st(1)
    4aa9c7: fstp qword ptr [esp]
    4aa9ca: fstp st(0)
    4aa9cc: fstp st(0)
    4aa9ce: call 0x4cac40
    4aa9d3: add esp, 8
- 0x4ac48c bytes=e86f9a3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4ac46b: fild dword ptr [esp + 0x14]
    4ac46f: fild dword ptr [esp + 0x10]
    4ac473: fld st(0)
    4ac475: fmul st(1)
    4ac477: fld st(2)
    4ac479: fmul st(3)
    4ac47b: faddp st(1)
    4ac47d: fstp qword ptr [esp]
    4ac480: fstp st(0)
    4ac482: fstp st(0)
    4ac484: call 0x4cac40
    4ac489: add esp, 8
- 0x4ae16a bytes=e8917d3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4ae14d: fld st(2)
    4ae14f: fmul st(3)
    4ae151: faddp st(1)
    4ae153: fld st(3)
    4ae155: fmul st(4)
    4ae157: faddp st(1)
    4ae159: fstp qword ptr [esp]
    4ae15c: fstp st(0)
    4ae15e: fstp st(0)
    4ae160: fstp st(0)
    4ae162: call 0x4cac40
    4ae167: add esp, 8
- 0x4ae232 bytes=e8c97c3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4ae215: fld st(2)
    4ae217: fmul st(3)
    4ae219: faddp st(1)
    4ae21b: fld st(3)
    4ae21d: fmul st(4)
    4ae21f: faddp st(1)
    4ae221: fstp qword ptr [esp]
    4ae224: fstp st(0)
    4ae226: fstp st(0)
    4ae228: fstp st(0)
    4ae22a: call 0x4cac40
    4ae22f: add esp, 8
- 0x4af426 bytes=e8d56a3100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4af3fc: nop 
    4af3fd: nop 
    4af3fe: nop 
    4af3ff: nop 
    4af400: fld qword ptr [0x8a0758]
    4af406: fsub qword ptr [0x8a0780]
    4af40c: sub esp, 8
    4af40f: fstp qword ptr [esp]
    4af412: call 0x4cad50
    4af417: fmul qword ptr [0x8a0778]
    4af41d: add esp, 8
    4af420: fmul qword ptr [0x7e1738]
- 0x4af4bb bytes=e8406a3100 call 0x7c5f00 形态=[fadd] 前序(12条):
    4af498: add esp, 0xc
    4af49b: ret 
    4af49c: nop 
    4af49d: nop 
    4af49e: nop 
    4af49f: nop 
    4af4a0: push ecx
    4af4a1: mov eax, dword ptr [0x8a07d0]
    4af4a6: lea ecx, [eax*4]
    4af4ad: mov dword ptr [esp], ecx
    4af4b1: fild dword ptr [esp]
    4af4b5: fadd qword ptr [0x7e1738]
- 0x4b0095 bytes=e8665e3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4b006b: mov eax, dword ptr [esi + 8]
    4b006e: fstp dword ptr [esp + 0x18]
    4b0072: fld dword ptr [eax + 0x328]
    4b0078: fstp qword ptr [esp]
    4b007b: call 0x4cacb0
    4b0080: fabs 
    4b0082: fmul dword ptr [esp + 0x1c]
    4b0086: fld dword ptr [esp + 0x24]
    4b008a: fabs 
    4b008c: fmul dword ptr [esp + 0x20]
    4b0090: add esp, 8
    4b0093: faddp st(1)
- 0x4b00a6 bytes=e8555e3100 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4b007b: call 0x4cacb0
    4b0080: fabs 
    4b0082: fmul dword ptr [esp + 0x1c]
    4b0086: fld dword ptr [esp + 0x24]
    4b008a: fabs 
    4b008c: fmul dword ptr [esp + 0x20]
    4b0090: add esp, 8
    4b0093: faddp st(1)
    4b0095: call 0x7c5f00
    4b009a: fld dword ptr [esp + 0xc]
    4b009e: fmul dword ptr [esp + 0x18]
    4b00a2: mov dword ptr [esp + 0x1c], eax
- 0x4b00b7 bytes=e8445e3100 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4b008a: fabs 
    4b008c: fmul dword ptr [esp + 0x20]
    4b0090: add esp, 8
    4b0093: faddp st(1)
    4b0095: call 0x7c5f00
    4b009a: fld dword ptr [esp + 0xc]
    4b009e: fmul dword ptr [esp + 0x18]
    4b00a2: mov dword ptr [esp + 0x1c], eax
    4b00a6: call 0x7c5f00
    4b00ab: mov dword ptr [esp + 0xc], eax
    4b00af: fild dword ptr [esp + 0xc]
    4b00b3: fsubr dword ptr [esp + 0x18]
- 0x4b00ca bytes=e8315e3100 call 0x7c5f00 形态=[fld] 前序(12条):
    4b009a: fld dword ptr [esp + 0xc]
    4b009e: fmul dword ptr [esp + 0x18]
    4b00a2: mov dword ptr [esp + 0x1c], eax
    4b00a6: call 0x7c5f00
    4b00ab: mov dword ptr [esp + 0xc], eax
    4b00af: fild dword ptr [esp + 0xc]
    4b00b3: fsubr dword ptr [esp + 0x18]
    4b00b7: call 0x7c5f00
    4b00bc: fld dword ptr [esp + 0x10]
    4b00c0: fmul dword ptr [esp + 0x14]
    4b00c4: mov edi, eax
    4b00c6: mov dword ptr [esp + 0x18], edi
- 0x4b00db bytes=e8205e3100 call 0x7c5f00 形态=[fld] 前序(12条):
    4b00ab: mov dword ptr [esp + 0xc], eax
    4b00af: fild dword ptr [esp + 0xc]
    4b00b3: fsubr dword ptr [esp + 0x18]
    4b00b7: call 0x7c5f00
    4b00bc: fld dword ptr [esp + 0x10]
    4b00c0: fmul dword ptr [esp + 0x14]
    4b00c4: mov edi, eax
    4b00c6: mov dword ptr [esp + 0x18], edi
    4b00ca: call 0x7c5f00
    4b00cf: mov dword ptr [esp + 0x10], eax
    4b00d3: fild dword ptr [esp + 0x10]
    4b00d7: fsubr dword ptr [esp + 0x14]
- 0x4b107d bytes=e87e4e3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4b1060: fld st(2)
    4b1062: fmul st(3)
    4b1064: faddp st(1)
    4b1066: fld st(3)
    4b1068: fmul st(4)
    4b106a: faddp st(1)
    4b106c: fstp qword ptr [esp]
    4b106f: fstp st(0)
    4b1071: fstp st(0)
    4b1073: fstp st(0)
    4b1075: call 0x4cac40
    4b107a: add esp, 8
- 0x4b1fe6 bytes=e8153f3100 call 0x7c5f00 形态=[none] 前序(12条):
    4b1fbf: mov eax, ecx
    4b1fc1: xor ebx, edx
    4b1fc3: sub ebx, edx
    4b1fc5: cdq 
    4b1fc6: xor eax, edx
    4b1fc8: sub eax, edx
    4b1fca: add ebx, eax
    4b1fcc: mov dword ptr [esp + 0x34], ebx
    4b1fd0: fild dword ptr [esp + 0x34]
    4b1fd4: fmul qword ptr [0x7e7fb8]
    4b1fda: fsubr qword ptr [0x7e1718]
    4b1fe0: fmul qword ptr [0x7e7fb0]
- 0x4b285c bytes=e89f363100 call 0x7c5f00 形态=[fld] 前序(12条):
    4b2834: mov eax, dword ptr [esi + 8]
    4b2837: je 0x4b2843
    4b2839: mov ecx, edi
    4b283b: sub ecx, edx
    4b283d: cmp ecx, eax
    4b283f: jge 0x4b284b
    4b2841: sub eax, ecx
    4b2843: test eax, eax
    4b2845: jne 0x4b3a4d
    4b284b: mov eax, dword ptr [0x8871e0]
    4b2850: fld qword ptr [eax + 0x1760]
    4b2856: fmul qword ptr [0x7e27f8]
- 0x4b37b3 bytes=e848273100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4b3796: fld st(2)
    4b3798: fmul st(3)
    4b379a: faddp st(1)
    4b379c: fld st(3)
    4b379e: fmul st(4)
    4b37a0: faddp st(1)
    4b37a2: fstp qword ptr [esp]
    4b37a5: fstp st(0)
    4b37a7: fstp st(0)
    4b37a9: fstp st(0)
    4b37ab: call 0x4cac40
    4b37b0: add esp, 8
- 0x4b3a71 bytes=e88a243100 call 0x7c5f00 形态=[fld] 前序(12条):
    4b3a47: call dword ptr [eax + 0x480]
    4b3a4d: pop edi
    4b3a4e: pop esi
    4b3a4f: pop ebp
    4b3a50: xor al, al
    4b3a52: pop ebx
    4b3a53: add esp, 0x4c
    4b3a56: ret 0xc
    4b3a59: mov ecx, dword ptr [0x8871e0]
    4b3a5f: mov esi, dword ptr [0xa8ed84]
    4b3a65: fld qword ptr [ecx + 0x1760]
    4b3a6b: fmul qword ptr [0x7e27f8]
- 0x4b3edd bytes=e81e203100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4b3ec0: fld st(2)
    4b3ec2: fmul st(3)
    4b3ec4: faddp st(1)
    4b3ec6: fld st(3)
    4b3ec8: fmul st(4)
    4b3eca: faddp st(1)
    4b3ecc: fstp qword ptr [esp]
    4b3ecf: fstp st(0)
    4b3ed1: fstp st(0)
    4b3ed3: fstp st(0)
    4b3ed5: call 0x4cac40
    4b3eda: add esp, 8
- 0x4b42d0 bytes=e82b1c3100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4b42b3: fld st(2)
    4b42b5: fmul st(3)
    4b42b7: faddp st(1)
    4b42b9: fld st(3)
    4b42bb: fmul st(4)
    4b42bd: faddp st(1)
    4b42bf: fstp qword ptr [esp]
    4b42c2: fstp st(0)
    4b42c4: fstp st(0)
    4b42c6: fstp st(0)
    4b42c8: call 0x4cac40
    4b42cd: add esp, 8
- 0x4b5996 bytes=e865053100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4b596c: nop 
    4b596d: nop 
    4b596e: nop 
    4b596f: nop 
    4b5970: fld qword ptr [0x8a07e8]
    4b5976: fsub qword ptr [0x8a0810]
    4b597c: sub esp, 8
    4b597f: fstp qword ptr [esp]
    4b5982: call 0x4cad50
    4b5987: fmul qword ptr [0x8a0808]
    4b598d: add esp, 8
    4b5990: fmul qword ptr [0x7e1738]
- 0x4b5a2b bytes=e8d0043100 call 0x7c5f00 形态=[fadd] 前序(12条):
    4b5a08: add esp, 0xc
    4b5a0b: ret 
    4b5a0c: nop 
    4b5a0d: nop 
    4b5a0e: nop 
    4b5a0f: nop 
    4b5a10: push ecx
    4b5a11: mov eax, dword ptr [0x8a0860]
    4b5a16: lea ecx, [eax*4]
    4b5a1d: mov dword ptr [esp], ecx
    4b5a21: fild dword ptr [esp]
    4b5a25: fadd qword ptr [0x7e1738]
- 0x4b5c38 bytes=e8c3023100 call 0x7c5f00 形态=[fstp] 前序(12条):
    4b5c0a: fild dword ptr [esp + 0x28]
    4b5c0e: mov eax, dword ptr [edx + 0x5b4]
    4b5c14: mov ecx, dword ptr [edx + 0x5b0]
    4b5c1a: push eax
    4b5c1b: push ecx
    4b5c1c: fstp qword ptr [esp + 0x24]
    4b5c20: fild dword ptr [esp + 0x4c]
    4b5c24: fstp qword ptr [esp + 0x18]
    4b5c28: call 0x4cad00
    4b5c2d: fmul qword ptr [esp + 0x18]
    4b5c31: add esp, 8
    4b5c34: fsubr qword ptr [esp + 0x1c]
- 0x4b5c6c bytes=e88f023100 call 0x7c5f00 形态=[fstp] 前序(12条):
    4b5c3d: fild dword ptr [esp + 0x30]
    4b5c41: mov dword ptr [esp + 0x28], eax
    4b5c45: mov eax, dword ptr [0x8871e0]
    4b5c4a: mov edx, dword ptr [eax + 0x5b4]
    4b5c50: mov eax, dword ptr [eax + 0x5b0]
    4b5c56: fstp qword ptr [esp + 0x1c]
    4b5c5a: push edx
    4b5c5b: push eax
    4b5c5c: call 0x4cacb0
    4b5c61: fmul qword ptr [esp + 0x18]
    4b5c65: add esp, 8
    4b5c68: fsubr qword ptr [esp + 0x1c]
- 0x4b60ef bytes=e80cfe3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4b60bd: add ecx, dword ptr [eax + 0x5a8]
    4b60c3: mov dword ptr [esp + 0x1c], ecx
    4b60c7: mov ecx, dword ptr [eax + 0x5b4]
    4b60cd: fild dword ptr [eax + 0x5a8]
    4b60d3: mov edx, dword ptr [eax + 0x5b0]
    4b60d9: push ecx
    4b60da: push edx
    4b60db: fstp qword ptr [esp + 0x30]
    4b60df: call 0x4cad50
    4b60e4: fdivr qword ptr [esp + 0x30]
    4b60e8: add esp, 8
    4b60eb: fiadd dword ptr [esp + 0x14]
- 0x4b6143 bytes=e8b8fd3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4b6115: fild dword ptr [esi]
    4b6117: mov ecx, dword ptr [eax + 0x5b4]
    4b611d: mov edx, dword ptr [eax + 0x5b0]
    4b6123: push ecx
    4b6124: push edx
    4b6125: fstp qword ptr [esp + 0x10]
    4b6129: fild dword ptr [eax + 0x5a8]
    4b612f: fstp qword ptr [esp + 0x2c]
    4b6133: call 0x4cad50
    4b6138: fdivr qword ptr [esp + 0x2c]
    4b613c: add esp, 8
    4b613f: fsubr qword ptr [esp + 8]
- 0x4b6896 bytes=e865f63000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4b686c: nop 
    4b686d: nop 
    4b686e: nop 
    4b686f: nop 
    4b6870: fld qword ptr [0x8a0868]
    4b6876: fsub qword ptr [0x8a08b0]
    4b687c: sub esp, 8
    4b687f: fstp qword ptr [esp]
    4b6882: call 0x4cad50
    4b6887: fmul qword ptr [0x8a08a8]
    4b688d: add esp, 8
    4b6890: fmul qword ptr [0x7e1738]
- 0x4b692b bytes=e8d0f53000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4b6908: add esp, 0xc
    4b690b: ret 
    4b690c: nop 
    4b690d: nop 
    4b690e: nop 
    4b690f: nop 
    4b6910: push ecx
    4b6911: mov eax, dword ptr [0x8a0920]
    4b6916: lea ecx, [eax*4]
    4b691d: mov dword ptr [esp], ecx
    4b6921: fild dword ptr [esp]
    4b6925: fadd qword ptr [0x7e1738]
- 0x4b87c3 bytes=e838d73000 call 0x7c5f00 形态=[fld] 前序(12条):
    4b879d: fld dword ptr [esp + 0x30]
    4b87a1: sub eax, edx
    4b87a3: mov dword ptr [ebx], ecx
    4b87a5: sar eax, 1
    4b87a7: lea eax, [eax + eax*4]
    4b87aa: lea edx, [eax + eax*4]
    4b87ad: mov eax, dword ptr [esp + 0x38]
    4b87b1: lea eax, [eax + edx*2 + 0x19]
    4b87b5: mov edx, 0x40
    4b87ba: mov dword ptr [ebx + 4], eax
    4b87bd: mov dword ptr [ebx + 8], edx
    4b87c0: mov dword ptr [ebx + 0xc], ebp
- 0x4b8c1e bytes=e8ddd23000 call 0x7c5f00 形态=[fld] 前序(12条):
    4b8bf4: test ah, 1
    4b8bf7: je 0x4b8c1a
    4b8bf9: mov ecx, dword ptr [esp + 0x44]
    4b8bfd: mov edx, dword ptr [esp + 0x40]
    4b8c01: push ecx
    4b8c02: push edx
    4b8c03: call 0x4cac40
    4b8c08: fmul qword ptr [esp + 0x128]
    4b8c0f: add esp, 8
    4b8c12: fmul qword ptr [0x7e8540]
    4b8c18: jmp 0x4b8c1e
    4b8c1a: fld qword ptr [esp + 0x40]
- 0x4ba4a6 bytes=e855ba3000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4ba47c: nop 
    4ba47d: nop 
    4ba47e: nop 
    4ba47f: nop 
    4ba480: fld qword ptr [0x8a0928]
    4ba486: fsub qword ptr [0x8a0970]
    4ba48c: sub esp, 8
    4ba48f: fstp qword ptr [esp]
    4ba492: call 0x4cad50
    4ba497: fmul qword ptr [0x8a0968]
    4ba49d: add esp, 8
    4ba4a0: fmul qword ptr [0x7e1738]
- 0x4ba53b bytes=e8c0b93000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4ba518: add esp, 0xc
    4ba51b: ret 
    4ba51c: nop 
    4ba51d: nop 
    4ba51e: nop 
    4ba51f: nop 
    4ba520: push ecx
    4ba521: mov eax, dword ptr [0x8a0dc8]
    4ba526: lea ecx, [eax*4]
    4ba52d: mov dword ptr [esp], ecx
    4ba531: fild dword ptr [esp]
    4ba535: fadd qword ptr [0x7e1738]
- 0x4bbe0b bytes=e8f0a03000 call 0x7c5f00 形态=[none] 前序(12条):
    4bbdd3: call 0x4c1b50
    4bbdd8: lea ecx, [esp + 0x2c]
    4bbddc: mov dword ptr [esp + 0x7c], eax
    4bbde0: call 0x4c1b50
    4bbde5: mov dword ptr [esp + 0x90], eax
    4bbdec: mov edx, edi
    4bbdee: fild dword ptr [esp + 0x90]
    4bbdf5: sub edx, esi
    4bbdf7: mov dword ptr [esp + 0x90], edx
    4bbdfe: fidiv dword ptr [esp + 0x7c]
    4bbe02: fild dword ptr [esp + 0x90]
    4bbe09: fmulp st(1)
- 0x4bbe78 bytes=e883a03000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bbe56: mov dword ptr [esp + 0x40], ecx
    4bbe5a: fild dword ptr [esp + 0x40]
    4bbe5e: fild dword ptr [esp + 0x3c]
    4bbe62: fld st(0)
    4bbe64: fmul st(1)
    4bbe66: fld st(2)
    4bbe68: fmul st(3)
    4bbe6a: faddp st(1)
    4bbe6c: fstp qword ptr [esp]
    4bbe6f: fstp st(0)
    4bbe71: fstp st(0)
    4bbe73: call 0x4cac40
- 0x4bbec4 bytes=e837a03000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bbea0: fild dword ptr [esp + 0x98]
    4bbea7: fstp qword ptr [esp + 0x50]
    4bbeab: fld st(0)
    4bbead: fmul st(1)
    4bbeaf: fld st(2)
    4bbeb1: fmul st(3)
    4bbeb3: faddp st(1)
    4bbeb5: fstp qword ptr [esp]
    4bbeb8: fstp st(0)
    4bbeba: fstp st(0)
    4bbebc: call 0x4cac40
    4bbec1: add esp, 8
- 0x4bbeef bytes=e80ca03000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4bbeba: fstp st(0)
    4bbebc: call 0x4cac40
    4bbec1: add esp, 8
    4bbec4: call 0x7c5f00
    4bbec9: mov dword ptr [esp + 0x90], eax
    4bbed0: mov eax, edi
    4bbed2: fild dword ptr [esp + 0x90]
    4bbed9: sub eax, esi
    4bbedb: mov dword ptr [esp + 0x90], eax
    4bbee2: fdivr qword ptr [esp + 0x48]
    4bbee6: fild dword ptr [esp + 0x90]
    4bbeed: fmulp st(1)
- 0x4bc7a7 bytes=e854973000 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4bc763: mov dword ptr [esp + 0x84], edi
    4bc76a: jne 0x4bc7c2
    4bc76c: mov byte ptr [0x8a0df1], 1
    4bc773: mov dword ptr [esp + 0x74], 0
    4bc77b: mov esi, 0x8a0980
    4bc780: fild dword ptr [esp + 0x74]
    4bc784: fmul qword ptr [0x7e8670]
    4bc78a: fsub qword ptr [0x7e1718]
    4bc790: fld qword ptr [0x7e3d90]
    4bc796: call 0x7c8fb0
    4bc79b: fadd qword ptr [0x7e1718]
    4bc7a1: fmul qword ptr [0x7e2808]
- 0x4bc9cb bytes=e830953000 call 0x7c5f00 形态=[none] 前序(12条):
    4bc99f: call 0x4c1b50
    4bc9a4: lea ecx, [esp + 0x58]
    4bc9a8: mov dword ptr [esp + 0x4c], eax
    4bc9ac: call 0x4c1b50
    4bc9b1: mov dword ptr [esp + 0x44], eax
    4bc9b5: mov edx, edi
    4bc9b7: fild dword ptr [esp + 0x44]
    4bc9bb: sub edx, esi
    4bc9bd: mov dword ptr [esp + 0x44], edx
    4bc9c1: fidiv dword ptr [esp + 0x4c]
    4bc9c5: fild dword ptr [esp + 0x44]
    4bc9c9: fmulp st(1)
- 0x4bca64 bytes=e897943000 call 0x7c5f00 形态=[none] 前序(12条):
    4bca38: call 0x4c1b50
    4bca3d: lea ecx, [esp + 0x7c]
    4bca41: mov dword ptr [esp + 0x4c], eax
    4bca45: call 0x4c1b50
    4bca4a: mov dword ptr [esp + 0x44], eax
    4bca4e: mov eax, edi
    4bca50: fild dword ptr [esp + 0x44]
    4bca54: sub eax, esi
    4bca56: mov dword ptr [esp + 0x44], eax
    4bca5a: fidiv dword ptr [esp + 0x4c]
    4bca5e: fild dword ptr [esp + 0x44]
    4bca62: fmulp st(1)
- 0x4bcc2b bytes=e8d0923000 call 0x7c5f00 形态=[none] 前序(12条):
    4bcbf4: add esp, 0xc4
    4bcbfa: ret 0x2c
    4bcbfd: cmp eax, edi
    4bcbff: jle 0x4bd556
    4bcc05: cmp eax, esi
    4bcc07: jle 0x4bd556
    4bcc0d: cmp edi, esi
    4bcc0f: mov dword ptr [esp + 0x1c], 0x100
    4bcc17: jle 0x4bd0c9
    4bcc1d: fild dword ptr [esp + 0x10]
    4bcc21: fidiv dword ptr [esp + 0x24]
    4bcc25: fmul qword ptr [0x7e1710]
- 0x4bcc92 bytes=e869923000 call 0x7c5f00 形态=[none] 前序(12条):
    4bcc60: mov ecx, dword ptr [esp + 0x2c]
    4bcc64: mov eax, dword ptr [esp + 0x18]
    4bcc68: mov dx, word ptr [esp + 0x28]
    4bcc6d: xor ebp, ebp
    4bcc6f: mov bp, word ptr [ecx]
    4bcc72: cmp dx, word ptr [eax]
    4bcc75: mov dword ptr [esp + 0x48], ebp
    4bcc79: jae 0x4bcf7c
    4bcc7f: test ebp, ebp
    4bcc81: je 0x4bcf7c
    4bcc87: fild dword ptr [esp + 0x1c]
    4bcc8b: fmul dword ptr [esp + 0x100]
- 0x4bcca4 bytes=e857923000 call 0x7c5f00 形态=[none] 前序(12条):
    4bcc6f: mov bp, word ptr [ecx]
    4bcc72: cmp dx, word ptr [eax]
    4bcc75: mov dword ptr [esp + 0x48], ebp
    4bcc79: jae 0x4bcf7c
    4bcc7f: test ebp, ebp
    4bcc81: je 0x4bcf7c
    4bcc87: fild dword ptr [esp + 0x1c]
    4bcc8b: fmul dword ptr [esp + 0x100]
    4bcc92: call 0x7c5f00
    4bcc97: fild dword ptr [esp + 0x14]
    4bcc9b: mov esi, eax
    4bcc9d: fmul dword ptr [esp + 0x100]
- 0x4bd0d7 bytes=e8248e3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd0b5: mov edx, dword ptr [ecx]
    4bd0b7: call dword ptr [edx + 0x60]
    4bd0ba: pop edi
    4bd0bb: pop esi
    4bd0bc: pop ebp
    4bd0bd: mov al, 1
    4bd0bf: pop ebx
    4bd0c0: add esp, 0xc4
    4bd0c6: ret 0x2c
    4bd0c9: fild dword ptr [esp + 0x24]
    4bd0cd: fidiv dword ptr [esp + 0x10]
    4bd0d1: fmul qword ptr [0x7e1710]
- 0x4bd153 bytes=e8a88d3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd121: mov dx, word ptr [esp + 0x28]
    4bd126: xor eax, eax
    4bd128: mov ax, word ptr [ecx]
    4bd12b: mov dword ptr [esp + 0x24], eax
    4bd12f: mov eax, dword ptr [esp + 0x18]
    4bd133: cmp dx, word ptr [eax]
    4bd136: jae 0x4bd448
    4bd13c: mov eax, dword ptr [esp + 0x24]
    4bd140: test eax, eax
    4bd142: je 0x4bd448
    4bd148: fild dword ptr [esp + 0x1c]
    4bd14c: fmul dword ptr [esp + 0x100]
- 0x4bd165 bytes=e8968d3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd12f: mov eax, dword ptr [esp + 0x18]
    4bd133: cmp dx, word ptr [eax]
    4bd136: jae 0x4bd448
    4bd13c: mov eax, dword ptr [esp + 0x24]
    4bd140: test eax, eax
    4bd142: je 0x4bd448
    4bd148: fild dword ptr [esp + 0x1c]
    4bd14c: fmul dword ptr [esp + 0x100]
    4bd153: call 0x7c5f00
    4bd158: fild dword ptr [esp + 0x60]
    4bd15c: mov esi, eax
    4bd15e: fmul dword ptr [esp + 0x100]
- 0x4bd57c bytes=e87f893000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd54c: pop ebx
    4bd54d: add esp, 0xc4
    4bd553: ret 0x2c
    4bd556: cmp edi, esi
    4bd558: mov dword ptr [esp + 0x1c], 0x100
    4bd560: mov eax, ecx
    4bd562: jle 0x4bda2f
    4bd568: fild dword ptr [esp + 0x10]
    4bd56c: sub eax, edi
    4bd56e: mov dword ptr [esp + 0x4c], eax
    4bd572: fidiv dword ptr [esp + 0x24]
    4bd576: fmul qword ptr [0x7e1710]
- 0x4bd5f0 bytes=e80b893000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd5be: mov ecx, dword ptr [esp + 0x18]
    4bd5c2: xor eax, eax
    4bd5c4: mov ax, word ptr [edx]
    4bd5c7: mov dword ptr [esp + 0x14], eax
    4bd5cb: mov ax, word ptr [esp + 0x28]
    4bd5d0: cmp ax, word ptr [ecx]
    4bd5d3: jae 0x4bd8e7
    4bd5d9: mov eax, dword ptr [esp + 0x14]
    4bd5dd: test eax, eax
    4bd5df: je 0x4bd8e7
    4bd5e5: fild dword ptr [esp + 0x1c]
    4bd5e9: fmul dword ptr [esp + 0x100]
- 0x4bd602 bytes=e8f9883000 call 0x7c5f00 形态=[none] 前序(12条):
    4bd5cb: mov ax, word ptr [esp + 0x28]
    4bd5d0: cmp ax, word ptr [ecx]
    4bd5d3: jae 0x4bd8e7
    4bd5d9: mov eax, dword ptr [esp + 0x14]
    4bd5dd: test eax, eax
    4bd5df: je 0x4bd8e7
    4bd5e5: fild dword ptr [esp + 0x1c]
    4bd5e9: fmul dword ptr [esp + 0x100]
    4bd5f0: call 0x7c5f00
    4bd5f5: fild dword ptr [esp + 0x50]
    4bd5f9: mov esi, eax
    4bd5fb: fmul dword ptr [esp + 0x100]
- 0x4bda43 bytes=e8b8843000 call 0x7c5f00 形态=[none] 前序(12条):
    4bda20: pop edi
    4bda21: pop esi
    4bda22: pop ebp
    4bda23: mov al, 1
    4bda25: pop ebx
    4bda26: add esp, 0xc4
    4bda2c: ret 0x2c
    4bda2f: fild dword ptr [esp + 0x24]
    4bda33: sub eax, esi
    4bda35: mov dword ptr [esp + 0x54], eax
    4bda39: fidiv dword ptr [esp + 0x10]
    4bda3d: fmul qword ptr [0x7e1710]
- 0x4bdaa7 bytes=e854843000 call 0x7c5f00 形态=[none] 前序(12条):
    4bda75: mov edx, dword ptr [esp + 0x18]
    4bda79: xor eax, eax
    4bda7b: mov ax, word ptr [ecx]
    4bda7e: mov dword ptr [esp + 0x14], eax
    4bda82: mov ax, word ptr [esp + 0x28]
    4bda87: cmp ax, word ptr [edx]
    4bda8a: jae 0x4bdda8
    4bda90: mov eax, dword ptr [esp + 0x14]
    4bda94: test eax, eax
    4bda96: je 0x4bdda8
    4bda9c: fild dword ptr [esp + 0x1c]
    4bdaa0: fmul dword ptr [esp + 0x100]
- 0x4bdab9 bytes=e842843000 call 0x7c5f00 形态=[none] 前序(12条):
    4bda82: mov ax, word ptr [esp + 0x28]
    4bda87: cmp ax, word ptr [edx]
    4bda8a: jae 0x4bdda8
    4bda90: mov eax, dword ptr [esp + 0x14]
    4bda94: test eax, eax
    4bda96: je 0x4bdda8
    4bda9c: fild dword ptr [esp + 0x1c]
    4bdaa0: fmul dword ptr [esp + 0x100]
    4bdaa7: call 0x7c5f00
    4bdaac: fild dword ptr [esp + 0x10]
    4bdab0: mov esi, eax
    4bdab2: fmul dword ptr [esp + 0x100]
- 0x4bdf2d bytes=e8ce7f3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bdf03: push ebx
    4bdf04: push ebp
    4bdf05: push esi
    4bdf06: push edi
    4bdf07: mov edi, dword ptr [esp + 0x8c]
    4bdf0e: xor eax, eax
    4bdf10: mov esi, ecx
    4bdf12: mov al, byte ptr [edi]
    4bdf14: mov dword ptr [esp + 0x34], esi
    4bdf18: mov dword ptr [esp + 0x8c], eax
    4bdf1f: fild dword ptr [esp + 0x8c]
    4bdf26: fmul dword ptr [esp + 0x90]
- 0x4bdf52 bytes=e8a97f3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bdf14: mov dword ptr [esp + 0x34], esi
    4bdf18: mov dword ptr [esp + 0x8c], eax
    4bdf1f: fild dword ptr [esp + 0x8c]
    4bdf26: fmul dword ptr [esp + 0x90]
    4bdf2d: call 0x7c5f00
    4bdf32: xor ecx, ecx
    4bdf34: mov ebx, eax
    4bdf36: mov cl, byte ptr [edi + 1]
    4bdf39: mov dword ptr [esp + 0x30], ebx
    4bdf3d: mov dword ptr [esp + 0x8c], ecx
    4bdf44: fild dword ptr [esp + 0x8c]
    4bdf4b: fmul dword ptr [esp + 0x90]
- 0x4bdf77 bytes=e8847f3000 call 0x7c5f00 形态=[none] 前序(12条):
    4bdf39: mov dword ptr [esp + 0x30], ebx
    4bdf3d: mov dword ptr [esp + 0x8c], ecx
    4bdf44: fild dword ptr [esp + 0x8c]
    4bdf4b: fmul dword ptr [esp + 0x90]
    4bdf52: call 0x7c5f00
    4bdf57: xor edx, edx
    4bdf59: mov ebp, eax
    4bdf5b: mov dl, byte ptr [edi + 2]
    4bdf5e: mov dword ptr [esp + 0x2c], ebp
    4bdf62: mov dword ptr [esp + 0x8c], edx
    4bdf69: fild dword ptr [esp + 0x8c]
    4bdf70: fmul dword ptr [esp + 0x90]
- 0x4be0c6 bytes=e8357e3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4be0a4: fild dword ptr [esp + 0x44]
    4be0a8: mov dword ptr [esp + 0x48], eax
    4be0ac: fild dword ptr [esp + 0x48]
    4be0b0: fld st(0)
    4be0b2: fmul st(1)
    4be0b4: fld st(2)
    4be0b6: fmul st(3)
    4be0b8: faddp st(1)
    4be0ba: fstp qword ptr [esp]
    4be0bd: fstp st(0)
    4be0bf: fstp st(0)
    4be0c1: call 0x4cac40
- 0x4be116 bytes=e8e57d3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4be0f2: fild dword ptr [esp + 0xa0]
    4be0f9: fstp qword ptr [esp + 0x44]
    4be0fd: fld st(0)
    4be0ff: fmul st(1)
    4be101: fld st(2)
    4be103: fmul st(3)
    4be105: faddp st(1)
    4be107: fstp qword ptr [esp]
    4be10a: fstp st(0)
    4be10c: fstp st(0)
    4be10e: call 0x4cac40
    4be113: add esp, 8
- 0x4be141 bytes=e8ba7d3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4be10c: fstp st(0)
    4be10e: call 0x4cac40
    4be113: add esp, 8
    4be116: call 0x7c5f00
    4be11b: mov dword ptr [esp + 0x98], eax
    4be122: mov eax, ebp
    4be124: fild dword ptr [esp + 0x98]
    4be12b: sub eax, edi
    4be12d: mov dword ptr [esp + 0x98], eax
    4be134: fdivr qword ptr [esp + 0x3c]
    4be138: fild dword ptr [esp + 0x98]
    4be13f: fmulp st(1)
- 0x4be1ae bytes=e84d7d3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4be18e: sub ecx, eax
    4be190: mov dword ptr [esp + 0x48], ecx
    4be194: fild dword ptr [esp + 0x48]
    4be198: fld st(0)
    4be19a: fmul st(1)
    4be19c: fld st(2)
    4be19e: fmul st(3)
    4be1a0: faddp st(1)
    4be1a2: fstp qword ptr [esp]
    4be1a5: fstp st(0)
    4be1a7: fstp st(0)
    4be1a9: call 0x4cac40
- 0x4be1fa bytes=e8017d3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4be1d6: fild dword ptr [esp + 0x98]
    4be1dd: fstp qword ptr [esp + 0x54]
    4be1e1: fld st(0)
    4be1e3: fmul st(1)
    4be1e5: fld st(2)
    4be1e7: fmul st(3)
    4be1e9: faddp st(1)
    4be1eb: fstp qword ptr [esp]
    4be1ee: fstp st(0)
    4be1f0: fstp st(0)
    4be1f2: call 0x4cac40
    4be1f7: add esp, 8
- 0x4be225 bytes=e8d67c3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4be1f0: fstp st(0)
    4be1f2: call 0x4cac40
    4be1f7: add esp, 8
    4be1fa: call 0x7c5f00
    4be1ff: mov dword ptr [esp + 0x90], eax
    4be206: mov ecx, ebp
    4be208: fild dword ptr [esp + 0x90]
    4be20f: sub ecx, edi
    4be211: mov dword ptr [esp + 0x90], ecx
    4be218: fdivr qword ptr [esp + 0x4c]
    4be21c: fild dword ptr [esp + 0x90]
    4be223: fmulp st(1)
- 0x4bec45 bytes=e8b6723000 call 0x7c5f00 形态=[none] 前序(12条):
    4bec07: call 0x4c1b50
    4bec0c: lea ecx, [esp + 0x34]
    4bec10: mov dword ptr [esp + 0x94], eax
    4bec17: call 0x4c1b50
    4bec1c: mov dword ptr [esp + 0x98], eax
    4bec23: mov edx, edi
    4bec25: fild dword ptr [esp + 0x98]
    4bec2c: sub edx, esi
    4bec2e: mov dword ptr [esp + 0x98], edx
    4bec35: fidiv dword ptr [esp + 0x94]
    4bec3c: fild dword ptr [esp + 0x98]
    4bec43: fmulp st(1)
- 0x4bece1 bytes=e81a723000 call 0x7c5f00 形态=[none] 前序(12条):
    4beca3: call 0x4c1b50
    4beca8: lea ecx, [esp + 0x3c]
    4becac: mov dword ptr [esp + 0x94], eax
    4becb3: call 0x4c1b50
    4becb8: mov dword ptr [esp + 0x98], eax
    4becbf: mov eax, edi
    4becc1: fild dword ptr [esp + 0x98]
    4becc8: sub eax, esi
    4becca: mov dword ptr [esp + 0x98], eax
    4becd1: fidiv dword ptr [esp + 0x94]
    4becd8: fild dword ptr [esp + 0x98]
    4becdf: fmulp st(1)
- 0x4bfe62 bytes=e899603000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bfe40: fild dword ptr [esp + 0x38]
    4bfe44: mov dword ptr [esp + 0x3c], eax
    4bfe48: fild dword ptr [esp + 0x3c]
    4bfe4c: fld st(0)
    4bfe4e: fmul st(1)
    4bfe50: fld st(2)
    4bfe52: fmul st(3)
    4bfe54: faddp st(1)
    4bfe56: fstp qword ptr [esp]
    4bfe59: fstp st(0)
    4bfe5b: fstp st(0)
    4bfe5d: call 0x4cac40
- 0x4bfeb2 bytes=e849603000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bfe8e: fild dword ptr [esp + 0x90]
    4bfe95: fstp qword ptr [esp + 0x38]
    4bfe99: fld st(0)
    4bfe9b: fmul st(1)
    4bfe9d: fld st(2)
    4bfe9f: fmul st(3)
    4bfea1: faddp st(1)
    4bfea3: fstp qword ptr [esp]
    4bfea6: fstp st(0)
    4bfea8: fstp st(0)
    4bfeaa: call 0x4cac40
    4bfeaf: add esp, 8
- 0x4bfedd bytes=e81e603000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4bfea8: fstp st(0)
    4bfeaa: call 0x4cac40
    4bfeaf: add esp, 8
    4bfeb2: call 0x7c5f00
    4bfeb7: mov dword ptr [esp + 0x88], eax
    4bfebe: mov eax, ebx
    4bfec0: fild dword ptr [esp + 0x88]
    4bfec7: sub eax, edi
    4bfec9: mov dword ptr [esp + 0x88], eax
    4bfed0: fdivr qword ptr [esp + 0x30]
    4bfed4: fild dword ptr [esp + 0x88]
    4bfedb: fmulp st(1)
- 0x4bff44 bytes=e8b75f3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bff24: sub ecx, eax
    4bff26: mov dword ptr [esp + 0x3c], ecx
    4bff2a: fild dword ptr [esp + 0x3c]
    4bff2e: fld st(0)
    4bff30: fmul st(1)
    4bff32: fld st(2)
    4bff34: fmul st(3)
    4bff36: faddp st(1)
    4bff38: fstp qword ptr [esp]
    4bff3b: fstp st(0)
    4bff3d: fstp st(0)
    4bff3f: call 0x4cac40
- 0x4bff90 bytes=e86b5f3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4bff6c: fild dword ptr [esp + 0x94]
    4bff73: fstp qword ptr [esp + 0x4c]
    4bff77: fld st(0)
    4bff79: fmul st(1)
    4bff7b: fld st(2)
    4bff7d: fmul st(3)
    4bff7f: faddp st(1)
    4bff81: fstp qword ptr [esp]
    4bff84: fstp st(0)
    4bff86: fstp st(0)
    4bff88: call 0x4cac40
    4bff8d: add esp, 8
- 0x4bffbb bytes=e8405f3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4bff86: fstp st(0)
    4bff88: call 0x4cac40
    4bff8d: add esp, 8
    4bff90: call 0x7c5f00
    4bff95: mov dword ptr [esp + 0x8c], eax
    4bff9c: mov ecx, ebx
    4bff9e: fild dword ptr [esp + 0x8c]
    4bffa5: sub ecx, edi
    4bffa7: mov dword ptr [esp + 0x8c], ecx
    4bffae: fdivr qword ptr [esp + 0x44]
    4bffb2: fild dword ptr [esp + 0x8c]
    4bffb9: fmulp st(1)
- 0x4c1842 bytes=e8b9463000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4c1817: imul edi, edi
    4c181a: mov esi, 0xffffff80
    4c181f: mov edx, esi
    4c1821: sub esp, 8
    4c1824: imul edx, esi
    4c1827: add edx, edi
    4c1829: mov dword ptr [esp + 0x2c], edx
    4c182d: fild dword ptr [esp + 0x2c]
    4c1831: fstp qword ptr [esp]
    4c1834: call 0x4cac40
    4c1839: fmul qword ptr [0x7e3d90]
    4c183f: add esp, 8
- 0x4c1c76 bytes=e885423000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c1c4c: nop 
    4c1c4d: nop 
    4c1c4e: nop 
    4c1c4f: nop 
    4c1c50: fld qword ptr [0x8a0e18]
    4c1c56: fsub qword ptr [0x8a0e40]
    4c1c5c: sub esp, 8
    4c1c5f: fstp qword ptr [esp]
    4c1c62: call 0x4cad50
    4c1c67: fmul qword ptr [0x8a0e38]
    4c1c6d: add esp, 8
    4c1c70: fmul qword ptr [0x7e1738]
- 0x4c1d0b bytes=e8f0413000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c1ce8: add esp, 0xc
    4c1ceb: ret 
    4c1cec: nop 
    4c1ced: nop 
    4c1cee: nop 
    4c1cef: nop 
    4c1cf0: push ecx
    4c1cf1: mov eax, dword ptr [0x8a0eb0]
    4c1cf6: lea ecx, [eax*4]
    4c1cfd: mov dword ptr [esp], ecx
    4c1d01: fild dword ptr [esp]
    4c1d05: fadd qword ptr [0x7e1738]
- 0x4c1fde bytes=e81d3f3000 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4c1fc1: fld st(2)
    4c1fc3: fmul st(3)
    4c1fc5: faddp st(1)
    4c1fc7: fld st(3)
    4c1fc9: fmul st(4)
    4c1fcb: faddp st(1)
    4c1fcd: fstp qword ptr [esp]
    4c1fd0: fstp st(0)
    4c1fd2: fstp st(0)
    4c1fd4: fstp st(0)
    4c1fd6: call 0x4cac40
    4c1fdb: add esp, 8
- 0x4c2158 bytes=e8a33d3000 call 0x7c5f00 形态=[fstp] 前序(12条):
    4c212c: mov eax, dword ptr [esp + 0x40]
    4c2130: lea ecx, [esi + 7]
    4c2133: mov dword ptr [esp + 0x14], ecx
    4c2137: sub esp, 8
    4c213a: fild dword ptr [eax + 0x1c]
    4c213d: fmul qword ptr [0x7e44d0]
    4c2143: fild dword ptr [esp + 0x1c]
    4c2147: fdivp st(1)
    4c2149: fstp qword ptr [esp]
    4c214c: call 0x4cacb0
    4c2151: fmul qword ptr [esp + 0x40]
    4c2155: add esp, 8
- 0x4c3696 bytes=e865283000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c366c: nop 
    4c366d: nop 
    4c366e: nop 
    4c366f: nop 
    4c3670: fld qword ptr [0x8a0ec8]
    4c3676: fsub qword ptr [0x8a0ef0]
    4c367c: sub esp, 8
    4c367f: fstp qword ptr [esp]
    4c3682: call 0x4cad50
    4c3687: fmul qword ptr [0x8a0ee8]
    4c368d: add esp, 8
    4c3690: fmul qword ptr [0x7e1738]
- 0x4c372b bytes=e8d0273000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c3708: add esp, 0xc
    4c370b: ret 
    4c370c: nop 
    4c370d: nop 
    4c370e: nop 
    4c370f: nop 
    4c3710: push ecx
    4c3711: mov eax, dword ptr [0x8a0f40]
    4c3716: lea ecx, [eax*4]
    4c371d: mov dword ptr [esp], ecx
    4c3721: fild dword ptr [esp]
    4c3725: fadd qword ptr [0x7e1738]
- 0x4c4df6 bytes=e805113000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c4dcc: nop 
    4c4dcd: nop 
    4c4dce: nop 
    4c4dcf: nop 
    4c4dd0: fld qword ptr [0x8a3788]
    4c4dd6: fsub qword ptr [0x8a37c0]
    4c4ddc: sub esp, 8
    4c4ddf: fstp qword ptr [esp]
    4c4de2: call 0x4cad50
    4c4de7: fmul qword ptr [0x8a3798]
    4c4ded: add esp, 8
    4c4df0: fmul qword ptr [0x7e1738]
- 0x4c4e8b bytes=e870103000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c4e68: add esp, 0xc
    4c4e6b: ret 
    4c4e6c: nop 
    4c4e6d: nop 
    4c4e6e: nop 
    4c4e6f: nop 
    4c4e70: push ecx
    4c4e71: mov eax, dword ptr [0x8a3810]
    4c4e76: lea ecx, [eax*4]
    4c4e7d: mov dword ptr [esp], ecx
    4c4e81: fild dword ptr [esp]
    4c4e85: fadd qword ptr [0x7e1738]
- 0x4c50f6 bytes=e8050e3000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c50cc: nop 
    4c50cd: nop 
    4c50ce: nop 
    4c50cf: nop 
    4c50d0: fld qword ptr [0x8a3820]
    4c50d6: fsub qword ptr [0x8a3848]
    4c50dc: sub esp, 8
    4c50df: fstp qword ptr [esp]
    4c50e2: call 0x4cad50
    4c50e7: fmul qword ptr [0x8a3840]
    4c50ed: add esp, 8
    4c50f0: fmul qword ptr [0x7e1738]
- 0x4c518b bytes=e8700d3000 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c5168: add esp, 0xc
    4c516b: ret 
    4c516c: nop 
    4c516d: nop 
    4c516e: nop 
    4c516f: nop 
    4c5170: push ecx
    4c5171: mov eax, dword ptr [0x8a38b0]
    4c5176: lea ecx, [eax*4]
    4c517d: mov dword ptr [esp], ecx
    4c5181: fild dword ptr [esp]
    4c5185: fadd qword ptr [0x7e1738]
- 0x4c5fd6 bytes=e825ff2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c5fac: nop 
    4c5fad: nop 
    4c5fae: nop 
    4c5faf: nop 
    4c5fb0: fld qword ptr [0x8a38b8]
    4c5fb6: fsub qword ptr [0x8a3928]
    4c5fbc: sub esp, 8
    4c5fbf: fstp qword ptr [esp]
    4c5fc2: call 0x4cad50
    4c5fc7: fmul qword ptr [0x8a38d8]
    4c5fcd: add esp, 8
    4c5fd0: fmul qword ptr [0x7e1738]
- 0x4c606b bytes=e890fe2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c6048: add esp, 0xc
    4c604b: ret 
    4c604c: nop 
    4c604d: nop 
    4c604e: nop 
    4c604f: nop 
    4c6050: push ecx
    4c6051: mov eax, dword ptr [0x8a3978]
    4c6056: lea ecx, [eax*4]
    4c605d: mov dword ptr [esp], ecx
    4c6061: fild dword ptr [esp]
    4c6065: fadd qword ptr [0x7e1738]
- 0x4c6265 bytes=e896fc2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c623d: cmp ecx, -1
    4c6240: mov dword ptr [esp + 8], ecx
    4c6244: fmul qword ptr [eax + 0x1c78]
    4c624a: je 0x4c6265
    4c624c: fild dword ptr [esp + 8]
    4c6250: fstp qword ptr [esp + 8]
    4c6254: fcom qword ptr [esp + 8]
    4c6258: fnstsw ax
    4c625a: test ah, 1
    4c625d: jne 0x4c6265
    4c625f: fstp st(0)
    4c6261: fld qword ptr [esp + 8]
- 0x4c6456 bytes=e8a5fa2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c642c: nop 
    4c642d: nop 
    4c642e: nop 
    4c642f: nop 
    4c6430: fld qword ptr [0x8a3980]
    4c6436: fsub qword ptr [0x8a39a8]
    4c643c: sub esp, 8
    4c643f: fstp qword ptr [esp]
    4c6442: call 0x4cad50
    4c6447: fmul qword ptr [0x8a39a0]
    4c644d: add esp, 8
    4c6450: fmul qword ptr [0x7e1738]
- 0x4c64eb bytes=e810fa2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c64c8: add esp, 0xc
    4c64cb: ret 
    4c64cc: nop 
    4c64cd: nop 
    4c64ce: nop 
    4c64cf: nop 
    4c64d0: push ecx
    4c64d1: mov eax, dword ptr [0x8a39f8]
    4c64d6: lea ecx, [eax*4]
    4c64dd: mov dword ptr [esp], ecx
    4c64e1: fild dword ptr [esp]
    4c64e5: fadd qword ptr [0x7e1738]
- 0x4c79cc bytes=e82fe52f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4c799b: je 0x4c8109
    4c79a1: lea ecx, [esi + 0x1602a]
    4c79a7: lea edx, [esp + 0x180]
    4c79ae: push ecx
    4c79af: push edi
    4c79b0: push edx
    4c79b1: call 0x7ca564
    4c79b6: mov eax, dword ptr [0x8871e0]
    4c79bb: add esp, 0xc
    4c79be: fld qword ptr [eax + 0x14c0]
    4c79c4: fmul qword ptr [0x7e27f8]
    4c79ca: push 0
- 0x4c7fd9 bytes=e822df2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4c7fa8: je 0x4c8109
    4c7fae: lea ecx, [esi + 0x1602a]
    4c7fb4: lea edx, [esp + 0x180]
    4c7fbb: push ecx
    4c7fbc: push edi
    4c7fbd: push edx
    4c7fbe: call 0x7ca564
    4c7fc3: mov eax, dword ptr [0x8871e0]
    4c7fc8: add esp, 0xc
    4c7fcb: fld qword ptr [eax + 0x14c0]
    4c7fd1: fmul qword ptr [0x7e27f8]
    4c7fd7: push 0
- 0x4c82e6 bytes=e815dc2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c82bc: nop 
    4c82bd: nop 
    4c82be: nop 
    4c82bf: nop 
    4c82c0: fld qword ptr [0x8a3a00]
    4c82c6: fsub qword ptr [0x8b3a28]
    4c82cc: sub esp, 8
    4c82cf: fstp qword ptr [esp]
    4c82d2: call 0x4cad50
    4c82d7: fmul qword ptr [0x8b3a20]
    4c82dd: add esp, 8
    4c82e0: fmul qword ptr [0x7e1738]
- 0x4c837b bytes=e880db2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c8358: add esp, 0xc
    4c835b: ret 
    4c835c: nop 
    4c835d: nop 
    4c835e: nop 
    4c835f: nop 
    4c8360: push ecx
    4c8361: mov eax, dword ptr [0x8b3a78]
    4c8366: lea ecx, [eax*4]
    4c836d: mov dword ptr [esp], ecx
    4c8371: fild dword ptr [esp]
    4c8375: fadd qword ptr [0x7e1738]
- 0x4c9796 bytes=e865c72f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4c976c: nop 
    4c976d: nop 
    4c976e: nop 
    4c976f: nop 
    4c9770: fld qword ptr [0x8b3ab0]
    4c9776: fsub qword ptr [0x8b3ad8]
    4c977c: sub esp, 8
    4c977f: fstp qword ptr [esp]
    4c9782: call 0x4cad50
    4c9787: fmul qword ptr [0x8b3ad0]
    4c978d: add esp, 8
    4c9790: fmul qword ptr [0x7e1738]
- 0x4c982b bytes=e8d0c62f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4c9808: add esp, 0xc
    4c980b: ret 
    4c980c: nop 
    4c980d: nop 
    4c980e: nop 
    4c980f: nop 
    4c9810: push ecx
    4c9811: mov eax, dword ptr [0x8b3b28]
    4c9816: lea ecx, [eax*4]
    4c981d: mov dword ptr [esp], ecx
    4c9821: fild dword ptr [esp]
    4c9825: fadd qword ptr [0x7e1738]
- 0x4cacba bytes=e841b22f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cac93: shr ecx, 0xa
    4cac96: add eax, 0x7f
    4cac99: mov ecx, dword ptr [ecx*4 + 0x8650bc]
    4caca0: shl eax, 0x17
    4caca3: add ecx, eax
    4caca5: mov dword ptr [esp + 4], ecx
    4caca9: fld dword ptr [esp + 4]
    4cacad: ret 
    4cacae: nop 
    4cacaf: nop 
    4cacb0: fld qword ptr [esp + 4]
    4cacb4: fmul dword ptr [0x8223b0]
- 0x4cad0a bytes=e8f1b12f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cacf6: nop 
    4cacf7: nop 
    4cacf8: nop 
    4cacf9: nop 
    4cacfa: nop 
    4cacfb: nop 
    4cacfc: nop 
    4cacfd: nop 
    4cacfe: nop 
    4cacff: nop 
    4cad00: fld qword ptr [esp + 4]
    4cad04: fmul dword ptr [0x8223b4]
- 0x4cad5a bytes=e8a1b12f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cad40: inc eax
    4cad41: fld dword ptr [eax*4 + 0x84f084]
    4cad48: ret 
    4cad49: nop 
    4cad4a: nop 
    4cad4b: nop 
    4cad4c: nop 
    4cad4d: nop 
    4cad4e: nop 
    4cad4f: nop 
    4cad50: fld qword ptr [esp + 4]
    4cad54: fmul qword ptr [0x7e8970]
- 0x4cad90 bytes=e86bb12f00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4cad6c: inc eax
    4cad6d: jns 0x4cad74
    4cad6f: add eax, 0x1000
    4cad74: fld dword ptr [eax*4 + 0x85d0a4]
    4cad7b: ret 
    4cad7c: nop 
    4cad7d: nop 
    4cad7e: nop 
    4cad7f: nop 
    4cad80: fld qword ptr [esp + 4]
    4cad84: fadd dword ptr [0x7e2ac8]
    4cad8a: fmul dword ptr [0x7e8978]
- 0x4cadc0 bytes=e83bb12f00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4cada7: nop 
    4cada8: nop 
    4cada9: nop 
    4cadaa: nop 
    4cadab: nop 
    4cadac: nop 
    4cadad: nop 
    4cadae: nop 
    4cadaf: nop 
    4cadb0: fld qword ptr [esp + 4]
    4cadb4: fadd dword ptr [0x7e2ac8]
    4cadba: fmul dword ptr [0x7e8978]
- 0x4cadee bytes=e80db12f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cadd7: ret 
    4cadd8: nop 
    4cadd9: nop 
    4cadda: nop 
    4caddb: nop 
    4caddc: nop 
    4caddd: nop 
    4cadde: nop 
    4caddf: nop 
    4cade0: fld qword ptr [esp + 4]
    4cade4: fst dword ptr [esp + 4]
    4cade8: fdiv dword ptr [0x8650b8]
- 0x4cae96 bytes=e865b02f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cae6f: fcomp dword ptr [0x7e1748]
    4cae75: fnstsw ax
    4cae77: test ah, 0x41
    4cae7a: jne 0x4cae84
    4cae7c: fld dword ptr [0x7e897c]
    4cae82: pop ecx
    4cae83: ret 
    4cae84: fld dword ptr [0x7e8980]
    4cae8a: pop ecx
    4cae8b: ret 
    4cae8c: fdiv dword ptr [esp]
    4cae90: fdiv dword ptr [0x8650b8]
- 0x4cb0ff bytes=e8fcad2f00 call 0x7c5f00 形态=[none] 前序(12条):
    4cb0db: nop 
    4cb0dc: nop 
    4cb0dd: nop 
    4cb0de: nop 
    4cb0df: nop 
    4cb0e0: push ecx
    4cb0e1: push esi
    4cb0e2: mov dword ptr [esp + 4], 0
    4cb0ea: mov esi, 0x84f084
    4cb0ef: fild dword ptr [esp + 4]
    4cb0f3: fmul qword ptr [0x7e8988]
    4cb0f9: fmul dword ptr [0x8223b0]
- 0x4cb15a bytes=e8a1ad2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4cb136: mov edx, dword ptr [esp + 4]
    4cb13a: add esi, 4
    4cb13d: fstp dword ptr [esi - 4]
    4cb140: inc edx
    4cb141: cmp esi, 0x859088
    4cb147: mov dword ptr [esp + 4], edx
    4cb14b: jne 0x4cb0ef
    4cb14d: pop esi
    4cb14e: pop ecx
    4cb14f: ret 
    4cb150: fld dword ptr [0x8223b0]
    4cb156: fmul dword ptr [esp + 4]
- 0x4cb1aa bytes=e851ad2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cb180: je 0x4cb193
    4cb182: cmp eax, 0x1fff
    4cb187: jge 0x4cb193
    4cb189: fld dword ptr [eax*4 + 0x84f088]
    4cb190: ret 4
    4cb193: fld dword ptr [eax*4 + 0x84f084]
    4cb19a: ret 4
    4cb19d: nop 
    4cb19e: nop 
    4cb19f: nop 
    4cb1a0: fld dword ptr [0x8223b4]
    4cb1a6: fmul dword ptr [esp + 4]
- 0x4cb22b bytes=e8d0ac2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4cb1fd: nop 
    4cb1fe: nop 
    4cb1ff: nop 
    4cb200: push ecx
    4cb201: push esi
    4cb202: mov dword ptr [esp + 4], 0
    4cb20a: mov esi, 0x859094
    4cb20f: fild dword ptr [esp + 4]
    4cb213: fmul qword ptr [0x7e8990]
    4cb219: fsub qword ptr [0x7e1718]
    4cb21f: fadd dword ptr [0x7e2ac8]
    4cb225: fmul dword ptr [0x7e8978]
- 0x4cb270 bytes=e88bac2f00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4cb257: nop 
    4cb258: nop 
    4cb259: nop 
    4cb25a: nop 
    4cb25b: nop 
    4cb25c: nop 
    4cb25d: nop 
    4cb25e: nop 
    4cb25f: nop 
    4cb260: fld dword ptr [esp + 4]
    4cb264: fadd dword ptr [0x7e2ac8]
    4cb26a: fmul dword ptr [0x7e8978]
- 0x4cb2a0 bytes=e85bac2f00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    4cb287: nop 
    4cb288: nop 
    4cb289: nop 
    4cb28a: nop 
    4cb28b: nop 
    4cb28c: nop 
    4cb28d: nop 
    4cb28e: nop 
    4cb28f: nop 
    4cb290: fld dword ptr [esp + 4]
    4cb294: fadd dword ptr [0x7e2ac8]
    4cb29a: fmul dword ptr [0x7e8978]
- 0x4cb2df bytes=e81cac2f00 call 0x7c5f00 形态=[none] 前序(12条):
    4cb2bb: nop 
    4cb2bc: nop 
    4cb2bd: nop 
    4cb2be: nop 
    4cb2bf: nop 
    4cb2c0: push ecx
    4cb2c1: push esi
    4cb2c2: mov dword ptr [esp + 4], 0
    4cb2ca: mov esi, 0x85d0a4
    4cb2cf: fild dword ptr [esp + 4]
    4cb2d3: fmul qword ptr [0x7e8998]
    4cb2d9: fmul qword ptr [0x7e8970]
- 0x4cb32a bytes=e8d1ab2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cb315: jne 0x4cb2cf
    4cb317: pop esi
    4cb318: pop ecx
    4cb319: ret 
    4cb31a: nop 
    4cb31b: nop 
    4cb31c: nop 
    4cb31d: nop 
    4cb31e: nop 
    4cb31f: nop 
    4cb320: fld dword ptr [esp + 4]
    4cb324: fmul qword ptr [0x7e8970]
- 0x4cb388 bytes=e873ab2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4cb35d: nop 
    4cb35e: nop 
    4cb35f: nop 
    4cb360: fld dword ptr [0x85e088]
    4cb366: fld st(0)
    4cb368: fmul dword ptr [0x7e89a0]
    4cb36e: push esi
    4cb36f: mov esi, 0x8610b4
    4cb374: fstp dword ptr [0x8650b8]
    4cb37a: fld dword ptr [0x7e1748]
    4cb380: fld st(0)
    4cb382: fdiv dword ptr [0x8650b8]
- 0x4cb428 bytes=e8d3aa2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cb3f8: ret 8
    4cb3fb: fld dword ptr [esp + 4]
    4cb3ff: fcomp dword ptr [0x7e1748]
    4cb405: fnstsw ax
    4cb407: test ah, 0x41
    4cb40a: jne 0x4cb415
    4cb40c: fld dword ptr [0x7e897c]
    4cb412: ret 8
    4cb415: fld dword ptr [0x7e8980]
    4cb41b: ret 8
    4cb41e: fdiv dword ptr [esp + 8]
    4cb422: fdiv dword ptr [0x8650b8]
- 0x4cb48a bytes=e871aa2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4cb476: nop 
    4cb477: nop 
    4cb478: nop 
    4cb479: nop 
    4cb47a: nop 
    4cb47b: nop 
    4cb47c: nop 
    4cb47d: nop 
    4cb47e: nop 
    4cb47f: nop 
    4cb480: fld dword ptr [esp + 4]
    4cb484: fdiv dword ptr [0x8650b8]
- 0x4cbaa6 bytes=e855a42f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4cba7c: nop 
    4cba7d: nop 
    4cba7e: nop 
    4cba7f: nop 
    4cba80: fld qword ptr [0x8b3b30]
    4cba86: fsub qword ptr [0x8b3b58]
    4cba8c: sub esp, 8
    4cba8f: fstp qword ptr [esp]
    4cba92: call 0x4cad50
    4cba97: fmul qword ptr [0x8b3b50]
    4cba9d: add esp, 8
    4cbaa0: fmul qword ptr [0x7e1738]
- 0x4cbb3b bytes=e8c0a32f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4cbb18: add esp, 0xc
    4cbb1b: ret 
    4cbb1c: nop 
    4cbb1d: nop 
    4cbb1e: nop 
    4cbb1f: nop 
    4cbb20: push ecx
    4cbb21: mov eax, dword ptr [0x8b3ba8]
    4cbb26: lea ecx, [eax*4]
    4cbb2d: mov dword ptr [esp], ecx
    4cbb31: fild dword ptr [esp]
    4cbb35: fadd qword ptr [0x7e1738]
- 0x4cbca7 bytes=e854a22f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4cbc78: fsubp st(1)
    4cbc7a: mov dword ptr [esp + 0x3c], edx
    4cbc7e: fstp qword ptr [esp + 8]
    4cbc82: fild dword ptr [esp + 0x3c]
    4cbc86: mov dword ptr [esp + 0x3c], eax
    4cbc8a: fild dword ptr [esp + 0x3c]
    4cbc8e: fsubp st(1)
    4cbc90: fstp qword ptr [esp]
    4cbc93: call 0x4cae30
    4cbc98: fsub qword ptr [0x7e2820]
    4cbc9e: add esp, 0x10
    4cbca1: fmul qword ptr [0x7e2818]
- 0x4cc006 bytes=e8f59e2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4cbfdc: nop 
    4cbfdd: nop 
    4cbfde: nop 
    4cbfdf: nop 
    4cbfe0: fld qword ptr [0x8b3bb0]
    4cbfe6: fsub qword ptr [0x8b3bd8]
    4cbfec: sub esp, 8
    4cbfef: fstp qword ptr [esp]
    4cbff2: call 0x4cad50
    4cbff7: fmul qword ptr [0x8b3bd0]
    4cbffd: add esp, 8
    4cc000: fmul qword ptr [0x7e1738]
- 0x4cc09b bytes=e8609e2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4cc078: add esp, 0xc
    4cc07b: ret 
    4cc07c: nop 
    4cc07d: nop 
    4cc07e: nop 
    4cc07f: nop 
    4cc080: push ecx
    4cc081: mov eax, dword ptr [0x8b3c28]
    4cc086: lea ecx, [eax*4]
    4cc08d: mov dword ptr [esp], ecx
    4cc091: fild dword ptr [esp]
    4cc095: fadd qword ptr [0x7e1738]
- 0x4cc4e9 bytes=e8129a2f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4cc4cc: fld st(2)
    4cc4ce: fmul st(3)
    4cc4d0: faddp st(1)
    4cc4d2: fld st(3)
    4cc4d4: fmul st(4)
    4cc4d6: faddp st(1)
    4cc4d8: fstp qword ptr [esp]
    4cc4db: fstp st(0)
    4cc4dd: fstp st(0)
    4cc4df: fstp st(0)
    4cc4e1: call 0x4cac40
    4cc4e6: add esp, 8
- 0x4cc886 bytes=e875962f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4cc85c: nop 
    4cc85d: nop 
    4cc85e: nop 
    4cc85f: nop 
    4cc860: fld qword ptr [0x8b3c40]
    4cc866: fsub qword ptr [0x8b3c68]
    4cc86c: sub esp, 8
    4cc86f: fstp qword ptr [esp]
    4cc872: call 0x4cad50
    4cc877: fmul qword ptr [0x8b3c60]
    4cc87d: add esp, 8
    4cc880: fmul qword ptr [0x7e1738]
- 0x4cc91b bytes=e8e0952f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4cc8f8: add esp, 0xc
    4cc8fb: ret 
    4cc8fc: nop 
    4cc8fd: nop 
    4cc8fe: nop 
    4cc8ff: nop 
    4cc900: push ecx
    4cc901: mov eax, dword ptr [0x8b3cb8]
    4cc906: lea ecx, [eax*4]
    4cc90d: mov dword ptr [esp], ecx
    4cc911: fild dword ptr [esp]
    4cc915: fadd qword ptr [0x7e1738]
- 0x4cdaca bytes=e831842f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4cda9f: fstp qword ptr [esp + 0x30]
    4cdaa3: fild dword ptr [esp + 0x54]
    4cdaa7: mov ebx, dword ptr [esp + 0x34]
    4cdaab: mov ebp, dword ptr [esp + 0x30]
    4cdaaf: push ebx
    4cdab0: push ebp
    4cdab1: fstp qword ptr [esp + 0x28]
    4cdab5: fild dword ptr [esp + 0x20]
    4cdab9: fstp qword ptr [esp + 0x20]
    4cdabd: call 0x4cacb0
    4cdac2: fmul qword ptr [esp + 0x20]
    4cdac6: fsubr qword ptr [esp + 0x28]
- 0x4cdae5 bytes=e816842f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4cdab9: fstp qword ptr [esp + 0x20]
    4cdabd: call 0x4cacb0
    4cdac2: fmul qword ptr [esp + 0x20]
    4cdac6: fsubr qword ptr [esp + 0x28]
    4cdaca: call 0x7c5f00
    4cdacf: push ebx
    4cdad0: push ebp
    4cdad1: mov dword ptr [esp + 0x30], eax
    4cdad5: call 0x4cad00
    4cdada: fmul qword ptr [esp + 0x28]
    4cdade: add esp, 0x10
    4cdae1: fiadd dword ptr [esp + 0x50]
- 0x4cddce bytes=e82d812f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4cddad: mov dword ptr [esp + 0x6c], ebp
    4cddb1: fild dword ptr [esp + 0x4c]
    4cddb5: fld st(0)
    4cddb7: fmul st(1)
    4cddb9: fld st(2)
    4cddbb: fmul st(3)
    4cddbd: faddp st(1)
    4cddbf: fstp qword ptr [esp]
    4cddc2: fstp st(0)
    4cddc4: fstp st(0)
    4cddc6: call 0x4cac40
    4cddcb: add esp, 8
- 0x4ce0c9 bytes=e8327e2f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ce096: fild dword ptr [esp + 0x54]
    4ce09a: mov edi, dword ptr [eax + 8]
    4ce09d: fstp qword ptr [esp + 0x40]
    4ce0a1: fild dword ptr [esp + 0x6c]
    4ce0a5: fsub qword ptr [esp + 0x28]
    4ce0a9: fstp qword ptr [esp + 8]
    4ce0ad: fild dword ptr [esp + 0x70]
    4ce0b1: fsubr qword ptr [esp + 0x40]
    4ce0b5: fstp qword ptr [esp]
    4ce0b8: call 0x4cae30
    4ce0bd: fsub qword ptr [0x7e2820]
    4ce0c3: fmul qword ptr [0x7e2818]
- 0x4ce101 bytes=e8fa7d2f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ce0d1: sub eax, 0x3fff
    4ce0d6: mov dword ptr [esp + 0x50], eax
    4ce0da: fild dword ptr [esp + 0x50]
    4ce0de: fmul qword ptr [0x7e2810]
    4ce0e4: fstp qword ptr [esp + 0x50]
    4ce0e8: mov ebp, dword ptr [esp + 0x54]
    4ce0ec: mov ebx, dword ptr [esp + 0x50]
    4ce0f0: push ebp
    4ce0f1: push ebx
    4ce0f2: call 0x4cacb0
    4ce0f7: fmul qword ptr [0x7e3568]
    4ce0fd: fsubr qword ptr [esp + 0x48]
- 0x4ce11e bytes=e8dd7d2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4ce0f1: push ebx
    4ce0f2: call 0x4cacb0
    4ce0f7: fmul qword ptr [0x7e3568]
    4ce0fd: fsubr qword ptr [esp + 0x48]
    4ce101: call 0x7c5f00
    4ce106: push ebp
    4ce107: push ebx
    4ce108: mov dword ptr [esp + 0x60], eax
    4ce10c: call 0x4cad00
    4ce111: fmul qword ptr [0x7e3568]
    4ce117: add esp, 0x20
    4ce11a: fadd qword ptr [esp + 0x18]
- 0x4ce519 bytes=e8e2792f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ce4ef: fstp qword ptr [esp + 0x18]
    4ce4f3: fild dword ptr [esp + 0x10]
    4ce4f7: mov ebx, dword ptr [esp + 0x1c]
    4ce4fb: mov ebp, dword ptr [esp + 0x18]
    4ce4ff: push ebx
    4ce500: push ebp
    4ce501: fstp qword ptr [esp + 0x18]
    4ce505: fild dword ptr [esi + 4]
    4ce508: fstp qword ptr [esp + 0x28]
    4ce50c: call 0x4cacb0
    4ce511: fmul qword ptr [esp + 0x18]
    4ce515: fsubr qword ptr [esp + 0x28]
- 0x4ce532 bytes=e8c9792f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ce508: fstp qword ptr [esp + 0x28]
    4ce50c: call 0x4cacb0
    4ce511: fmul qword ptr [esp + 0x18]
    4ce515: fsubr qword ptr [esp + 0x28]
    4ce519: call 0x7c5f00
    4ce51e: push ebx
    4ce51f: push ebp
    4ce520: mov dword ptr [esp + 0x40], eax
    4ce524: call 0x4cad00
    4ce529: fmul qword ptr [esp + 0x20]
    4ce52d: add esp, 0x10
    4ce530: fiadd dword ptr [esi]
- 0x4ce7ea bytes=e811772f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ce7bb: fild dword ptr [esp + 0x14]
    4ce7bf: sub esp, 8
    4ce7c2: sub esp, 8
    4ce7c5: fisub dword ptr [esp + 0x28]
    4ce7c9: fstp qword ptr [esp + 8]
    4ce7cd: fild dword ptr [eax + 4]
    4ce7d0: fisub dword ptr [esi + 0x20]
    4ce7d3: fstp qword ptr [esp]
    4ce7d6: call 0x4cae30
    4ce7db: fsub qword ptr [0x7e2820]
    4ce7e1: add esp, 0x10
    4ce7e4: fmul qword ptr [0x7e2818]
- 0x4cf3ac bytes=e84f6b2f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4cf37c: sub esp, 8
    4cf37f: mov dword ptr [esp + 0x24], ecx
    4cf383: sub esp, 8
    4cf386: fisub dword ptr [esp + 0x2c]
    4cf38a: fstp qword ptr [esp + 8]
    4cf38e: fild dword ptr [eax + 4]
    4cf391: fisub dword ptr [esp + 0x64]
    4cf395: fstp qword ptr [esp]
    4cf398: call 0x4cae30
    4cf39d: fsub qword ptr [0x7e2820]
    4cf3a3: add esp, 0x10
    4cf3a6: fmul qword ptr [0x7e2818]
- 0x4cf4b1 bytes=e84a6a2f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4cf481: mov dword ptr [esp + 0x20], edx
    4cf485: mov edx, dword ptr [edi]
    4cf487: fild dword ptr [esp + 0x20]
    4cf48b: fld dword ptr [0x7e2ac8]
    4cf491: fsub dword ptr [esp + 0x50]
    4cf495: fmulp st(1)
    4cf497: fstp dword ptr [esp + 0x1c]
    4cf49b: call dword ptr [edx + 0xbc]
    4cf4a1: mov dword ptr [esp + 0x20], eax
    4cf4a5: fild dword ptr [esp + 0x20]
    4cf4a9: fmul dword ptr [esp + 0x50]
    4cf4ad: fadd dword ptr [esp + 0x1c]
- 0x4cf90d bytes=e8ee652f00 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    4cf8dd: mov ecx, 0x14
    4cf8e2: cdq 
    4cf8e3: idiv ecx
    4cf8e5: sub esp, 8
    4cf8e8: mov dword ptr [esp + 0x14], edx
    4cf8ec: fild dword ptr [esp + 0x14]
    4cf8f0: fmul qword ptr [0x7e8af0]
    4cf8f6: fstp qword ptr [esp]
    4cf8f9: call 0x4cacb0
    4cf8fe: fmul qword ptr [0x7e48f0]
    4cf904: add esp, 8
    4cf907: fadd qword ptr [0x7e1738]
- 0x4cfe39 bytes=e8c2602f00 call 0x7c5f00 形态=[none] 前序(12条):
    4cfe1b: nop 
    4cfe1c: nop 
    4cfe1d: nop 
    4cfe1e: nop 
    4cfe1f: nop 
    4cfe20: push esi
    4cfe21: mov esi, dword ptr [esp + 8]
    4cfe25: mov ecx, dword ptr [esi + 8]
    4cfe28: mov eax, dword ptr [ecx]
    4cfe2a: call dword ptr [eax + 0x84]
    4cfe30: fild dword ptr [eax + 0x678]
    4cfe36: fmul qword ptr [esi + 0x44]
- 0x4d0656 bytes=e8a5582f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4d062c: nop 
    4d062d: nop 
    4d062e: nop 
    4d062f: nop 
    4d0630: fld qword ptr [0x8b3cd8]
    4d0636: fsub qword ptr [0x8b3d00]
    4d063c: sub esp, 8
    4d063f: fstp qword ptr [esp]
    4d0642: call 0x4cad50
    4d0647: fmul qword ptr [0x8b3cf8]
    4d064d: add esp, 8
    4d0650: fmul qword ptr [0x7e1738]
- 0x4d06eb bytes=e810582f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4d06c8: add esp, 0xc
    4d06cb: ret 
    4d06cc: nop 
    4d06cd: nop 
    4d06ce: nop 
    4d06cf: nop 
    4d06d0: push ecx
    4d06d1: mov eax, dword ptr [0x8b3d68]
    4d06d6: lea ecx, [eax*4]
    4d06dd: mov dword ptr [esp], ecx
    4d06e1: fild dword ptr [esp]
    4d06e5: fadd qword ptr [0x7e1738]
- 0x4d3046 bytes=e8b52e2f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4d301c: nop 
    4d301d: nop 
    4d301e: nop 
    4d301f: nop 
    4d3020: fld qword ptr [0x8b3d70]
    4d3026: fsub qword ptr [0x8b3d98]
    4d302c: sub esp, 8
    4d302f: fstp qword ptr [esp]
    4d3032: call 0x4cad50
    4d3037: fmul qword ptr [0x8b3d90]
    4d303d: add esp, 8
    4d3040: fmul qword ptr [0x7e1738]
- 0x4d30db bytes=e8202e2f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4d30b8: add esp, 0xc
    4d30bb: ret 
    4d30bc: nop 
    4d30bd: nop 
    4d30be: nop 
    4d30bf: nop 
    4d30c0: push ecx
    4d30c1: mov eax, dword ptr [0x8b3e00]
    4d30c6: lea ecx, [eax*4]
    4d30cd: mov dword ptr [esp], ecx
    4d30d1: fild dword ptr [esp]
    4d30d5: fadd qword ptr [0x7e1738]
- 0x4d3a2b bytes=e8d0242f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d3a0e: fld st(2)
    4d3a10: fmul st(3)
    4d3a12: faddp st(1)
    4d3a14: fld st(3)
    4d3a16: fmul st(4)
    4d3a18: faddp st(1)
    4d3a1a: fstp qword ptr [esp]
    4d3a1d: fstp st(0)
    4d3a1f: fstp st(0)
    4d3a21: fstp st(0)
    4d3a23: call 0x4cac40
    4d3a28: add esp, 8
- 0x4d3c34 bytes=e8c7222f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d3c13: fild dword ptr [esp + 0x28]
    4d3c17: fild dword ptr [esp + 0x24]
    4d3c1b: fld st(0)
    4d3c1d: fmul st(1)
    4d3c1f: fld st(2)
    4d3c21: fmul st(3)
    4d3c23: faddp st(1)
    4d3c25: fstp qword ptr [esp]
    4d3c28: fstp st(0)
    4d3c2a: fstp st(0)
    4d3c2c: call 0x4cac40
    4d3c31: add esp, 8
- 0x4d402e bytes=e8cd1e2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d4000: mov ecx, dword ptr [eax]
    4d4002: pop esi
    4d4003: mov dword ptr [ebp + 0x558], ecx
    4d4009: pop ebp
    4d400a: mov al, 1
    4d400c: pop ebx
    4d400d: add esp, 0x1f9c
    4d4013: ret 0xc
    4d4016: mov edx, dword ptr [0x8871e0]
    4d401c: mov esi, dword ptr [0xa8ed84]
    4d4022: fld qword ptr [edx + 0x1760]
    4d4028: fmul qword ptr [0x7e27f8]
- 0x4d425f bytes=e89c1c2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d423a: mov edx, dword ptr [esi]
    4d423c: push 1
    4d423e: push 0
    4d4240: mov ecx, esi
    4d4242: call dword ptr [edx + 0x484]
    4d4248: mov eax, 1
    4d424d: pop esi
    4d424e: ret 
    4d424f: mov ecx, esi
    4d4251: call 0x5b3a00
    4d4256: fld qword ptr [eax + 0x10]
    4d4259: fmul qword ptr [0x7e27f8]
- 0x4d4579 bytes=e882192f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d4548: mov ecx, esi
    4d454a: call dword ptr [edx + 0x480]
    4d4550: mov ecx, dword ptr [esp + 0x14]
    4d4554: mov eax, dword ptr [esi]
    4d4556: push ecx
    4d4557: mov ecx, esi
    4d4559: call dword ptr [eax + 0x3c8]
    4d455f: mov dword ptr [esi + 0xbc], 1
    4d4569: mov ecx, esi
    4d456b: call 0x5b3a00
    4d4570: fld qword ptr [eax + 0x10]
    4d4573: fmul qword ptr [0x7e27f8]
- 0x4d4c81 bytes=e87a122f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d4c59: push 0
    4d4c5b: mov ecx, esi
    4d4c5d: call dword ptr [eax + 0x480]
    4d4c63: mov edx, dword ptr [esi]
    4d4c65: push 0
    4d4c67: push 0xf
    4d4c69: mov ecx, esi
    4d4c6b: call dword ptr [edx + 0x1e8]
    4d4c71: mov ecx, esi
    4d4c73: call 0x5b3a00
    4d4c78: fld qword ptr [eax + 0x10]
    4d4c7b: fmul qword ptr [0x7e27f8]
- 0x4d4d96 bytes=e865112f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d4d6f: test eax, eax
    4d4d71: je 0x4d4d86
    4d4d73: mov edx, dword ptr [esi]
    4d4d75: push 0
    4d4d77: push 1
    4d4d79: push 0x8b3da8
    4d4d7e: mov ecx, esi
    4d4d80: call dword ptr [edx + 0x174]
    4d4d86: mov ecx, esi
    4d4d88: call 0x5b3a00
    4d4d8d: fld qword ptr [eax + 0x10]
    4d4d90: fmul qword ptr [0x7e27f8]
- 0x4d4e90 bytes=e86b102f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d4e68: mov ecx, esi
    4d4e6a: call dword ptr [eax + 0x53c]
    4d4e70: jmp 0x4d4e80
    4d4e72: mov edx, dword ptr [esi]
    4d4e74: push 1
    4d4e76: push 0
    4d4e78: mov ecx, esi
    4d4e7a: call dword ptr [edx + 0x484]
    4d4e80: mov ecx, esi
    4d4e82: call 0x5b3a00
    4d4e87: fld qword ptr [eax + 0x10]
    4d4e8a: fmul qword ptr [0x7e27f8]
- 0x4d4f79 bytes=e8820f2f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d4f59: fild dword ptr [esp + 0x10]
    4d4f5d: sub esp, 8
    4d4f60: fld st(0)
    4d4f62: fmul st(1)
    4d4f64: fld st(2)
    4d4f66: fmul st(3)
    4d4f68: faddp st(1)
    4d4f6a: fstp qword ptr [esp]
    4d4f6d: fstp st(0)
    4d4f6f: fstp st(0)
    4d4f71: call 0x4cac40
    4d4f76: add esp, 8
- 0x4d50c4 bytes=e8370e2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d5098: call dword ptr [edx + 0x348]
    4d509e: jmp 0x4d50b4
    4d50a0: mov al, byte ptr [esi + 0x691]
    4d50a6: test al, al
    4d50a8: je 0x4d50ce
    4d50aa: mov eax, dword ptr [esi]
    4d50ac: mov ecx, esi
    4d50ae: call dword ptr [eax + 0x34c]
    4d50b4: mov ecx, esi
    4d50b6: call 0x5b3a00
    4d50bb: fld qword ptr [eax + 0x10]
    4d50be: fmul qword ptr [0x7e27f8]
- 0x4d5235 bytes=e8c60c2f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d520a: mov ecx, esi
    4d520c: call 0x703590
    4d5211: push eax
    4d5212: mov ecx, 0x87f7e8
    4d5217: call 0x5657a0
    4d521c: push eax
    4d521d: mov ecx, esi
    4d521f: call dword ptr [edi + 0x480]
    4d5225: mov ecx, esi
    4d5227: call 0x5b3a00
    4d522c: fld qword ptr [eax + 0x10]
    4d522f: fmul qword ptr [0x7e27f8]
- 0x4d5592 bytes=e869092f00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d556a: push 1
    4d556c: push 2
    4d556e: mov ecx, esi
    4d5570: call dword ptr [edx + 0x1e8]
    4d5576: jmp 0x4d5582
    4d5578: mov eax, dword ptr [esi]
    4d557a: mov ecx, esi
    4d557c: call dword ptr [eax + 0x478]
    4d5582: mov ecx, esi
    4d5584: call 0x5b3a00
    4d5589: fld qword ptr [eax + 0x10]
    4d558c: fmul qword ptr [0x7e27f8]
- 0x4d59da bytes=e821052f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d59bd: fld st(2)
    4d59bf: fmul st(3)
    4d59c1: faddp st(1)
    4d59c3: fld st(3)
    4d59c5: fmul st(4)
    4d59c7: faddp st(1)
    4d59c9: fstp qword ptr [esp]
    4d59cc: fstp st(0)
    4d59ce: fstp st(0)
    4d59d0: fstp st(0)
    4d59d2: call 0x4cac40
    4d59d7: add esp, 8
- 0x4d5bc8 bytes=e833032f00 call 0x7c5f00 形态=[none] 前序(12条):
    4d5ba1: shl ecx, 6
    4d5ba4: add eax, ecx
    4d5ba6: mov dword ptr [esp + 0x38], eax
    4d5baa: mov edx, dword ptr [ebx]
    4d5bac: mov ecx, ebx
    4d5bae: call dword ptr [edx + 0x2c]
    4d5bb1: fild dword ptr [esp + 0x38]
    4d5bb5: cmp eax, 0xf
    4d5bb8: jne 0x4d5bc2
    4d5bba: fsub qword ptr [0x7e9228]
    4d5bc0: jmp 0x4d5bc8
    4d5bc2: fsub qword ptr [0x7e9250]
- 0x4d5c89 bytes=e872022f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4d5c58: mov dword ptr [esp + 0x24], edx
    4d5c5c: sub esp, 8
    4d5c5f: fild dword ptr [esp + 0x2c]
    4d5c63: fisub dword ptr [esp + 0x5c]
    4d5c67: fstp qword ptr [esp + 8]
    4d5c6b: fild dword ptr [esp + 0x60]
    4d5c6f: fisub dword ptr [eax + 4]
    4d5c72: fstp qword ptr [esp]
    4d5c75: call 0x4cae30
    4d5c7a: fsub qword ptr [0x7e2820]
    4d5c80: add esp, 0x10
    4d5c83: fmul qword ptr [0x7e2818]
- 0x4d5e7b bytes=e880002f00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d5e57: fild dword ptr [esp + 0x4c]
    4d5e5b: mov dword ptr [esp + 0x84], edx
    4d5e62: fld st(0)
    4d5e64: fmul st(1)
    4d5e66: fld st(2)
    4d5e68: fmul st(3)
    4d5e6a: faddp st(1)
    4d5e6c: fstp qword ptr [esp]
    4d5e6f: fstp st(0)
    4d5e71: fstp st(0)
    4d5e73: call 0x4cac40
    4d5e78: add esp, 8
- 0x4d5f1c bytes=e8dfff2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d5efb: fild dword ptr [esp + 0x50]
    4d5eff: fild dword ptr [esp + 0x4c]
    4d5f03: fld st(0)
    4d5f05: fmul st(1)
    4d5f07: fld st(2)
    4d5f09: fmul st(3)
    4d5f0b: faddp st(1)
    4d5f0d: fstp qword ptr [esp]
    4d5f10: fstp st(0)
    4d5f12: fstp st(0)
    4d5f14: call 0x4cac40
    4d5f19: add esp, 8
- 0x4d6054 bytes=e8a7fe2e00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4d6024: fild dword ptr [esp + 0x38]
    4d6028: fmul qword ptr [0x7e2810]
    4d602e: fstp qword ptr [esp + 0x68]
    4d6032: fild dword ptr [esp + 0x50]
    4d6036: mov edx, dword ptr [esp + 0x6c]
    4d603a: mov eax, dword ptr [esp + 0x68]
    4d603e: push edx
    4d603f: push eax
    4d6040: fstp qword ptr [esp + 0x40]
    4d6044: call 0x4cacb0
    4d6049: fmul qword ptr [esp + 0x90]
    4d6050: fsubr qword ptr [esp + 0x40]
- 0x4d607a bytes=e881fe2e00 call 0x7c5f00 形态=[none] 前序(12条):
    4d6049: fmul qword ptr [esp + 0x90]
    4d6050: fsubr qword ptr [esp + 0x40]
    4d6054: call 0x7c5f00
    4d6059: mov ecx, dword ptr [esp + 0x74]
    4d605d: mov edx, dword ptr [esp + 0x70]
    4d6061: push ecx
    4d6062: push edx
    4d6063: mov dword ptr [esp + 0x48], eax
    4d6067: call 0x4cad00
    4d606c: fmul qword ptr [esp + 0x98]
    4d6073: add esp, 0x10
    4d6076: fiadd dword ptr [esp + 0x4c]
- 0x4d6200 bytes=e8fbfc2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d61d9: fild dword ptr [esp + 0xd0]
    4d61e0: fild dword ptr [esp + 0xcc]
    4d61e7: fld st(0)
    4d61e9: fmul st(1)
    4d61eb: fld st(2)
    4d61ed: fmul st(3)
    4d61ef: faddp st(1)
    4d61f1: fstp qword ptr [esp]
    4d61f4: fstp st(0)
    4d61f6: fstp st(0)
    4d61f8: call 0x4cac40
    4d61fd: add esp, 8
- 0x4d6524 bytes=e8d7f92e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d64fd: fild dword ptr [esp + 0xc0]
    4d6504: fild dword ptr [esp + 0xbc]
    4d650b: fld st(1)
    4d650d: fmul st(2)
    4d650f: fld st(1)
    4d6511: fmul st(2)
    4d6513: faddp st(1)
    4d6515: fstp qword ptr [esp]
    4d6518: fstp st(0)
    4d651a: fstp st(0)
    4d651c: call 0x4cac40
    4d6521: add esp, 8
- 0x4d6b16 bytes=e8e5f32e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d6aea: mov ecx, esi
    4d6aec: call dword ptr [eax + 0x348]
    4d6af2: jmp 0x4d6b06
    4d6af4: cmp byte ptr [esi + 0x691], bl
    4d6afa: je 0x4d6b23
    4d6afc: mov edx, dword ptr [esi]
    4d6afe: mov ecx, esi
    4d6b00: call dword ptr [edx + 0x34c]
    4d6b06: mov ecx, esi
    4d6b08: call 0x5b3a00
    4d6b0d: fld qword ptr [eax + 0x10]
    4d6b10: fmul qword ptr [0x7e27f8]
- 0x4d6e5f bytes=e89cf02e00 call 0x7c5f00 形态=[none] 前序(12条):
    4d6e3a: pop ebp
    4d6e3b: mov eax, 1
    4d6e40: pop ebx
    4d6e41: add esp, 0x3c
    4d6e44: ret 
    4d6e45: mov eax, dword ptr [esi]
    4d6e47: push 1
    4d6e49: mov ecx, esi
    4d6e4b: call dword ptr [eax + 0x31c]
    4d6e51: mov dword ptr [esp + 0x24], eax
    4d6e55: fild dword ptr [esp + 0x24]
    4d6e59: fmul qword ptr [0x7e9258]
- 0x4d7035 bytes=e8c6ee2e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d7008: mov ecx, esi
    4d700a: call dword ptr [edx + 0x3c8]
    4d7010: mov eax, dword ptr [esi]
    4d7012: push 0
    4d7014: push 1
    4d7016: mov ecx, esi
    4d7018: mov byte ptr [esi + 0x68e], 1
    4d701f: call dword ptr [eax + 0x1e8]
    4d7025: mov ecx, esi
    4d7027: call 0x5b3a00
    4d702c: fld qword ptr [eax + 0x10]
    4d702f: fmul qword ptr [0x7e27f8]
- 0x4d7129 bytes=e8d2ed2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d7109: fild dword ptr [esp + 0x28]
    4d710d: sub esp, 8
    4d7110: fld st(0)
    4d7112: fmul st(1)
    4d7114: fld st(2)
    4d7116: fmul st(3)
    4d7118: faddp st(1)
    4d711a: fstp qword ptr [esp]
    4d711d: fstp st(0)
    4d711f: fstp st(0)
    4d7121: call 0x4cac40
    4d7126: add esp, 8
- 0x4d88e0 bytes=e81bd62e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d88c3: fld st(2)
    4d88c5: fmul st(3)
    4d88c7: faddp st(1)
    4d88c9: fld st(3)
    4d88cb: fmul st(4)
    4d88cd: faddp st(1)
    4d88cf: fstp qword ptr [esp]
    4d88d2: fstp st(0)
    4d88d4: fstp st(0)
    4d88d6: fstp st(0)
    4d88d8: call 0x4cac40
    4d88dd: add esp, 8
- 0x4d947c bytes=e87fca2e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4d9454: mov eax, dword ptr [esi]
    4d9456: push 1
    4d9458: push 0
    4d945a: mov ecx, esi
    4d945c: call dword ptr [eax + 0x484]
    4d9462: mov edx, dword ptr [esi]
    4d9464: mov ecx, esi
    4d9466: call dword ptr [edx + 0x1ec]
    4d946c: mov ecx, esi
    4d946e: call 0x5b3a00
    4d9473: fld qword ptr [eax + 0x10]
    4d9476: fmul qword ptr [0x7e27f8]
- 0x4d9f47 bytes=e8b4bf2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4d9f2a: fld st(2)
    4d9f2c: fmul st(3)
    4d9f2e: faddp st(1)
    4d9f30: fld st(3)
    4d9f32: fmul st(4)
    4d9f34: faddp st(1)
    4d9f36: fstp qword ptr [esp]
    4d9f39: fstp st(0)
    4d9f3b: fstp st(0)
    4d9f3d: fstp st(0)
    4d9f3f: call 0x4cac40
    4d9f44: add esp, 8
- 0x4da4b4 bytes=e847ba2e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4da485: push ecx
    4da486: mov ecx, 0x87f7e8
    4da48b: call 0x5657a0
    4da490: push eax
    4da491: mov ecx, esi
    4da493: call dword ptr [ebx + 0x480]
    4da499: mov dword ptr [esi + 0xbc], 1
    4da4a3: pop ebx
    4da4a4: mov ecx, esi
    4da4a6: call 0x5b3a00
    4da4ab: fld qword ptr [eax + 0x10]
    4da4ae: fmul qword ptr [0x7e27f8]
- 0x4da60a bytes=e8f1b82e00 call 0x7c5f00 形态=[none] 前序(12条):
    4da5dc: mov dword ptr [esp + 0x14], ecx
    4da5e0: push edx
    4da5e1: mov ecx, 0x87f7e8
    4da5e6: call 0x5657a0
    4da5eb: mov ecx, eax
    4da5ed: call 0x487cb0
    4da5f2: cmp eax, ebx
    4da5f4: mov dword ptr [esp + 0x10], eax
    4da5f8: jle 0x4da63b
    4da5fa: fild dword ptr [esp + 0x10]
    4da5fe: mov edi, dword ptr [0x8871e0]
    4da604: fmul qword ptr [edi + 0x1818]
- 0x4db1db bytes=e820ad2e00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4db1a9: call dword ptr [eax + 0x84]
    4db1af: mov ecx, dword ptr [esi + 0x21c]
    4db1b5: push eax
    4db1b6: call 0x50c050
    4db1bb: mov edx, dword ptr [esi]
    4db1bd: mov ecx, esi
    4db1bf: fstp qword ptr [esp + 0xc]
    4db1c3: call dword ptr [edx + 0x38c]
    4db1c9: mov dword ptr [esp + 8], eax
    4db1cd: fild dword ptr [esp + 8]
    4db1d1: fmul qword ptr [esp + 0xc]
    4db1d5: fmul qword ptr [esi + 0x580]
- 0x4db200 bytes=e8fbac2e00 call 0x7c5f00 形态=[none] 前序(12条):
    4db1d1: fmul qword ptr [esp + 0xc]
    4db1d5: fmul qword ptr [esi + 0x580]
    4db1db: call 0x7c5f00
    4db1e0: push 0
    4db1e2: mov ecx, esi
    4db1e4: mov dword ptr [esp + 0xc], eax
    4db1e8: call 0x70d0d0
    4db1ed: test al, al
    4db1ef: je 0x4db209
    4db1f1: fild dword ptr [esp + 8]
    4db1f5: mov eax, dword ptr [0x8871e0]
    4db1fa: fmul qword ptr [eax + 0x678]
- 0x4db213 bytes=e8e8ac2e00 call 0x7c5f00 形态=[none] 前序(12条):
    4db1e2: mov ecx, esi
    4db1e4: mov dword ptr [esp + 0xc], eax
    4db1e8: call 0x70d0d0
    4db1ed: test al, al
    4db1ef: je 0x4db209
    4db1f1: fild dword ptr [esp + 8]
    4db1f5: mov eax, dword ptr [0x8871e0]
    4db1fa: fmul qword ptr [eax + 0x678]
    4db200: call 0x7c5f00
    4db205: mov dword ptr [esp + 8], eax
    4db209: fild dword ptr [esp + 8]
    4db20d: fmul qword ptr [esi + 0x578]
- 0x4dbb35 bytes=e8c6a32e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dbb14: mov dword ptr [esp + 0x14], eax
    4dbb18: fild dword ptr [esp + 0x14]
    4dbb1c: fld st(0)
    4dbb1e: fmul st(1)
    4dbb20: fld st(2)
    4dbb22: fmul st(3)
    4dbb24: faddp st(1)
    4dbb26: fstp qword ptr [esp]
    4dbb29: fstp st(0)
    4dbb2b: fstp st(0)
    4dbb2d: call 0x4cac40
    4dbb32: add esp, 8
- 0x4dbb78 bytes=e883a32e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dbb5b: fld st(2)
    4dbb5d: fmul st(3)
    4dbb5f: faddp st(1)
    4dbb61: fld st(3)
    4dbb63: fmul st(4)
    4dbb65: faddp st(1)
    4dbb67: fstp qword ptr [esp]
    4dbb6a: fstp st(0)
    4dbb6c: fstp st(0)
    4dbb6e: fstp st(0)
    4dbb70: call 0x4cac40
    4dbb75: add esp, 8
- 0x4dbcb9 bytes=e842a22e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dbc9c: fld st(2)
    4dbc9e: fmul st(3)
    4dbca0: faddp st(1)
    4dbca2: fld st(3)
    4dbca4: fmul st(4)
    4dbca6: faddp st(1)
    4dbca8: fstp qword ptr [esp]
    4dbcab: fstp st(0)
    4dbcad: fstp st(0)
    4dbcaf: fstp st(0)
    4dbcb1: call 0x4cac40
    4dbcb6: add esp, 8
- 0x4dd4c6 bytes=e8358a2e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4dd49a: fmul qword ptr [esp + 0x48]
    4dd49e: fcomp qword ptr [0x7e1718]
    4dd4a4: fnstsw ax
    4dd4a6: test ah, 1
    4dd4a9: je 0x4dd4b3
    4dd4ab: fld qword ptr [0x7e1718]
    4dd4b1: jmp 0x4dd4c6
    4dd4b3: mov ecx, edi
    4dd4b5: call 0x485020
    4dd4ba: mov dword ptr [esp + 0x14], eax
    4dd4be: fild dword ptr [esp + 0x14]
    4dd4c2: fmul qword ptr [esp + 0x48]
- 0x4dd58c bytes=e86f892e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4dd560: fmul qword ptr [esp + 0x48]
    4dd564: fcomp qword ptr [0x7e1718]
    4dd56a: fnstsw ax
    4dd56c: test ah, 1
    4dd56f: je 0x4dd579
    4dd571: fld qword ptr [0x7e1718]
    4dd577: jmp 0x4dd58c
    4dd579: mov ecx, edi
    4dd57b: call 0x485020
    4dd580: mov dword ptr [esp + 0x14], eax
    4dd584: fild dword ptr [esp + 0x14]
    4dd588: fmul qword ptr [esp + 0x48]
- 0x4dd666 bytes=e895882e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4dd63a: fmul qword ptr [esp + 0x48]
    4dd63e: fcomp qword ptr [0x7e1718]
    4dd644: fnstsw ax
    4dd646: test ah, 1
    4dd649: je 0x4dd653
    4dd64b: fld qword ptr [0x7e1718]
    4dd651: jmp 0x4dd666
    4dd653: mov ecx, edi
    4dd655: call 0x485020
    4dd65a: mov dword ptr [esp + 0x14], eax
    4dd65e: fild dword ptr [esp + 0x14]
    4dd662: fmul qword ptr [esp + 0x48]
- 0x4dd735 bytes=e8c6872e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4dd709: fmul qword ptr [esp + 0x48]
    4dd70d: fcomp qword ptr [0x7e1718]
    4dd713: fnstsw ax
    4dd715: test ah, 1
    4dd718: je 0x4dd722
    4dd71a: fld qword ptr [0x7e1718]
    4dd720: jmp 0x4dd735
    4dd722: mov ecx, edi
    4dd724: call 0x485020
    4dd729: mov dword ptr [esp + 0x14], eax
    4dd72d: fild dword ptr [esp + 0x14]
    4dd731: fmul qword ptr [esp + 0x48]
- 0x4de0d6 bytes=e8257e2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4de0b9: fld st(2)
    4de0bb: fmul st(3)
    4de0bd: faddp st(1)
    4de0bf: fld st(3)
    4de0c1: fmul st(4)
    4de0c3: faddp st(1)
    4de0c5: fstp qword ptr [esp]
    4de0c8: fstp st(0)
    4de0ca: fstp st(0)
    4de0cc: fstp st(0)
    4de0ce: call 0x4cac40
    4de0d3: add esp, 8
- 0x4de1aa bytes=e8517d2e00 call 0x7c5f00 形态=[fld] 前序(12条):
    4de183: mov eax, dword ptr [esi]
    4de185: push 1
    4de187: push 0
    4de189: mov ecx, esi
    4de18b: call dword ptr [eax + 0x480]
    4de191: push 0
    4de193: mov ecx, esi
    4de195: call 0x70c610
    4de19a: mov ecx, esi
    4de19c: call 0x5b3a00
    4de1a1: fld qword ptr [eax + 0x10]
    4de1a4: fmul qword ptr [0x7e27f8]
- 0x4dfb1d bytes=e8de632e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dfb00: fld st(2)
    4dfb02: fmul st(3)
    4dfb04: faddp st(1)
    4dfb06: fld st(3)
    4dfb08: fmul st(4)
    4dfb0a: faddp st(1)
    4dfb0c: fstp qword ptr [esp]
    4dfb0f: fstp st(0)
    4dfb11: fstp st(0)
    4dfb13: fstp st(0)
    4dfb15: call 0x4cac40
    4dfb1a: add esp, 8
- 0x4dfc30 bytes=e8cb622e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dfc13: fld st(2)
    4dfc15: fmul st(3)
    4dfc17: faddp st(1)
    4dfc19: fld st(3)
    4dfc1b: fmul st(4)
    4dfc1d: faddp st(1)
    4dfc1f: fstp qword ptr [esp]
    4dfc22: fstp st(0)
    4dfc24: fstp st(0)
    4dfc26: fstp st(0)
    4dfc28: call 0x4cac40
    4dfc2d: add esp, 8
- 0x4dfd5d bytes=e89e612e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dfd40: fld st(2)
    4dfd42: fmul st(3)
    4dfd44: faddp st(1)
    4dfd46: fld st(3)
    4dfd48: fmul st(4)
    4dfd4a: faddp st(1)
    4dfd4c: fstp qword ptr [esp]
    4dfd4f: fstp st(0)
    4dfd51: fstp st(0)
    4dfd53: fstp st(0)
    4dfd55: call 0x4cac40
    4dfd5a: add esp, 8
- 0x4dfec9 bytes=e832602e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dfeac: fld st(2)
    4dfeae: fmul st(3)
    4dfeb0: faddp st(1)
    4dfeb2: fld st(3)
    4dfeb4: fmul st(4)
    4dfeb6: faddp st(1)
    4dfeb8: fstp qword ptr [esp]
    4dfebb: fstp st(0)
    4dfebd: fstp st(0)
    4dfebf: fstp st(0)
    4dfec1: call 0x4cac40
    4dfec6: add esp, 8
- 0x4dfffe bytes=e8fd5e2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4dffe1: fld st(2)
    4dffe3: fmul st(3)
    4dffe5: faddp st(1)
    4dffe7: fld st(3)
    4dffe9: fmul st(4)
    4dffeb: faddp st(1)
    4dffed: fstp qword ptr [esp]
    4dfff0: fstp st(0)
    4dfff2: fstp st(0)
    4dfff4: fstp st(0)
    4dfff6: call 0x4cac40
    4dfffb: add esp, 8
- 0x4e1006 bytes=e8f54e2e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4e0fdc: nop 
    4e0fdd: nop 
    4e0fde: nop 
    4e0fdf: nop 
    4e0fe0: fld qword ptr [0x8b3e08]
    4e0fe6: fsub qword ptr [0x8b3e20]
    4e0fec: sub esp, 8
    4e0fef: fstp qword ptr [esp]
    4e0ff2: call 0x4cad50
    4e0ff7: fmul qword ptr [0x8b3e18]
    4e0ffd: add esp, 8
    4e1000: fmul qword ptr [0x7e1738]
- 0x4e109b bytes=e8604e2e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4e1078: add esp, 0xc
    4e107b: ret 
    4e107c: nop 
    4e107d: nop 
    4e107e: nop 
    4e107f: nop 
    4e1080: push ecx
    4e1081: mov eax, dword ptr [0x8b3e70]
    4e1086: lea ecx, [eax*4]
    4e108d: mov dword ptr [esp], ecx
    4e1091: fild dword ptr [esp]
    4e1095: fadd qword ptr [0x7e1738]
- 0x4e11dc bytes=e81f4d2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4e11bf: fld st(2)
    4e11c1: fmul st(3)
    4e11c3: faddp st(1)
    4e11c5: fld st(3)
    4e11c7: fmul st(4)
    4e11c9: faddp st(1)
    4e11cb: fstp qword ptr [esp]
    4e11ce: fstp st(0)
    4e11d0: fstp st(0)
    4e11d2: fstp st(0)
    4e11d4: call 0x4cac40
    4e11d9: add esp, 8
- 0x4e126e bytes=e88d4c2e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4e1251: fld st(2)
    4e1253: fmul st(3)
    4e1255: faddp st(1)
    4e1257: fld st(3)
    4e1259: fmul st(4)
    4e125b: faddp st(1)
    4e125d: fstp qword ptr [esp]
    4e1260: fstp st(0)
    4e1262: fstp st(0)
    4e1264: fstp st(0)
    4e1266: call 0x4cac40
    4e126b: add esp, 8
- 0x4e1c06 bytes=e8f5422e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4e1bdc: nop 
    4e1bdd: nop 
    4e1bde: nop 
    4e1bdf: nop 
    4e1be0: fld qword ptr [0x8b3e98]
    4e1be6: fsub qword ptr [0x8b3ec0]
    4e1bec: sub esp, 8
    4e1bef: fstp qword ptr [esp]
    4e1bf2: call 0x4cad50
    4e1bf7: fmul qword ptr [0x8b3eb8]
    4e1bfd: add esp, 8
    4e1c00: fmul qword ptr [0x7e1738]
- 0x4e1c9b bytes=e860422e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4e1c78: add esp, 0xc
    4e1c7b: ret 
    4e1c7c: nop 
    4e1c7d: nop 
    4e1c7e: nop 
    4e1c7f: nop 
    4e1c80: push ecx
    4e1c81: mov eax, dword ptr [0x8b3f10]
    4e1c86: lea ecx, [eax*4]
    4e1c8d: mov dword ptr [esp], ecx
    4e1c91: fild dword ptr [esp]
    4e1c95: fadd qword ptr [0x7e1738]
- 0x4e2626 bytes=e8d5382e00 call 0x7c5f00 形态=[none] 前序(12条):
    4e25fb: add eax, edx
    4e25fd: mov dword ptr [esp + 8], eax
    4e2601: mov eax, dword ptr [ecx + 0x18]
    4e2604: mov edx, dword ptr [esp + 8]
    4e2608: sub eax, 2
    4e260b: test edx, edx
    4e260d: mov dword ptr [esp], eax
    4e2611: jge 0x4e262f
    4e2613: mov dword ptr [esp + 8], 0
    4e261b: fild dword ptr [esp + 8]
    4e261f: fidiv dword ptr [esp]
    4e2623: fimul dword ptr [ecx + 0x30]
- 0x4e2644 bytes=e8b7382e00 call 0x7c5f00 形态=[none] 前序(12条):
    4e261b: fild dword ptr [esp + 8]
    4e261f: fidiv dword ptr [esp]
    4e2623: fimul dword ptr [ecx + 0x30]
    4e2626: call 0x7c5f00
    4e262b: pop ecx
    4e262c: ret 4
    4e262f: cmp dword ptr [esp + 8], eax
    4e2633: jle 0x4e2639
    4e2635: mov dword ptr [esp + 8], eax
    4e2639: fild dword ptr [esp + 8]
    4e263d: fidiv dword ptr [esp]
    4e2641: fimul dword ptr [ecx + 0x30]
- 0x4e2682 bytes=e879382e00 call 0x7c5f00 形态=[none] 前序(12条):
    4e265b: mov edx, dword ptr [ecx + 0xc]
    4e265e: jmp 0x4e2666
    4e2660: mov eax, dword ptr [ecx + 0x18]
    4e2663: mov edx, dword ptr [ecx + 0x10]
    4e2666: fild dword ptr [esp + 8]
    4e266a: add eax, -2
    4e266d: mov dword ptr [esp], edx
    4e2671: mov dword ptr [esp + 8], eax
    4e2675: fidiv dword ptr [ecx + 0x30]
    4e2678: fild dword ptr [esp + 8]
    4e267c: fmulp st(1)
    4e267e: fiadd dword ptr [esp]
- 0x4e3226 bytes=e8d52c2e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4e31fc: nop 
    4e31fd: nop 
    4e31fe: nop 
    4e31ff: nop 
    4e3200: fld qword ptr [0x8b3f28]
    4e3206: fsub qword ptr [0x8b3fb0]
    4e320c: sub esp, 8
    4e320f: fstp qword ptr [esp]
    4e3212: call 0x4cad50
    4e3217: fmul qword ptr [0x8b3fa8]
    4e321d: add esp, 8
    4e3220: fmul qword ptr [0x7e1738]
- 0x4e32bb bytes=e8402c2e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4e3298: add esp, 0xc
    4e329b: ret 
    4e329c: nop 
    4e329d: nop 
    4e329e: nop 
    4e329f: nop 
    4e32a0: push ecx
    4e32a1: mov eax, dword ptr [0x8b40c0]
    4e32a6: lea ecx, [eax*4]
    4e32ad: mov dword ptr [esp], ecx
    4e32b1: fild dword ptr [esp]
    4e32b5: fadd qword ptr [0x7e1738]
- 0x4e63c6 bytes=e835fb2d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4e639c: nop 
    4e639d: nop 
    4e639e: nop 
    4e639f: nop 
    4e63a0: fld qword ptr [0x8b4168]
    4e63a6: fsub qword ptr [0xa83db0]
    4e63ac: sub esp, 8
    4e63af: fstp qword ptr [esp]
    4e63b2: call 0x4cad50
    4e63b7: fmul qword ptr [0xa83d40]
    4e63bd: add esp, 8
    4e63c0: fmul qword ptr [0x7e1738]
- 0x4e645b bytes=e8a0fa2d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4e6438: add esp, 0xc
    4e643b: ret 
    4e643c: nop 
    4e643d: nop 
    4e643e: nop 
    4e643f: nop 
    4e6440: push ecx
    4e6441: mov eax, dword ptr [0xa8ed58]
    4e6446: lea ecx, [eax*4]
    4e644d: mov dword ptr [esp], ecx
    4e6451: fild dword ptr [esp]
    4e6455: fadd qword ptr [0x7e1738]
- 0x4f0fe6 bytes=e8154f2d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f0fbc: nop 
    4f0fbd: nop 
    4f0fbe: nop 
    4f0fbf: nop 
    4f0fc0: fld qword ptr [0xa8ede0]
    4f0fc6: fsub qword ptr [0xa8ee08]
    4f0fcc: sub esp, 8
    4f0fcf: fstp qword ptr [esp]
    4f0fd2: call 0x4cad50
    4f0fd7: fmul qword ptr [0xa8ee00]
    4f0fdd: add esp, 8
    4f0fe0: fmul qword ptr [0x7e1738]
- 0x4f107b bytes=e8804e2d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4f1058: add esp, 0xc
    4f105b: ret 
    4f105c: nop 
    4f105d: nop 
    4f105e: nop 
    4f105f: nop 
    4f1060: push ecx
    4f1061: mov eax, dword ptr [0xa8ee78]
    4f1066: lea ecx, [eax*4]
    4f106d: mov dword ptr [esp], ecx
    4f1071: fild dword ptr [esp]
    4f1075: fadd qword ptr [0x7e1738]
- 0x4f4126 bytes=e8d51d2d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f40fc: nop 
    4f40fd: nop 
    4f40fe: nop 
    4f40ff: nop 
    4f4100: fld qword ptr [0xa8eed8]
    4f4106: fsub qword ptr [0xa8ef00]
    4f410c: sub esp, 8
    4f410f: fstp qword ptr [esp]
    4f4112: call 0x4cad50
    4f4117: fmul qword ptr [0xa8eef8]
    4f411d: add esp, 8
    4f4120: fmul qword ptr [0x7e1738]
- 0x4f41bb bytes=e8401d2d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4f4198: add esp, 0xc
    4f419b: ret 
    4f419c: nop 
    4f419d: nop 
    4f419e: nop 
    4f419f: nop 
    4f41a0: push ecx
    4f41a1: mov eax, dword ptr [0xa8ef50]
    4f41a6: lea ecx, [eax*4]
    4f41ad: mov dword ptr [esp], ecx
    4f41b1: fild dword ptr [esp]
    4f41b5: fadd qword ptr [0x7e1738]
- 0x4f4973 bytes=e888152d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f4941: mov dword ptr [esp + 0x70], eax
    4f4945: mov eax, dword ptr [esi]
    4f4947: mov ecx, esi
    4f4949: call dword ptr [eax + 0x80]
    4f494f: fild dword ptr [esp + 0x70]
    4f4953: mov edi, dword ptr [0x887324]
    4f4959: mov dword ptr [esp + 0x14], eax
    4f495d: fld st(0)
    4f495f: fdiv qword ptr [edi + 0xc0]
    4f4965: fstp qword ptr [esp + 0x2c]
    4f4969: fsub qword ptr [esp + 0x2c]
    4f496d: fmul qword ptr [0x7e1738]
- 0x4f4994 bytes=e867152d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f495f: fdiv qword ptr [edi + 0xc0]
    4f4965: fstp qword ptr [esp + 0x2c]
    4f4969: fsub qword ptr [esp + 0x2c]
    4f496d: fmul qword ptr [0x7e1738]
    4f4973: call 0x7c5f00
    4f4978: fild dword ptr [esp + 0x14]
    4f497c: mov ebp, eax
    4f497e: fld st(0)
    4f4980: fdiv qword ptr [edi + 0xc0]
    4f4986: fstp qword ptr [esp + 0x14]
    4f498a: fsub qword ptr [esp + 0x14]
    4f498e: fmul qword ptr [0x7e1738]
- 0x4f499f bytes=e85c152d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f496d: fmul qword ptr [0x7e1738]
    4f4973: call 0x7c5f00
    4f4978: fild dword ptr [esp + 0x14]
    4f497c: mov ebp, eax
    4f497e: fld st(0)
    4f4980: fdiv qword ptr [edi + 0xc0]
    4f4986: fstp qword ptr [esp + 0x14]
    4f498a: fsub qword ptr [esp + 0x14]
    4f498e: fmul qword ptr [0x7e1738]
    4f4994: call 0x7c5f00
    4f4999: fld qword ptr [esp + 0x2c]
    4f499d: mov edi, eax
- 0x4f49aa bytes=e851152d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f497c: mov ebp, eax
    4f497e: fld st(0)
    4f4980: fdiv qword ptr [edi + 0xc0]
    4f4986: fstp qword ptr [esp + 0x14]
    4f498a: fsub qword ptr [esp + 0x14]
    4f498e: fmul qword ptr [0x7e1738]
    4f4994: call 0x7c5f00
    4f4999: fld qword ptr [esp + 0x2c]
    4f499d: mov edi, eax
    4f499f: call 0x7c5f00
    4f49a4: fld qword ptr [esp + 0x14]
    4f49a8: mov ebx, eax
- 0x4f4ff6 bytes=e8050f2d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    4f4fcc: nop 
    4f4fcd: nop 
    4f4fce: nop 
    4f4fcf: nop 
    4f4fd0: fld qword ptr [0xa8ef58]
    4f4fd6: fsub qword ptr [0xa8efe0]
    4f4fdc: sub esp, 8
    4f4fdf: fstp qword ptr [esp]
    4f4fe2: call 0x4cad50
    4f4fe7: fmul qword ptr [0xa8efa0]
    4f4fed: add esp, 8
    4f4ff0: fmul qword ptr [0x7e1738]
- 0x4f508b bytes=e8700e2d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4f5068: add esp, 0xc
    4f506b: ret 
    4f506c: nop 
    4f506d: nop 
    4f506e: nop 
    4f506f: nop 
    4f5070: push ecx
    4f5071: mov eax, dword ptr [0xa8f038]
    4f5076: lea ecx, [eax*4]
    4f507d: mov dword ptr [esp], ecx
    4f5081: fild dword ptr [esp]
    4f5085: fadd qword ptr [0x7e1738]
- 0x4f5cb3 bytes=e848022d00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f5c66: mov byte ptr [ebp + 0x5779], 1
    4f5c6d: mov byte ptr [ebp + 0x577a], bl
    4f5c73: mov byte ptr [ebp + 0x577b], bl
    4f5c79: mov dword ptr [ebp + 0x577c], ebx
    4f5c7f: mov word ptr [ebp + 0x5780], bx
    4f5c86: mov word ptr [ebp + 0x5782], bx
    4f5c8d: mov word ptr [ebp + 0x5784], bx
    4f5c94: mov word ptr [ebp + 0x5786], bx
    4f5c9b: mov dword ptr [ebp + 0x5788], ebx
    4f5ca1: mov edx, dword ptr [0x8871e0]
    4f5ca7: fld qword ptr [edx + 0x16b0]
    4f5cad: fmul qword ptr [0x7e27f8]
- 0x4f6368 bytes=e893fb2c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f632f: mov eax, 1
    4f6334: push 0x1c2
    4f6339: shl eax, cl
    4f633b: or edi, eax
    4f633d: mov dword ptr [ebp + 0x1d8], edi
    4f6343: mov ecx, dword ptr [0xa8b230]
    4f6349: add ecx, 0x218
    4f634f: call 0x65c7e0
    4f6354: mov edx, dword ptr [0x8871e0]
    4f635a: mov dword ptr [esp + 0x48], eax
    4f635e: fild dword ptr [esp + 0x48]
    4f6362: fmul qword ptr [edx + 0x10a8]
- 0x4f69c0 bytes=e83bf52c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f6990: push ecx
    4f6991: push esi
    4f6992: mov esi, dword ptr [esp + 0xc]
    4f6996: mov eax, dword ptr [esi + 0x10]
    4f6999: mov ecx, dword ptr [eax + 0x148]
    4f699f: mov dword ptr [esp + 4], ecx
    4f69a3: lea ecx, [esi + 0x2d8]
    4f69a9: call 0x6c9600
    4f69ae: mov dword ptr [esp + 0xc], eax
    4f69b2: fild dword ptr [esp + 0xc]
    4f69b6: fmul dword ptr [esp + 4]
    4f69ba: fiadd dword ptr [esi + 0x2e8]
- 0x4f69e0 bytes=e81bf52c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f69c6: pop ecx
    4f69c7: ret 4
    4f69ca: nop 
    4f69cb: nop 
    4f69cc: nop 
    4f69cd: nop 
    4f69ce: nop 
    4f69cf: nop 
    4f69d0: push esi
    4f69d1: mov esi, dword ptr [esp + 8]
    4f69d5: lea ecx, [esi + 0x2d8]
    4f69db: call 0x6c9650
- 0x4f6e81 bytes=e87af02c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f6e6a: nop 
    4f6e6b: nop 
    4f6e6c: nop 
    4f6e6d: nop 
    4f6e6e: nop 
    4f6e6f: nop 
    4f6e70: push esi
    4f6e71: mov esi, ecx
    4f6e73: push edi
    4f6e74: lea edi, [esi + 0x2fc]
    4f6e7a: mov ecx, edi
    4f6e7c: call 0x6c9650
- 0x4f8bc0 bytes=e83bd32c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f8b90: add edx, ecx
    4f8b92: test edx, edx
    4f8b94: jle 0x4f8be4
    4f8b96: push -1
    4f8b98: or edx, 0xffffffff
    4f8b9b: mov ecx, 0x819044
    4f8ba0: call 0x752700
    4f8ba5: mov ecx, 0x87f7e8
    4f8baa: call 0x6d0ec0
    4f8baf: mov eax, dword ptr [0x8871e0]
    4f8bb4: fld qword ptr [eax + 0x16a8]
    4f8bba: fmul qword ptr [0x7e27f8]
- 0x4f8c10 bytes=e8ebd22c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f8be9: cmp edx, -1
    4f8bec: je 0x4f8bfb
    4f8bee: mov eax, dword ptr [0xa8ed84]
    4f8bf3: sub eax, edx
    4f8bf5: cmp eax, ecx
    4f8bf7: jge 0x4f8bff
    4f8bf9: sub ecx, eax
    4f8bfb: cmp ecx, ebp
    4f8bfd: jne 0x4f8c56
    4f8bff: mov ebx, dword ptr [esi + 0x310]
    4f8c05: lea ecx, [esi + 0x2fc]
    4f8c0b: call 0x6c9650
- 0x4f8c34 bytes=e8c7d22c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f8c05: lea ecx, [esi + 0x2fc]
    4f8c0b: call 0x6c9650
    4f8c10: call 0x7c5f00
    4f8c15: mov edx, ebx
    4f8c17: sub edx, eax
    4f8c19: cmp edx, 0x1e
    4f8c1c: jge 0x4f8c56
    4f8c1e: cmp ebx, 0x32
    4f8c21: jle 0x4f8c56
    4f8c23: mov eax, dword ptr [0x8871e0]
    4f8c28: fld qword ptr [eax + 0x16a8]
    4f8c2e: fmul qword ptr [0x7e27f8]
- 0x4f8d2c bytes=e8cfd12c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f8cfa: test eax, eax
    4f8cfc: jle 0x4f8db1
    4f8d02: cmp dword ptr [0xa8f040], ebp
    4f8d08: jne 0x4f8d6b
    4f8d0a: push -1
    4f8d0c: or edx, 0xffffffff
    4f8d0f: mov ecx, 0x82473c
    4f8d14: call 0x752700
    4f8d19: mov edx, dword ptr [0x8871e0]
    4f8d1f: push ebp
    4f8d20: fld qword ptr [edx + 0x14c0]
    4f8d26: fmul qword ptr [0x7e27f8]
- 0x4f8d7d bytes=e87ed12c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f8d48: xor edx, edx
    4f8d4a: mov ecx, 0x824714
    4f8d4f: call 0x734e60
    4f8d54: push eax
    4f8d55: push ebp
    4f8d56: push ebp
    4f8d57: mov ecx, 0xa8bc60
    4f8d5c: call 0x5d3ba0
    4f8d61: mov dword ptr [0xa8f040], 1
    4f8d6b: mov ecx, dword ptr [0x8871e0]
    4f8d71: fld qword ptr [ecx + 0x16a8]
    4f8d77: fmul qword ptr [0x7e27f8]
- 0x4f9623 bytes=e8d8c82c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f9609: nop 
    4f960a: nop 
    4f960b: nop 
    4f960c: nop 
    4f960d: nop 
    4f960e: nop 
    4f960f: nop 
    4f9610: fld dword ptr [esp + 4]
    4f9614: fmul dword ptr [0x7eaa00]
    4f961a: push esi
    4f961b: mov esi, ecx
    4f961d: fiadd dword ptr [esi + 0x54e8]
- 0x4f9654 bytes=e8a7c82c00 call 0x7c5f00 形态=[none] 前序(12条):
    4f961b: mov esi, ecx
    4f961d: fiadd dword ptr [esi + 0x54e8]
    4f9623: call 0x7c5f00
    4f9628: mov dword ptr [esi + 0x54e8], eax
    4f962e: mov eax, dword ptr [esp + 0xc]
    4f9632: mov ecx, dword ptr [0xb0f4ec]
    4f9638: mov edx, dword ptr [ecx + eax*4]
    4f963b: mov eax, dword ptr [esi + 0x34]
    4f963e: fild dword ptr [edx + 0xb8]
    4f9644: fmul dword ptr [eax + 0x148]
    4f964a: fmul dword ptr [esp + 8]
    4f964e: fiadd dword ptr [esi + 0x30c]
- 0x4f98a0 bytes=e85bc62c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4f9872: mov edx, dword ptr [esp + 0x10]
    4f9876: push esi
    4f9877: push edx
    4f9878: lea ecx, [ebx + 0x2fc]
    4f987e: call 0x6c96b0
    4f9883: mov eax, dword ptr [0xb0f4ec]
    4f9888: mov edx, dword ptr [ebx + 0x34]
    4f988b: fstp st(0)
    4f988d: mov ecx, dword ptr [eax + esi*4]
    4f9890: fild dword ptr [ecx + 0xb8]
    4f9896: fmul dword ptr [edx + 0x148]
    4f989c: fmul dword ptr [esp + 0x10]
- 0x4f991c bytes=e8dfc52c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f98f9: test edi, edi
    4f98fb: je 0x4f9912
    4f98fd: mov eax, dword ptr [esp + 0x14]
    4f9901: mov ecx, dword ptr [esp + 0x18]
    4f9905: inc eax
    4f9906: cmp eax, ecx
    4f9908: mov dword ptr [esp + 0x14], eax
    4f990c: jl 0x4f980b
    4f9912: pop ebp
    4f9913: mov eax, dword ptr [esp + 0x18]
    4f9917: fld dword ptr [esp + 0x1c]
    4f991b: push eax
- 0x4f9993 bytes=e868c52c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4f9970: mov eax, dword ptr [esp + 8]
    4f9974: push ebx
    4f9975: push esi
    4f9976: xor esi, esi
    4f9978: push edi
    4f9979: mov edi, ecx
    4f997b: test eax, eax
    4f997d: je 0x4f999a
    4f997f: fild dword ptr [esp + 0x10]
    4f9983: fidiv dword ptr [esp + 0x14]
    4f9987: fmul qword ptr [0x7e3cc8]
    4f998d: fadd qword ptr [0x7e1738]
- 0x4f99c3 bytes=e838c52c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    4f998d: fadd qword ptr [0x7e1738]
    4f9993: call 0x7c5f00
    4f9998: mov esi, eax
    4f999a: mov ecx, dword ptr [edi + 0x310]
    4f99a0: xor eax, eax
    4f99a2: test ecx, ecx
    4f99a4: je 0x4f99c8
    4f99a6: lea ecx, [edi + 0x2fc]
    4f99ac: call 0x6c9650
    4f99b1: fidiv dword ptr [edi + 0x310]
    4f99b7: fmul qword ptr [0x7e3cc8]
    4f99bd: fadd qword ptr [0x7e1738]
- 0x4f9dd9 bytes=e822c12c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4f9dab: xor edx, edx
    4f9dad: mov ecx, 0x8247f8
    4f9db2: call 0x734e60
    4f9db7: push eax
    4f9db8: lea eax, [esp + 0x24]
    4f9dbc: push eax
    4f9dbd: call 0x7ca564
    4f9dc2: mov ecx, dword ptr [0x8871e0]
    4f9dc8: add esp, 0x10
    4f9dcb: fld qword ptr [ecx + 0x14c0]
    4f9dd1: fmul qword ptr [0x7e27f8]
    4f9dd7: push 0
- 0x4fa152 bytes=e8a9bd2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4fa124: xor edx, edx
    4fa126: mov ecx, 0x82481c
    4fa12b: call 0x734e60
    4fa130: push eax
    4fa131: lea eax, [esp + 0x18]
    4fa135: push eax
    4fa136: call 0x7ca564
    4fa13b: mov ecx, dword ptr [0x8871e0]
    4fa141: add esp, 0x10
    4fa144: fld qword ptr [ecx + 0x14c0]
    4fa14a: fmul qword ptr [0x7e27f8]
    4fa150: push 0
- 0x4fc2b0 bytes=e84b9c2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4fc282: push 0x824724
    4fc287: xor edx, edx
    4fc289: call 0x734e60
    4fc28e: push eax
    4fc28f: lea eax, [esp + 0x28]
    4fc293: push eax
    4fc294: call 0x7ca564
    4fc299: mov ecx, dword ptr [0x8871e0]
    4fc29f: add esp, 0xc
    4fc2a2: fld qword ptr [ecx + 0x14c0]
    4fc2a8: fmul qword ptr [0x7e27f8]
    4fc2ae: push 0
- 0x4fc38d bytes=e86e9b2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4fc35d: push 0x824724
    4fc362: mov ecx, 0x824c18
    4fc367: call 0x734e60
    4fc36c: lea edx, [esp + 0x24]
    4fc370: push eax
    4fc371: push edx
    4fc372: call 0x7ca564
    4fc377: mov eax, dword ptr [0x8871e0]
    4fc37c: add esp, 0xc
    4fc37f: fld qword ptr [eax + 0x14c0]
    4fc385: fmul qword ptr [0x7e27f8]
    4fc38b: push 0
- 0x4fca43 bytes=e8b8942c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4fca0a: mov al, byte ptr [ebx + 0x1f8]
    4fca10: test al, al
    4fca12: jne 0x4fcbba
    4fca18: mov al, byte ptr [esp + 0x18]
    4fca1c: mov byte ptr [ebx + 0x1f7], 1
    4fca23: test al, al
    4fca25: jne 0x4fcb18
    4fca2b: mov eax, dword ptr [0x8871e0]
    4fca30: push esi
    4fca31: mov esi, dword ptr [0xa8ed84]
    4fca37: fld qword ptr [eax + 0x14c8]
    4fca3d: fmul qword ptr [0x7e27f8]
- 0x4fcc2c bytes=e8cf922c00 call 0x7c5f00 形态=[fld] 前序(12条):
    4fcbf3: jne 0x4fcdb8
    4fcbf9: test al, al
    4fcbfb: jne 0x4fcdb2
    4fcc01: mov al, byte ptr [esp + 0x18]
    4fcc05: mov byte ptr [ebp + 0x1f8], 1
    4fcc0c: test al, al
    4fcc0e: jne 0x4fcd01
    4fcc14: mov eax, dword ptr [0x8871e0]
    4fcc19: push esi
    4fcc1a: mov esi, dword ptr [0xa8ed84]
    4fcc20: fld qword ptr [eax + 0x14c8]
    4fcc26: fmul qword ptr [0x7e27f8]
- 0x4fd3ee bytes=e80d8b2c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4fd3d1: fld st(2)
    4fd3d3: fmul st(3)
    4fd3d5: faddp st(1)
    4fd3d7: fld st(3)
    4fd3d9: fmul st(4)
    4fd3db: faddp st(1)
    4fd3dd: fstp qword ptr [esp]
    4fd3e0: fstp st(0)
    4fd3e2: fstp st(0)
    4fd3e4: fstp st(0)
    4fd3e6: call 0x4cac40
    4fd3eb: add esp, 8
- 0x4fd6f1 bytes=e80a882c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    4fd6d4: fld st(2)
    4fd6d6: fmul st(3)
    4fd6d8: faddp st(1)
    4fd6da: fld st(3)
    4fd6dc: fmul st(4)
    4fd6de: faddp st(1)
    4fd6e0: fstp qword ptr [esp]
    4fd6e3: fstp st(0)
    4fd6e5: fstp st(0)
    4fd6e7: fstp st(0)
    4fd6e9: call 0x4cac40
    4fd6ee: add esp, 8
- 0x4ffcd6 bytes=e825622c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ffca5: sub esp, 8
    4ffca8: fild dword ptr [esp + 0x40]
    4ffcac: mov dword ptr [esp + 0x2c], edx
    4ffcb0: fisub dword ptr [esp + 0x24]
    4ffcb4: fstp qword ptr [esp + 8]
    4ffcb8: fild dword ptr [esp + 0x28]
    4ffcbc: fisub dword ptr [esi + 4]
    4ffcbf: fstp qword ptr [esp]
    4ffcc2: call 0x4cae30
    4ffcc7: fsub qword ptr [0x7e2820]
    4ffccd: add esp, 0x10
    4ffcd0: fmul qword ptr [0x7e2818]
- 0x4ffeda bytes=e821602c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ffea6: mov esi, dword ptr [esi + 0x5498]
    4ffeac: push 0x3ff921c9
    4ffeb1: push 0xfe8fbda
    4ffeb6: lea edx, [esi + esi*2]
    4ffeb9: mov dword ptr [esp + 0x18], edx
    4ffebd: fild dword ptr [esp + 0x18]
    4ffec1: fstp qword ptr [esp + 0x18]
    4ffec5: fild dword ptr [esp + 0x3c]
    4ffec9: fstp qword ptr [esp + 0x30]
    4ffecd: call 0x4cacb0
    4ffed2: fmul qword ptr [esp + 0x18]
    4ffed6: fsubr qword ptr [esp + 0x30]
- 0x4ffefb bytes=e800602c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4ffec9: fstp qword ptr [esp + 0x30]
    4ffecd: call 0x4cacb0
    4ffed2: fmul qword ptr [esp + 0x18]
    4ffed6: fsubr qword ptr [esp + 0x30]
    4ffeda: call 0x7c5f00
    4ffedf: push 0x3ff921c9
    4ffee4: push 0xfe8fbda
    4ffee9: mov esi, eax
    4ffeeb: call 0x4cad00
    4ffef0: fmul qword ptr [esp + 0x20]
    4ffef4: add esp, 0x10
    4ffef7: fiadd dword ptr [esp + 0x30]
- 0x4fffe9 bytes=e8125f2c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    4fffb8: push 0xbf19222d
    4fffbd: push 0x989f5e57
    4fffc2: lea edx, [esi + esi*2]
    4fffc5: mov dword ptr [esp + 0x1c], edx
    4fffc9: fild dword ptr [esp + 0x1c]
    4fffcd: fstp qword ptr [esp + 0x1c]
    4fffd1: fild dword ptr [esp + 0x40]
    4fffd5: fstp qword ptr [esp + 0x34]
    4fffd9: call 0x4cacb0
    4fffde: fmul qword ptr [esp + 0x1c]
    4fffe2: add esp, 8
    4fffe5: fsubr qword ptr [esp + 0x2c]
- 0x500009 bytes=e8f25e2c00 call 0x7c5f00 形态=[none] 前序(12条):
    4fffd9: call 0x4cacb0
    4fffde: fmul qword ptr [esp + 0x1c]
    4fffe2: add esp, 8
    4fffe5: fsubr qword ptr [esp + 0x2c]
    4fffe9: call 0x7c5f00
    4fffee: push eax
    4fffef: push 0xbf19222d
    4ffff4: push 0x989f5e57
    4ffff9: call 0x4cad00
    4ffffe: fmul qword ptr [esp + 0x20]
    500002: add esp, 8
    500005: fiadd dword ptr [esp + 0x38]
- 0x5000fd bytes=e8fe5d2c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    5000cc: push 0x400921fb
    5000d1: push 0x54442d18
    5000d6: lea edx, [esi + esi*2]
    5000d9: mov dword ptr [esp + 0x1c], edx
    5000dd: fild dword ptr [esp + 0x1c]
    5000e1: fstp qword ptr [esp + 0x1c]
    5000e5: fild dword ptr [esp + 0x40]
    5000e9: fstp qword ptr [esp + 0x34]
    5000ed: call 0x4cacb0
    5000f2: fmul qword ptr [esp + 0x1c]
    5000f6: add esp, 8
    5000f9: fsubr qword ptr [esp + 0x2c]
- 0x50011d bytes=e8de5d2c00 call 0x7c5f00 形态=[none] 前序(12条):
    5000ed: call 0x4cacb0
    5000f2: fmul qword ptr [esp + 0x1c]
    5000f6: add esp, 8
    5000f9: fsubr qword ptr [esp + 0x2c]
    5000fd: call 0x7c5f00
    500102: push eax
    500103: push 0x400921fb
    500108: push 0x54442d18
    50010d: call 0x4cad00
    500112: fmul qword ptr [esp + 0x20]
    500116: add esp, 8
    500119: fiadd dword ptr [esp + 0x38]
- 0x500494 bytes=e8675a2c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    500477: fld st(2)
    500479: fmul st(3)
    50047b: faddp st(1)
    50047d: fld st(3)
    50047f: fmul st(4)
    500481: faddp st(1)
    500483: fstp qword ptr [esp]
    500486: fstp st(0)
    500488: fstp st(0)
    50048a: fstp st(0)
    50048c: call 0x4cac40
    500491: add esp, 8
- 0x501061 bytes=e89a4e2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    50102e: fcomp qword ptr [0x7eaa48]
    501034: fnstsw ax
    501036: test ah, 1
    501039: je 0x50104b
    50103b: mov dword ptr [esp + 0x10], 0
    501043: mov dword ptr [esp + 0x14], 0
    50104b: lea eax, [esp + 0x10]
    50104f: lea edx, [esp + 0x20]
    501053: push eax
    501054: lea ecx, [esp + 0x1c]
    501058: call 0x50b920
    50105d: fld qword ptr [esp + 0x10]
- 0x50106b bytes=e8904e2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    501039: je 0x50104b
    50103b: mov dword ptr [esp + 0x10], 0
    501043: mov dword ptr [esp + 0x14], 0
    50104b: lea eax, [esp + 0x10]
    50104f: lea edx, [esp + 0x20]
    501053: push eax
    501054: lea ecx, [esp + 0x1c]
    501058: call 0x50b920
    50105d: fld qword ptr [esp + 0x10]
    501061: call 0x7c5f00
    501066: fld qword ptr [esp + 0x20]
    50106a: push eax
- 0x501075 bytes=e8864e2c00 call 0x7c5f00 形态=[fld] 前序(12条):
    50104b: lea eax, [esp + 0x10]
    50104f: lea edx, [esp + 0x20]
    501053: push eax
    501054: lea ecx, [esp + 0x1c]
    501058: call 0x50b920
    50105d: fld qword ptr [esp + 0x10]
    501061: call 0x7c5f00
    501066: fld qword ptr [esp + 0x20]
    50106a: push eax
    50106b: call 0x7c5f00
    501070: fld qword ptr [esp + 0x1c]
    501074: push eax
- 0x501cc3 bytes=e838422c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    501c99: fild dword ptr [esp + 0x24]
    501c9d: mov esi, dword ptr [esp + 0x48]
    501ca1: mov edi, dword ptr [esp + 0x44]
    501ca5: push esi
    501ca6: push edi
    501ca7: fstp qword ptr [esp + 0x2c]
    501cab: fild dword ptr [esp + 0x78]
    501caf: fstp qword ptr [esp + 0x1c]
    501cb3: call 0x4cacb0
    501cb8: fmul qword ptr [esp + 0x2c]
    501cbc: add esp, 8
    501cbf: fsubr qword ptr [esp + 0x14]
- 0x501cdb bytes=e820422c00 call 0x7c5f00 形态=[none] 前序(12条):
    501cb3: call 0x4cacb0
    501cb8: fmul qword ptr [esp + 0x2c]
    501cbc: add esp, 8
    501cbf: fsubr qword ptr [esp + 0x14]
    501cc3: call 0x7c5f00
    501cc8: push eax
    501cc9: push esi
    501cca: push edi
    501ccb: call 0x4cad00
    501cd0: fmul qword ptr [esp + 0x30]
    501cd4: add esp, 8
    501cd7: fiadd dword ptr [esp + 0x70]
- 0x501ded bytes=e80e412c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    501dc3: fild dword ptr [esp + 0x34]
    501dc7: mov esi, dword ptr [esp + 0x28]
    501dcb: mov edi, dword ptr [esp + 0x24]
    501dcf: push esi
    501dd0: push edi
    501dd1: fstp qword ptr [esp + 0x3c]
    501dd5: fild dword ptr [esp + 0x78]
    501dd9: fstp qword ptr [esp + 0x1c]
    501ddd: call 0x4cacb0
    501de2: fmul qword ptr [esp + 0x3c]
    501de6: add esp, 8
    501de9: fsubr qword ptr [esp + 0x14]
- 0x501e05 bytes=e8f6402c00 call 0x7c5f00 形态=[none] 前序(12条):
    501ddd: call 0x4cacb0
    501de2: fmul qword ptr [esp + 0x3c]
    501de6: add esp, 8
    501de9: fsubr qword ptr [esp + 0x14]
    501ded: call 0x7c5f00
    501df2: push eax
    501df3: push esi
    501df4: push edi
    501df5: call 0x4cad00
    501dfa: fmul qword ptr [esp + 0x40]
    501dfe: add esp, 8
    501e01: fiadd dword ptr [esp + 0x70]
- 0x501f17 bytes=e8e43f2c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    501eed: fild dword ptr [esp + 0x24]
    501ef1: mov esi, dword ptr [esp + 0x38]
    501ef5: mov edi, dword ptr [esp + 0x34]
    501ef9: push esi
    501efa: push edi
    501efb: fstp qword ptr [esp + 0x2c]
    501eff: fild dword ptr [esp + 0x78]
    501f03: fstp qword ptr [esp + 0x1c]
    501f07: call 0x4cacb0
    501f0c: fmul qword ptr [esp + 0x2c]
    501f10: add esp, 8
    501f13: fsubr qword ptr [esp + 0x14]
- 0x501f2f bytes=e8cc3f2c00 call 0x7c5f00 形态=[none] 前序(12条):
    501f07: call 0x4cacb0
    501f0c: fmul qword ptr [esp + 0x2c]
    501f10: add esp, 8
    501f13: fsubr qword ptr [esp + 0x14]
    501f17: call 0x7c5f00
    501f1c: push eax
    501f1d: push esi
    501f1e: push edi
    501f1f: call 0x4cad00
    501f24: fmul qword ptr [esp + 0x30]
    501f28: add esp, 8
    501f2b: fiadd dword ptr [esp + 0x70]
- 0x502004 bytes=e8f73e2c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    501fdb: fild dword ptr [esp + 0x24]
    501fdf: mov esi, dword ptr [esp + 0x48]
    501fe3: mov eax, dword ptr [esp + 0x44]
    501fe7: push esi
    501fe8: push eax
    501fe9: fstp qword ptr [esp + 0x3c]
    501fed: fild dword ptr [edi + 4]
    501ff0: fstp qword ptr [esp + 0x2c]
    501ff4: call 0x4cacb0
    501ff9: fmul qword ptr [esp + 0x3c]
    501ffd: add esp, 8
    502000: fsubr qword ptr [esp + 0x24]
- 0x50201e bytes=e8dd3e2c00 call 0x7c5f00 形态=[none] 前序(12条):
    501ff9: fmul qword ptr [esp + 0x3c]
    501ffd: add esp, 8
    502000: fsubr qword ptr [esp + 0x24]
    502004: call 0x7c5f00
    502009: mov ecx, dword ptr [esp + 0x44]
    50200d: push eax
    50200e: push esi
    50200f: push ecx
    502010: call 0x4cad00
    502015: fmul qword ptr [esp + 0x40]
    502019: add esp, 8
    50201c: fiadd dword ptr [edi]
- 0x502846 bytes=e8b5362c00 call 0x7c5f00 形态=[none] 前序(12条):
    502815: mov dword ptr [edi + 0x310], edx
    50281b: je 0x5028b0
    502821: lea ebx, [esi + 0x33c]
    502827: mov ecx, ebx
    502829: call 0x6c9820
    50282e: mov esi, eax
    502830: cmp esi, -1
    502833: je 0x502a4c
    502839: push esi
    50283a: push 0x4f000000
    50283f: mov ecx, ebx
    502841: call 0x6c96b0
- 0x502861 bytes=e89a362c00 call 0x7c5f00 形态=[fld] 前序(12条):
    502830: cmp esi, -1
    502833: je 0x502a4c
    502839: push esi
    50283a: push 0x4f000000
    50283f: mov ecx, ebx
    502841: call 0x6c96b0
    502846: call 0x7c5f00
    50284b: mov dword ptr [esp + 0x28], eax
    50284f: fild dword ptr [esp + 0x28]
    502853: fld st(0)
    502855: fmul dword ptr [0x7eaa00]
    50285b: fiadd dword ptr [edi + 0x54e8]
- 0x50288c bytes=e86f362c00 call 0x7c5f00 形态=[fld] 前序(12条):
    502853: fld st(0)
    502855: fmul dword ptr [0x7eaa00]
    50285b: fiadd dword ptr [edi + 0x54e8]
    502861: call 0x7c5f00
    502866: mov dword ptr [edi + 0x54e8], eax
    50286c: mov edx, dword ptr [0xb0f4ec]
    502872: mov ecx, dword ptr [edi + 0x34]
    502875: mov eax, dword ptr [edx + esi*4]
    502878: fild dword ptr [eax + 0xb8]
    50287e: fmul dword ptr [ecx + 0x148]
    502884: fmul st(1)
    502886: fiadd dword ptr [edi + 0x30c]
- 0x506050 bytes=e8abfe2b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    506022: sub esp, 8
    506025: fild dword ptr [esp + 0x14]
    506029: neg esi
    50602b: mov dword ptr [esp + 0x24], esi
    50602f: fstp qword ptr [esp]
    506032: fild dword ptr [esp + 0x24]
    506036: sub esp, 8
    506039: fstp qword ptr [esp]
    50603c: call 0x4cae30
    506041: fsub qword ptr [0x7e2820]
    506047: add esp, 0x10
    50604a: fmul qword ptr [0x7e2818]
- 0x5063f9 bytes=e802fb2b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5063dc: fld st(2)
    5063de: fmul st(3)
    5063e0: faddp st(1)
    5063e2: fld st(3)
    5063e4: fmul st(4)
    5063e6: faddp st(1)
    5063e8: fstp qword ptr [esp]
    5063eb: fstp st(0)
    5063ed: fstp st(0)
    5063ef: fstp st(0)
    5063f1: call 0x4cac40
    5063f6: add esp, 8
- 0x506628 bytes=e8d3f82b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    5065f8: fild dword ptr [esp + 0xac]
    5065ff: neg eax
    506601: neg eax
    506603: fstp qword ptr [esp]
    506606: mov dword ptr [esp + 0x1c], eax
    50660a: sub esp, 8
    50660d: fild dword ptr [esp + 0x24]
    506611: fstp qword ptr [esp]
    506614: call 0x4cae30
    506619: fsub qword ptr [0x7e2820]
    50661f: add esp, 0x10
    506622: fmul qword ptr [0x7e2818]
- 0x506ea8 bytes=e853f02b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    506e7f: fild dword ptr [ebp + 0xc]
    506e82: fxch st(1)
    506e84: fsub qword ptr [0x7e1718]
    506e8a: mov eax, dword ptr [edi + 8]
    506e8d: imul eax, edx
    506e90: fmul qword ptr [0x7e3860]
    506e96: add eax, ecx
    506e98: mov ecx, dword ptr [ebp + 0x10]
    506e9b: fadd qword ptr [0x7e1718]
    506ea1: lea esi, [ecx + eax*4]
    506ea4: fdivp st(1)
    506ea6: fiadd dword ptr [esi]
- 0x507056 bytes=e8a5ee2b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    507026: movsx eax, ax
    507029: mov dword ptr [esp + 0x78], ecx
    50702d: fild dword ptr [esp + 0x78]
    507031: neg eax
    507033: mov dword ptr [esp + 0x34], eax
    507037: fstp qword ptr [esp + 8]
    50703b: fild dword ptr [esp + 0x34]
    50703f: fstp qword ptr [esp]
    507042: call 0x4cae30
    507047: fsub qword ptr [0x7e2820]
    50704d: add esp, 0x10
    507050: fmul qword ptr [0x7e2818]
- 0x507163 bytes=e898ed2b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    507132: sub esp, 8
    507135: fild dword ptr [esp + 0xfc]
    50713c: neg eax
    50713e: mov dword ptr [esp + 0x2c], eax
    507142: fstp qword ptr [esp]
    507145: fild dword ptr [esp + 0x2c]
    507149: sub esp, 8
    50714c: fstp qword ptr [esp]
    50714f: call 0x4cae30
    507154: fsub qword ptr [0x7e2820]
    50715a: add esp, 0x10
    50715d: fmul qword ptr [0x7e2818]
- 0x5081bf bytes=e83cdd2b00 call 0x7c5f00 形态=[none] 前序(12条):
    508183: mov ebx, dword ptr [eax + 0x160a8]
    508189: mov eax, dword ptr [0x8871e0]
    50818e: add esi, 0xbb8
    508194: add edi, 0xbb8
    50819a: mov ecx, dword ptr [eax + 0x9ac]
    5081a0: mov dword ptr [esp + 0x14], esi
    5081a4: add ebx, 0xbb8
    5081aa: mov dword ptr [esp + 0x10], edi
    5081ae: fild dword ptr [ecx + edx*4]
    5081b1: mov dword ptr [esp + 0x18], ebx
    5081b5: fmul dword ptr [0x7eaae0]
    5081bb: fimul dword ptr [esp + 0x14]
- 0x5081fe bytes=e8fddc2b00 call 0x7c5f00 形态=[none] 前序(12条):
    5081cb: neg eax
    5081cd: push eax
    5081ce: lea ecx, [edx + 0x218]
    5081d4: call 0x65c7e0
    5081d9: mov ecx, dword ptr [0x8871e0]
    5081df: add esi, eax
    5081e1: mov eax, dword ptr [ebp + 0x184]
    5081e7: mov dword ptr [esp + 0x14], esi
    5081eb: mov edx, dword ptr [ecx + 0x9ac]
    5081f1: fild dword ptr [edx + eax*4]
    5081f4: fmul dword ptr [0x7eaae0]
    5081fa: fimul dword ptr [esp + 0x10]
- 0x50823c bytes=e8bfdc2b00 call 0x7c5f00 形态=[none] 前序(12条):
    508206: push eax
    508207: mov eax, dword ptr [0xa8b230]
    50820c: lea ecx, [eax + 0x218]
    508212: call 0x65c7e0
    508217: mov edx, dword ptr [0x8871e0]
    50821d: mov ecx, dword ptr [ebp + 0x184]
    508223: add edi, eax
    508225: mov eax, dword ptr [edx + 0x9ac]
    50822b: mov dword ptr [esp + 0x10], edi
    50822f: fild dword ptr [eax + ecx*4]
    508232: fmul dword ptr [0x7eaae0]
    508238: fimul dword ptr [esp + 0x18]
- 0x50bc66 bytes=e895a22b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    50bc31: mov dword ptr [esp + 0x18], 0
    50bc39: mov dword ptr [esp + 0x1c], 0x406fe000
    50bc41: fld qword ptr [esp + 8]
    50bc45: fmul qword ptr [0x7e5f78]
    50bc4b: fdivrp st(1)
    50bc4d: fcom qword ptr [0x7eaa50]
    50bc53: fnstsw ax
    50bc55: test ah, 0x41
    50bc58: jne 0x50bc62
    50bc5a: fstp st(0)
    50bc5c: fld qword ptr [0x7eaa50]
    50bc62: fld qword ptr [esp + 0x10]
- 0x50bc75 bytes=e886a22b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    50bc45: fmul qword ptr [0x7e5f78]
    50bc4b: fdivrp st(1)
    50bc4d: fcom qword ptr [0x7eaa50]
    50bc53: fnstsw ax
    50bc55: test ah, 0x41
    50bc58: jne 0x50bc62
    50bc5a: fstp st(0)
    50bc5c: fld qword ptr [0x7eaa50]
    50bc62: fld qword ptr [esp + 0x10]
    50bc66: call 0x7c5f00
    50bc6b: fld qword ptr [esp + 0x18]
    50bc6f: mov byte ptr [esi + 0x56fc], al
- 0x50bc80 bytes=e87ba22b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    50bc4d: fcom qword ptr [0x7eaa50]
    50bc53: fnstsw ax
    50bc55: test ah, 0x41
    50bc58: jne 0x50bc62
    50bc5a: fstp st(0)
    50bc5c: fld qword ptr [0x7eaa50]
    50bc62: fld qword ptr [esp + 0x10]
    50bc66: call 0x7c5f00
    50bc6b: fld qword ptr [esp + 0x18]
    50bc6f: mov byte ptr [esi + 0x56fc], al
    50bc75: call 0x7c5f00
    50bc7a: mov byte ptr [esi + 0x56fd], al
- 0x50dd2b bytes=e8d0812b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    50dd0a: fild dword ptr [esp + 0x20]
    50dd0e: fild dword ptr [esp + 0x1c]
    50dd12: fld st(0)
    50dd14: fmul st(1)
    50dd16: fld st(2)
    50dd18: fmul st(3)
    50dd1a: faddp st(1)
    50dd1c: fstp qword ptr [esp]
    50dd1f: fstp st(0)
    50dd21: fstp st(0)
    50dd23: call 0x4cac40
    50dd28: add esp, 8
- 0x50dd95 bytes=e866812b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    50dd74: fild dword ptr [esp + 0x20]
    50dd78: fild dword ptr [esp + 0x1c]
    50dd7c: fld st(0)
    50dd7e: fmul st(1)
    50dd80: fld st(2)
    50dd82: fmul st(3)
    50dd84: faddp st(1)
    50dd86: fstp qword ptr [esp]
    50dd89: fstp st(0)
    50dd8b: fstp st(0)
    50dd8d: call 0x4cac40
    50dd92: add esp, 8
- 0x50de06 bytes=e8f5802b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    50dde5: fild dword ptr [esp + 0x20]
    50dde9: fild dword ptr [esp + 0x1c]
    50dded: fld st(0)
    50ddef: fmul st(1)
    50ddf1: fld st(2)
    50ddf3: fmul st(3)
    50ddf5: faddp st(1)
    50ddf7: fstp qword ptr [esp]
    50ddfa: fstp st(0)
    50ddfc: fstp st(0)
    50ddfe: call 0x4cac40
    50de03: add esp, 8
- 0x50de6c bytes=e88f802b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    50de4b: fild dword ptr [esp + 0x20]
    50de4f: fild dword ptr [esp + 0x1c]
    50de53: fld st(0)
    50de55: fmul st(1)
    50de57: fld st(2)
    50de59: fmul st(3)
    50de5b: faddp st(1)
    50de5d: fstp qword ptr [esp]
    50de60: fstp st(0)
    50de62: fstp st(0)
    50de64: call 0x4cac40
    50de69: add esp, 8
- 0x50e3f3 bytes=e8087b2b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    50e3c9: fstp qword ptr [esp + 0x10]
    50e3cd: fild dword ptr [esp + 0x30]
    50e3d1: mov ebp, dword ptr [esp + 0x14]
    50e3d5: mov edx, dword ptr [esp + 0x10]
    50e3d9: push ebp
    50e3da: push edx
    50e3db: fstp qword ptr [esp + 0x20]
    50e3df: fild dword ptr [esi + 4]
    50e3e2: fstp qword ptr [esp + 0x28]
    50e3e6: call 0x4cacb0
    50e3eb: fmul qword ptr [esp + 0x20]
    50e3ef: fsubr qword ptr [esp + 0x28]
- 0x50e410 bytes=e8eb7a2b00 call 0x7c5f00 形态=[none] 前序(12条):
    50e3e6: call 0x4cacb0
    50e3eb: fmul qword ptr [esp + 0x20]
    50e3ef: fsubr qword ptr [esp + 0x28]
    50e3f3: call 0x7c5f00
    50e3f8: mov dword ptr [esp + 0x34], eax
    50e3fc: mov eax, dword ptr [esp + 0x18]
    50e400: push ebp
    50e401: push eax
    50e402: call 0x4cad00
    50e407: fmul qword ptr [esp + 0x28]
    50e40b: add esp, 0x10
    50e40e: fiadd dword ptr [esi]
- 0x510bf6 bytes=e805532b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    510bcc: nop 
    510bcd: nop 
    510bce: nop 
    510bcf: nop 
    510bd0: fld qword ptr [0xa8f048]
    510bd6: fsub qword ptr [0xa8f070]
    510bdc: sub esp, 8
    510bdf: fstp qword ptr [esp]
    510be2: call 0x4cad50
    510be7: fmul qword ptr [0xa8f068]
    510bed: add esp, 8
    510bf0: fmul qword ptr [0x7e1738]
- 0x510c8b bytes=e870522b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    510c68: add esp, 0xc
    510c6b: ret 
    510c6c: nop 
    510c6d: nop 
    510c6e: nop 
    510c6f: nop 
    510c70: push ecx
    510c71: mov eax, dword ptr [0xa8f0c0]
    510c76: lea ecx, [eax*4]
    510c7d: mov dword ptr [esp], ecx
    510c81: fild dword ptr [esp]
    510c85: fadd qword ptr [0x7e1738]
- 0x5112f6 bytes=e8054c2b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5112cc: nop 
    5112cd: nop 
    5112ce: nop 
    5112cf: nop 
    5112d0: fld qword ptr [0xa8f0c8]
    5112d6: fsub qword ptr [0xa8f0f0]
    5112dc: sub esp, 8
    5112df: fstp qword ptr [esp]
    5112e2: call 0x4cad50
    5112e7: fmul qword ptr [0xa8f0e8]
    5112ed: add esp, 8
    5112f0: fmul qword ptr [0x7e1738]
- 0x51138b bytes=e8704b2b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    511368: add esp, 0xc
    51136b: ret 
    51136c: nop 
    51136d: nop 
    51136e: nop 
    51136f: nop 
    511370: push ecx
    511371: mov eax, dword ptr [0xa8f140]
    511376: lea ecx, [eax*4]
    51137d: mov dword ptr [esp], ecx
    511381: fild dword ptr [esp]
    511385: fadd qword ptr [0x7e1738]
- 0x513b06 bytes=e8f5232b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    513adc: nop 
    513add: nop 
    513ade: nop 
    513adf: nop 
    513ae0: fld qword ptr [0xa8f148]
    513ae6: fsub qword ptr [0xa8f170]
    513aec: sub esp, 8
    513aef: fstp qword ptr [esp]
    513af2: call 0x4cad50
    513af7: fmul qword ptr [0xa8f168]
    513afd: add esp, 8
    513b00: fmul qword ptr [0x7e1738]
- 0x513b9b bytes=e860232b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    513b78: add esp, 0xc
    513b7b: ret 
    513b7c: nop 
    513b7d: nop 
    513b7e: nop 
    513b7f: nop 
    513b80: push ecx
    513b81: mov eax, dword ptr [0xa8f1c0]
    513b86: lea ecx, [eax*4]
    513b8d: mov dword ptr [esp], ecx
    513b91: fild dword ptr [esp]
    513b95: fadd qword ptr [0x7e1738]
- 0x513de7 bytes=e814212b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    513db6: mov ecx, 0x87f7e8
    513dbb: mov dword ptr [esp + 0x20], eax
    513dbf: mov dword ptr [esp + 0x28], ebp
    513dc3: call 0x578080
    513dc8: cmp eax, edi
    513dca: jle 0x513de0
    513dcc: mov edx, dword ptr [0x8871e0]
    513dd2: mov eax, dword ptr [esp + 0x10]
    513dd6: sub eax, dword ptr [edx + 0x5cc]
    513ddc: mov dword ptr [esp + 0x14], eax
    513de0: fild dword ptr [esp + 0x10]
    513de4: fadd qword ptr [esi + 0x60]
- 0x513e2b bytes=e8d0202b00 call 0x7c5f00 形态=[fld] 前序(12条):
    513df9: call dword ptr [ecx + 0x10]
    513dfc: test al, 1
    513dfe: je 0x513e08
    513e00: fld qword ptr [0x7e1718]
    513e06: jmp 0x513e0e
    513e08: fld qword ptr [0x7e9258]
    513e0e: mov edx, dword ptr [0x8871e0]
    513e14: mov ecx, dword ptr [0xa8ed84]
    513e1a: fmul qword ptr [edx + 0x5d0]
    513e20: lea edi, [ecx + eax*2]
    513e23: fmul qword ptr [0x7e27f8]
    513e29: fld st(0)
- 0x513e5d bytes=e89e202b00 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    513e35: idiv ecx
    513e37: sub esp, 8
    513e3a: mov dword ptr [esp + 0x20], edx
    513e3e: fild dword ptr [esp + 0x20]
    513e42: fmul qword ptr [0x7e3cc0]
    513e48: fdiv st(1)
    513e4a: fstp qword ptr [esp]
    513e4d: fstp st(0)
    513e4f: call 0x4cacb0
    513e54: fadd st(0), st(0)
    513e56: add esp, 8
    513e59: fiadd dword ptr [esp + 0x10]
- 0x51414f bytes=e8ac1d2b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    514125: mov ecx, dword ptr [ebx + 8]
    514128: fstp dword ptr [esp + 0x1c]
    51412c: fld dword ptr [ecx + 0x328]
    514132: fstp qword ptr [esp]
    514135: call 0x4cacb0
    51413a: fabs 
    51413c: fmul dword ptr [esp + 0x14]
    514140: fld dword ptr [esp + 0x20]
    514144: fabs 
    514146: fmul dword ptr [esp + 0x18]
    51414a: add esp, 8
    51414d: faddp st(1)
- 0x514160 bytes=e89b1d2b00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    514135: call 0x4cacb0
    51413a: fabs 
    51413c: fmul dword ptr [esp + 0x14]
    514140: fld dword ptr [esp + 0x20]
    514144: fabs 
    514146: fmul dword ptr [esp + 0x18]
    51414a: add esp, 8
    51414d: faddp st(1)
    51414f: call 0x7c5f00
    514154: fld dword ptr [esp + 0x1c]
    514158: fmul dword ptr [esp + 0x10]
    51415c: mov dword ptr [esp + 0x18], eax
- 0x514171 bytes=e88a1d2b00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    514144: fabs 
    514146: fmul dword ptr [esp + 0x18]
    51414a: add esp, 8
    51414d: faddp st(1)
    51414f: call 0x7c5f00
    514154: fld dword ptr [esp + 0x1c]
    514158: fmul dword ptr [esp + 0x10]
    51415c: mov dword ptr [esp + 0x18], eax
    514160: call 0x7c5f00
    514165: mov dword ptr [esp + 0x1c], eax
    514169: fild dword ptr [esp + 0x1c]
    51416d: fsubr dword ptr [esp + 0x10]
- 0x514184 bytes=e8771d2b00 call 0x7c5f00 形态=[fld] 前序(12条):
    514154: fld dword ptr [esp + 0x1c]
    514158: fmul dword ptr [esp + 0x10]
    51415c: mov dword ptr [esp + 0x18], eax
    514160: call 0x7c5f00
    514165: mov dword ptr [esp + 0x1c], eax
    514169: fild dword ptr [esp + 0x1c]
    51416d: fsubr dword ptr [esp + 0x10]
    514171: call 0x7c5f00
    514176: fld dword ptr [esp + 0x14]
    51417a: fmul dword ptr [esp + 0xc]
    51417e: mov esi, eax
    514180: mov dword ptr [esp + 0x10], esi
- 0x514195 bytes=e8661d2b00 call 0x7c5f00 形态=[fld] 前序(12条):
    514165: mov dword ptr [esp + 0x1c], eax
    514169: fild dword ptr [esp + 0x1c]
    51416d: fsubr dword ptr [esp + 0x10]
    514171: call 0x7c5f00
    514176: fld dword ptr [esp + 0x14]
    51417a: fmul dword ptr [esp + 0xc]
    51417e: mov esi, eax
    514180: mov dword ptr [esp + 0x10], esi
    514184: call 0x7c5f00
    514189: mov dword ptr [esp + 0x14], eax
    51418d: fild dword ptr [esp + 0x14]
    514191: fsubr dword ptr [esp + 0xc]
- 0x514383 bytes=e8781b2b00 call 0x7c5f00 形态=[none] 前序(12条):
    51435b: mov esp, ebp
    51435d: pop ebp
    51435e: ret 4
    514361: mov edx, dword ptr [ecx]
    514363: call dword ptr [edx + 0x1d0]
    514369: mov ecx, dword ptr [esi + 8]
    51436c: mov dword ptr [esp + 0x24], eax
    514370: mov eax, dword ptr [ecx]
    514372: call dword ptr [eax + 0x538]
    514378: mov dword ptr [esp + 0x18], eax
    51437c: fild dword ptr [esp + 0x18]
    514380: fmul qword ptr [esi + 0x4c]
- 0x5143d2 bytes=e8291b2b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    5143a6: fild dword ptr [esi + 0x20]
    5143a9: sub esp, 8
    5143ac: sub esp, 8
    5143af: fisub dword ptr [ebx]
    5143b1: fstp qword ptr [esp + 8]
    5143b5: fild dword ptr [ebx + 4]
    5143b8: fisub dword ptr [esi + 0x24]
    5143bb: fstp qword ptr [esp]
    5143be: call 0x4cae30
    5143c3: fsub qword ptr [0x7e2820]
    5143c9: add esp, 0x10
    5143cc: fmul qword ptr [0x7e2818]
- 0x5144b4 bytes=e8471a2b00 call 0x7c5f00 形态=[none] 前序(12条):
    51448c: call 0x5164d0
    514491: test bl, bl
    514493: je 0x51449e
    514495: push 1
    514497: mov ecx, edi
    514499: call 0x514f70
    51449e: mov ecx, dword ptr [esi + 8]
    5144a1: mov eax, dword ptr [ecx]
    5144a3: call dword ptr [eax + 0x538]
    5144a9: mov dword ptr [esp + 0x18], eax
    5144ad: fild dword ptr [esp + 0x18]
    5144b1: fmul qword ptr [esi + 0x4c]
- 0x51450a bytes=e8f1192b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5144e9: mov dword ptr [esp + 0x30], eax
    5144ed: fild dword ptr [esp + 0x30]
    5144f1: fld st(0)
    5144f3: fmul st(1)
    5144f5: fld st(2)
    5144f7: fmul st(3)
    5144f9: faddp st(1)
    5144fb: fstp qword ptr [esp]
    5144fe: fstp st(0)
    514500: fstp st(0)
    514502: call 0x4cac40
    514507: add esp, 8
- 0x514845 bytes=e8b6162b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51481a: fstp qword ptr [esp + 0x18]
    51481e: fild dword ptr [esp + 0x10]
    514822: mov ebx, dword ptr [esp + 0x1c]
    514826: mov edi, dword ptr [esp + 0x18]
    51482a: push ebx
    51482b: push edi
    51482c: fstp qword ptr [esp + 0x18]
    514830: fild dword ptr [esp + 0x3c]
    514834: fstp qword ptr [esp + 0x40]
    514838: call 0x4cacb0
    51483d: fmul qword ptr [esp + 0x18]
    514841: fsubr qword ptr [esp + 0x40]
- 0x514860 bytes=e89b162b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    514834: fstp qword ptr [esp + 0x40]
    514838: call 0x4cacb0
    51483d: fmul qword ptr [esp + 0x18]
    514841: fsubr qword ptr [esp + 0x40]
    514845: call 0x7c5f00
    51484a: push ebx
    51484b: push edi
    51484c: mov dword ptr [esp + 0x28], eax
    514850: call 0x4cad00
    514855: fmul qword ptr [esp + 0x20]
    514859: add esp, 0x10
    51485c: fiadd dword ptr [esp + 0x30]
- 0x515f5f bytes=e89cff2a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    515f34: fild dword ptr [edi]
    515f36: sub esp, 8
    515f39: sub esp, 8
    515f3c: fisub dword ptr [ebx]
    515f3e: fstp qword ptr [esp + 8]
    515f42: fild dword ptr [ebx + 4]
    515f45: fisub dword ptr [edi + 4]
    515f48: fstp qword ptr [esp]
    515f4b: call 0x4cae30
    515f50: fsub qword ptr [0x7e2820]
    515f56: add esp, 0x10
    515f59: fmul qword ptr [0x7e2818]
- 0x5160ca bytes=e831fe2a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5160ad: fld st(2)
    5160af: fmul st(3)
    5160b1: faddp st(1)
    5160b3: fld st(3)
    5160b5: fmul st(4)
    5160b7: faddp st(1)
    5160b9: fstp qword ptr [esp]
    5160bc: fstp st(0)
    5160be: fstp st(0)
    5160c0: fstp st(0)
    5160c2: call 0x4cac40
    5160c7: add esp, 8
- 0x51628d bytes=e86efc2a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51625d: sub esp, 8
    516260: mov dword ptr [esp + 0x20], ecx
    516264: sub esp, 8
    516267: fisub dword ptr [esp + 0x28]
    51626b: fstp qword ptr [esp + 8]
    51626f: fild dword ptr [eax + 4]
    516272: fisub dword ptr [esp + 0x34]
    516276: fstp qword ptr [esp]
    516279: call 0x4cae30
    51627e: fsub qword ptr [0x7e2820]
    516284: add esp, 0x10
    516287: fmul qword ptr [0x7e2818]
- 0x51646b bytes=e890fa2a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    51644e: fld st(2)
    516450: fmul st(3)
    516452: faddp st(1)
    516454: fld st(3)
    516456: fmul st(4)
    516458: faddp st(1)
    51645a: fstp qword ptr [esp]
    51645d: fstp st(0)
    51645f: fstp st(0)
    516461: fstp st(0)
    516463: call 0x4cac40
    516468: add esp, 8
- 0x5166a2 bytes=e859f82a00 call 0x7c5f00 形态=[fld] 前序(12条):
    516672: mov eax, dword ptr [esp + 0x3c]
    516676: mov edx, dword ptr [esp + 0x10]
    51667a: push eax
    51667b: push 0
    51667d: push edx
    51667e: call 0x4d3920
    516683: test al, al
    516685: jne 0x5168d0
    51668b: mov eax, dword ptr [0x8871e0]
    516690: mov ebx, dword ptr [0xa8ed84]
    516696: fld qword ptr [eax + 0x1760]
    51669c: fmul qword ptr [0x7e27f8]
- 0x51676a bytes=e891f72a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    51674d: fld st(2)
    51674f: fmul st(3)
    516751: faddp st(1)
    516753: fld st(3)
    516755: fmul st(4)
    516757: faddp st(1)
    516759: fstp qword ptr [esp]
    51675c: fstp st(0)
    51675e: fstp st(0)
    516760: fstp st(0)
    516762: call 0x4cac40
    516767: add esp, 8
- 0x5168e8 bytes=e813f62a00 call 0x7c5f00 形态=[fld] 前序(12条):
    5168c2: push ebx
    5168c3: call dword ptr [ecx + 0x48]
    5168c6: pop edi
    5168c7: pop esi
    5168c8: pop ebp
    5168c9: pop ebx
    5168ca: add esp, 0x28
    5168cd: ret 4
    5168d0: mov edx, dword ptr [0x8871e0]
    5168d6: mov ebp, dword ptr [0xa8ed84]
    5168dc: fld qword ptr [edx + 0x1760]
    5168e2: fmul qword ptr [0x7e27f8]
- 0x516ac4 bytes=e837f42a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    516aa7: fld st(2)
    516aa9: fmul st(3)
    516aab: faddp st(1)
    516aad: fld st(3)
    516aaf: fmul st(4)
    516ab1: faddp st(1)
    516ab3: fstp qword ptr [esp]
    516ab6: fstp st(0)
    516ab8: fstp st(0)
    516aba: fstp st(0)
    516abc: call 0x4cac40
    516ac1: add esp, 8
- 0x517936 bytes=e8c5e52a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    51790c: nop 
    51790d: nop 
    51790e: nop 
    51790f: nop 
    517910: fld qword ptr [0xa8f1c8]
    517916: fsub qword ptr [0xa8f1f0]
    51791c: sub esp, 8
    51791f: fstp qword ptr [esp]
    517922: call 0x4cad50
    517927: fmul qword ptr [0xa8f1e8]
    51792d: add esp, 8
    517930: fmul qword ptr [0x7e1738]
- 0x5179cb bytes=e830e52a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5179a8: add esp, 0xc
    5179ab: ret 
    5179ac: nop 
    5179ad: nop 
    5179ae: nop 
    5179af: nop 
    5179b0: push ecx
    5179b1: mov eax, dword ptr [0xa8f240]
    5179b6: lea ecx, [eax*4]
    5179bd: mov dword ptr [esp], ecx
    5179c1: fild dword ptr [esp]
    5179c5: fadd qword ptr [0x7e1738]
- 0x517fe3 bytes=e818df2a00 call 0x7c5f00 形态=[none] 前序(12条):
    517fba: mov edi, dword ptr [esp + 0xd4]
    517fc1: mov al, byte ptr [esi + 0x6db]
    517fc7: test al, al
    517fc9: je 0x517ff5
    517fcb: mov eax, dword ptr [edi]
    517fcd: test eax, eax
    517fcf: mov dword ptr [esp + 0x2c], eax
    517fd3: jle 0x517ff5
    517fd5: test bl, bl
    517fd7: jne 0x517ff5
    517fd9: fild dword ptr [esp + 0x2c]
    517fdd: fmul qword ptr [ebp + 0xf8]
- 0x519df6 bytes=e805c12a00 call 0x7c5f00 形态=[none] 前序(12条):
    519dbd: mov edx, dword ptr [0x8871e0]
    519dc3: fcomp qword ptr [edx + 0x1708]
    519dc9: fnstsw ax
    519dcb: test ah, 0x41
    519dce: jne 0x519eaa
    519dd4: mov eax, dword ptr [edi]
    519dd6: mov ecx, edi
    519dd8: call dword ptr [eax + 0x84]
    519dde: fild dword ptr [eax + 0xa0]
    519de4: mov ecx, dword ptr [0x8871e0]
    519dea: fmul qword ptr [ecx + 0x1708]
    519df0: fmul qword ptr [0x7e1738]
- 0x519e7d bytes=e87ec02a00 call 0x7c5f00 形态=[fld] 前序(12条):
    519e47: mov edx, dword ptr [edi]
    519e49: mov ecx, edi
    519e4b: call dword ptr [edx + 0x84]
    519e51: mov ebx, dword ptr [0x8871e0]
    519e57: fild dword ptr [eax + 0xa0]
    519e5d: fld qword ptr [ebx + 0x1708]
    519e63: fmul qword ptr [0x7e1738]
    519e69: fsubr qword ptr [0x7e1718]
    519e6f: fmul qword ptr [0x7e1738]
    519e75: fmulp st(1)
    519e77: jmp 0x519e7d
    519e79: fld qword ptr [esp + 0x2c]
- 0x51a5c8 bytes=e833b92a00 call 0x7c5f00 形态=[fld] 前序(12条):
    51a59d: pop edi
    51a59e: pop esi
    51a59f: pop ebp
    51a5a0: pop ebx
    51a5a1: add esp, 0x40
    51a5a4: ret 4
    51a5a7: mov byte ptr [edi + 0x6df], 1
    51a5ae: mov ecx, dword ptr [0x8871e0]
    51a5b4: mov ebx, dword ptr [edi]
    51a5b6: fld qword ptr [ecx + 0x1750]
    51a5bc: fmul qword ptr [0x7e27f8]
    51a5c2: fmul qword ptr [0x7e1738]
- 0x51a5ee bytes=e80db92a00 call 0x7c5f00 形态=[fld] 前序(12条):
    51a5b4: mov ebx, dword ptr [edi]
    51a5b6: fld qword ptr [ecx + 0x1750]
    51a5bc: fmul qword ptr [0x7e27f8]
    51a5c2: fmul qword ptr [0x7e1738]
    51a5c8: call 0x7c5f00
    51a5cd: push eax
    51a5ce: mov ecx, edi
    51a5d0: call dword ptr [ebx + 0x148]
    51a5d6: mov edx, dword ptr [0x8871e0]
    51a5dc: mov ebx, dword ptr [0xa8ed84]
    51a5e2: fld qword ptr [edx + 0x1750]
    51a5e8: fmul qword ptr [0x7e27f8]
- 0x51b602 bytes=e8f9a82a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51b5d7: fstp qword ptr [esp + 0x20]
    51b5db: fild dword ptr [esp + 0x18]
    51b5df: mov ebp, dword ptr [esp + 0x24]
    51b5e3: mov ebx, dword ptr [esp + 0x20]
    51b5e7: push ebp
    51b5e8: push ebx
    51b5e9: fstp qword ptr [esp + 0x20]
    51b5ed: fild dword ptr [esp + 0x78]
    51b5f1: fstp qword ptr [esp + 0x48]
    51b5f5: call 0x4cacb0
    51b5fa: fmul qword ptr [esp + 0x20]
    51b5fe: fsubr qword ptr [esp + 0x48]
- 0x51b61d bytes=e8dea82a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51b5f1: fstp qword ptr [esp + 0x48]
    51b5f5: call 0x4cacb0
    51b5fa: fmul qword ptr [esp + 0x20]
    51b5fe: fsubr qword ptr [esp + 0x48]
    51b602: call 0x7c5f00
    51b607: push ebp
    51b608: push ebx
    51b609: mov dword ptr [esp + 0x30], eax
    51b60d: call 0x4cad00
    51b612: fmul qword ptr [esp + 0x28]
    51b616: add esp, 0x10
    51b619: fiadd dword ptr [esp + 0x6c]
- 0x51b679 bytes=e882a82a00 call 0x7c5f00 形态=[fld] 前序(12条):
    51b654: jns 0x51b65b
    51b656: dec edx
    51b657: or edx, 0xfffffffe
    51b65a: inc edx
    51b65b: je 0x51b665
    51b65d: fld qword ptr [0x7eb5b8]
    51b663: jmp 0x51b66b
    51b665: fld qword ptr [0x7e1710]
    51b66b: fild dword ptr [esp + 0x3c]
    51b66f: fdiv st(1)
    51b671: fimul dword ptr [esp + 0x2c]
    51b675: fiadd dword ptr [esp + 0x5c]
- 0x51b6ff bytes=e8fca72a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51b6d4: fstp qword ptr [esp + 0x30]
    51b6d8: fild dword ptr [esp + 0x18]
    51b6dc: mov ebx, dword ptr [esp + 0x34]
    51b6e0: mov ecx, dword ptr [esp + 0x30]
    51b6e4: push ebx
    51b6e5: push ecx
    51b6e6: fstp qword ptr [esp + 0x28]
    51b6ea: fild dword ptr [esp + 0x78]
    51b6ee: fstp qword ptr [esp + 0x48]
    51b6f2: call 0x4cacb0
    51b6f7: fmul qword ptr [esp + 0x28]
    51b6fb: fsubr qword ptr [esp + 0x48]
- 0x51b71e bytes=e8dda72a00 call 0x7c5f00 形态=[none] 前序(12条):
    51b6f2: call 0x4cacb0
    51b6f7: fmul qword ptr [esp + 0x28]
    51b6fb: fsubr qword ptr [esp + 0x48]
    51b6ff: call 0x7c5f00
    51b704: mov edx, dword ptr [esp + 0x38]
    51b708: push ebx
    51b709: push edx
    51b70a: mov dword ptr [esp + 0x4c], eax
    51b70e: call 0x4cad00
    51b713: fmul qword ptr [esp + 0x30]
    51b717: add esp, 0x10
    51b71a: fiadd dword ptr [esp + 0x6c]
- 0x51b776 bytes=e885a72a00 call 0x7c5f00 形态=[fld] 前序(12条):
    51b751: jns 0x51b758
    51b753: dec ebp
    51b754: or ebp, 0xfffffffe
    51b757: inc ebp
    51b758: je 0x51b762
    51b75a: fld qword ptr [0x7eb5b8]
    51b760: jmp 0x51b768
    51b762: fld qword ptr [0x7e1710]
    51b768: fld qword ptr [esp + 0x20]
    51b76c: fdiv st(1)
    51b76e: fimul dword ptr [esp + 0x2c]
    51b772: fiadd dword ptr [esp + 0x68]
- 0x51ce26 bytes=e8d5902a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    51cdef: fld qword ptr [eax + 0x1710]
    51cdf5: fmul qword ptr [0x7e5d78]
    51cdfb: fstp qword ptr [esp + 0x20]
    51cdff: call 0x65c7e0
    51ce04: fld qword ptr [esp + 0x10]
    51ce08: fsub qword ptr [esp + 0x18]
    51ce0c: mov dword ptr [esp + 8], eax
    51ce10: mov edi, dword ptr [0xa8ed84]
    51ce16: fild dword ptr [esp + 8]
    51ce1a: fmul qword ptr [0x7e3570]
    51ce20: fmulp st(1)
    51ce22: fadd qword ptr [esp + 0x18]
- 0x51d2a2 bytes=e8598c2a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51d271: mov dword ptr [esp + 0x40], ecx
    51d275: fisub dword ptr [esp + 0x6c]
    51d279: mov edx, dword ptr [edx + 8]
    51d27c: mov dword ptr [esp + 0x44], edx
    51d280: fstp qword ptr [esp + 8]
    51d284: fild dword ptr [eax + 4]
    51d287: fisub dword ptr [esp + 0x40]
    51d28b: fstp qword ptr [esp]
    51d28e: call 0x4cae30
    51d293: fsub qword ptr [0x7e2820]
    51d299: add esp, 0x10
    51d29c: fmul qword ptr [0x7e2818]
- 0x51d34b bytes=e8b08b2a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51d316: fild dword ptr [esp + 0x2c]
    51d31a: sub esp, 8
    51d31d: sub esp, 8
    51d320: fsub qword ptr [0x7e2808]
    51d326: fstp qword ptr [esp + 8]
    51d32a: fild dword ptr [esp + 0x40]
    51d32e: fsubr qword ptr [0x7e2808]
    51d334: fstp qword ptr [esp]
    51d337: call 0x4cae30
    51d33c: fsub qword ptr [0x7e2820]
    51d342: add esp, 0x10
    51d345: fmul qword ptr [0x7e2818]
- 0x51dc35 bytes=e8c6822a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51dc08: call 0x517310
    51dc0d: fild dword ptr [esi]
    51dc0f: sub esp, 8
    51dc12: sub esp, 8
    51dc15: fisub dword ptr [ebx]
    51dc17: fstp qword ptr [esp + 8]
    51dc1b: fild dword ptr [ebx + 4]
    51dc1e: fisub dword ptr [esi + 4]
    51dc21: fstp qword ptr [esp]
    51dc24: call 0x4cae30
    51dc29: fsub qword ptr [0x7e2820]
    51dc2f: fmul qword ptr [0x7e2818]
- 0x51dc87 bytes=e874822a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51dc59: fild dword ptr [esp + 0x20]
    51dc5d: fmul qword ptr [0x7e2810]
    51dc63: fstp qword ptr [esp + 0x28]
    51dc67: fild dword ptr [esi + 4]
    51dc6a: mov eax, dword ptr [esp + 0x2c]
    51dc6e: mov ecx, dword ptr [esp + 0x28]
    51dc72: push eax
    51dc73: push ecx
    51dc74: fstp qword ptr [esp + 0x28]
    51dc78: call 0x4cacb0
    51dc7d: fmul qword ptr [0x7eb5c0]
    51dc83: fsubr qword ptr [esp + 0x28]
- 0x51dcaa bytes=e851822a00 call 0x7c5f00 形态=[none] 前序(12条):
    51dc7d: fmul qword ptr [0x7eb5c0]
    51dc83: fsubr qword ptr [esp + 0x28]
    51dc87: call 0x7c5f00
    51dc8c: mov edx, dword ptr [esp + 0x34]
    51dc90: mov dword ptr [esp + 0x28], eax
    51dc94: mov eax, dword ptr [esp + 0x30]
    51dc98: push edx
    51dc99: push eax
    51dc9a: call 0x4cad00
    51dc9f: fmul qword ptr [0x7eb5c0]
    51dca5: add esp, 0x20
    51dca8: fiadd dword ptr [esi]
- 0x51dda0 bytes=e85b812a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51dd73: call 0x517310
    51dd78: fild dword ptr [esi]
    51dd7a: sub esp, 8
    51dd7d: sub esp, 8
    51dd80: fisub dword ptr [ebx]
    51dd82: fstp qword ptr [esp + 8]
    51dd86: fild dword ptr [ebx + 4]
    51dd89: fisub dword ptr [esi + 4]
    51dd8c: fstp qword ptr [esp]
    51dd8f: call 0x4cae30
    51dd94: fsub qword ptr [0x7e2820]
    51dd9a: fmul qword ptr [0x7e2818]
- 0x51ddf4 bytes=e807812a00 call 0x7c5f00 形态=[fstp] 前序(12条):
    51ddc5: fild dword ptr [esp + 0x20]
    51ddc9: fmul qword ptr [0x7e2810]
    51ddcf: fstp qword ptr [esp + 0x28]
    51ddd3: fild dword ptr [esp + 0x34]
    51ddd7: mov eax, dword ptr [esp + 0x2c]
    51dddb: mov ecx, dword ptr [esp + 0x28]
    51dddf: push eax
    51dde0: push ecx
    51dde1: fstp qword ptr [esp + 0x28]
    51dde5: call 0x4cacb0
    51ddea: fmul qword ptr [0x7e2808]
    51ddf0: fsubr qword ptr [esp + 0x28]
- 0x51de19 bytes=e8e2802a00 call 0x7c5f00 形态=[none] 前序(12条):
    51ddea: fmul qword ptr [0x7e2808]
    51ddf0: fsubr qword ptr [esp + 0x28]
    51ddf4: call 0x7c5f00
    51ddf9: mov edx, dword ptr [esp + 0x34]
    51ddfd: mov dword ptr [esp + 0x28], eax
    51de01: mov eax, dword ptr [esp + 0x30]
    51de05: push edx
    51de06: push eax
    51de07: call 0x4cad00
    51de0c: fmul qword ptr [0x7e2808]
    51de12: add esp, 0x20
    51de15: fiadd dword ptr [esp + 0x20]
- 0x51e1ec bytes=e80f7d2a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    51e1cf: fld st(2)
    51e1d1: fmul st(3)
    51e1d3: faddp st(1)
    51e1d5: fld st(3)
    51e1d7: fmul st(4)
    51e1d9: faddp st(1)
    51e1db: fstp qword ptr [esp]
    51e1de: fstp st(0)
    51e1e0: fstp st(0)
    51e1e2: fstp st(0)
    51e1e4: call 0x4cac40
    51e1e9: add esp, 8
- 0x51f516 bytes=e8e5692a00 call 0x7c5f00 形态=[fld] 前序(12条):
    51f4f0: je 0x51f4fc
    51f4f2: cmp eax, 0x1d
    51f4f5: je 0x51f4fc
    51f4f7: cmp eax, 0x1e
    51f4fa: jne 0x51f536
    51f4fc: mov eax, dword ptr [esi]
    51f4fe: mov ecx, esi
    51f500: call dword ptr [eax + 0x428]
    51f506: mov ecx, esi
    51f508: call 0x5b3a00
    51f50d: fld qword ptr [eax + 0x10]
    51f510: fmul qword ptr [0x7e27f8]
- 0x51fe72 bytes=e889602a00 call 0x7c5f00 形态=[none] 前序(12条):
    51fe48: mov edx, dword ptr [edi]
    51fe4a: lea eax, [esp + 0x10]
    51fe4e: push esi
    51fe4f: push eax
    51fe50: mov ecx, edi
    51fe52: call dword ptr [edx + 0xd8]
    51fe58: test al, al
    51fe5a: je 0x51feb8
    51fe5c: fild dword ptr [esp + 0x24]
    51fe60: mov esi, dword ptr [edi + 0x6c0]
    51fe66: fmul qword ptr [0x7e1740]
    51fe6c: fimul dword ptr [esi + 0xa0]
- 0x520056 bytes=e8a55e2a00 call 0x7c5f00 形态=[none] 前序(12条):
    520031: movsx ecx, word ptr [eax + 2]
    520035: mov edx, dword ptr [esi]
    520037: lea eax, [esp + 0x58]
    52003b: push ecx
    52003c: push eax
    52003d: mov ecx, esi
    52003f: call dword ptr [edx + 0x1b8]
    520045: movsx ecx, word ptr [eax]
    520048: push ecx
    520049: mov ecx, esi
    52004b: call 0x5f5c60
    520050: fmul qword ptr [0x7e1710]
- 0x521494 bytes=e8674a2a00 call 0x7c5f00 形态=[fld] 前序(12条):
    521468: mov edx, dword ptr [ecx + 0xe3c]
    52146e: mov eax, dword ptr [edx + 0x418]
    521474: add esp, 0x1c
    521477: ret 
    521478: mov eax, dword ptr [esi]
    52147a: push 0
    52147c: mov ecx, esi
    52147e: call dword ptr [eax + 0x3c8]
    521484: mov ecx, esi
    521486: call 0x5b3a00
    52148b: fld qword ptr [eax + 0x10]
    52148e: fmul qword ptr [0x7e27f8]
- 0x5214d3 bytes=e8284a2a00 call 0x7c5f00 形态=[fld] 前序(12条):
    5214b2: pop edi
    5214b3: pop esi
    5214b4: pop ebx
    5214b5: add esp, 0x1c
    5214b8: ret 
    5214b9: mov edx, dword ptr [esi]
    5214bb: mov ecx, esi
    5214bd: call dword ptr [edx + 0x428]
    5214c3: mov ecx, esi
    5214c5: call 0x5b3a00
    5214ca: fld qword ptr [eax + 0x10]
    5214cd: fmul qword ptr [0x7e27f8]
- 0x521691 bytes=e86a482a00 call 0x7c5f00 形态=[fld] 前序(12条):
    521662: jne 0x52166e
    521664: push 0x80004003
    521669: call 0x7dc720
    52166e: mov eax, dword ptr [esi + 0x674]
    521674: push eax
    521675: mov ecx, dword ptr [eax]
    521677: call dword ptr [ecx + 0x48]
    52167a: mov ecx, esi
    52167c: mov byte ptr [esi + 0x6e4], 1
    521683: call 0x5b3a00
    521688: fld qword ptr [eax + 0x10]
    52168b: fmul qword ptr [0x7e27f8]
- 0x5225d2 bytes=e829392a00 call 0x7c5f00 形态=[fld] 前序(12条):
    5225a3: jne 0x5225af
    5225a5: push 0x80004003
    5225aa: call 0x7dc720
    5225af: mov eax, dword ptr [esi + 0x674]
    5225b5: push eax
    5225b6: mov edx, dword ptr [eax]
    5225b8: call dword ptr [edx + 0x48]
    5225bb: mov ecx, esi
    5225bd: mov byte ptr [esi + 0x6e4], 1
    5225c4: call 0x5b3a00
    5225c9: fld qword ptr [eax + 0x10]
    5225cc: fmul qword ptr [0x7e27f8]
- 0x522f55 bytes=e8a62f2a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    522f25: fcomp dword ptr [0x7e2ac8]
    522f2b: fnstsw ax
    522f2d: test ah, 0x41
    522f30: jne 0x522f3a
    522f32: fld dword ptr [0x7e2ac8]
    522f38: jmp 0x522f55
    522f3a: mov ecx, dword ptr [esi + 0x6c0]
    522f40: fild dword ptr [ecx + 0x800]
    522f46: mov ecx, edi
    522f48: fstp dword ptr [esp + 0x10]
    522f4c: call 0x6c9650
    522f51: fsubr dword ptr [esp + 0x10]
- 0x523586 bytes=e875292a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    52355c: nop 
    52355d: nop 
    52355e: nop 
    52355f: nop 
    523560: fld qword ptr [0xa8f248]
    523566: fsub qword ptr [0xa8f270]
    52356c: sub esp, 8
    52356f: fstp qword ptr [esp]
    523572: call 0x4cad50
    523577: fmul qword ptr [0xa8f268]
    52357d: add esp, 8
    523580: fmul qword ptr [0x7e1738]
- 0x52361b bytes=e8e0282a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5235f8: add esp, 0xc
    5235fb: ret 
    5235fc: nop 
    5235fd: nop 
    5235fe: nop 
    5235ff: nop 
    523600: push ecx
    523601: mov eax, dword ptr [0xa8f2cc]
    523606: lea ecx, [eax*4]
    52360d: mov dword ptr [esp], ecx
    523611: fild dword ptr [esp]
    523615: fadd qword ptr [0x7e1738]
- 0x52b8b6 bytes=e845a62900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    52b88c: nop 
    52b88d: nop 
    52b88e: nop 
    52b88f: nop 
    52b890: fld qword ptr [0xa8f2e0]
    52b896: fsub qword ptr [0xa8f5a0]
    52b89c: sub esp, 8
    52b89f: fstp qword ptr [esp]
    52b8a2: call 0x4cad50
    52b8a7: fmul qword ptr [0xa8f418]
    52b8ad: add esp, 8
    52b8b0: fmul qword ptr [0x7e1738]
- 0x52b94b bytes=e8b0a52900 call 0x7c5f00 形态=[fadd] 前序(12条):
    52b928: add esp, 0xc
    52b92b: ret 
    52b92c: nop 
    52b92d: nop 
    52b92e: nop 
    52b92f: nop 
    52b930: push ecx
    52b931: mov eax, dword ptr [0xa8f780]
    52b936: lea ecx, [eax*4]
    52b93d: mov dword ptr [esp], ecx
    52b941: fild dword ptr [esp]
    52b945: fadd qword ptr [0x7e1738]
- 0x53556a bytes=e891092900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    53554d: fld st(2)
    53554f: fmul st(3)
    535551: faddp st(1)
    535553: fld st(3)
    535555: fmul st(4)
    535557: faddp st(1)
    535559: fstp qword ptr [esp]
    53555c: fstp st(0)
    53555e: fstp st(0)
    535560: fstp st(0)
    535562: call 0x4cac40
    535567: add esp, 8
- 0x538ec7 bytes=e834d02800 call 0x7c5f00 形态=[none] 前序(12条):
    538e97: call 0x6613a0
    538e9c: mov ecx, eax
    538e9e: mov ax, word ptr [ecx]
    538ea1: mov cl, byte ptr [ecx + 2]
    538ea4: mov word ptr [esp + 0x14], ax
    538ea9: mov byte ptr [esp + 0x1e], cl
    538ead: mov edx, dword ptr [esp + 0x1e]
    538eb1: and edx, 0xff
    538eb7: mov byte ptr [esp + 0x16], cl
    538ebb: mov dword ptr [esp + 0x18], edx
    538ebf: fild dword ptr [esp + 0x18]
    538ec3: fmul qword ptr [esp + 0x28]
- 0x539206 bytes=e8f5cc2800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5391dc: nop 
    5391dd: nop 
    5391de: nop 
    5391df: nop 
    5391e0: fld qword ptr [0xa9f928]
    5391e6: fsub qword ptr [0xa9f950]
    5391ec: sub esp, 8
    5391ef: fstp qword ptr [esp]
    5391f2: call 0x4cad50
    5391f7: fmul qword ptr [0xa9f948]
    5391fd: add esp, 8
    539200: fmul qword ptr [0x7e1738]
- 0x53929b bytes=e860cc2800 call 0x7c5f00 形态=[fadd] 前序(12条):
    539278: add esp, 0xc
    53927b: ret 
    53927c: nop 
    53927d: nop 
    53927e: nop 
    53927f: nop 
    539280: push ecx
    539281: mov eax, dword ptr [0xa9f9a0]
    539286: lea ecx, [eax*4]
    53928d: mov dword ptr [esp], ecx
    539291: fild dword ptr [esp]
    539295: fadd qword ptr [0x7e1738]
- 0x539446 bytes=e8b5ca2800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    53941c: nop 
    53941d: nop 
    53941e: nop 
    53941f: nop 
    539420: fld qword ptr [0xa9f9b0]
    539426: fsub qword ptr [0xa9fa08]
    53942c: sub esp, 8
    53942f: fstp qword ptr [esp]
    539432: call 0x4cad50
    539437: fmul qword ptr [0xa9fa00]
    53943d: add esp, 8
    539440: fmul qword ptr [0x7e1738]
- 0x5394db bytes=e820ca2800 call 0x7c5f00 形态=[fadd] 前序(12条):
    5394b8: add esp, 0xc
    5394bb: ret 
    5394bc: nop 
    5394bd: nop 
    5394be: nop 
    5394bf: nop 
    5394c0: push ecx
    5394c1: mov eax, dword ptr [0xa9fa90]
    5394c6: lea ecx, [eax*4]
    5394cd: mov dword ptr [esp], ecx
    5394d1: fild dword ptr [esp]
    5394d5: fadd qword ptr [0x7e1738]
- 0x53c916 bytes=e8e5952800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    53c8ec: nop 
    53c8ed: nop 
    53c8ee: nop 
    53c8ef: nop 
    53c8f0: fld qword ptr [0xa9fae0]
    53c8f6: fsub qword ptr [0xa9ff98]
    53c8fc: sub esp, 8
    53c8ff: fstp qword ptr [esp]
    53c902: call 0x4cad50
    53c907: fmul qword ptr [0xa9ff90]
    53c90d: add esp, 8
    53c910: fmul qword ptr [0x7e1738]
- 0x53c9ab bytes=e850952800 call 0x7c5f00 形态=[fadd] 前序(12条):
    53c988: add esp, 0xc
    53c98b: ret 
    53c98c: nop 
    53c98d: nop 
    53c98e: nop 
    53c98f: nop 
    53c990: push ecx
    53c991: mov eax, dword ptr [0xaa0148]
    53c996: lea ecx, [eax*4]
    53c99d: mov dword ptr [esp], ecx
    53c9a1: fild dword ptr [esp]
    53c9a5: fadd qword ptr [0x7e1738]
- 0x53cf26 bytes=e8d58f2800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    53cf05: mov dword ptr [esp + 0x78], edx
    53cf09: fild dword ptr [esp + 0x78]
    53cf0d: fld st(0)
    53cf0f: fmul st(1)
    53cf11: fld st(2)
    53cf13: fmul st(3)
    53cf15: faddp st(1)
    53cf17: fstp qword ptr [esp]
    53cf1a: fstp st(0)
    53cf1c: fstp st(0)
    53cf1e: call 0x4cac40
    53cf23: add esp, 8
- 0x53d490 bytes=e86b8a2800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    53d455: fadd qword ptr [0x7ec0a0]
    53d45b: fmul qword ptr [0x7ec030]
    53d461: fstp qword ptr [esp]
    53d464: call 0x4cacb0
    53d469: fmul qword ptr [0x7ec098]
    53d46f: add esp, 8
    53d472: fadd qword ptr [0x7e3d90]
    53d478: fld qword ptr [esp + 0x18]
    53d47c: fdiv qword ptr [0x7ec038]
    53d482: fadd qword ptr [0x7e1718]
    53d488: fdivp st(1)
    53d48a: fadd qword ptr [0x7e1738]
- 0x53f336 bytes=e8c56b2800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    53f30c: nop 
    53f30d: nop 
    53f30e: nop 
    53f30f: nop 
    53f310: fld qword ptr [0xaa0500]
    53f316: fsub qword ptr [0xaa0538]
    53f31c: sub esp, 8
    53f31f: fstp qword ptr [esp]
    53f322: call 0x4cad50
    53f327: fmul qword ptr [0xaa0528]
    53f32d: add esp, 8
    53f330: fmul qword ptr [0x7e1738]
- 0x53f3cb bytes=e8306b2800 call 0x7c5f00 形态=[fadd] 前序(12条):
    53f3a8: add esp, 0xc
    53f3ab: ret 
    53f3ac: nop 
    53f3ad: nop 
    53f3ae: nop 
    53f3af: nop 
    53f3b0: push ecx
    53f3b1: mov eax, dword ptr [0xaa05a0]
    53f3b6: lea ecx, [eax*4]
    53f3bd: mov dword ptr [esp], ecx
    53f3c1: fild dword ptr [esp]
    53f3c5: fadd qword ptr [0x7e1738]
- 0x53f996 bytes=e865652800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    53f96c: nop 
    53f96d: nop 
    53f96e: nop 
    53f96f: nop 
    53f970: fld qword ptr [0xaa05b0]
    53f976: fsub qword ptr [0xaa05d8]
    53f97c: sub esp, 8
    53f97f: fstp qword ptr [esp]
    53f982: call 0x4cad50
    53f987: fmul qword ptr [0xaa05d0]
    53f98d: add esp, 8
    53f990: fmul qword ptr [0x7e1738]
- 0x53fa2b bytes=e8d0642800 call 0x7c5f00 形态=[fadd] 前序(12条):
    53fa08: add esp, 0xc
    53fa0b: ret 
    53fa0c: nop 
    53fa0d: nop 
    53fa0e: nop 
    53fa0f: nop 
    53fa10: push ecx
    53fa11: mov eax, dword ptr [0xaa0628]
    53fa16: lea ecx, [eax*4]
    53fa1d: mov dword ptr [esp], ecx
    53fa21: fild dword ptr [esp]
    53fa25: fadd qword ptr [0x7e1738]
- 0x5407d6 bytes=e825572800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5407ac: nop 
    5407ad: nop 
    5407ae: nop 
    5407af: nop 
    5407b0: fld qword ptr [0xaa0630]
    5407b6: fsub qword ptr [0xaa0658]
    5407bc: sub esp, 8
    5407bf: fstp qword ptr [esp]
    5407c2: call 0x4cad50
    5407c7: fmul qword ptr [0xaa0650]
    5407cd: add esp, 8
    5407d0: fmul qword ptr [0x7e1738]
- 0x54086b bytes=e890562800 call 0x7c5f00 形态=[fadd] 前序(12条):
    540848: add esp, 0xc
    54084b: ret 
    54084c: nop 
    54084d: nop 
    54084e: nop 
    54084f: nop 
    540850: push ecx
    540851: mov eax, dword ptr [0xaa06a8]
    540856: lea ecx, [eax*4]
    54085d: mov dword ptr [esp], ecx
    540861: fild dword ptr [esp]
    540865: fadd qword ptr [0x7e1738]
- 0x543216 bytes=e8e52c2800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5431ec: nop 
    5431ed: nop 
    5431ee: nop 
    5431ef: nop 
    5431f0: fld qword ptr [0xaa06b8]
    5431f6: fsub qword ptr [0xaa06e0]
    5431fc: sub esp, 8
    5431ff: fstp qword ptr [esp]
    543202: call 0x4cad50
    543207: fmul qword ptr [0xaa06d8]
    54320d: add esp, 8
    543210: fmul qword ptr [0x7e1738]
- 0x5432ab bytes=e8502c2800 call 0x7c5f00 形态=[fadd] 前序(12条):
    543288: add esp, 0xc
    54328b: ret 
    54328c: nop 
    54328d: nop 
    54328e: nop 
    54328f: nop 
    543290: push ecx
    543291: mov eax, dword ptr [0xaa0730]
    543296: lea ecx, [eax*4]
    54329d: mov dword ptr [esp], ecx
    5432a1: fild dword ptr [esp]
    5432a5: fadd qword ptr [0x7e1738]
- 0x543d56 bytes=e8a5212800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    543d2c: nop 
    543d2d: nop 
    543d2e: nop 
    543d2f: nop 
    543d30: fld qword ptr [0xaa0e30]
    543d36: fsub qword ptr [0xaa1128]
    543d3c: sub esp, 8
    543d3f: fstp qword ptr [esp]
    543d42: call 0x4cad50
    543d47: fmul qword ptr [0xaa1070]
    543d4d: add esp, 8
    543d50: fmul qword ptr [0x7e1738]
- 0x543deb bytes=e810212800 call 0x7c5f00 形态=[fadd] 前序(12条):
    543dc8: add esp, 0xc
    543dcb: ret 
    543dcc: nop 
    543dcd: nop 
    543dce: nop 
    543dcf: nop 
    543dd0: push ecx
    543dd1: mov eax, dword ptr [0xabc550]
    543dd6: lea ecx, [eax*4]
    543ddd: mov dword ptr [esp], ecx
    543de1: fild dword ptr [esp]
    543de5: fadd qword ptr [0x7e1738]
- 0x54ab26 bytes=e8d5b32700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    54aafc: nop 
    54aafd: nop 
    54aafe: nop 
    54aaff: nop 
    54ab00: fld qword ptr [0xabc570]
    54ab06: fsub qword ptr [0xabc598]
    54ab0c: sub esp, 8
    54ab0f: fstp qword ptr [esp]
    54ab12: call 0x4cad50
    54ab17: fmul qword ptr [0xabc590]
    54ab1d: add esp, 8
    54ab20: fmul qword ptr [0x7e1738]
- 0x54abbb bytes=e840b32700 call 0x7c5f00 形态=[fadd] 前序(12条):
    54ab98: add esp, 0xc
    54ab9b: ret 
    54ab9c: nop 
    54ab9d: nop 
    54ab9e: nop 
    54ab9f: nop 
    54aba0: push ecx
    54aba1: mov eax, dword ptr [0xabc5e8]
    54aba6: lea ecx, [eax*4]
    54abad: mov dword ptr [esp], ecx
    54abb1: fild dword ptr [esp]
    54abb5: fadd qword ptr [0x7e1738]
- 0x54bc3a bytes=e8c1a22700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54bc0a: fild dword ptr [esp + 0x14]
    54bc0e: sub esp, 8
    54bc11: sub esp, 8
    54bc14: fisub dword ptr [esp + 0x28]
    54bc18: fstp qword ptr [esp + 8]
    54bc1c: fild dword ptr [esp + 0x2c]
    54bc20: fisub dword ptr [esi + 0x44]
    54bc23: fstp qword ptr [esp]
    54bc26: call 0x4cae30
    54bc2b: fsub qword ptr [0x7e2820]
    54bc31: add esp, 0x10
    54bc34: fmul qword ptr [0x7e2818]
- 0x54bf41 bytes=e8ba9f2700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54bf11: fild dword ptr [esp + 0x10]
    54bf15: sub esp, 8
    54bf18: sub esp, 8
    54bf1b: fisub dword ptr [esp + 0x24]
    54bf1f: fstp qword ptr [esp + 8]
    54bf23: fild dword ptr [esp + 0x28]
    54bf27: fisub dword ptr [ecx + 4]
    54bf2a: fstp qword ptr [esp]
    54bf2d: call 0x4cae30
    54bf32: fsub qword ptr [0x7e2820]
    54bf38: add esp, 0x10
    54bf3b: fmul qword ptr [0x7e2818]
- 0x54c0b1 bytes=e84a9e2700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54c081: fild dword ptr [esp + 0x18]
    54c085: sub esp, 8
    54c088: sub esp, 8
    54c08b: fisub dword ptr [esp + 0x3c]
    54c08f: fstp qword ptr [esp + 8]
    54c093: fild dword ptr [esp + 0x40]
    54c097: fisub dword ptr [esi + 0x44]
    54c09a: fstp qword ptr [esp]
    54c09d: call 0x4cae30
    54c0a2: fsub qword ptr [0x7e2820]
    54c0a8: add esp, 0x10
    54c0ab: fmul qword ptr [0x7e2818]
- 0x54c133 bytes=e8c89d2700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    54c112: fild dword ptr [esp + 0x30]
    54c116: fild dword ptr [esp + 0x2c]
    54c11a: fld st(0)
    54c11c: fmul st(1)
    54c11e: fld st(2)
    54c120: fmul st(3)
    54c122: faddp st(1)
    54c124: fstp qword ptr [esp]
    54c127: fstp st(0)
    54c129: fstp st(0)
    54c12b: call 0x4cac40
    54c130: add esp, 8
- 0x54c490 bytes=e86b9a2700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54c46a: mov ecx, dword ptr [esi + 0xc]
    54c46d: cdq 
    54c46e: sub eax, edx
    54c470: sar eax, 1
    54c472: mov dword ptr [esp + 0x24], eax
    54c476: fild dword ptr [esp + 0x24]
    54c47a: fstp qword ptr [esi + 0x78]
    54c47d: mov eax, dword ptr [ecx + 0x2b4]
    54c483: test eax, eax
    54c485: jne 0x54c49b
    54c487: fild dword ptr [esi + 0x2c]
    54c48a: fmul qword ptr [0x7e7fc0]
- 0x54cae7 bytes=e814942700 call 0x7c5f00 形态=[none] 前序(12条):
    54cac1: mov edx, dword ptr [eax + 4]
    54cac4: mov al, byte ptr [ecx + 0x6ad]
    54caca: test al, al
    54cacc: mov dword ptr [esp + 0x2c], edx
    54cad0: je 0x54cafe
    54cad2: fild dword ptr [esp + 0x24]
    54cad6: xor eax, eax
    54cad8: mov dword ptr [edi + 0x70], eax
    54cadb: mov dword ptr [edi + 0x78], eax
    54cade: fsub dword ptr [edi + 0x28]
    54cae1: mov dword ptr [edi + 0x74], eax
    54cae4: mov dword ptr [edi + 0x7c], eax
- 0x54cb05 bytes=e8f6932700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    54cadb: mov dword ptr [edi + 0x78], eax
    54cade: fsub dword ptr [edi + 0x28]
    54cae1: mov dword ptr [edi + 0x74], eax
    54cae4: mov dword ptr [edi + 0x7c], eax
    54cae7: call 0x7c5f00
    54caec: fld dword ptr [edi + 0x28]
    54caef: fadd dword ptr [0x7e2ac8]
    54caf5: mov dword ptr [esp + 0x24], eax
    54caf9: fstp dword ptr [edi + 0x28]
    54cafc: jmp 0x54cb3e
    54cafe: fild dword ptr [esp + 0x24]
    54cb02: fsub dword ptr [edi + 0x28]
- 0x54d259 bytes=e8a28c2700 call 0x7c5f00 形态=[none] 前序(12条):
    54d22a: jmp 0x54d23a
    54d22c: xor eax, eax
    54d22e: mov dword ptr [esi + 0x88], eax
    54d234: mov dword ptr [esi + 0x8c], eax
    54d23a: mov ecx, dword ptr [esi + 0x8c]
    54d240: mov edx, dword ptr [esi + 0x88]
    54d246: push ecx
    54d247: push edx
    54d248: call 0x4cacb0
    54d24d: fimul dword ptr [esi + 0x38]
    54d250: add esp, 8
    54d253: fiadd dword ptr [esi + 0x80]
- 0x54d46c bytes=e88f8a2700 call 0x7c5f00 形态=[fadd] 前序(12条):
    54d44a: fcompp 
    54d44c: fnstsw ax
    54d44e: test ah, 1
    54d451: je 0x54d465
    54d453: mov edx, dword ptr [esp + 0x18]
    54d457: mov eax, dword ptr [esp + 0x14]
    54d45b: sub edx, edi
    54d45d: add eax, edx
    54d45f: mov dword ptr [esp + 0x14], eax
    54d463: jmp 0x54d4bb
    54d465: fild dword ptr [esp + 0x14]
    54d469: fadd dword ptr [esi + 0x24]
- 0x54d49e bytes=e85d8a2700 call 0x7c5f00 形态=[none] 前序(12条):
    54d47d: fsub dword ptr [esi + 0x24]
    54d480: fild dword ptr [esp + 0x18]
    54d484: fcompp 
    54d486: fnstsw ax
    54d488: test ah, 0x41
    54d48b: jne 0x54d497
    54d48d: sub ecx, edi
    54d48f: add ebp, ecx
    54d491: mov dword ptr [esp + 0x14], ebp
    54d495: jmp 0x54d4a9
    54d497: fild dword ptr [esp + 0x14]
    54d49b: fsub dword ptr [esi + 0x24]
- 0x54d575 bytes=e886892700 call 0x7c5f00 形态=[fld] 前序(12条):
    54d54e: mov ecx, dword ptr [esi + 0xc]
    54d551: push ebx
    54d552: mov edx, dword ptr [ecx]
    54d554: call dword ptr [edx + 0x124]
    54d55a: mov eax, dword ptr [esi + 0xc]
    54d55d: add eax, 0x9c
    54d562: fld qword ptr [esi + 0x70]
    54d565: mov ecx, dword ptr [eax]
    54d567: mov dword ptr [esp + 0x38], ecx
    54d56b: mov edx, dword ptr [eax + 4]
    54d56e: mov dword ptr [esp + 0x3c], edx
    54d572: mov edi, dword ptr [eax + 8]
- 0x54d5cd bytes=e82e892700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54d5a2: fstp qword ptr [esp + 0x20]
    54d5a6: fild dword ptr [esp + 0x18]
    54d5aa: mov ebp, dword ptr [esp + 0x24]
    54d5ae: mov ebx, dword ptr [esp + 0x20]
    54d5b2: push ebp
    54d5b3: push ebx
    54d5b4: fstp qword ptr [esp + 0x20]
    54d5b8: fild dword ptr [esp + 0x44]
    54d5bc: fstp qword ptr [esp + 0x30]
    54d5c0: call 0x4cacb0
    54d5c5: fmul qword ptr [esp + 0x20]
    54d5c9: fsubr qword ptr [esp + 0x30]
- 0x54d5e8 bytes=e813892700 call 0x7c5f00 形态=[fstp] 前序(12条):
    54d5bc: fstp qword ptr [esp + 0x30]
    54d5c0: call 0x4cacb0
    54d5c5: fmul qword ptr [esp + 0x20]
    54d5c9: fsubr qword ptr [esp + 0x30]
    54d5cd: call 0x7c5f00
    54d5d2: push ebp
    54d5d3: push ebx
    54d5d4: mov dword ptr [esp + 0x30], eax
    54d5d8: call 0x4cad00
    54d5dd: fmul qword ptr [esp + 0x28]
    54d5e1: add esp, 0x10
    54d5e4: fiadd dword ptr [esp + 0x38]
- 0x54ddcf bytes=e82c812700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    54dda5: mov ecx, dword ptr [esi + 8]
    54dda8: fstp dword ptr [esp + 0x24]
    54ddac: fld dword ptr [ecx + 0x328]
    54ddb2: fstp qword ptr [esp]
    54ddb5: call 0x4cacb0
    54ddba: fabs 
    54ddbc: fmul dword ptr [esp + 0x18]
    54ddc0: fld dword ptr [esp + 0x1c]
    54ddc4: fabs 
    54ddc6: fmul dword ptr [esp + 0x14]
    54ddca: add esp, 8
    54ddcd: faddp st(1)
- 0x54dde0 bytes=e81b812700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    54ddb5: call 0x4cacb0
    54ddba: fabs 
    54ddbc: fmul dword ptr [esp + 0x18]
    54ddc0: fld dword ptr [esp + 0x1c]
    54ddc4: fabs 
    54ddc6: fmul dword ptr [esp + 0x14]
    54ddca: add esp, 8
    54ddcd: faddp st(1)
    54ddcf: call 0x7c5f00
    54ddd4: fld dword ptr [esp + 0x18]
    54ddd8: fmul dword ptr [esp + 0xc]
    54dddc: mov dword ptr [esp + 0x14], eax
- 0x54ddf1 bytes=e80a812700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    54ddc4: fabs 
    54ddc6: fmul dword ptr [esp + 0x14]
    54ddca: add esp, 8
    54ddcd: faddp st(1)
    54ddcf: call 0x7c5f00
    54ddd4: fld dword ptr [esp + 0x18]
    54ddd8: fmul dword ptr [esp + 0xc]
    54dddc: mov dword ptr [esp + 0x14], eax
    54dde0: call 0x7c5f00
    54dde5: mov dword ptr [esp + 0x18], eax
    54dde9: fild dword ptr [esp + 0x18]
    54dded: fsubr dword ptr [esp + 0xc]
- 0x54de04 bytes=e8f7802700 call 0x7c5f00 形态=[fld] 前序(12条):
    54ddd4: fld dword ptr [esp + 0x18]
    54ddd8: fmul dword ptr [esp + 0xc]
    54dddc: mov dword ptr [esp + 0x14], eax
    54dde0: call 0x7c5f00
    54dde5: mov dword ptr [esp + 0x18], eax
    54dde9: fild dword ptr [esp + 0x18]
    54dded: fsubr dword ptr [esp + 0xc]
    54ddf1: call 0x7c5f00
    54ddf6: fld dword ptr [esp + 0x1c]
    54ddfa: fmul dword ptr [esp + 0x10]
    54ddfe: mov edi, eax
    54de00: mov dword ptr [esp + 0xc], edi
- 0x54de15 bytes=e8e6802700 call 0x7c5f00 形态=[fld] 前序(12条):
    54dde5: mov dword ptr [esp + 0x18], eax
    54dde9: fild dword ptr [esp + 0x18]
    54dded: fsubr dword ptr [esp + 0xc]
    54ddf1: call 0x7c5f00
    54ddf6: fld dword ptr [esp + 0x1c]
    54ddfa: fmul dword ptr [esp + 0x10]
    54ddfe: mov edi, eax
    54de00: mov dword ptr [esp + 0xc], edi
    54de04: call 0x7c5f00
    54de09: mov dword ptr [esp + 0x1c], eax
    54de0d: fild dword ptr [esp + 0x1c]
    54de11: fsubr dword ptr [esp + 0x10]
- 0x54e146 bytes=e8b57d2700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    54e11c: nop 
    54e11d: nop 
    54e11e: nop 
    54e11f: nop 
    54e120: fld qword ptr [0xabc5f0]
    54e126: fsub qword ptr [0xabc640]
    54e12c: sub esp, 8
    54e12f: fstp qword ptr [esp]
    54e132: call 0x4cad50
    54e137: fmul qword ptr [0xabc638]
    54e13d: add esp, 8
    54e140: fmul qword ptr [0x7e1738]
- 0x54e1db bytes=e8207d2700 call 0x7c5f00 形态=[fadd] 前序(12条):
    54e1b8: add esp, 0xc
    54e1bb: ret 
    54e1bc: nop 
    54e1bd: nop 
    54e1be: nop 
    54e1bf: nop 
    54e1c0: push ecx
    54e1c1: mov eax, dword ptr [0xabc690]
    54e1c6: lea ecx, [eax*4]
    54e1cd: mov dword ptr [esp], ecx
    54e1d1: fild dword ptr [esp]
    54e1d5: fadd qword ptr [0x7e1738]
- 0x54ed56 bytes=e8a5712700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    54ed2c: nop 
    54ed2d: nop 
    54ed2e: nop 
    54ed2f: nop 
    54ed30: fld qword ptr [0xabc698]
    54ed36: fsub qword ptr [0xabc6c0]
    54ed3c: sub esp, 8
    54ed3f: fstp qword ptr [esp]
    54ed42: call 0x4cad50
    54ed47: fmul qword ptr [0xabc6b8]
    54ed4d: add esp, 8
    54ed50: fmul qword ptr [0x7e1738]
- 0x54edeb bytes=e810712700 call 0x7c5f00 形态=[fadd] 前序(12条):
    54edc8: add esp, 0xc
    54edcb: ret 
    54edcc: nop 
    54edcd: nop 
    54edce: nop 
    54edcf: nop 
    54edd0: push ecx
    54edd1: mov eax, dword ptr [0xabc710]
    54edd6: lea ecx, [eax*4]
    54eddd: mov dword ptr [esp], ecx
    54ede1: fild dword ptr [esp]
    54ede5: fadd qword ptr [0x7e1738]
- 0x54fca6 bytes=e855622700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    54fc7c: nop 
    54fc7d: nop 
    54fc7e: nop 
    54fc7f: nop 
    54fc80: fld qword ptr [0xabc720]
    54fc86: fsub qword ptr [0xabc7d0]
    54fc8c: sub esp, 8
    54fc8f: fstp qword ptr [esp]
    54fc92: call 0x4cad50
    54fc97: fmul qword ptr [0xabc7c0]
    54fc9d: add esp, 8
    54fca0: fmul qword ptr [0x7e1738]
- 0x54fd3b bytes=e8c0612700 call 0x7c5f00 形态=[fadd] 前序(12条):
    54fd18: add esp, 0xc
    54fd1b: ret 
    54fd1c: nop 
    54fd1d: nop 
    54fd1e: nop 
    54fd1f: nop 
    54fd20: push ecx
    54fd21: mov eax, dword ptr [0xabc8bc]
    54fd26: lea ecx, [eax*4]
    54fd2d: mov dword ptr [esp], ecx
    54fd31: fild dword ptr [esp]
    54fd35: fadd qword ptr [0x7e1738]
- 0x5503fc bytes=e8ff5a2700 call 0x7c5f00 形态=[fstp] 前序(12条):
    5503cd: fild dword ptr [esp + 0x24]
    5503d1: sub esp, 8
    5503d4: sub esp, 8
    5503d7: fisub dword ptr [esp + 0x30]
    5503db: fstp qword ptr [esp + 8]
    5503df: fild dword ptr [ebp + 4]
    5503e2: fisub dword ptr [edi + 4]
    5503e5: fstp qword ptr [esp]
    5503e8: call 0x4cae30
    5503ed: fsub qword ptr [0x7e2820]
    5503f3: add esp, 0x10
    5503f6: fmul qword ptr [0x7e2818]
- 0x550b6a bytes=e891532700 call 0x7c5f00 形态=[fstp] 前序(12条):
    550b3b: fild dword ptr [esp + 0x28]
    550b3f: sub esp, 8
    550b42: sub esp, 8
    550b45: fisub dword ptr [esp + 0x34]
    550b49: fstp qword ptr [esp + 8]
    550b4d: fild dword ptr [edi + 4]
    550b50: fisub dword ptr [esi + 4]
    550b53: fstp qword ptr [esp]
    550b56: call 0x4cae30
    550b5b: fsub qword ptr [0x7e2820]
    550b61: add esp, 0x10
    550b64: fmul qword ptr [0x7e2818]
- 0x550c27 bytes=e8d4522700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    550bfc: mov ecx, dword ptr [ebx]
    550bfe: fld dword ptr [ebx + 0x54]
    550c01: fsub dword ptr [ebx + 0x58]
    550c04: mov dword ptr [esp + 0x44], eax
    550c08: sub eax, ecx
    550c0a: mov dword ptr [esp + 0x24], eax
    550c0e: fimul dword ptr [esp + 0x24]
    550c12: fidiv dword ptr [esp + 0x44]
    550c16: fadd dword ptr [ebx + 0x58]
    550c19: fstp dword ptr [esp + 0x44]
    550c1d: fld dword ptr [esp + 0x44]
    550c21: fmul dword ptr [0x7e2220]
- 0x551896 bytes=e865462700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55186c: nop 
    55186d: nop 
    55186e: nop 
    55186f: nop 
    551870: fld qword ptr [0xabc8c0]
    551876: fsub qword ptr [0xabc8e8]
    55187c: sub esp, 8
    55187f: fstp qword ptr [esp]
    551882: call 0x4cad50
    551887: fmul qword ptr [0xabc8e0]
    55188d: add esp, 8
    551890: fmul qword ptr [0x7e1738]
- 0x55192b bytes=e8d0452700 call 0x7c5f00 形态=[fadd] 前序(12条):
    551908: add esp, 0xc
    55190b: ret 
    55190c: nop 
    55190d: nop 
    55190e: nop 
    55190f: nop 
    551910: push ecx
    551911: mov eax, dword ptr [0xabc938]
    551916: lea ecx, [eax*4]
    55191d: mov dword ptr [esp], ecx
    551921: fild dword ptr [esp]
    551925: fadd qword ptr [0x7e1738]
- 0x552946 bytes=e8b5352700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55291c: nop 
    55291d: nop 
    55291e: nop 
    55291f: nop 
    552920: fld qword ptr [0xabc940]
    552926: fsub qword ptr [0xabc968]
    55292c: sub esp, 8
    55292f: fstp qword ptr [esp]
    552932: call 0x4cad50
    552937: fmul qword ptr [0xabc960]
    55293d: add esp, 8
    552940: fmul qword ptr [0x7e1738]
- 0x5529db bytes=e820352700 call 0x7c5f00 形态=[fadd] 前序(12条):
    5529b8: add esp, 0xc
    5529bb: ret 
    5529bc: nop 
    5529bd: nop 
    5529be: nop 
    5529bf: nop 
    5529c0: push ecx
    5529c1: mov eax, dword ptr [0xabc9b8]
    5529c6: lea ecx, [eax*4]
    5529cd: mov dword ptr [esp], ecx
    5529d1: fild dword ptr [esp]
    5529d5: fadd qword ptr [0x7e1738]
- 0x554526 bytes=e8d5192700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5544fc: nop 
    5544fd: nop 
    5544fe: nop 
    5544ff: nop 
    554500: fld qword ptr [0xabc9c8]
    554506: fsub qword ptr [0xabc9f0]
    55450c: sub esp, 8
    55450f: fstp qword ptr [esp]
    554512: call 0x4cad50
    554517: fmul qword ptr [0xabc9e8]
    55451d: add esp, 8
    554520: fmul qword ptr [0x7e1738]
- 0x5545bb bytes=e840192700 call 0x7c5f00 形态=[fadd] 前序(12条):
    554598: add esp, 0xc
    55459b: ret 
    55459c: nop 
    55459d: nop 
    55459e: nop 
    55459f: nop 
    5545a0: push ecx
    5545a1: mov eax, dword ptr [0xabca70]
    5545a6: lea ecx, [eax*4]
    5545ad: mov dword ptr [esp], ecx
    5545b1: fild dword ptr [esp]
    5545b5: fadd qword ptr [0x7e1738]
- 0x554c3d bytes=e8be122700 call 0x7c5f00 形态=[fstp] 前序(12条):
    554c16: add ecx, 0x80
    554c1c: sub ecx, edx
    554c1e: mov edx, ecx
    554c20: imul edx, ecx
    554c23: mov ecx, eax
    554c25: imul ecx, eax
    554c28: add edx, ecx
    554c2a: mov dword ptr [esp + 0x28], edx
    554c2e: fild dword ptr [esp + 0x28]
    554c32: fstp qword ptr [esp]
    554c35: call 0x4cac40
    554c3a: add esp, 8
- 0x555037 bytes=e8c40e2700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55500b: mov ecx, dword ptr [0x829ae8]
    555011: add ecx, eax
    555013: mov eax, dword ptr [0xabca74]
    555018: cmp eax, ecx
    55501a: jbe 0x555063
    55501c: fmul qword ptr [0x7e1738]
    555022: fcom qword ptr [0x7e1718]
    555028: fnstsw ax
    55502a: test ah, 1
    55502d: jne 0x555037
    55502f: fstp st(0)
    555031: fld qword ptr [0x7e1718]
- 0x555991 bytes=e86a052700 call 0x7c5f00 形态=[fld] 前序(12条):
    555969: cmp dword ptr [edi], eax
    55596b: je 0x555a9e
    555971: mov ecx, dword ptr [ebx]
    555973: cmp ecx, eax
    555975: mov dword ptr [esp + 0x1c], ecx
    555979: jg 0x5559d5
    55597b: cmp eax, dword ptr [edi]
    55597d: jl 0x5559d1
    55597f: fild dword ptr [esp + 0x18]
    555983: fmul qword ptr [0x7ed088]
    555989: fmul qword ptr [0x7e3818]
    55598f: fld st(0)
- 0x5559b2 bytes=e849052700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    555989: fmul qword ptr [0x7e3818]
    55598f: fld st(0)
    555991: call 0x7c5f00
    555996: cmp eax, 0x42
    555999: mov dword ptr [ebp], eax
    55599c: jge 0x5559a2
    55599e: fstp st(0)
    5559a0: jmp 0x5559f6
    5559a2: mov dword ptr [esi], 0x3e8
    5559a8: fild dword ptr [ebx]
    5559aa: fmul qword ptr [0x7ed088]
    5559b0: fdiv st(1)
- 0x5559c3 bytes=e838052700 call 0x7c5f00 形态=[fstp] 前序(12条):
    55599c: jge 0x5559a2
    55599e: fstp st(0)
    5559a0: jmp 0x5559f6
    5559a2: mov dword ptr [esi], 0x3e8
    5559a8: fild dword ptr [ebx]
    5559aa: fmul qword ptr [0x7ed088]
    5559b0: fdiv st(1)
    5559b2: call 0x7c5f00
    5559b7: mov dword ptr [ebx], eax
    5559b9: fild dword ptr [edi]
    5559bb: fmul qword ptr [0x7ed088]
    5559c1: fdiv st(1)
- 0x5559e9 bytes=e812052700 call 0x7c5f00 形态=[fstp] 前序(12条):
    5559c1: fdiv st(1)
    5559c3: call 0x7c5f00
    5559c8: fstp st(0)
    5559ca: mov dword ptr [edi], eax
    5559cc: jmp 0x555a8f
    5559d1: cmp ecx, eax
    5559d3: jl 0x555a4a
    5559d5: cmp ecx, dword ptr [edi]
    5559d7: jl 0x555a4a
    5559d9: fild dword ptr [esp + 0x1c]
    5559dd: fmul qword ptr [0x7ed088]
    5559e3: fmul qword ptr [0x7e3818]
- 0x555a2f bytes=e8cc042700 call 0x7c5f00 形态=[none] 前序(12条):
    5559f4: jge 0x555a1e
    5559f6: mov edx, dword ptr [esp + 0x10]
    5559fa: mov dword ptr [ebp], 0x10000
    555a01: mov dword ptr [esi], 0x3e8
    555a07: mov dword ptr [ebx], 0x3e8
    555a0d: mov dword ptr [edi], 0x3e8
    555a13: mov dword ptr [edx], 0
    555a19: jmp 0x555a9e
    555a1e: mov dword ptr [ebx], 0x3e8
    555a24: fild dword ptr [esi]
    555a26: fmul qword ptr [0x7ed088]
    555a2c: fidiv dword ptr [ebp]
- 0x555a41 bytes=e8ba042700 call 0x7c5f00 形态=[none] 前序(12条):
    555a0d: mov dword ptr [edi], 0x3e8
    555a13: mov dword ptr [edx], 0
    555a19: jmp 0x555a9e
    555a1e: mov dword ptr [ebx], 0x3e8
    555a24: fild dword ptr [esi]
    555a26: fmul qword ptr [0x7ed088]
    555a2c: fidiv dword ptr [ebp]
    555a2f: call 0x7c5f00
    555a34: mov dword ptr [esi], eax
    555a36: fild dword ptr [edi]
    555a38: fmul qword ptr [0x7ed088]
    555a3e: fidiv dword ptr [ebp]
- 0x555a58 bytes=e8a3042700 call 0x7c5f00 形态=[none] 前序(12条):
    555a2c: fidiv dword ptr [ebp]
    555a2f: call 0x7c5f00
    555a34: mov dword ptr [esi], eax
    555a36: fild dword ptr [edi]
    555a38: fmul qword ptr [0x7ed088]
    555a3e: fidiv dword ptr [ebp]
    555a41: call 0x7c5f00
    555a46: mov dword ptr [edi], eax
    555a48: jmp 0x555a8f
    555a4a: fild dword ptr [edi]
    555a4c: fmul qword ptr [0x7ed088]
    555a52: fmul qword ptr [0x7e3818]
- 0x555a76 bytes=e885042700 call 0x7c5f00 形态=[none] 前序(12条):
    555a48: jmp 0x555a8f
    555a4a: fild dword ptr [edi]
    555a4c: fmul qword ptr [0x7ed088]
    555a52: fmul qword ptr [0x7e3818]
    555a58: call 0x7c5f00
    555a5d: cmp eax, 0x42
    555a60: mov dword ptr [ebp], eax
    555a63: jl 0x5559f6
    555a65: mov dword ptr [edi], 0x3e8
    555a6b: fild dword ptr [esi]
    555a6d: fmul qword ptr [0x7ed088]
    555a73: fidiv dword ptr [ebp]
- 0x555a88 bytes=e873042700 call 0x7c5f00 形态=[none] 前序(12条):
    555a5d: cmp eax, 0x42
    555a60: mov dword ptr [ebp], eax
    555a63: jl 0x5559f6
    555a65: mov dword ptr [edi], 0x3e8
    555a6b: fild dword ptr [esi]
    555a6d: fmul qword ptr [0x7ed088]
    555a73: fidiv dword ptr [ebp]
    555a76: call 0x7c5f00
    555a7b: mov dword ptr [esi], eax
    555a7d: fild dword ptr [ebx]
    555a7f: fmul qword ptr [0x7ed088]
    555a85: fidiv dword ptr [ebp]
- 0x555ca6 bytes=e855022700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    555c7c: nop 
    555c7d: nop 
    555c7e: nop 
    555c7f: nop 
    555c80: fld qword ptr [0xabca98]
    555c86: fsub qword ptr [0xabcac0]
    555c8c: sub esp, 8
    555c8f: fstp qword ptr [esp]
    555c92: call 0x4cad50
    555c97: fmul qword ptr [0xabcab8]
    555c9d: add esp, 8
    555ca0: fmul qword ptr [0x7e1738]
- 0x555d3b bytes=e8c0012700 call 0x7c5f00 形态=[fadd] 前序(12条):
    555d18: add esp, 0xc
    555d1b: ret 
    555d1c: nop 
    555d1d: nop 
    555d1e: nop 
    555d1f: nop 
    555d20: push ecx
    555d21: mov eax, dword ptr [0xabcb10]
    555d26: lea ecx, [eax*4]
    555d2d: mov dword ptr [esp], ecx
    555d31: fild dword ptr [esp]
    555d35: fadd qword ptr [0x7e1738]
- 0x5561ac bytes=e84ffd2600 call 0x7c5f00 形态=[none] 前序(12条):
    556177: jmp 0x55618b
    556179: mov dword ptr [ebx + 0x198], eax
    55617f: mov dword ptr [ebx + 0x19c], ebp
    556185: mov dword ptr [ebx + 0x1a0], edi
    55618b: mov byte ptr [ebx + 0x1b0], 0
    556192: lea eax, [eax + eax*4]
    556195: lea eax, [eax + eax*4]
    556198: lea edx, [eax + eax*4]
    55619b: shl edx, 3
    55619e: mov dword ptr [esp + 0x48], edx
    5561a2: fild dword ptr [esp + 0x48]
    5561a6: fmul qword ptr [0x7ed0b0]
- 0x5561d0 bytes=e82bfd2600 call 0x7c5f00 形态=[none] 前序(12条):
    55619e: mov dword ptr [esp + 0x48], edx
    5561a2: fild dword ptr [esp + 0x48]
    5561a6: fmul qword ptr [0x7ed0b0]
    5561ac: call 0x7c5f00
    5561b1: mov dword ptr [esp + 0x28], eax
    5561b5: lea eax, [ebp + ebp*4]
    5561b9: lea eax, [eax + eax*4]
    5561bc: lea eax, [eax + eax*4]
    5561bf: shl eax, 3
    5561c2: mov dword ptr [esp + 0x48], eax
    5561c6: fild dword ptr [esp + 0x48]
    5561ca: fmul qword ptr [0x7ed0b0]
- 0x5561f3 bytes=e808fd2600 call 0x7c5f00 形态=[none] 前序(12条):
    5561c2: mov dword ptr [esp + 0x48], eax
    5561c6: fild dword ptr [esp + 0x48]
    5561ca: fmul qword ptr [0x7ed0b0]
    5561d0: call 0x7c5f00
    5561d5: mov dword ptr [esp + 0x30], eax
    5561d9: lea eax, [edi + edi*4]
    5561dc: lea eax, [eax + eax*4]
    5561df: lea ecx, [eax + eax*4]
    5561e2: shl ecx, 3
    5561e5: mov dword ptr [esp + 0x48], ecx
    5561e9: fild dword ptr [esp + 0x48]
    5561ed: fmul qword ptr [0x7ed0b0]
- 0x556886 bytes=e875f62600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55685c: nop 
    55685d: nop 
    55685e: nop 
    55685f: nop 
    556860: fld qword ptr [0xabcb18]
    556866: fsub qword ptr [0xabcb40]
    55686c: sub esp, 8
    55686f: fstp qword ptr [esp]
    556872: call 0x4cad50
    556877: fmul qword ptr [0xabcb38]
    55687d: add esp, 8
    556880: fmul qword ptr [0x7e1738]
- 0x55691b bytes=e8e0f52600 call 0x7c5f00 形态=[fadd] 前序(12条):
    5568f8: add esp, 0xc
    5568fb: ret 
    5568fc: nop 
    5568fd: nop 
    5568fe: nop 
    5568ff: nop 
    556900: push ecx
    556901: mov eax, dword ptr [0xabcba8]
    556906: lea ecx, [eax*4]
    55690d: mov dword ptr [esp], ecx
    556911: fild dword ptr [esp]
    556915: fadd qword ptr [0x7e1738]
- 0x558646 bytes=e8b5d82600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55861c: nop 
    55861d: nop 
    55861e: nop 
    55861f: nop 
    558620: fld qword ptr [0xabcbc0]
    558626: fsub qword ptr [0xabcbe8]
    55862c: sub esp, 8
    55862f: fstp qword ptr [esp]
    558632: call 0x4cad50
    558637: fmul qword ptr [0xabcbe0]
    55863d: add esp, 8
    558640: fmul qword ptr [0x7e1738]
- 0x5586db bytes=e820d82600 call 0x7c5f00 形态=[fadd] 前序(12条):
    5586b8: add esp, 0xc
    5586bb: ret 
    5586bc: nop 
    5586bd: nop 
    5586be: nop 
    5586bf: nop 
    5586c0: push ecx
    5586c1: mov eax, dword ptr [0xabcc38]
    5586c6: lea ecx, [eax*4]
    5586cd: mov dword ptr [esp], ecx
    5586d1: fild dword ptr [esp]
    5586d5: fadd qword ptr [0x7e1738]
- 0x55a5c6 bytes=e835b92600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55a59c: nop 
    55a59d: nop 
    55a59e: nop 
    55a59f: nop 
    55a5a0: fld qword ptr [0xabcc40]
    55a5a6: fsub qword ptr [0xabcc68]
    55a5ac: sub esp, 8
    55a5af: fstp qword ptr [esp]
    55a5b2: call 0x4cad50
    55a5b7: fmul qword ptr [0xabcc60]
    55a5bd: add esp, 8
    55a5c0: fmul qword ptr [0x7e1738]
- 0x55a65b bytes=e8a0b82600 call 0x7c5f00 形态=[fadd] 前序(12条):
    55a638: add esp, 0xc
    55a63b: ret 
    55a63c: nop 
    55a63d: nop 
    55a63e: nop 
    55a63f: nop 
    55a640: push ecx
    55a641: mov eax, dword ptr [0xabccb8]
    55a646: lea ecx, [eax*4]
    55a64d: mov dword ptr [esp], ecx
    55a651: fild dword ptr [esp]
    55a655: fadd qword ptr [0x7e1738]
- 0x55ae46 bytes=e8b5b02600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55ae1c: nop 
    55ae1d: nop 
    55ae1e: nop 
    55ae1f: nop 
    55ae20: fld qword ptr [0xabccc0]
    55ae26: fsub qword ptr [0xabcce8]
    55ae2c: sub esp, 8
    55ae2f: fstp qword ptr [esp]
    55ae32: call 0x4cad50
    55ae37: fmul qword ptr [0xabcce0]
    55ae3d: add esp, 8
    55ae40: fmul qword ptr [0x7e1738]
- 0x55aedb bytes=e820b02600 call 0x7c5f00 形态=[fadd] 前序(12条):
    55aeb8: add esp, 0xc
    55aebb: ret 
    55aebc: nop 
    55aebd: nop 
    55aebe: nop 
    55aebf: nop 
    55aec0: push ecx
    55aec1: mov eax, dword ptr [0xabcd38]
    55aec6: lea ecx, [eax*4]
    55aecd: mov dword ptr [esp], ecx
    55aed1: fild dword ptr [esp]
    55aed5: fadd qword ptr [0x7e1738]
- 0x55b265 bytes=e896ac2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b240: lea esi, [ebp + 0x1218]
    55b246: cmp edx, -1
    55b249: je 0x55b255
    55b24b: mov ecx, edi
    55b24d: sub ecx, edx
    55b24f: cmp ecx, eax
    55b251: jge 0x55b259
    55b253: sub eax, ecx
    55b255: test eax, eax
    55b257: jne 0x55b29a
    55b259: fld qword ptr [ebx + 0x1640]
    55b25f: fmul qword ptr [0x7e27f8]
- 0x55b310 bytes=e8ebab2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b2eb: lea esi, [ebp + 0x1224]
    55b2f1: cmp edx, -1
    55b2f4: je 0x55b300
    55b2f6: mov ecx, edi
    55b2f8: sub ecx, edx
    55b2fa: cmp ecx, eax
    55b2fc: jge 0x55b304
    55b2fe: sub eax, ecx
    55b300: test eax, eax
    55b302: jne 0x55b33d
    55b304: fld qword ptr [ebx + 0x1648]
    55b30a: fmul qword ptr [0x7e27f8]
- 0x55b3e4 bytes=e817ab2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b3ab: je 0x55b3cc
    55b3ad: mov ecx, dword ptr [0xa8b230]
    55b3b3: mov eax, dword ptr [0xa8ed84]
    55b3b8: mov edx, dword ptr [ecx + 0x3594]
    55b3be: add ecx, 0x1248
    55b3c4: mov dword ptr [ecx], eax
    55b3c6: mov eax, dword ptr [esp + 0x18]
    55b3ca: jmp 0x55b420
    55b3cc: mov ecx, dword ptr [0x8871e0]
    55b3d2: mov esi, dword ptr [0xa8ed84]
    55b3d8: fld qword ptr [ecx + 0x1668]
    55b3de: fmul qword ptr [0x7e27f8]
- 0x55b453 bytes=e8a8aa2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b423: mov dword ptr [ecx + 8], edx
    55b426: mov ecx, dword ptr [0xa8b230]
    55b42c: xor edx, edx
    55b42e: mov eax, dword ptr [ecx + 0x3530]
    55b434: test eax, eax
    55b436: setle dl
    55b439: dec edx
    55b43a: and eax, edx
    55b43c: mov dword ptr [ecx + 0x3530], eax
    55b442: mov eax, dword ptr [0x8871e0]
    55b447: fld qword ptr [eax + 0x1670]
    55b44d: fmul qword ptr [0x7e2ac0]
- 0x55b785 bytes=e876a72600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b763: cmp edx, -1
    55b766: mov eax, dword ptr [esi + 8]
    55b769: je 0x55b775
    55b76b: mov ecx, edi
    55b76d: sub ecx, edx
    55b76f: cmp ecx, eax
    55b771: jge 0x55b779
    55b773: sub eax, ecx
    55b775: test eax, eax
    55b777: jne 0x55b7ac
    55b779: fld qword ptr [ebx + 0x1640]
    55b77f: fmul qword ptr [0x7e27f8]
- 0x55b7fd bytes=e8fea62600 call 0x7c5f00 形态=[fld] 前序(12条):
    55b7d8: add esi, 0x1224
    55b7de: cmp edx, -1
    55b7e1: je 0x55b7ed
    55b7e3: mov ecx, edi
    55b7e5: sub ecx, edx
    55b7e7: cmp ecx, eax
    55b7e9: jge 0x55b7f1
    55b7eb: sub eax, ecx
    55b7ed: test eax, eax
    55b7ef: jne 0x55b818
    55b7f1: fld qword ptr [ebx + 0x1648]
    55b7f7: fmul qword ptr [0x7e27f8]
- 0x55caf6 bytes=e805942600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55cacc: nop 
    55cacd: nop 
    55cace: nop 
    55cacf: nop 
    55cad0: fld qword ptr [0xabcd60]
    55cad6: fsub qword ptr [0xabcd98]
    55cadc: sub esp, 8
    55cadf: fstp qword ptr [esp]
    55cae2: call 0x4cad50
    55cae7: fmul qword ptr [0xabcd80]
    55caed: add esp, 8
    55caf0: fmul qword ptr [0x7e1738]
- 0x55cb8b bytes=e870932600 call 0x7c5f00 形态=[fadd] 前序(12条):
    55cb68: add esp, 0xc
    55cb6b: ret 
    55cb6c: nop 
    55cb6d: nop 
    55cb6e: nop 
    55cb6f: nop 
    55cb70: push ecx
    55cb71: mov eax, dword ptr [0xabcdf8]
    55cb76: lea ecx, [eax*4]
    55cb7d: mov dword ptr [esp], ecx
    55cb81: fild dword ptr [esp]
    55cb85: fadd qword ptr [0x7e1738]
- 0x55cc5a bytes=e8a1922600 call 0x7c5f00 形态=[fld] 前序(12条):
    55cc2f: push esi
    55cc30: cmp al, bl
    55cc32: push edi
    55cc33: je 0x55cefb
    55cc39: mov al, byte ptr [0xabcda8]
    55cc3e: test al, 1
    55cc40: jne 0x55cc64
    55cc42: or al, 1
    55cc44: mov byte ptr [0xabcda8], al
    55cc49: mov eax, dword ptr [0x8871e0]
    55cc4e: fld qword ptr [eax + 0x1770]
    55cc54: fmul qword ptr [0x7e27f8]
- 0x55dd21 bytes=e8da812600 call 0x7c5f00 形态=[none] 前序(12条):
    55dcf8: call 0x54f5c0
    55dcfd: test al, al
    55dcff: je 0x55dd2a
    55dd01: mov eax, dword ptr [0x87f8dc]
    55dd06: mov ecx, dword ptr [0x87f8e0]
    55dd0c: cmp eax, ecx
    55dd0e: jg 0x55dd12
    55dd10: mov eax, ecx
    55dd12: shl eax, 8
    55dd15: jmp 0x55dd26
    55dd17: fild dword ptr [esp + 0x24]
    55dd1b: fmul dword ptr [0x82a034]
- 0x55e8e9 bytes=e812762600 call 0x7c5f00 形态=[fld] 前序(12条):
    55e8c1: cmp word ptr [esi], ax
    55e8c4: jne 0x55e8aa
    55e8c6: lea edx, [esp + 0x1c]
    55e8ca: push edx
    55e8cb: call 0x7ca405
    55e8d0: add esp, 4
    55e8d3: test eax, eax
    55e8d5: jne 0x55e926
    55e8d7: push eax
    55e8d8: mov eax, dword ptr [0x8871e0]
    55e8dd: fld qword ptr [eax + 0x14c0]
    55e8e3: fmul qword ptr [0x7e27f8]
- 0x55e946 bytes=e8b5752600 call 0x7c5f00 形态=[fld] 前序(12条):
    55e91d: push -1
    55e91f: push 0
    55e921: jmp 0x55e9e2
    55e926: push esi
    55e927: call 0x7ca405
    55e92c: add esp, 4
    55e92f: test eax, eax
    55e931: jne 0x55e97f
    55e933: mov edx, dword ptr [0x8871e0]
    55e939: push eax
    55e93a: fld qword ptr [edx + 0x14c0]
    55e940: fmul qword ptr [0x7e27f8]
- 0x55e9b6 bytes=e845752600 call 0x7c5f00 形态=[fld] 前序(12条):
    55e989: push ecx
    55e98a: lea ecx, [esp + 0xc0]
    55e991: mov eax, dword ptr [edx]
    55e993: push eax
    55e994: push 0x82a0f8
    55e999: push ecx
    55e99a: call 0x7ca564
    55e99f: mov edx, dword ptr [0x8871e0]
    55e9a5: add esp, 0x10
    55e9a8: fld qword ptr [edx + 0x14c0]
    55e9ae: fmul qword ptr [0x7e27f8]
    55e9b4: push 0
- 0x55ebf4 bytes=e807732600 call 0x7c5f00 形态=[fld] 前序(12条):
    55ebc7: add esp, 0x10
    55ebca: mov ecx, 0xb77e30
    55ebcf: call 0x735120
    55ebd4: push eax
    55ebd5: call 0x7ca405
    55ebda: add esp, 4
    55ebdd: test eax, eax
    55ebdf: jne 0x55ec33
    55ebe1: mov edx, dword ptr [0x8871e0]
    55ebe7: push eax
    55ebe8: fld qword ptr [edx + 0x14c0]
    55ebee: fmul qword ptr [0x7e27f8]
- 0x55ec54 bytes=e8a7722600 call 0x7c5f00 形态=[fld] 前序(12条):
    55ec2c: push eax
    55ec2d: push ecx
    55ec2e: jmp 0x55ecce
    55ec33: push esi
    55ec34: call 0x7ca405
    55ec39: add esp, 4
    55ec3c: test eax, eax
    55ec3e: push 0
    55ec40: jbe 0x55ec82
    55ec42: mov edx, dword ptr [0x8871e0]
    55ec48: fld qword ptr [edx + 0x14c0]
    55ec4e: fmul qword ptr [0x7e27f8]
- 0x55ec93 bytes=e868722600 call 0x7c5f00 形态=[fld] 前序(12条):
    55ec65: mov ecx, 0xa8b238
    55ec6a: call 0x69a310
    55ec6f: mov ecx, dword ptr [0xa8b394]
    55ec75: lea edx, [esp + 0x44c]
    55ec7c: push eax
    55ec7d: push esi
    55ec7e: push ecx
    55ec7f: push edx
    55ec80: jmp 0x55ecd0
    55ec82: mov eax, dword ptr [0x8871e0]
    55ec87: fld qword ptr [eax + 0x14c0]
    55ec8d: fmul qword ptr [0x7e27f8]
- 0x55ef06 bytes=e8f56f2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55eedc: cmp dword ptr [0xabce18], 2
    55eee3: je 0x55eeec
    55eee5: inc esi
    55eee6: cmp esi, edi
    55eee8: jl 0x55ee97
    55eeea: jmp 0x55ef38
    55eeec: call 0x4e12d0
    55eef1: mov esi, eax
    55eef3: mov eax, dword ptr [0x8871e0]
    55eef8: push 1
    55eefa: fld qword ptr [eax + 0x14c0]
    55ef00: fmul qword ptr [0x7e27f8]
- 0x55f0c7 bytes=e8346e2600 call 0x7c5f00 形态=[fld] 前序(12条):
    55f08f: push 0x1c7
    55f094: push 0xa8d638
    55f099: call 0x5410f0
    55f09e: mov ecx, 0xa8e9c0
    55f0a3: call 0x541820
    55f0a8: mov ecx, 0xa8d63c
    55f0ad: call 0x735120
    55f0b2: mov ecx, dword ptr [0x8871e0]
    55f0b8: mov esi, eax
    55f0ba: push ebx
    55f0bb: fld qword ptr [ecx + 0x14c0]
    55f0c1: fmul qword ptr [0x7e27f8]
- 0x55f876 bytes=e885662600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    55f84c: nop 
    55f84d: nop 
    55f84e: nop 
    55f84f: nop 
    55f850: fld qword ptr [0xabce20]
    55f856: fsub qword ptr [0xabce48]
    55f85c: sub esp, 8
    55f85f: fstp qword ptr [esp]
    55f862: call 0x4cad50
    55f867: fmul qword ptr [0xabce40]
    55f86d: add esp, 8
    55f870: fmul qword ptr [0x7e1738]
- 0x55f90b bytes=e8f0652600 call 0x7c5f00 形态=[fadd] 前序(12条):
    55f8e8: add esp, 0xc
    55f8eb: ret 
    55f8ec: nop 
    55f8ed: nop 
    55f8ee: nop 
    55f8ef: nop 
    55f8f0: push ecx
    55f8f1: mov eax, dword ptr [0xabcf50]
    55f8f6: lea ecx, [eax*4]
    55f8fd: mov dword ptr [esp], ecx
    55f901: fild dword ptr [esp]
    55f905: fadd qword ptr [0x7e1738]
- 0x5603a7 bytes=e8545b2600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    56037c: push 0
    56037e: push 0x4ae
    560383: push edi
    560384: call esi
    560386: push 0xa0000
    56038b: push 1
    56038d: push 0x406
    560392: push edi
    560393: call esi
    560395: fld dword ptr [0xa8eba0]
    56039b: fmul qword ptr [0x7e44a8]
    5603a1: fadd qword ptr [0x7e1738]
- 0x5603fe bytes=e8fd5a2600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    5603d3: push 0
    5603d5: push 0x4ae
    5603da: push edi
    5603db: call esi
    5603dd: push 0xa0000
    5603e2: push 1
    5603e4: push 0x406
    5603e9: push edi
    5603ea: call esi
    5603ec: fld dword ptr [0xa8eb98]
    5603f2: fmul qword ptr [0x7e44a8]
    5603f8: fadd qword ptr [0x7e1738]
- 0x560455 bytes=e8a65a2600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    56042a: push 0
    56042c: push 0x4ae
    560431: push edi
    560432: call esi
    560434: push 0xa0000
    560439: push 1
    56043b: push 0x406
    560440: push edi
    560441: call esi
    560443: fld dword ptr [0xa8eb9c]
    560449: fmul qword ptr [0x7e44a8]
    56044f: fadd qword ptr [0x7e1738]
- 0x561806 bytes=e8f5462600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5617dc: nop 
    5617dd: nop 
    5617de: nop 
    5617df: nop 
    5617e0: fld qword ptr [0xabd458]
    5617e6: fsub qword ptr [0xabda58]
    5617ec: sub esp, 8
    5617ef: fstp qword ptr [esp]
    5617f2: call 0x4cad50
    5617f7: fmul qword ptr [0xabd488]
    5617fd: add esp, 8
    561800: fmul qword ptr [0x7e1738]
- 0x56189b bytes=e860462600 call 0x7c5f00 形态=[fadd] 前序(12条):
    561878: add esp, 0xc
    56187b: ret 
    56187c: nop 
    56187d: nop 
    56187e: nop 
    56187f: nop 
    561880: push ecx
    561881: mov eax, dword ptr [0xabde88]
    561886: lea ecx, [eax*4]
    56188d: mov dword ptr [esp], ecx
    561891: fild dword ptr [esp]
    561895: fadd qword ptr [0x7e1738]
- 0x5676e6 bytes=e815e82500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5676c5: mov dword ptr [esp + 0x24], ecx
    5676c9: fild dword ptr [esp + 0x24]
    5676cd: fld st(0)
    5676cf: fmul st(1)
    5676d1: fld st(2)
    5676d3: fmul st(3)
    5676d5: faddp st(1)
    5676d7: fstp qword ptr [esp]
    5676da: fstp st(0)
    5676dc: fstp st(0)
    5676de: call 0x4cac40
    5676e3: add esp, 8
- 0x567c00 bytes=e8fbe22500 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    567bdf: mov dword ptr [esp + 0x24], ecx
    567be3: fild dword ptr [esp + 0x24]
    567be7: fld st(0)
    567be9: fmul st(1)
    567beb: fld st(2)
    567bed: fmul st(3)
    567bef: faddp st(1)
    567bf1: fstp qword ptr [esp]
    567bf4: fstp st(0)
    567bf6: fstp st(0)
    567bf8: call 0x4cac40
    567bfd: add esp, 8
- 0x5753cc bytes=e82f0b2500 call 0x7c5f00 形态=[none] 前序(12条):
    575391: imul edx, dword ptr [0xabde88]
    575398: mov eax, dword ptr [0xa8b230]
    57539d: push 0
    57539f: mov dword ptr [esp + 0x48], edx
    5753a3: lea ecx, [eax + 0x218]
    5753a9: call 0x65c7e0
    5753ae: mov dword ptr [esp + 0x20], eax
    5753b2: fild dword ptr [esp + 0x20]
    5753b6: fmul qword ptr [0x7e3570]
    5753bc: fsub qword ptr [0x7e1738]
    5753c2: fmul qword ptr [0x7e4f50]
    5753c8: fiadd dword ptr [esp + 0x38]
- 0x57540b bytes=e8f00a2500 call 0x7c5f00 形态=[none] 前序(12条):
    5753d1: mov ecx, dword ptr [0xa8b230]
    5753d7: push 0x7ffffffe
    5753dc: push 0
    5753de: add ecx, 0x218
    5753e4: mov dword ptr [esp + 0x40], eax
    5753e8: call 0x65c7e0
    5753ed: mov dword ptr [esp + 0x20], eax
    5753f1: fild dword ptr [esp + 0x20]
    5753f5: fmul qword ptr [0x7e3570]
    5753fb: fsub qword ptr [0x7e1738]
    575401: fmul qword ptr [0x7e4f50]
    575407: fiadd dword ptr [esp + 0x3c]
- 0x5756ee bytes=e80d082500 call 0x7c5f00 形态=[none] 前序(12条):
    5756b3: imul edx, dword ptr [0xabde88]
    5756ba: mov eax, dword ptr [0xa8b230]
    5756bf: push 0
    5756c1: mov dword ptr [esp + 0x40], edx
    5756c5: lea ecx, [eax + 0x218]
    5756cb: call 0x65c7e0
    5756d0: mov dword ptr [esp + 0x1c], eax
    5756d4: fild dword ptr [esp + 0x1c]
    5756d8: fmul qword ptr [0x7e3570]
    5756de: fsub qword ptr [0x7e1738]
    5756e4: fmul qword ptr [0x7e4f50]
    5756ea: fiadd dword ptr [esp + 0x30]
- 0x57572d bytes=e8ce072500 call 0x7c5f00 形态=[none] 前序(12条):
    5756f3: mov ecx, dword ptr [0xa8b230]
    5756f9: push 0x7ffffffe
    5756fe: push 0
    575700: add ecx, 0x218
    575706: mov dword ptr [esp + 0x38], eax
    57570a: call 0x65c7e0
    57570f: mov dword ptr [esp + 0x1c], eax
    575713: fild dword ptr [esp + 0x1c]
    575717: fmul qword ptr [0x7e3570]
    57571d: fsub qword ptr [0x7e1738]
    575723: fmul qword ptr [0x7e4f50]
    575729: fiadd dword ptr [esp + 0x34]
- 0x575a27 bytes=e8d4042500 call 0x7c5f00 形态=[none] 前序(12条):
    5759ec: imul edx, dword ptr [0xabde88]
    5759f3: mov eax, dword ptr [0xa8b230]
    5759f8: push 0
    5759fa: mov dword ptr [esp + 0x48], edx
    5759fe: lea ecx, [eax + 0x218]
    575a04: call 0x65c7e0
    575a09: mov dword ptr [esp + 0x20], eax
    575a0d: fild dword ptr [esp + 0x20]
    575a11: fmul qword ptr [0x7e3570]
    575a17: fsub qword ptr [0x7e1738]
    575a1d: fmul qword ptr [0x7e4f50]
    575a23: fiadd dword ptr [esp + 0x38]
- 0x575a66 bytes=e895042500 call 0x7c5f00 形态=[none] 前序(12条):
    575a2c: mov ecx, dword ptr [0xa8b230]
    575a32: push 0x7ffffffe
    575a37: push 0
    575a39: add ecx, 0x218
    575a3f: mov dword ptr [esp + 0x40], eax
    575a43: call 0x65c7e0
    575a48: mov dword ptr [esp + 0x20], eax
    575a4c: fild dword ptr [esp + 0x20]
    575a50: fmul qword ptr [0x7e3570]
    575a56: fsub qword ptr [0x7e1738]
    575a5c: fmul qword ptr [0x7e4f50]
    575a62: fiadd dword ptr [esp + 0x3c]
- 0x575d59 bytes=e8a2012500 call 0x7c5f00 形态=[none] 前序(12条):
    575d1e: imul edx, dword ptr [0xabde88]
    575d25: mov eax, dword ptr [0xa8b230]
    575d2a: push 0
    575d2c: mov dword ptr [esp + 0x40], edx
    575d30: lea ecx, [eax + 0x218]
    575d36: call 0x65c7e0
    575d3b: mov dword ptr [esp + 0x1c], eax
    575d3f: fild dword ptr [esp + 0x1c]
    575d43: fmul qword ptr [0x7e3570]
    575d49: fsub qword ptr [0x7e1738]
    575d4f: fmul qword ptr [0x7e4f50]
    575d55: fiadd dword ptr [esp + 0x30]
- 0x575d98 bytes=e863012500 call 0x7c5f00 形态=[none] 前序(12条):
    575d5e: mov ecx, dword ptr [0xa8b230]
    575d64: push 0x7ffffffe
    575d69: push 0
    575d6b: add ecx, 0x218
    575d71: mov dword ptr [esp + 0x38], eax
    575d75: call 0x65c7e0
    575d7a: mov dword ptr [esp + 0x1c], eax
    575d7e: fild dword ptr [esp + 0x1c]
    575d82: fmul qword ptr [0x7e3570]
    575d88: fsub qword ptr [0x7e1738]
    575d8e: fmul qword ptr [0x7e4f50]
    575d94: fiadd dword ptr [esp + 0x34]
- 0x57b7fe bytes=e8fda62400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    57b7dd: mov dword ptr [esp + 0x14], edx
    57b7e1: fild dword ptr [esp + 0x14]
    57b7e5: fld st(0)
    57b7e7: fmul st(1)
    57b7e9: fld st(2)
    57b7eb: fmul st(3)
    57b7ed: faddp st(1)
    57b7ef: fstp qword ptr [esp]
    57b7f2: fstp st(0)
    57b7f4: fstp st(0)
    57b7f6: call 0x4cac40
    57b7fb: add esp, 8
- 0x583295 bytes=e8662c2400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    583273: fild dword ptr [esp + 0x24]
    583277: mov dword ptr [esp + 0x24], eax
    58327b: fild dword ptr [esp + 0x24]
    58327f: fld st(0)
    583281: fmul st(1)
    583283: fld st(2)
    583285: fmul st(3)
    583287: faddp st(1)
    583289: fstp qword ptr [esp]
    58328c: fstp st(0)
    58328e: fstp st(0)
    583290: call 0x4cac40
- 0x5832e2 bytes=e8192c2400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5832c1: mov dword ptr [esp + 0x24], edx
    5832c5: fild dword ptr [esp + 0x24]
    5832c9: fld st(0)
    5832cb: fmul st(1)
    5832cd: fld st(2)
    5832cf: fmul st(3)
    5832d1: faddp st(1)
    5832d3: fstp qword ptr [esp]
    5832d6: fstp st(0)
    5832d8: fstp st(0)
    5832da: call 0x4cac40
    5832df: add esp, 8
- 0x58346b bytes=e8902a2400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    583449: fild dword ptr [esp + 0x24]
    58344d: mov dword ptr [esp + 0x24], edx
    583451: fild dword ptr [esp + 0x24]
    583455: fld st(0)
    583457: fmul st(1)
    583459: fld st(2)
    58345b: fmul st(3)
    58345d: faddp st(1)
    58345f: fstp qword ptr [esp]
    583462: fstp st(0)
    583464: fstp st(0)
    583466: call 0x4cac40
- 0x5834b0 bytes=e84b2a2400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    58348f: mov dword ptr [esp + 0x24], edx
    583493: fild dword ptr [esp + 0x24]
    583497: fld st(0)
    583499: fmul st(1)
    58349b: fld st(2)
    58349d: fmul st(3)
    58349f: faddp st(1)
    5834a1: fstp qword ptr [esp]
    5834a4: fstp st(0)
    5834a6: fstp st(0)
    5834a8: call 0x4cac40
    5834ad: add esp, 8
- 0x5837b0 bytes=e84b272400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    58378e: fild dword ptr [esp + 0x30]
    583792: mov dword ptr [esp + 0x30], eax
    583796: fild dword ptr [esp + 0x30]
    58379a: fld st(0)
    58379c: fmul st(1)
    58379e: fld st(2)
    5837a0: fmul st(3)
    5837a2: faddp st(1)
    5837a4: fstp qword ptr [esp]
    5837a7: fstp st(0)
    5837a9: fstp st(0)
    5837ab: call 0x4cac40
- 0x5837f7 bytes=e804272400 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5837d6: mov dword ptr [esp + 0x30], edx
    5837da: fild dword ptr [esp + 0x30]
    5837de: fld st(0)
    5837e0: fmul st(1)
    5837e2: fld st(2)
    5837e4: fmul st(3)
    5837e6: faddp st(1)
    5837e8: fstp qword ptr [esp]
    5837eb: fstp st(0)
    5837ed: fstp st(0)
    5837ef: call 0x4cac40
    5837f4: add esp, 8
- 0x58b226 bytes=e8d5ac2300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    58b1fc: nop 
    58b1fd: nop 
    58b1fe: nop 
    58b1ff: nop 
    58b200: fld qword ptr [0xabde90]
    58b206: fsub qword ptr [0xabdeb8]
    58b20c: sub esp, 8
    58b20f: fstp qword ptr [esp]
    58b212: call 0x4cad50
    58b217: fmul qword ptr [0xabdeb0]
    58b21d: add esp, 8
    58b220: fmul qword ptr [0x7e1738]
- 0x58b2bb bytes=e840ac2300 call 0x7c5f00 形态=[fadd] 前序(12条):
    58b298: add esp, 0xc
    58b29b: ret 
    58b29c: nop 
    58b29d: nop 
    58b29e: nop 
    58b29f: nop 
    58b2a0: push ecx
    58b2a1: mov eax, dword ptr [0xabdf08]
    58b2a6: lea ecx, [eax*4]
    58b2ad: mov dword ptr [esp], ecx
    58b2b1: fild dword ptr [esp]
    58b2b5: fadd qword ptr [0x7e1738]
- 0x58b436 bytes=e8c5aa2300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    58b40c: nop 
    58b40d: nop 
    58b40e: nop 
    58b40f: nop 
    58b410: fld qword ptr [0xabdf10]
    58b416: fsub qword ptr [0xabdf38]
    58b41c: sub esp, 8
    58b41f: fstp qword ptr [esp]
    58b422: call 0x4cad50
    58b427: fmul qword ptr [0xabdf30]
    58b42d: add esp, 8
    58b430: fmul qword ptr [0x7e1738]
- 0x58b4cb bytes=e830aa2300 call 0x7c5f00 形态=[fadd] 前序(12条):
    58b4a8: add esp, 0xc
    58b4ab: ret 
    58b4ac: nop 
    58b4ad: nop 
    58b4ae: nop 
    58b4af: nop 
    58b4b0: push ecx
    58b4b1: mov eax, dword ptr [0xabdf88]
    58b4b6: lea ecx, [eax*4]
    58b4bd: mov dword ptr [esp], ecx
    58b4c1: fild dword ptr [esp]
    58b4c5: fadd qword ptr [0x7e1738]
- 0x58b626 bytes=e8d5a82300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    58b5fc: nop 
    58b5fd: nop 
    58b5fe: nop 
    58b5ff: nop 
    58b600: fld qword ptr [0xabdfa8]
    58b606: fsub qword ptr [0xabec88]
    58b60c: sub esp, 8
    58b60f: fstp qword ptr [esp]
    58b612: call 0x4cad50
    58b617: fmul qword ptr [0xabe368]
    58b61d: add esp, 8
    58b620: fmul qword ptr [0x7e1738]
- 0x58b6bb bytes=e840a82300 call 0x7c5f00 形态=[fadd] 前序(12条):
    58b698: add esp, 0xc
    58b69b: ret 
    58b69c: nop 
    58b69d: nop 
    58b69e: nop 
    58b69f: nop 
    58b6a0: push ecx
    58b6a1: mov eax, dword ptr [0xabed00]
    58b6a6: lea ecx, [eax*4]
    58b6ad: mov dword ptr [esp], ecx
    58b6b1: fild dword ptr [esp]
    58b6b5: fadd qword ptr [0x7e1738]
- 0x58be68 bytes=e893a02300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58be35: lea eax, [esi + 1]
    58be38: mov dword ptr [esp + 0x10], edi
    58be3c: mov dword ptr [esp + 0xc], eax
    58be40: fild qword ptr [esp + 0xc]
    58be44: fstp qword ptr [esp + 0x1c]
    58be48: mov ecx, 0xabe890
    58be4d: call 0x65c780
    58be52: mov dword ptr [esp + 0x14], eax
    58be56: mov dword ptr [esp + 0x18], edi
    58be5a: fild qword ptr [esp + 0x14]
    58be5e: fmul qword ptr [esp + 0x1c]
    58be62: fmul qword ptr [0x7ed898]
- 0x58beeb bytes=e810a02300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58beb8: lea eax, [esi + 1]
    58bebb: mov dword ptr [esp + 0x18], edi
    58bebf: mov dword ptr [esp + 0x14], eax
    58bec3: fild qword ptr [esp + 0x14]
    58bec7: fstp qword ptr [esp + 0x24]
    58becb: mov ecx, 0xabe890
    58bed0: call 0x65c780
    58bed5: mov dword ptr [esp + 0x1c], eax
    58bed9: mov dword ptr [esp + 0x20], edi
    58bedd: fild qword ptr [esp + 0x1c]
    58bee1: fmul qword ptr [esp + 0x24]
    58bee5: fmul qword ptr [0x7ed898]
- 0x58c36b bytes=e8909b2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58c338: mov dword ptr [esp + 0x14], edi
    58c33c: lea eax, [esi + 1]
    58c33f: mov dword ptr [esp + 0x10], eax
    58c343: fild qword ptr [esp + 0x10]
    58c347: fstp qword ptr [esp + 0x20]
    58c34b: mov ecx, 0xabe890
    58c350: call 0x65c780
    58c355: mov dword ptr [esp + 0x18], eax
    58c359: mov dword ptr [esp + 0x1c], edi
    58c35d: fild qword ptr [esp + 0x18]
    58c361: fmul qword ptr [esp + 0x20]
    58c365: fmul qword ptr [0x7ed898]
- 0x58c3ff bytes=e8fc9a2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58c3cc: mov dword ptr [esp + 0x1c], edi
    58c3d0: lea eax, [esi + 1]
    58c3d3: mov dword ptr [esp + 0x18], eax
    58c3d7: fild qword ptr [esp + 0x18]
    58c3db: fstp qword ptr [esp + 0x28]
    58c3df: mov ecx, 0xabe890
    58c3e4: call 0x65c780
    58c3e9: mov dword ptr [esp + 0x20], eax
    58c3ed: mov dword ptr [esp + 0x24], edi
    58c3f1: fild qword ptr [esp + 0x20]
    58c3f5: fmul qword ptr [esp + 0x28]
    58c3f9: fmul qword ptr [0x7ed898]
- 0x58c501 bytes=e8fa992300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58c4cf: lea esi, [eax - 1]
    58c4d2: lea ecx, [esi + 1]
    58c4d5: mov dword ptr [esp + 0x18], ecx
    58c4d9: fild qword ptr [esp + 0x18]
    58c4dd: fstp qword ptr [esp + 0x28]
    58c4e1: mov ecx, 0xabe890
    58c4e6: call 0x65c780
    58c4eb: mov dword ptr [esp + 0x20], eax
    58c4ef: mov dword ptr [esp + 0x24], edi
    58c4f3: fild qword ptr [esp + 0x20]
    58c4f7: fmul qword ptr [esp + 0x28]
    58c4fb: fmul qword ptr [0x7ed898]
- 0x58c603 bytes=e8f8982300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58c5d1: lea esi, [eax - 1]
    58c5d4: lea ecx, [esi + 1]
    58c5d7: mov dword ptr [esp + 0x20], ecx
    58c5db: fild qword ptr [esp + 0x20]
    58c5df: fstp qword ptr [esp + 0x30]
    58c5e3: mov ecx, 0xabe890
    58c5e8: call 0x65c780
    58c5ed: mov dword ptr [esp + 0x28], eax
    58c5f1: mov dword ptr [esp + 0x2c], ebp
    58c5f5: fild qword ptr [esp + 0x28]
    58c5f9: fmul qword ptr [esp + 0x30]
    58c5fd: fmul qword ptr [0x7ed898]
- 0x58cb19 bytes=e8e2932300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58cae9: dec esi
    58caea: lea eax, [esi + 1]
    58caed: mov dword ptr [esp + 0x34], eax
    58caf1: fild qword ptr [esp + 0x34]
    58caf5: fstp qword ptr [esp + 0x2c]
    58caf9: mov ecx, 0xabe890
    58cafe: call 0x65c780
    58cb03: mov dword ptr [esp + 0x34], eax
    58cb07: mov dword ptr [esp + 0x38], edi
    58cb0b: fild qword ptr [esp + 0x34]
    58cb0f: fmul qword ptr [esp + 0x2c]
    58cb13: fmul qword ptr [0x7ed898]
- 0x58d7a6 bytes=e855872300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    58d772: mov dword ptr [esp + 0x34], ebx
    58d776: fstp qword ptr [esp + 0x68]
    58d77a: fild qword ptr [esp + 0x30]
    58d77e: fstp qword ptr [esp + 0x58]
    58d782: mov ecx, 0xabe890
    58d787: call 0x65c780
    58d78c: mov dword ptr [esp + 0x30], eax
    58d790: mov dword ptr [esp + 0x34], ebx
    58d794: fild qword ptr [esp + 0x30]
    58d798: fmul qword ptr [esp + 0x68]
    58d79c: fmul qword ptr [0x7ed898]
    58d7a2: fadd qword ptr [esp + 0x58]
- 0x58d7ed bytes=e80e872300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58d7bd: dec edi
    58d7be: lea edx, [edi + 1]
    58d7c1: mov dword ptr [esp + 0x30], edx
    58d7c5: fild qword ptr [esp + 0x30]
    58d7c9: fstp qword ptr [esp + 0x68]
    58d7cd: mov ecx, 0xabe890
    58d7d2: call 0x65c780
    58d7d7: mov dword ptr [esp + 0x30], eax
    58d7db: mov dword ptr [esp + 0x34], ebx
    58d7df: fild qword ptr [esp + 0x30]
    58d7e3: fmul qword ptr [esp + 0x68]
    58d7e7: fmul qword ptr [0x7ed898]
- 0x58e39d bytes=e85e7b2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58e36a: mov dword ptr [esp + 0x34], ebp
    58e36e: lea ecx, [esi + 1]
    58e371: mov dword ptr [esp + 0x30], ecx
    58e375: fild qword ptr [esp + 0x30]
    58e379: fstp qword ptr [esp + 0x48]
    58e37d: mov ecx, 0xabe890
    58e382: call 0x65c780
    58e387: mov dword ptr [esp + 0x74], eax
    58e38b: mov dword ptr [esp + 0x78], ebp
    58e38f: fild qword ptr [esp + 0x74]
    58e393: fmul qword ptr [esp + 0x48]
    58e397: fmul qword ptr [0x7ed898]
- 0x58eda9 bytes=e852712300 call 0x7c5f00 形态=[fadd] 前序(12条):
    58ed73: mov eax, dword ptr [esp + 0x18]
    58ed77: sub edx, 0x50
    58ed7a: dec eax
    58ed7b: mov dword ptr [esp + 0x10], edx
    58ed7f: mov dword ptr [esp + 0x18], eax
    58ed83: jne 0x58ec44
    58ed89: fild dword ptr [0xabe048]
    58ed8f: fmul qword ptr [0x7e44e8]
    58ed95: fadd qword ptr [0x7e8ae8]
    58ed9b: fimul dword ptr [0xabe15c]
    58eda1: fimul dword ptr [0xabe158]
    58eda7: fadd st(0), st(0)
- 0x58f36f bytes=e88c6b2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    58f322: mov dword ptr [esp + 0xf0], 0
    58f32d: lea ecx, [ebp + 1]
    58f330: mov dword ptr [esp + 0xec], ecx
    58f337: fild qword ptr [esp + 0xec]
    58f33e: fstp qword ptr [esp + 0x28]
    58f342: mov ecx, 0xabe890
    58f347: call 0x65c780
    58f34c: mov dword ptr [esp + 0xf4], eax
    58f353: mov dword ptr [esp + 0xf8], 0
    58f35e: fild qword ptr [esp + 0xf4]
    58f365: fmul qword ptr [esp + 0x28]
    58f369: fmul qword ptr [0x7ed898]
- 0x58fc02 bytes=e8f9622300 call 0x7c5f00 形态=[none] 前序(12条):
    58fbc4: mov dword ptr [esp + 0x1fc], edi
    58fbcb: mov dword ptr [esp + 0x200], edi
    58fbd2: call 0x5a7440
    58fbd7: test al, al
    58fbd9: je 0x58fc53
    58fbdb: xor esi, esi
    58fbdd: mov ecx, 0xabe890
    58fbe2: call 0x65c780
    58fbe7: mov dword ptr [esp + 0x104], eax
    58fbee: mov dword ptr [esp + 0x108], esi
    58fbf5: fild qword ptr [esp + 0x104]
    58fbfc: fmul qword ptr [0x7ed8b0]
- 0x58fceb bytes=e810622300 call 0x7c5f00 形态=[none] 前序(12条):
    58fca8: mov dword ptr [esp + 0x188], eax
    58fcaf: mov dword ptr [esp + 0x18c], edi
    58fcb6: mov dword ptr [esp + 0x190], edi
    58fcbd: call 0x5a7440
    58fcc2: test al, al
    58fcc4: je 0x58fd2a
    58fcc6: mov ecx, 0xabe890
    58fccb: call 0x65c780
    58fcd0: mov dword ptr [esp + 0xe4], eax
    58fcd7: mov dword ptr [esp + 0xe8], esi
    58fcde: fild qword ptr [esp + 0xe4]
    58fce5: fmul qword ptr [0x7ed8b0]
- 0x590033 bytes=e8c85e2300 call 0x7c5f00 形态=[none] 前序(12条):
    58fff5: mov dword ptr [esp + 0x17c], ebx
    58fffc: mov dword ptr [esp + 0x180], ebp
    590003: call 0x5a7440
    590008: test al, al
    59000a: je 0x590085
    59000c: xor esi, esi
    59000e: mov ecx, 0xabe890
    590013: call 0x65c780
    590018: mov dword ptr [esp + 0xfc], eax
    59001f: mov dword ptr [esp + 0x100], esi
    590026: fild qword ptr [esp + 0xfc]
    59002d: fmul qword ptr [0x7ed8b0]
- 0x59011c bytes=e8df5d2300 call 0x7c5f00 形态=[none] 前序(12条):
    5900d9: lea ecx, [esp + 0x194]
    5900e0: mov dword ptr [esp + 0x19c], ebx
    5900e7: mov dword ptr [esp + 0x1a0], ebp
    5900ee: call 0x5a7440
    5900f3: test al, al
    5900f5: je 0x59015e
    5900f7: mov ecx, 0xabe890
    5900fc: call 0x65c780
    590101: mov dword ptr [esp + 0x10c], eax
    590108: mov dword ptr [esp + 0x110], esi
    59010f: fild qword ptr [esp + 0x10c]
    590116: fmul qword ptr [0x7ed8b0]
- 0x5907ae bytes=e84d572300 call 0x7c5f00 形态=[none] 前序(12条):
    59077a: jle 0x590941
    590780: mov ecx, dword ptr [esi + 0x10]
    590783: mov eax, dword ptr [ebp + 0x10]
    590786: cmp ecx, eax
    590788: je 0x590941
    59078e: mov dword ptr [esp + 0x14], ebx
    590792: mov ecx, 0xabe890
    590797: call 0x65c780
    59079c: mov dword ptr [esp + 0x2c], eax
    5907a0: mov dword ptr [esp + 0x30], ebx
    5907a4: fild qword ptr [esp + 0x2c]
    5907a8: fmul qword ptr [0x7ed8b8]
- 0x5907e2 bytes=e819572300 call 0x7c5f00 形态=[fadd] 前序(12条):
    5907ae: call 0x7c5f00
    5907b3: cmp eax, 0x64
    5907b6: ja 0x590792
    5907b8: cmp eax, dword ptr [0xabe044]
    5907be: jge 0x5907f6
    5907c0: mov ecx, 0xabe890
    5907c5: call 0x65c780
    5907ca: mov dword ptr [esp + 0x34], eax
    5907ce: mov dword ptr [esp + 0x38], ebx
    5907d2: fild qword ptr [esp + 0x34]
    5907d6: fmul qword ptr [0x7ed8b0]
    5907dc: fadd qword ptr [0x7e1718]
- 0x5908ad bytes=e84e562300 call 0x7c5f00 形态=[fstp] 前序(12条):
    590879: dec esi
    59087a: lea ecx, [esi + 1]
    59087d: mov dword ptr [esp + 0x3c], ecx
    590881: fild qword ptr [esp + 0x3c]
    590885: fstp qword ptr [esp + 0x4c]
    590889: mov ecx, 0xabe890
    59088e: call 0x65c780
    590893: mov dword ptr [esp + 0x44], eax
    590897: mov dword ptr [esp + 0x48], 0
    59089f: fild qword ptr [esp + 0x44]
    5908a3: fmul qword ptr [esp + 0x4c]
    5908a7: fmul qword ptr [0x7ed898]
- 0x590bce bytes=e82d532300 call 0x7c5f00 形态=[none] 前序(12条):
    590b95: inc word ptr [esp + 0x16]
    590b9a: inc word ptr [esp + 0x26]
    590b9f: test bl, 8
    590ba2: je 0x590bae
    590ba4: dec word ptr [esp + 0x26]
    590ba9: dec word ptr [esp + 0x16]
    590bae: mov ecx, 0xabe890
    590bb3: call 0x65c780
    590bb8: mov dword ptr [esp + 0x18], eax
    590bbc: mov dword ptr [esp + 0x1c], 0
    590bc4: fild qword ptr [esp + 0x18]
    590bc8: fmul qword ptr [0x7ed8b0]
- 0x590bfd bytes=e8fe522300 call 0x7c5f00 形态=[none] 前序(12条):
    590bc4: fild qword ptr [esp + 0x18]
    590bc8: fmul qword ptr [0x7ed8b0]
    590bce: call 0x7c5f00
    590bd3: cmp eax, 1
    590bd6: ja 0x590bae
    590bd8: add word ptr [esp + 0x14], ax
    590bdd: mov ecx, 0xabe890
    590be2: call 0x65c780
    590be7: mov dword ptr [esp + 0x18], eax
    590beb: mov dword ptr [esp + 0x1c], 0
    590bf3: fild qword ptr [esp + 0x18]
    590bf7: fmul qword ptr [0x7ed8b0]
- 0x590c9b bytes=e860522300 call 0x7c5f00 形态=[none] 前序(12条):
    590c62: inc word ptr [esp + 0x26]
    590c67: inc word ptr [esp + 0x16]
    590c6c: test bl, 8
    590c6f: je 0x590c7b
    590c71: dec word ptr [esp + 0x16]
    590c76: dec word ptr [esp + 0x26]
    590c7b: mov ecx, 0xabe890
    590c80: call 0x65c780
    590c85: mov dword ptr [esp + 0x18], eax
    590c89: mov dword ptr [esp + 0x1c], 0
    590c91: fild qword ptr [esp + 0x18]
    590c95: fmul qword ptr [0x7ed8b0]
- 0x590ccb bytes=e830522300 call 0x7c5f00 形态=[none] 前序(12条):
    590c95: fmul qword ptr [0x7ed8b0]
    590c9b: call 0x7c5f00
    590ca0: cmp eax, 1
    590ca3: ja 0x590c7b
    590ca5: dec eax
    590ca6: add word ptr [esp + 0x14], ax
    590cab: mov ecx, 0xabe890
    590cb0: call 0x65c780
    590cb5: mov dword ptr [esp + 0x18], eax
    590cb9: mov dword ptr [esp + 0x1c], 0
    590cc1: fild qword ptr [esp + 0x18]
    590cc5: fmul qword ptr [0x7ed8b0]
- 0x590d6a bytes=e891512300 call 0x7c5f00 形态=[none] 前序(12条):
    590d31: inc word ptr [esp + 0x24]
    590d36: inc word ptr [esp + 0x14]
    590d3b: test bl, 2
    590d3e: je 0x590d4a
    590d40: dec word ptr [esp + 0x14]
    590d45: dec word ptr [esp + 0x24]
    590d4a: mov ecx, 0xabe890
    590d4f: call 0x65c780
    590d54: mov dword ptr [esp + 0x18], eax
    590d58: mov dword ptr [esp + 0x1c], 0
    590d60: fild qword ptr [esp + 0x18]
    590d64: fmul qword ptr [0x7ed8b0]
- 0x590d99 bytes=e862512300 call 0x7c5f00 形态=[none] 前序(12条):
    590d60: fild qword ptr [esp + 0x18]
    590d64: fmul qword ptr [0x7ed8b0]
    590d6a: call 0x7c5f00
    590d6f: cmp eax, 1
    590d72: ja 0x590d4a
    590d74: add word ptr [esp + 0x16], ax
    590d79: mov ecx, 0xabe890
    590d7e: call 0x65c780
    590d83: mov dword ptr [esp + 0x18], eax
    590d87: mov dword ptr [esp + 0x1c], 0
    590d8f: fild qword ptr [esp + 0x18]
    590d93: fmul qword ptr [0x7ed8b0]
- 0x590e37 bytes=e8c4502300 call 0x7c5f00 形态=[none] 前序(12条):
    590dfe: inc word ptr [esp + 0x14]
    590e03: inc word ptr [esp + 0x24]
    590e08: test bl, 2
    590e0b: je 0x590e17
    590e0d: dec word ptr [esp + 0x24]
    590e12: dec word ptr [esp + 0x14]
    590e17: mov ecx, 0xabe890
    590e1c: call 0x65c780
    590e21: mov dword ptr [esp + 0x18], eax
    590e25: mov dword ptr [esp + 0x1c], 0
    590e2d: fild qword ptr [esp + 0x18]
    590e31: fmul qword ptr [0x7ed8b0]
- 0x590e67 bytes=e894502300 call 0x7c5f00 形态=[none] 前序(12条):
    590e31: fmul qword ptr [0x7ed8b0]
    590e37: call 0x7c5f00
    590e3c: cmp eax, 1
    590e3f: ja 0x590e17
    590e41: dec eax
    590e42: add word ptr [esp + 0x16], ax
    590e47: mov ecx, 0xabe890
    590e4c: call 0x65c780
    590e51: mov dword ptr [esp + 0x18], eax
    590e55: mov dword ptr [esp + 0x1c], 0
    590e5d: fild qword ptr [esp + 0x18]
    590e61: fmul qword ptr [0x7ed8b0]
- 0x590ff5 bytes=e8064f2300 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    590fce: nop 
    590fcf: nop 
    590fd0: sub esp, 0x18
    590fd3: fld qword ptr [0x7ed6e0]
    590fd9: fsub qword ptr [0x7ed6d8]
    590fdf: fld dword ptr [0x7e2ac8]
    590fe5: fsub dword ptr [esp + 0x28]
    590fe9: push ebx
    590fea: push ebp
    590feb: fmulp st(1)
    590fed: mov ebp, ecx
    590fef: fadd qword ptr [0x7ed6d8]
- 0x5914c4 bytes=e8374a2300 call 0x7c5f00 形态=[none] 前序(12条):
    59148c: mov ebp, dword ptr [esp + 0x30]
    591490: xor eax, eax
    591492: cmp ebp, eax
    591494: mov word ptr [esp + 0x28], ax
    591499: mov word ptr [esp + 0x2a], ax
    59149e: je 0x59163b
    5914a4: mov ecx, 0xabe890
    5914a9: call 0x65c780
    5914ae: mov dword ptr [esp + 0x4c], eax
    5914b2: mov dword ptr [esp + 0x50], 0
    5914ba: fild qword ptr [esp + 0x4c]
    5914be: fmul qword ptr [0x7ed8b0]
- 0x591ace bytes=e82d442300 call 0x7c5f00 形态=[none] 前序(12条):
    591a9a: mov esi, dword ptr [esp + 0x20]
    591a9e: xor ebx, ebx
    591aa0: cmp esi, ebx
    591aa2: mov word ptr [esp + 0x34], bx
    591aa7: mov word ptr [esp + 0x36], bx
    591aac: je 0x591c5b
    591ab2: mov ecx, 0xabe890
    591ab7: call 0x65c780
    591abc: mov dword ptr [esp + 0x4c], eax
    591ac0: mov dword ptr [esp + 0x50], ebx
    591ac4: fild qword ptr [esp + 0x4c]
    591ac8: fmul qword ptr [0x7ed8b0]
- 0x5921a6 bytes=e8553d2300 call 0x7c5f00 形态=[none] 前序(12条):
    59216e: mov esi, dword ptr [esp + 0x30]
    592172: xor eax, eax
    592174: cmp esi, eax
    592176: mov word ptr [esp + 0x28], ax
    59217b: mov word ptr [esp + 0x2a], ax
    592180: je 0x59232b
    592186: mov ecx, 0xabe890
    59218b: call 0x65c780
    592190: mov dword ptr [esp + 0x54], eax
    592194: mov dword ptr [esp + 0x58], 0
    59219c: fild qword ptr [esp + 0x54]
    5921a0: fmul qword ptr [0x7ed8b0]
- 0x592854 bytes=e8a7362300 call 0x7c5f00 形态=[none] 前序(12条):
    592820: mov esi, dword ptr [esp + 0x28]
    592824: xor ebx, ebx
    592826: cmp esi, ebx
    592828: mov word ptr [esp + 0x30], bx
    59282d: mov word ptr [esp + 0x32], bx
    592832: je 0x5929d1
    592838: mov ecx, 0xabe890
    59283d: call 0x65c780
    592842: mov dword ptr [esp + 0x48], eax
    592846: mov dword ptr [esp + 0x4c], ebx
    59284a: fild qword ptr [esp + 0x48]
    59284e: fmul qword ptr [0x7ed8b0]
- 0x5948e9 bytes=e812162300 call 0x7c5f00 形态=[none] 前序(12条):
    5948ac: mov dword ptr [esp + 0x54], edx
    5948b0: mov dword ptr [esp + 0x58], esi
    5948b4: call 0x42fcb0
    5948b9: mov dword ptr [esp + 0x54], 0x7e3890
    5948c1: mov dword ptr [esp + 0x68], 0xa
    5948c9: mov dword ptr [esp + 0x64], ebp
    5948cd: mov ecx, 0xabe890
    5948d2: call 0x65c780
    5948d7: mov dword ptr [esp + 0x14], eax
    5948db: mov dword ptr [esp + 0x18], ebp
    5948df: fild qword ptr [esp + 0x14]
    5948e3: fmul qword ptr [0x7ed8c0]
- 0x594955 bytes=e8a6152300 call 0x7c5f00 形态=[fstp] 前序(12条):
    594925: dec esi
    594926: lea ecx, [esi + 1]
    594929: mov dword ptr [esp + 0x1c], ecx
    59492d: fild qword ptr [esp + 0x1c]
    594931: fstp qword ptr [esp + 0x2c]
    594935: mov ecx, 0xabe890
    59493a: call 0x65c780
    59493f: mov dword ptr [esp + 0x24], eax
    594943: mov dword ptr [esp + 0x28], ebp
    594947: fild qword ptr [esp + 0x24]
    59494b: fmul qword ptr [esp + 0x2c]
    59494f: fmul qword ptr [0x7ed898]
- 0x594b9b bytes=e860132300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    594b73: push edi
    594b74: xor edi, edi
    594b76: mov dword ptr [esp + 0x44], edi
    594b7a: mov dword ptr [esp + 0x48], edi
    594b7e: fmul qword ptr [0x7ed8d0]
    594b84: fld qword ptr [0x7ed8c8]
    594b8a: fcomp st(1)
    594b8c: fnstsw ax
    594b8e: test ah, 0x41
    594b91: jne 0x594b9b
    594b93: fstp st(0)
    594b95: fld qword ptr [0x7ed8c8]
- 0x594e3b bytes=e8c0102300 call 0x7c5f00 形态=[fadd] 前序(12条):
    594e14: dec eax
    594e15: cmp esi, eax
    594e17: mov dword ptr [esp + 0x1c], ebx
    594e1b: jne 0x594e25
    594e1d: mov eax, dword ptr [esp + 0x14]
    594e21: sub eax, ebp
    594e23: jmp 0x594e40
    594e25: fild dword ptr [esp + 0x1c]
    594e29: fidiv dword ptr [esp + 0x10]
    594e2d: fimul dword ptr [esp + 0x14]
    594e31: fadd qword ptr [0x7e1738]
    594e37: fisub dword ptr [esp + 0x18]
- 0x594f8d bytes=e86e0f2300 call 0x7c5f00 形态=[fadd] 前序(12条):
    594f50: push esi
    594f51: mov esi, dword ptr [ecx + 0x20]
    594f54: push edi
    594f55: fmul qword ptr [0x7e3808]
    594f5b: mov dword ptr [esp + 0x24], esi
    594f5f: mov dword ptr [esp + 0x38], 0
    594f67: mov dword ptr [esp + 0x3c], 0xbff00000
    594f6f: mov dword ptr [esp + 0x28], 0xffffffff
    594f77: fmul qword ptr [0x7ed8d8]
    594f7d: fidiv dword ptr [0xabe028]
    594f83: fadd qword ptr [0x7e1708]
    594f89: fimul dword ptr [esp + 0x24]
- 0x595485 bytes=e8760a2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    595451: dec esi
    595452: lea ecx, [esi + 1]
    595455: mov dword ptr [esp + 0x28], ecx
    595459: fild qword ptr [esp + 0x28]
    59545d: fstp qword ptr [esp + 0x38]
    595461: mov ecx, 0xabe890
    595466: call 0x65c780
    59546b: mov dword ptr [esp + 0x28], eax
    59546f: mov dword ptr [esp + 0x2c], 0
    595477: fild qword ptr [esp + 0x28]
    59547b: fmul qword ptr [esp + 0x38]
    59547f: fmul qword ptr [0x7ed898]
- 0x5954fa bytes=e8010a2300 call 0x7c5f00 形态=[fstp] 前序(12条):
    5954c7: mov dword ptr [esp + 0x34], edi
    5954cb: lea eax, [esi + 1]
    5954ce: mov dword ptr [esp + 0x30], eax
    5954d2: fild qword ptr [esp + 0x30]
    5954d6: fstp qword ptr [esp + 0x28]
    5954da: mov ecx, 0xabe890
    5954df: call 0x65c780
    5954e4: mov dword ptr [esp + 0x38], eax
    5954e8: mov dword ptr [esp + 0x3c], edi
    5954ec: fild qword ptr [esp + 0x38]
    5954f0: fmul qword ptr [esp + 0x28]
    5954f4: fmul qword ptr [0x7ed898]
- 0x598082 bytes=e879de2200 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    59804e: mov dword ptr [esp + 0xc], edi
    598052: fstp qword ptr [esp + 0x10]
    598056: fild qword ptr [esp + 8]
    59805a: fstp qword ptr [esp + 0x18]
    59805e: mov ecx, 0xabe890
    598063: call 0x65c780
    598068: mov dword ptr [esp + 8], eax
    59806c: mov dword ptr [esp + 0xc], edi
    598070: fild qword ptr [esp + 8]
    598074: fmul qword ptr [esp + 0x10]
    598078: fmul qword ptr [0x7ed898]
    59807e: fadd qword ptr [esp + 0x18]
- 0x5996fb bytes=e800c82200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    5996c9: fld dword ptr [esp + 0x10]
    5996cd: jmp 0x5996db
    5996cf: fld qword ptr [0x7e5190]
    5996d5: jmp 0x5996db
    5996d7: fld dword ptr [esp + 0x10]
    5996db: fild dword ptr [esi*4 + 0x7ed634]
    5996e2: fld dword ptr [0x7e2ac8]
    5996e8: fsub dword ptr [esp + 0x14]
    5996ec: fmulp st(1)
    5996ee: fild dword ptr [esi*4 + 0x7ed650]
    5996f5: fmul dword ptr [esp + 0x14]
    5996f9: faddp st(1)
- 0x599722 bytes=e8d9c72200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    5996ee: fild dword ptr [esi*4 + 0x7ed650]
    5996f5: fmul dword ptr [esp + 0x14]
    5996f9: faddp st(1)
    5996fb: call 0x7c5f00
    599700: mov dword ptr [edi + 0x180], eax
    599706: fild dword ptr [esi*4 + 0x7ed66c]
    59970d: fld dword ptr [0x7e2ac8]
    599713: fsub st(2)
    599715: fmulp st(1)
    599717: fild dword ptr [esi*4 + 0x7ed688]
    59971e: fmul st(2)
    599720: faddp st(1)
- 0x59a909 bytes=e8f2b52200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59a8ee: nop 
    59a8ef: nop 
    59a8f0: sub esp, 0x74
    59a8f3: fild dword ptr [esp + 0x7c]
    59a8f7: push ebx
    59a8f8: push ebp
    59a8f9: push esi
    59a8fa: push edi
    59a8fb: sub esp, 8
    59a8fe: fstp qword ptr [esp]
    59a901: call 0x4cac40
    59a906: add esp, 8
- 0x59ab21 bytes=e8dab32200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59aae6: mov dword ptr [esp + 0x2c], 0
    59aaee: lea edx, [esi + 1]
    59aaf1: mov dword ptr [esp + 0x28], edx
    59aaf5: fild qword ptr [esp + 0x28]
    59aaf9: fstp qword ptr [esp + 0x4c]
    59aafd: mov ecx, 0xabe890
    59ab02: call 0x65c780
    59ab07: mov dword ptr [esp + 0x44], eax
    59ab0b: mov dword ptr [esp + 0x48], 0
    59ab13: fild qword ptr [esp + 0x44]
    59ab17: fmul qword ptr [esp + 0x4c]
    59ab1b: fmul qword ptr [0x7ed898]
- 0x59ad94 bytes=e867b12200 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    59ad5e: mov dword ptr [esp + 0x18], esi
    59ad62: mov dword ptr [esp + 0x1c], edi
    59ad66: fild qword ptr [esp + 0x18]
    59ad6a: fstp qword ptr [esp + 0x20]
    59ad6e: mov ecx, 0xabe890
    59ad73: call 0x65c780
    59ad78: mov dword ptr [esp + 0x18], eax
    59ad7c: mov dword ptr [esp + 0x1c], edi
    59ad80: fild qword ptr [esp + 0x18]
    59ad84: fmul qword ptr [esp + 0x20]
    59ad88: fmul qword ptr [0x7ed898]
    59ad8e: fadd qword ptr [0x7e1718]
- 0x59ae97 bytes=e864b02200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59ae68: mov edi, dword ptr [esp + 0x30]
    59ae6c: mov ecx, esi
    59ae6e: mov dword ptr [esp + 0x20], eax
    59ae72: imul ecx, edi
    59ae75: fild qword ptr [esp + 0x20]
    59ae79: fmul qword ptr [0x7ed898]
    59ae7f: fmul qword ptr [0x7e8ae8]
    59ae85: fadd qword ptr [0x7ed990]
    59ae8b: shl ecx, 1
    59ae8d: mov dword ptr [esp + 0x14], ecx
    59ae91: fild dword ptr [esp + 0x14]
    59ae95: fmulp st(1)
- 0x59b011 bytes=e8eaae2200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    59afd9: mov dword ptr [esp + 0x30], esi
    59afdd: mov dword ptr [esp + 0x34], esi
    59afe1: fsubr qword ptr [0x7e1718]
    59afe7: fld qword ptr [0x7ed728]
    59afed: fsub qword ptr [0x7ed720]
    59aff3: fmulp st(1)
    59aff5: fadd qword ptr [0x7ed720]
    59affb: fstp qword ptr [esp + 0x38]
    59afff: fild dword ptr [esp + 0x1c]
    59b003: fst qword ptr [esp + 0x40]
    59b007: fmul qword ptr [0x7ed730]
    59b00d: fmul qword ptr [esp + 0x38]
- 0x59b0ed bytes=e80eae2200 call 0x7c5f00 形态=[fld] 前序(12条):
    59b0bb: mov dword ptr [esp + 0x4c], ecx
    59b0bf: test ah, 1
    59b0c2: mov dword ptr [esp + 0x50], edx
    59b0c6: mov dword ptr [esp + 0x54], esi
    59b0ca: je 0x59b1f5
    59b0d0: jmp 0x59b0d6
    59b0d2: mov edi, dword ptr [esp + 0x20]
    59b0d6: cmp dword ptr [esp + 0x18], 0x64
    59b0db: jge 0x59b1f5
    59b0e1: fld qword ptr [esp + 0x38]
    59b0e5: fsub qword ptr [esp + 0x30]
    59b0e9: fmul qword ptr [esp + 0x40]
- 0x59b26b bytes=e890ac2200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    59b22e: mov dword ptr [esp + 0x24], ebp
    59b232: fmul qword ptr [0x7e3808]
    59b238: fsubr qword ptr [0x7e1718]
    59b23e: fld qword ptr [0x7ed748]
    59b244: fsub qword ptr [0x7ed740]
    59b24a: fmulp st(1)
    59b24c: fadd qword ptr [0x7ed740]
    59b252: fstp qword ptr [esp + 0x68]
    59b256: fild dword ptr [esp + 0x10]
    59b25a: fst qword ptr [esp + 0xa8]
    59b261: fmul qword ptr [0x7ed750]
    59b267: fmul qword ptr [esp + 0x68]
- 0x59b4d9 bytes=e822aa2200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    59b4a1: fstp qword ptr [esp + 0xb8]
    59b4a8: fstp st(0)
    59b4aa: fld qword ptr [0x7e2800]
    59b4b0: fcomp qword ptr [esp + 0x68]
    59b4b4: fnstsw ax
    59b4b6: test ah, 1
    59b4b9: je 0x59b6ad
    59b4bf: cmp dword ptr [esp + 0x24], 0x64
    59b4c4: jge 0x59b6ad
    59b4ca: fld qword ptr [esp + 0x68]
    59b4ce: fsub qword ptr [esp + 0x70]
    59b4d2: fmul qword ptr [esp + 0xa8]
- 0x59b659 bytes=e8a2a82200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59b632: mov dword ptr [esp + 0x18], eax
    59b636: movsx eax, word ptr [esi]
    59b639: fild dword ptr [esp + 0x18]
    59b63d: sub eax, edx
    59b63f: fmul qword ptr [esp + 0xa0]
    59b646: cdq 
    59b647: xor eax, edx
    59b649: sub eax, edx
    59b64b: mov dword ptr [esp + 0x18], eax
    59b64f: fild dword ptr [esp + 0x18]
    59b653: fmul qword ptr [esp + 0x40]
    59b657: faddp st(1)
- 0x59b862 bytes=e899a62200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59b830: lea esi, [ecx - 1]
    59b833: lea edx, [esi + 1]
    59b836: mov dword ptr [esp + 0x14], edx
    59b83a: fild qword ptr [esp + 0x14]
    59b83e: fstp qword ptr [esp + 0x24]
    59b842: mov ecx, 0xabe890
    59b847: call 0x65c780
    59b84c: mov dword ptr [esp + 0x1c], eax
    59b850: mov dword ptr [esp + 0x20], ebx
    59b854: fild qword ptr [esp + 0x1c]
    59b858: fmul qword ptr [esp + 0x24]
    59b85c: fmul qword ptr [0x7ed898]
- 0x59bcd3 bytes=e828a22200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59bc97: lea ebx, [edx - 1]
    59bc9a: lea eax, [ebx + 1]
    59bc9d: mov dword ptr [esp + 0x70], eax
    59bca1: fild qword ptr [esp + 0x70]
    59bca5: fstp qword ptr [esp + 0x88]
    59bcac: mov ecx, 0xabe890
    59bcb1: call 0x65c780
    59bcb6: mov dword ptr [esp + 0x68], eax
    59bcba: mov dword ptr [esp + 0x6c], 0
    59bcc2: fild qword ptr [esp + 0x68]
    59bcc6: fmul qword ptr [esp + 0x88]
    59bccd: fmul qword ptr [0x7ed898]
- 0x59bd28 bytes=e8d3a12200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59bcec: lea ebx, [ecx - 1]
    59bcef: lea edx, [ebx + 1]
    59bcf2: mov dword ptr [esp + 0x48], edx
    59bcf6: fild qword ptr [esp + 0x48]
    59bcfa: fstp qword ptr [esp + 0x88]
    59bd01: mov ecx, 0xabe890
    59bd06: call 0x65c780
    59bd0b: mov dword ptr [esp + 0x40], eax
    59bd0f: mov dword ptr [esp + 0x44], 0
    59bd17: fild qword ptr [esp + 0x40]
    59bd1b: fmul qword ptr [esp + 0x88]
    59bd22: fmul qword ptr [0x7ed898]
- 0x59c15e bytes=e89d9d2200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59c133: lea ecx, [esp + 0x2c]
    59c137: push eax
    59c138: push ecx
    59c139: mov ecx, dword ptr [esp + 0x2c]
    59c13d: call 0x59bab0
    59c142: test al, al
    59c144: je 0x59c2a2
    59c14a: fld qword ptr [esp + 0x68]
    59c14e: mov ebx, dword ptr [esp + 0x40]
    59c152: mov edx, dword ptr [esp + 0x18]
    59c156: fadd qword ptr [0x7e1738]
    59c15c: mov dword ptr [ebx], edx
- 0x59c172 bytes=e8899d2200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59c13d: call 0x59bab0
    59c142: test al, al
    59c144: je 0x59c2a2
    59c14a: fld qword ptr [esp + 0x68]
    59c14e: mov ebx, dword ptr [esp + 0x40]
    59c152: mov edx, dword ptr [esp + 0x18]
    59c156: fadd qword ptr [0x7e1738]
    59c15c: mov dword ptr [ebx], edx
    59c15e: call 0x7c5f00
    59c163: fld qword ptr [esp + 0x70]
    59c167: fadd qword ptr [0x7e1738]
    59c16d: mov word ptr [esp + 0x34], ax
- 0x59c6fc bytes=e8ff972200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59c6bf: jne 0x59c79c
    59c6c5: cmp dword ptr [eax + 0x38], ecx
    59c6c8: jne 0x59c79c
    59c6ce: cmp byte ptr [eax + 0x11a], bl
    59c6d4: jne 0x59c79c
    59c6da: mov ecx, 0xabe890
    59c6df: call 0x65c780
    59c6e4: mov dword ptr [esp + 0x10], eax
    59c6e8: mov dword ptr [esp + 0x14], ebx
    59c6ec: fild qword ptr [esp + 0x10]
    59c6f0: fmul qword ptr [0x7ed9e8]
    59c6f6: fadd qword ptr [0x7e1718]
- 0x59c72b bytes=e8d0972200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59c6f6: fadd qword ptr [0x7e1718]
    59c6fc: call 0x7c5f00
    59c701: cmp eax, 0xa
    59c704: ja 0x59c6da
    59c706: cmp eax, 1
    59c709: je 0x59c79c
    59c70f: mov ecx, 0xabe890
    59c714: call 0x65c780
    59c719: mov dword ptr [esp + 0x18], eax
    59c71d: mov dword ptr [esp + 0x1c], ebx
    59c721: fild qword ptr [esp + 0x18]
    59c725: fmul qword ptr [0x7ed9e0]
- 0x59c7b8 bytes=e843972200 call 0x7c5f00 形态=[none] 前序(12条):
    59c78a: mov ecx, dword ptr [0xaa0738]
    59c790: push -1
    59c792: push eax
    59c793: add ecx, edi
    59c795: call 0x5a6c10
    59c79a: jmp 0x59c7dd
    59c79c: mov ecx, 0xabe890
    59c7a1: call 0x65c780
    59c7a6: mov dword ptr [esp + 0x20], eax
    59c7aa: mov dword ptr [esp + 0x24], ebx
    59c7ae: fild qword ptr [esp + 0x20]
    59c7b2: fmul qword ptr [0x7ed9d8]
- 0x59c95e bytes=e89d952200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59c92d: push edi
    59c92e: mov eax, dword ptr [ebx + 0x4c]
    59c931: mov dword ptr [esp + 0x14], ebx
    59c935: test eax, eax
    59c937: mov byte ptr [esp + 0x13], 1
    59c93c: mov dword ptr [esp + 0x50], eax
    59c940: je 0x59c963
    59c942: fild dword ptr [ebx + 0x184]
    59c948: fimul dword ptr [ebx + 0x180]
    59c94e: fimul dword ptr [esp + 0x50]
    59c952: fmul qword ptr [0x7ed9f8]
    59c958: fadd qword ptr [0x7e2ac0]
- 0x59cb3f bytes=e8bc932200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59cb09: lea ebx, [eax - 1]
    59cb0c: lea ecx, [ebx + 1]
    59cb0f: mov dword ptr [esp + 0x3c], ecx
    59cb13: fild qword ptr [esp + 0x3c]
    59cb17: fstp qword ptr [esp + 0x68]
    59cb1b: mov ecx, 0xabe890
    59cb20: call 0x65c780
    59cb25: mov dword ptr [esp + 0x34], eax
    59cb29: mov dword ptr [esp + 0x38], 0
    59cb31: fild qword ptr [esp + 0x34]
    59cb35: fmul qword ptr [esp + 0x68]
    59cb39: fmul qword ptr [0x7ed898]
- 0x59cb8e bytes=e86d932200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59cb58: lea ebx, [edx - 1]
    59cb5b: lea eax, [ebx + 1]
    59cb5e: mov dword ptr [esp + 0x2c], eax
    59cb62: fild qword ptr [esp + 0x2c]
    59cb66: fstp qword ptr [esp + 0x68]
    59cb6a: mov ecx, 0xabe890
    59cb6f: call 0x65c780
    59cb74: mov dword ptr [esp + 0x1c], eax
    59cb78: mov dword ptr [esp + 0x20], 0
    59cb80: fild qword ptr [esp + 0x1c]
    59cb84: fmul qword ptr [esp + 0x68]
    59cb88: fmul qword ptr [0x7ed898]
- 0x59cd76 bytes=e885912200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59cd4e: fadd qword ptr [esp + 0x58]
    59cd52: fst qword ptr [esp + 0x50]
    59cd56: fcomp qword ptr [0x7ed9f0]
    59cd5c: fnstsw ax
    59cd5e: test ah, 1
    59cd61: jne 0x59cd40
    59cd63: fld qword ptr [esp + 0x50]
    59cd67: fcomp qword ptr [esp + 0x48]
    59cd6b: fnstsw ax
    59cd6d: test ah, 0x41
    59cd70: je 0x59cd40
    59cd72: fld qword ptr [esp + 0x50]
- 0x59d46a bytes=e8918a2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    59d440: push ecx
    59d441: mov eax, dword ptr [ecx + 0x4c]
    59d444: test eax, eax
    59d446: mov dword ptr [esp], eax
    59d44a: jne 0x59d44e
    59d44c: pop ecx
    59d44d: ret 
    59d44e: fild dword ptr [ecx + 0x184]
    59d454: fimul dword ptr [ecx + 0x180]
    59d45a: fimul dword ptr [esp]
    59d45e: fmul qword ptr [0x7ed9f8]
    59d464: fadd qword ptr [0x7e2ac0]
- 0x59d5d6 bytes=e825892200 call 0x7c5f00 形态=[none] 前序(12条):
    59d5a2: mov word ptr [esp + 0x28], dx
    59d5a7: add eax, ecx
    59d5a9: mov word ptr [esp + 0x2a], ax
    59d5ae: mov edx, dword ptr [esp + 0x28]
    59d5b2: add edx, -2
    59d5b5: mov word ptr [esp + 0x60], dx
    59d5ba: mov ecx, 0xabe890
    59d5bf: call 0x65c780
    59d5c4: mov dword ptr [esp + 0x18], eax
    59d5c8: mov dword ptr [esp + 0x1c], ebx
    59d5cc: fild qword ptr [esp + 0x18]
    59d5d0: fmul qword ptr [0x7eda38]
- 0x59d625 bytes=e8d6882200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59d5ed: lea edi, [eax - 1]
    59d5f0: lea ecx, [edi + 1]
    59d5f3: mov dword ptr [esp + 0x18], ecx
    59d5f7: fild qword ptr [esp + 0x18]
    59d5fb: fstp qword ptr [esp + 0x90]
    59d602: mov ecx, 0xabe890
    59d607: call 0x65c780
    59d60c: mov dword ptr [esp + 0x18], eax
    59d610: mov dword ptr [esp + 0x1c], ebx
    59d614: fild qword ptr [esp + 0x18]
    59d618: fmul qword ptr [esp + 0x90]
    59d61f: fmul qword ptr [0x7ed898]
- 0x59d672 bytes=e889882200 call 0x7c5f00 形态=[fstp] 前序(12条):
    59d63a: lea edi, [edx - 1]
    59d63d: lea eax, [edi + 1]
    59d640: mov dword ptr [esp + 0x18], eax
    59d644: fild qword ptr [esp + 0x18]
    59d648: fstp qword ptr [esp + 0x90]
    59d64f: mov ecx, 0xabe890
    59d654: call 0x65c780
    59d659: mov dword ptr [esp + 0x18], eax
    59d65d: mov dword ptr [esp + 0x1c], ebx
    59d661: fild qword ptr [esp + 0x18]
    59d665: fmul qword ptr [esp + 0x90]
    59d66c: fmul qword ptr [0x7ed898]
- 0x59d86c bytes=e88f862200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    59d83e: jg 0x59e627
    59d844: mov edx, dword ptr [esp + 0x3c]
    59d848: mov dword ptr [esp + 0x14], edi
    59d84c: fild dword ptr [edx + 0x4c]
    59d84f: fmul qword ptr [0x7eda20]
    59d855: fld qword ptr [0x7e1718]
    59d85b: fcomp st(1)
    59d85d: fnstsw ax
    59d85f: test ah, 0x41
    59d862: jne 0x59d86c
    59d864: fstp st(0)
    59d866: fld qword ptr [0x7e1718]
- 0x59d8af bytes=e84c862200 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    59d873: mov dword ptr [esp + 0x1c], edi
    59d877: mov dword ptr [esp + 0x18], esi
    59d87b: fild qword ptr [esp + 0x18]
    59d87f: fstp qword ptr [esp + 0x90]
    59d886: mov ecx, 0xabe890
    59d88b: call 0x65c780
    59d890: mov dword ptr [esp + 0x18], eax
    59d894: mov dword ptr [esp + 0x1c], edi
    59d898: fild qword ptr [esp + 0x18]
    59d89c: fmul qword ptr [esp + 0x90]
    59d8a3: fmul qword ptr [0x7ed898]
    59d8a9: fadd qword ptr [0x7e1718]
- 0x59d8cd bytes=e82e862200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59d898: fild qword ptr [esp + 0x18]
    59d89c: fmul qword ptr [esp + 0x90]
    59d8a3: fmul qword ptr [0x7ed898]
    59d8a9: fadd qword ptr [0x7e1718]
    59d8af: call 0x7c5f00
    59d8b4: cmp eax, esi
    59d8b6: ja 0x59d886
    59d8b8: mov dword ptr [esp + 0x18], eax
    59d8bc: mov dword ptr [esp + 0x1c], edi
    59d8c0: fild qword ptr [esp + 0x18]
    59d8c4: fst qword ptr [esp + 0x98]
    59d8cb: fld st(0)
- 0x59d919 bytes=e8e2852200 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    59d8e3: fstp qword ptr [esp + 0x120]
    59d8ea: fxch st(1)
    59d8ec: fsub st(1)
    59d8ee: fstp qword ptr [esp + 0xd0]
    59d8f5: fstp st(0)
    59d8f7: mov ecx, 0xabe890
    59d8fc: call 0x65c780
    59d901: mov dword ptr [esp + 0x18], eax
    59d905: mov dword ptr [esp + 0x1c], edi
    59d909: fild qword ptr [esp + 0x18]
    59d90d: fmul qword ptr [0x7eda18]
    59d913: fadd qword ptr [0x7eda10]
- 0x59d9b0 bytes=e84b852200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    59d963: fstp qword ptr [esp + 0xb0]
    59d96a: fild dword ptr [esp + 0x50]
    59d96e: fadd qword ptr [0x7e1738]
    59d974: fstp qword ptr [esp + 0xc0]
    59d97b: fld qword ptr [esp + 0xb8]
    59d982: fadd qword ptr [0x7e2820]
    59d988: fstp qword ptr [esp + 0x128]
    59d98f: fld qword ptr [esp + 0xb8]
    59d996: fsub qword ptr [0x7e2820]
    59d99c: fstp qword ptr [esp + 0x118]
    59d9a3: fld qword ptr [0x7e1718]
    59d9a9: fld qword ptr [esp + 0xb0]
- 0x59d9bf bytes=e83c852200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    59d974: fstp qword ptr [esp + 0xc0]
    59d97b: fld qword ptr [esp + 0xb8]
    59d982: fadd qword ptr [0x7e2820]
    59d988: fstp qword ptr [esp + 0x128]
    59d98f: fld qword ptr [esp + 0xb8]
    59d996: fsub qword ptr [0x7e2820]
    59d99c: fstp qword ptr [esp + 0x118]
    59d9a3: fld qword ptr [0x7e1718]
    59d9a9: fld qword ptr [esp + 0xb0]
    59d9b0: call 0x7c5f00
    59d9b5: fld qword ptr [esp + 0xc0]
    59d9bc: mov si, ax
- 0x59da42 bytes=e8b9842200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    59da17: push esi
    59da18: push edi
    59da19: fstp st(0)
    59da1b: call 0x4cad00
    59da20: fstp qword ptr [esp + 0x88]
    59da27: push esi
    59da28: push edi
    59da29: call 0x4cacb0
    59da2e: fstp qword ptr [esp + 0x50]
    59da32: fld qword ptr [esp + 0xa8]
    59da39: fadd qword ptr [0x7e1738]
    59da3f: add esp, 0x10
- 0x59dabd bytes=e83e842200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    59da78: fsub qword ptr [esp + 0x100]
    59da7f: fstp qword ptr [esp + 0x68]
    59da83: fmul qword ptr [esp + 0x80]
    59da8a: fmul qword ptr [0x7e1738]
    59da90: fstp qword ptr [esp + 0x110]
    59da97: fld qword ptr [esp + 0xc0]
    59da9e: fsub qword ptr [esp + 0x110]
    59daa5: fstp qword ptr [esp + 0x30]
    59daa9: jle 0x59dc7d
    59daaf: mov esi, dword ptr [0xabed10]
    59dab5: mov dword ptr [esp + 0x78], eax
    59dab9: fld qword ptr [esp + 0x68]
- 0x59dac9 bytes=e832842200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    59da8a: fmul qword ptr [0x7e1738]
    59da90: fstp qword ptr [esp + 0x110]
    59da97: fld qword ptr [esp + 0xc0]
    59da9e: fsub qword ptr [esp + 0x110]
    59daa5: fstp qword ptr [esp + 0x30]
    59daa9: jle 0x59dc7d
    59daaf: mov esi, dword ptr [0xabed10]
    59dab5: mov dword ptr [esp + 0x78], eax
    59dab9: fld qword ptr [esp + 0x68]
    59dabd: call 0x7c5f00
    59dac2: fld qword ptr [esp + 0x30]
    59dac6: mov di, ax
- 0x59dc25 bytes=e8d6822200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59dbed: mov word ptr [esp + 0xd2], bx
    59dbf5: call 0x5657a0
    59dbfa: mov ecx, dword ptr [0xaa0738]
    59dc00: mov byte ptr [eax + 0x11a], 0
    59dc07: mov dword ptr [eax + 0x38], ecx
    59dc0a: mov esi, dword ptr [0xabed10]
    59dc10: jmp 0x59dc17
    59dc12: mov byte ptr [esp + 0xf], 0
    59dc17: mov ebx, dword ptr [esp + 0x3c]
    59dc1b: fld qword ptr [esp + 0x68]
    59dc1f: fadd qword ptr [esp + 0x40]
    59dc23: fld st(0)
- 0x59dc30 bytes=e8cb822200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59dc00: mov byte ptr [eax + 0x11a], 0
    59dc07: mov dword ptr [eax + 0x38], ecx
    59dc0a: mov esi, dword ptr [0xabed10]
    59dc10: jmp 0x59dc17
    59dc12: mov byte ptr [esp + 0xf], 0
    59dc17: mov ebx, dword ptr [esp + 0x3c]
    59dc1b: fld qword ptr [esp + 0x68]
    59dc1f: fadd qword ptr [esp + 0x40]
    59dc23: fld st(0)
    59dc25: call 0x7c5f00
    59dc2a: fld qword ptr [esp + 0x68]
    59dc2e: mov edi, eax
- 0x59dc4b bytes=e8b0822200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59dc1f: fadd qword ptr [esp + 0x40]
    59dc23: fld st(0)
    59dc25: call 0x7c5f00
    59dc2a: fld qword ptr [esp + 0x68]
    59dc2e: mov edi, eax
    59dc30: call 0x7c5f00
    59dc35: cmp eax, edi
    59dc37: je 0x59dc3e
    59dc39: mov byte ptr [esp + 0x13], 0
    59dc3e: fld qword ptr [esp + 0x30]
    59dc42: fadd qword ptr [esp + 0x80]
    59dc49: fld st(0)
- 0x59dc56 bytes=e8a5822200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59dc2a: fld qword ptr [esp + 0x68]
    59dc2e: mov edi, eax
    59dc30: call 0x7c5f00
    59dc35: cmp eax, edi
    59dc37: je 0x59dc3e
    59dc39: mov byte ptr [esp + 0x13], 0
    59dc3e: fld qword ptr [esp + 0x30]
    59dc42: fadd qword ptr [esp + 0x80]
    59dc49: fld st(0)
    59dc4b: call 0x7c5f00
    59dc50: fld qword ptr [esp + 0x30]
    59dc54: mov edi, eax
- 0x59dcd9 bytes=e822822200 call 0x7c5f00 形态=[fld] 前序(12条):
    59dca4: test al, al
    59dca6: jne 0x59de18
    59dcac: mov al, byte ptr [esp + 0x13]
    59dcb0: test al, al
    59dcb2: jne 0x59dcc0
    59dcb4: mov al, byte ptr [esp + 0x10]
    59dcb8: test al, al
    59dcba: je 0x59de18
    59dcc0: cmp dword ptr [esp + 0x4c], 1
    59dcc5: jge 0x59de18
    59dccb: fld qword ptr [esp + 0x88]
    59dcd2: fsub qword ptr [esp + 0xb8]
- 0x59dd6b bytes=e890812200 call 0x7c5f00 形态=[fld] 前序(12条):
    59dd42: jmp 0x59dd5e
    59dd44: fld qword ptr [esp + 0x40]
    59dd48: fcomp qword ptr [0x7e2800]
    59dd4e: fnstsw ax
    59dd50: test ah, 0x41
    59dd53: jne 0x59dd59
    59dd55: xor esi, esi
    59dd57: jmp 0x59dd5e
    59dd59: mov esi, 4
    59dd5e: fld qword ptr [esp + 0x68]
    59dd62: fsub qword ptr [esp + 0x40]
    59dd66: mov byte ptr [esp + 0x10], 0
- 0x59dd83 bytes=e878812200 call 0x7c5f00 形态=[fld] 前序(12条):
    59dd50: test ah, 0x41
    59dd53: jne 0x59dd59
    59dd55: xor esi, esi
    59dd57: jmp 0x59dd5e
    59dd59: mov esi, 4
    59dd5e: fld qword ptr [esp + 0x68]
    59dd62: fsub qword ptr [esp + 0x40]
    59dd66: mov byte ptr [esp + 0x10], 0
    59dd6b: call 0x7c5f00
    59dd70: fld qword ptr [esp + 0x30]
    59dd74: fsub qword ptr [esp + 0x80]
    59dd7b: mov word ptr [esp + 0xe0], ax
- 0x59dd9e bytes=e85d812200 call 0x7c5f00 形态=[fld] 前序(12条):
    59dd59: mov esi, 4
    59dd5e: fld qword ptr [esp + 0x68]
    59dd62: fsub qword ptr [esp + 0x40]
    59dd66: mov byte ptr [esp + 0x10], 0
    59dd6b: call 0x7c5f00
    59dd70: fld qword ptr [esp + 0x30]
    59dd74: fsub qword ptr [esp + 0x80]
    59dd7b: mov word ptr [esp + 0xe0], ax
    59dd83: call 0x7c5f00
    59dd88: fld qword ptr [esp + 0xb0]
    59dd8f: fsub qword ptr [esp + 0x100]
    59dd96: mov word ptr [esp + 0xe2], ax
- 0x59ddb9 bytes=e842812200 call 0x7c5f00 形态=[fld] 前序(12条):
    59dd6b: call 0x7c5f00
    59dd70: fld qword ptr [esp + 0x30]
    59dd74: fsub qword ptr [esp + 0x80]
    59dd7b: mov word ptr [esp + 0xe0], ax
    59dd83: call 0x7c5f00
    59dd88: fld qword ptr [esp + 0xb0]
    59dd8f: fsub qword ptr [esp + 0x100]
    59dd96: mov word ptr [esp + 0xe2], ax
    59dd9e: call 0x7c5f00
    59dda3: fld qword ptr [esp + 0xc0]
    59ddaa: fsub qword ptr [esp + 0x110]
    59ddb1: mov word ptr [esp + 0xa0], ax
- 0x59df72 bytes=e8897f2200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    59df49: fadd qword ptr [esp + 0x40]
    59df4d: fst qword ptr [esp + 0x78]
    59df51: fcomp qword ptr [esp + 0x80]
    59df58: fnstsw ax
    59df5a: test ah, 1
    59df5d: jne 0x59df38
    59df5f: fld qword ptr [esp + 0x78]
    59df63: fcomp qword ptr [esp + 0x58]
    59df67: fnstsw ax
    59df69: test ah, 0x41
    59df6c: je 0x59df38
    59df6e: fld qword ptr [esp + 0x68]
- 0x59df80 bytes=e87b7f2200 call 0x7c5f00 形态=[fld] 前序(12条):
    59df58: fnstsw ax
    59df5a: test ah, 1
    59df5d: jne 0x59df38
    59df5f: fld qword ptr [esp + 0x78]
    59df63: fcomp qword ptr [esp + 0x58]
    59df67: fnstsw ax
    59df69: test ah, 0x41
    59df6c: je 0x59df38
    59df6e: fld qword ptr [esp + 0x68]
    59df72: call 0x7c5f00
    59df77: fld qword ptr [esp + 0x30]
    59df7b: mov word ptr [esp + 0x50], ax
- 0x59e1c8 bytes=e8337d2200 call 0x7c5f00 形态=[fld] 前序(12条):
    59e197: fnstsw ax
    59e199: test ah, 1
    59e19c: je 0x59d9a9
    59e1a2: mov esi, dword ptr [0xabed04]
    59e1a8: cmp dword ptr [esp + 0x14], 0x28
    59e1ad: jge 0x59e1b4
    59e1af: mov byte ptr [esp + 0xf], 0
    59e1b4: fcomp qword ptr [0x7e44e8]
    59e1ba: fnstsw ax
    59e1bc: test ah, 1
    59e1bf: je 0x59e239
    59e1c1: fld qword ptr [esp + 0xb0]
- 0x59e1dc bytes=e81f7d2200 call 0x7c5f00 形态=[fld] 前序(12条):
    59e1a8: cmp dword ptr [esp + 0x14], 0x28
    59e1ad: jge 0x59e1b4
    59e1af: mov byte ptr [esp + 0xf], 0
    59e1b4: fcomp qword ptr [0x7e44e8]
    59e1ba: fnstsw ax
    59e1bc: test ah, 1
    59e1bf: je 0x59e239
    59e1c1: fld qword ptr [esp + 0xb0]
    59e1c8: call 0x7c5f00
    59e1cd: fld qword ptr [esp + 0xc0]
    59e1d4: mov di, ax
    59e1d7: mov word ptr [esp + 0x58], di
- 0x59eb6f bytes=e88c732200 call 0x7c5f00 形态=[none] 前序(12条):
    59eb32: sub edx, edi
    59eb34: cmp edx, eax
    59eb36: jge 0x59ec27
    59eb3c: cmp ecx, dword ptr [0xabed08]
    59eb42: jg 0x59ec27
    59eb48: xor esi, esi
    59eb4a: mov ecx, 0xabe890
    59eb4f: call 0x65c780
    59eb54: mov dword ptr [esp + 0x88], eax
    59eb5b: mov dword ptr [esp + 0x8c], esi
    59eb62: fild qword ptr [esp + 0x88]
    59eb69: fmul qword ptr [0x7eda40]
- 0x59ebcc bytes=e82f732200 call 0x7c5f00 形态=[none] 前序(12条):
    59eb8d: lea esi, [eax + ecx]
    59eb90: push edx
    59eb91: mov ecx, 0x87f7e8
    59eb96: mov word ptr [esp + 0x38], bp
    59eb9b: call 0x5657a0
    59eba0: mov dword ptr [eax + 0x38], esi
    59eba3: mov ecx, 0xabe890
    59eba8: call 0x65c780
    59ebad: mov dword ptr [esp + 0x80], eax
    59ebb4: mov dword ptr [esp + 0x84], 0
    59ebbf: fild qword ptr [esp + 0x80]
    59ebc6: fmul qword ptr [0x7eda38]
- 0x59edef bytes=e80c712200 call 0x7c5f00 形态=[none] 前序(12条):
    59edb2: sub edx, edi
    59edb4: cmp edx, ecx
    59edb6: jge 0x59eea8
    59edbc: cmp eax, dword ptr [0xabed08]
    59edc2: jg 0x59eea8
    59edc8: xor esi, esi
    59edca: mov ecx, 0xabe890
    59edcf: call 0x65c780
    59edd4: mov dword ptr [esp + 0x88], eax
    59eddb: mov dword ptr [esp + 0x8c], esi
    59ede2: fild qword ptr [esp + 0x88]
    59ede9: fmul qword ptr [0x7eda40]
- 0x59ee4c bytes=e8af702200 call 0x7c5f00 形态=[none] 前序(12条):
    59ee0d: lea esi, [eax + ecx]
    59ee10: push edx
    59ee11: mov ecx, 0x87f7e8
    59ee16: mov word ptr [esp + 0x14], bp
    59ee1b: call 0x5657a0
    59ee20: mov dword ptr [eax + 0x38], esi
    59ee23: mov ecx, 0xabe890
    59ee28: call 0x65c780
    59ee2d: mov dword ptr [esp + 0x80], eax
    59ee34: mov dword ptr [esp + 0x84], 0
    59ee3f: fild qword ptr [esp + 0x80]
    59ee46: fmul qword ptr [0x7eda38]
- 0x5a0c74 bytes=e887522200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5a0c46: fyl2x 
    5a0c48: fld qword ptr [0x7e1718]
    5a0c4e: fcomp st(1)
    5a0c50: fnstsw ax
    5a0c52: test ah, 0x41
    5a0c55: jne 0x5a0c5f
    5a0c57: fstp st(0)
    5a0c59: fld qword ptr [0x7e1718]
    5a0c5f: fdivr qword ptr [0x7e1718]
    5a0c65: fmul dword ptr [ebp + 0xc]
    5a0c68: fdivr dword ptr [0x7e2ac8]
    5a0c6e: fmul dword ptr [0x7e5168]
- 0x5a0cb9 bytes=e842522200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a0c86: lea eax, [edi + 1]
    5a0c89: mov dword ptr [esp + 0x44], ebx
    5a0c8d: mov dword ptr [esp + 0x40], eax
    5a0c91: fild qword ptr [esp + 0x40]
    5a0c95: fstp qword ptr [esp + 0x50]
    5a0c99: mov ecx, 0xabe890
    5a0c9e: call 0x65c780
    5a0ca3: mov dword ptr [esp + 0x40], eax
    5a0ca7: mov dword ptr [esp + 0x44], ebx
    5a0cab: fild qword ptr [esp + 0x40]
    5a0caf: fmul qword ptr [esp + 0x50]
    5a0cb3: fmul qword ptr [0x7ed898]
- 0x5a139f bytes=e85c4b2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a1366: ja 0x5a1766
    5a136c: xor edx, edx
    5a136e: mov dl, byte ptr [ecx + 0x5a17cc]
    5a1374: jmp dword ptr [edx*4 + 0x5a1778]
    5a137b: xor esi, esi
    5a137d: mov ecx, 0xabe890
    5a1382: call 0x65c780
    5a1387: mov dword ptr [esp + 4], eax
    5a138b: mov dword ptr [esp + 8], esi
    5a138f: fild qword ptr [esp + 4]
    5a1393: fmul qword ptr [0x7ed8b0]
    5a1399: fadd qword ptr [0x7e1718]
- 0x5a13d9 bytes=e8224b2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a13af: add eax, 4
    5a13b2: add eax, ecx
    5a13b4: pop esi
    5a13b5: add esp, 8
    5a13b8: ret 4
    5a13bb: xor esi, esi
    5a13bd: mov ecx, 0xabe890
    5a13c2: call 0x65c780
    5a13c7: mov dword ptr [esp + 4], eax
    5a13cb: mov dword ptr [esp + 8], esi
    5a13cf: fild qword ptr [esp + 4]
    5a13d3: fmul qword ptr [0x7ed8b0]
- 0x5a1414 bytes=e8e74a2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a13e9: lea eax, [eax + eax + 4]
    5a13ed: add eax, ecx
    5a13ef: pop esi
    5a13f0: add esp, 8
    5a13f3: ret 4
    5a13f6: xor esi, esi
    5a13f8: mov ecx, 0xabe890
    5a13fd: call 0x65c780
    5a1402: mov dword ptr [esp + 4], eax
    5a1406: mov dword ptr [esp + 8], esi
    5a140a: fild qword ptr [esp + 4]
    5a140e: fmul qword ptr [0x7ed8b0]
- 0x5a1454 bytes=e8a74a2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a1427: add eax, ecx
    5a1429: pop esi
    5a142a: add esp, 8
    5a142d: ret 4
    5a1430: xor esi, esi
    5a1432: mov ecx, 0xabe890
    5a1437: call 0x65c780
    5a143c: mov dword ptr [esp + 4], eax
    5a1440: mov dword ptr [esp + 8], esi
    5a1444: fild qword ptr [esp + 4]
    5a1448: fmul qword ptr [0x7ed8b0]
    5a144e: fadd qword ptr [0x7e1718]
- 0x5a148e bytes=e86d4a2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1464: add eax, 8
    5a1467: add eax, ecx
    5a1469: pop esi
    5a146a: add esp, 8
    5a146d: ret 4
    5a1470: xor esi, esi
    5a1472: mov ecx, 0xabe890
    5a1477: call 0x65c780
    5a147c: mov dword ptr [esp + 4], eax
    5a1480: mov dword ptr [esp + 8], esi
    5a1484: fild qword ptr [esp + 4]
    5a1488: fmul qword ptr [0x7ed8b0]
- 0x5a14c9 bytes=e8324a2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a149e: lea eax, [eax + eax + 8]
    5a14a2: add eax, ecx
    5a14a4: pop esi
    5a14a5: add esp, 8
    5a14a8: ret 4
    5a14ab: xor esi, esi
    5a14ad: mov ecx, 0xabe890
    5a14b2: call 0x65c780
    5a14b7: mov dword ptr [esp + 4], eax
    5a14bb: mov dword ptr [esp + 8], esi
    5a14bf: fild qword ptr [esp + 4]
    5a14c3: fmul qword ptr [0x7ed8b0]
- 0x5a1509 bytes=e8f2492200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a14dc: add eax, ecx
    5a14de: pop esi
    5a14df: add esp, 8
    5a14e2: ret 4
    5a14e5: xor esi, esi
    5a14e7: mov ecx, 0xabe890
    5a14ec: call 0x65c780
    5a14f1: mov dword ptr [esp + 4], eax
    5a14f5: mov dword ptr [esp + 8], esi
    5a14f9: fild qword ptr [esp + 4]
    5a14fd: fmul qword ptr [0x7ed8b0]
    5a1503: fadd qword ptr [0x7e1718]
- 0x5a1543 bytes=e8b8492200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1519: add eax, 0xb
    5a151c: add eax, ecx
    5a151e: pop esi
    5a151f: add esp, 8
    5a1522: ret 4
    5a1525: xor esi, esi
    5a1527: mov ecx, 0xabe890
    5a152c: call 0x65c780
    5a1531: mov dword ptr [esp + 4], eax
    5a1535: mov dword ptr [esp + 8], esi
    5a1539: fild qword ptr [esp + 4]
    5a153d: fmul qword ptr [0x7ed8b0]
- 0x5a157e bytes=e87d492200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1553: lea eax, [eax + eax + 0xb]
    5a1557: add eax, ecx
    5a1559: pop esi
    5a155a: add esp, 8
    5a155d: ret 4
    5a1560: xor esi, esi
    5a1562: mov ecx, 0xabe890
    5a1567: call 0x65c780
    5a156c: mov dword ptr [esp + 4], eax
    5a1570: mov dword ptr [esp + 8], esi
    5a1574: fild qword ptr [esp + 4]
    5a1578: fmul qword ptr [0x7ed8b0]
- 0x5a15be bytes=e83d492200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a1591: add eax, ecx
    5a1593: pop esi
    5a1594: add esp, 8
    5a1597: ret 4
    5a159a: xor esi, esi
    5a159c: mov ecx, 0xabe890
    5a15a1: call 0x65c780
    5a15a6: mov dword ptr [esp + 4], eax
    5a15aa: mov dword ptr [esp + 8], esi
    5a15ae: fild qword ptr [esp + 4]
    5a15b2: fmul qword ptr [0x7ed8b0]
    5a15b8: fadd qword ptr [0x7e1718]
- 0x5a15f8 bytes=e803492200 call 0x7c5f00 形态=[none] 前序(12条):
    5a15ce: add eax, 0xe
    5a15d1: add eax, ecx
    5a15d3: pop esi
    5a15d4: add esp, 8
    5a15d7: ret 4
    5a15da: xor esi, esi
    5a15dc: mov ecx, 0xabe890
    5a15e1: call 0x65c780
    5a15e6: mov dword ptr [esp + 4], eax
    5a15ea: mov dword ptr [esp + 8], esi
    5a15ee: fild qword ptr [esp + 4]
    5a15f2: fmul qword ptr [0x7ed8b0]
- 0x5a1633 bytes=e8c8482200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1608: lea eax, [eax + eax + 0xe]
    5a160c: add eax, ecx
    5a160e: pop esi
    5a160f: add esp, 8
    5a1612: ret 4
    5a1615: xor esi, esi
    5a1617: mov ecx, 0xabe890
    5a161c: call 0x65c780
    5a1621: mov dword ptr [esp + 4], eax
    5a1625: mov dword ptr [esp + 8], esi
    5a1629: fild qword ptr [esp + 4]
    5a162d: fmul qword ptr [0x7ed8b0]
- 0x5a1673 bytes=e888482200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a1646: add eax, ecx
    5a1648: pop esi
    5a1649: add esp, 8
    5a164c: ret 4
    5a164f: xor esi, esi
    5a1651: mov ecx, 0xabe890
    5a1656: call 0x65c780
    5a165b: mov dword ptr [esp + 4], eax
    5a165f: mov dword ptr [esp + 8], esi
    5a1663: fild qword ptr [esp + 4]
    5a1667: fmul qword ptr [0x7ed8b0]
    5a166d: fadd qword ptr [0x7e1718]
- 0x5a16ad bytes=e84e482200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1683: add eax, 0x16
    5a1686: add eax, ecx
    5a1688: pop esi
    5a1689: add esp, 8
    5a168c: ret 4
    5a168f: xor esi, esi
    5a1691: mov ecx, 0xabe890
    5a1696: call 0x65c780
    5a169b: mov dword ptr [esp + 4], eax
    5a169f: mov dword ptr [esp + 8], esi
    5a16a3: fild qword ptr [esp + 4]
    5a16a7: fmul qword ptr [0x7ed8b0]
- 0x5a16e8 bytes=e813482200 call 0x7c5f00 形态=[none] 前序(12条):
    5a16bd: lea eax, [eax + eax + 0x16]
    5a16c1: add eax, ecx
    5a16c3: pop esi
    5a16c4: add esp, 8
    5a16c7: ret 4
    5a16ca: xor esi, esi
    5a16cc: mov ecx, 0xabe890
    5a16d1: call 0x65c780
    5a16d6: mov dword ptr [esp + 4], eax
    5a16da: mov dword ptr [esp + 8], esi
    5a16de: fild qword ptr [esp + 4]
    5a16e2: fmul qword ptr [0x7ed8b0]
- 0x5a1a9b bytes=e860442200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1a61: cmp eax, 0x83
    5a1a66: jne 0x5a1c49
    5a1a6c: mov ecx, ebp
    5a1a6e: call 0x486380
    5a1a73: test al, al
    5a1a75: je 0x5a1c49
    5a1a7b: mov ecx, 0xabe890
    5a1a80: call 0x65c780
    5a1a85: mov dword ptr [esp + 0x18], eax
    5a1a89: mov dword ptr [esp + 0x1c], 0
    5a1a91: fild qword ptr [esp + 0x18]
    5a1a95: fmul qword ptr [0x7ed8b0]
- 0x5a1b4c bytes=e8af432200 call 0x7c5f00 形态=[none] 前序(12条):
    5a1b14: cmp eax, 0x38
    5a1b17: jne 0x5a1c49
    5a1b1d: mov ecx, edi
    5a1b1f: call 0x486380
    5a1b24: test al, al
    5a1b26: je 0x5a1c49
    5a1b2c: mov ecx, 0xabe890
    5a1b31: call 0x65c780
    5a1b36: mov dword ptr [esp + 0x20], eax
    5a1b3a: mov dword ptr [esp + 0x24], 0
    5a1b42: fild qword ptr [esp + 0x20]
    5a1b46: fmul qword ptr [0x7ed8b0]
- 0x5a24b4 bytes=e8473a2200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a2484: dec esi
    5a2485: lea edx, [esi + 1]
    5a2488: mov dword ptr [esp + 0x68], edx
    5a248c: fild qword ptr [esp + 0x68]
    5a2490: fstp qword ptr [esp + 0x38]
    5a2494: mov ecx, 0xabe890
    5a2499: call 0x65c780
    5a249e: mov dword ptr [esp + 0x70], eax
    5a24a2: mov dword ptr [esp + 0x74], ebx
    5a24a6: fild qword ptr [esp + 0x70]
    5a24aa: fmul qword ptr [esp + 0x38]
    5a24ae: fmul qword ptr [0x7ed898]
- 0x5a252f bytes=e8cc392200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5a250b: add edx, ecx
    5a250d: mov dword ptr [esp + 0x40], edx
    5a2511: fild dword ptr [esp + 0x40]
    5a2515: fstp qword ptr [esp]
    5a2518: call 0x4cac40
    5a251d: fild dword ptr [esp + 0x28]
    5a2521: fld st(1)
    5a2523: add esp, 8
    5a2526: fcompp 
    5a2528: fnstsw ax
    5a252a: test ah, 1
    5a252d: je 0x5a253e
- 0x5a2575 bytes=e886392200 call 0x7c5f00 形态=[none] 前序(12条):
    5a2546: jl 0x5a24e8
    5a2548: mov esi, dword ptr [esp + 0x1c]
    5a254c: mov eax, dword ptr [esi + 0x2bc]
    5a2552: mov edx, dword ptr [esi + 0x2c0]
    5a2558: fild dword ptr [esi + 0x54]
    5a255b: sub edx, eax
    5a255d: mov dword ptr [esp + 0x20], eax
    5a2561: mov dword ptr [esp + 0x38], edx
    5a2565: fmul qword ptr [0x7e3808]
    5a256b: fild dword ptr [esp + 0x38]
    5a256f: fmulp st(1)
    5a2571: fiadd dword ptr [esp + 0x20]
- 0x5a259e bytes=e85d392200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5a2575: call 0x7c5f00
    5a257a: fild dword ptr [edi + 0x20]
    5a257d: fld qword ptr [0x7e1738]
    5a2583: mov dword ptr [esp + 0x38], eax
    5a2587: fcomp st(1)
    5a2589: fnstsw ax
    5a258b: test ah, 0x41
    5a258e: jne 0x5a2598
    5a2590: fstp st(0)
    5a2592: fld qword ptr [0x7e1738]
    5a2598: fild dword ptr [esp + 0x38]
    5a259c: fmul st(1)
- 0x5a2603 bytes=e8f8382200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    5a25d9: fst qword ptr [esp + 0x20]
    5a25dd: fcomp qword ptr [0x7eda88]
    5a25e3: fnstsw ax
    5a25e5: test ah, 1
    5a25e8: jne 0x5a25c9
    5a25ea: fld qword ptr [esp + 0x20]
    5a25ee: fcomp qword ptr [0x7e2ac0]
    5a25f4: fnstsw ax
    5a25f6: test ah, 0x41
    5a25f9: je 0x5a25c9
    5a25fb: fild dword ptr [esp + 0x38]
    5a25ff: fadd qword ptr [esp + 0x20]
- 0x5a2801 bytes=e8fa362200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a27d8: jne 0x5a27e1
    5a27da: mov byte ptr [esp + 0x30], 1
    5a27df: jmp 0x5a27e6
    5a27e1: mov byte ptr [esp + 0x30], 0
    5a27e6: xor esi, esi
    5a27e8: test ebx, ebx
    5a27ea: jle 0x5a2839
    5a27ec: mov ebp, dword ptr [esp + 0x18]
    5a27f0: mov ebx, dword ptr [esp + 0x30]
    5a27f4: fld qword ptr [edx + esi*8]
    5a27f7: fsub qword ptr [esp + 0x58]
    5a27fb: fmul qword ptr [0x7ed7b0]
- 0x5a2bb4 bytes=e847332200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a2b75: mov al, byte ptr [ebp + 0x14]
    5a2b78: mov dword ptr [esi], 0
    5a2b7e: test al, al
    5a2b80: mov dword ptr [esp + 0x24], 0
    5a2b88: jne 0x5a2c12
    5a2b8e: mov ecx, 0xabe890
    5a2b93: call 0x65c780
    5a2b98: mov dword ptr [esp + 0x54], eax
    5a2b9c: mov dword ptr [esp + 0x58], 0
    5a2ba4: fild qword ptr [esp + 0x54]
    5a2ba8: fmul qword ptr [0x7ed8c0]
    5a2bae: fadd qword ptr [0x7e1718]
- 0x5a2c38 bytes=e8c3322200 call 0x7c5f00 形态=[none] 前序(12条):
    5a2c04: push eax
    5a2c05: call 0x71bb90
    5a2c0a: mov edi, dword ptr [esp + 0x1c]
    5a2c0e: mov ecx, dword ptr [esp + 0x18]
    5a2c12: cmp dword ptr [ecx + 0x44], -1
    5a2c16: jne 0x5a2c51
    5a2c18: mov ecx, 0xabe890
    5a2c1d: call 0x65c780
    5a2c22: mov dword ptr [esp + 0x5c], eax
    5a2c26: mov dword ptr [esp + 0x60], 0
    5a2c2e: fild qword ptr [esp + 0x5c]
    5a2c32: fmul qword ptr [0x7eda90]
- 0x5a33af bytes=e84c2b2200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a3383: jne 0x5a2fc2
    5a3389: cmp ebx, edi
    5a338b: jle 0x5a33e8
    5a338d: mov eax, dword ptr [0xabed10]
    5a3392: fld qword ptr [edi + eax + 8]
    5a3396: fcomp qword ptr [0x7e2800]
    5a339c: lea esi, [edi + eax + 8]
    5a33a0: fld qword ptr [esi]
    5a33a2: fnstsw ax
    5a33a4: test ah, 1
    5a33a7: je 0x5a33be
    5a33a9: fsub qword ptr [0x7e1738]
- 0x5a33d3 bytes=e8282b2200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    5a33a7: je 0x5a33be
    5a33a9: fsub qword ptr [0x7e1738]
    5a33af: call 0x7c5f00
    5a33b4: mov dword ptr [esp + 0x24], eax
    5a33b8: fild dword ptr [esp + 0x24]
    5a33bc: jmp 0x5a33e0
    5a33be: fcomp qword ptr [0x7e2800]
    5a33c4: fnstsw ax
    5a33c6: test ah, 0x41
    5a33c9: jne 0x5a33e2
    5a33cb: fld qword ptr [esi]
    5a33cd: fadd qword ptr [0x7e1738]
- 0x5a366e bytes=e88d282200 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a363e: call 0x5657a0
    5a3643: mov edi, eax
    5a3645: movsx ecx, byte ptr [edi + 0x11b]
    5a364c: mov dword ptr [esp + 0x1c], ecx
    5a3650: mov ecx, edi
    5a3652: fild dword ptr [esp + 0x1c]
    5a3656: fadd qword ptr [esi + 8]
    5a3659: fstp qword ptr [esp + 0x20]
    5a365d: call 0x6b4100
    5a3662: mov dword ptr [esp + 0x1c], eax
    5a3666: fild dword ptr [esp + 0x1c]
    5a366a: fsubr qword ptr [esp + 0x20]
- 0x5a3b7a bytes=e881232200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a3b42: mov ecx, 0x87f7e8
    5a3b47: call 0x578350
    5a3b4c: mov ecx, 0x87f7e8
    5a3b51: call 0x578290
    5a3b56: mov edi, eax
    5a3b58: mov ecx, 0xabe890
    5a3b5d: call 0x65c780
    5a3b62: mov dword ptr [esp + 0x48], eax
    5a3b66: mov dword ptr [esp + 0x4c], ebx
    5a3b6a: fild qword ptr [esp + 0x48]
    5a3b6e: fmul qword ptr [0x7edad0]
    5a3b74: fadd qword ptr [0x7e44c8]
- 0x5a3baa bytes=e851232200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a3b74: fadd qword ptr [0x7e44c8]
    5a3b7a: call 0x7c5f00
    5a3b7f: cmp eax, 0x28
    5a3b82: mov dword ptr [esp + 0x1c], eax
    5a3b86: ja 0x5a3b58
    5a3b88: mov ecx, 0xabe890
    5a3b8d: call 0x65c780
    5a3b92: mov dword ptr [esp + 0x48], eax
    5a3b96: mov dword ptr [esp + 0x4c], ebx
    5a3b9a: fild qword ptr [esp + 0x48]
    5a3b9e: fmul qword ptr [0x7edad0]
    5a3ba4: fadd qword ptr [0x7e44c8]
- 0x5a3bda bytes=e821232200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a3ba4: fadd qword ptr [0x7e44c8]
    5a3baa: call 0x7c5f00
    5a3baf: cmp eax, 0x28
    5a3bb2: mov dword ptr [esp + 0x14], eax
    5a3bb6: ja 0x5a3b88
    5a3bb8: mov ecx, 0xabe890
    5a3bbd: call 0x65c780
    5a3bc2: mov dword ptr [esp + 0x48], eax
    5a3bc6: mov dword ptr [esp + 0x4c], ebx
    5a3bca: fild qword ptr [esp + 0x48]
    5a3bce: fmul qword ptr [0x7edad0]
    5a3bd4: fadd qword ptr [0x7e44c8]
- 0x5a3d2e bytes=e8cd212200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a3d0a: fcomp qword ptr [0x7e3cc8]
    5a3d10: fnstsw ax
    5a3d12: test ah, 1
    5a3d15: jne 0x5a3cf4
    5a3d17: fld qword ptr [esp + 0x20]
    5a3d1b: fcomp qword ptr [0x7edac8]
    5a3d21: fnstsw ax
    5a3d23: test ah, 0x41
    5a3d26: je 0x5a3cf4
    5a3d28: fld qword ptr [esp + 0x20]
    5a3d2c: push ebx
    5a3d2d: push esi
- 0x5a3e09 bytes=e8f2202200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a3de5: fcomp qword ptr [0x7e3cc8]
    5a3deb: fnstsw ax
    5a3ded: test ah, 1
    5a3df0: jne 0x5a3dcf
    5a3df2: fld qword ptr [esp + 0x20]
    5a3df6: fcomp qword ptr [0x7edac8]
    5a3dfc: fnstsw ax
    5a3dfe: test ah, 0x41
    5a3e01: je 0x5a3dcf
    5a3e03: fld qword ptr [esp + 0x20]
    5a3e07: push ebx
    5a3e08: push esi
- 0x5a3ee5 bytes=e816202200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a3ec1: fcomp qword ptr [0x7e3cc8]
    5a3ec7: fnstsw ax
    5a3ec9: test ah, 1
    5a3ecc: jne 0x5a3eab
    5a3ece: fld qword ptr [esp + 0x20]
    5a3ed2: fcomp qword ptr [0x7edac8]
    5a3ed8: fnstsw ax
    5a3eda: test ah, 0x41
    5a3edd: je 0x5a3eab
    5a3edf: fld qword ptr [esp + 0x20]
    5a3ee3: push ebx
    5a3ee4: push esi
- 0x5a3f61 bytes=e89a1f2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a3f2e: call 0x47ca80
    5a3f33: mov ecx, 0x87f7e8
    5a3f38: call 0x578290
    5a3f3d: cmp eax, ebx
    5a3f3f: jne 0x5a3f2c
    5a3f41: fild dword ptr [esi + 0x64]
    5a3f44: fmul qword ptr [0x7e3860]
    5a3f4a: fadd qword ptr [0x7edac0]
    5a3f50: fild dword ptr [esi + 0x5c]
    5a3f53: fmul qword ptr [0x7e3808]
    5a3f59: fmulp st(1)
    5a3f5b: fimul dword ptr [esi + 0x2fc]
- 0x5a4089 bytes=e8721e2200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a4065: test ah, 1
    5a4068: jne 0x5a4043
    5a406a: fld qword ptr [esp + 0x40]
    5a406e: fcomp qword ptr [0x7eda10]
    5a4074: fnstsw ax
    5a4076: test ah, 0x41
    5a4079: je 0x5a4043
    5a407b: mov eax, dword ptr [esp + 0x4c]
    5a407f: mov ecx, dword ptr [esp + 0x48]
    5a4083: fld qword ptr [esp + 0x40]
    5a4087: push eax
    5a4088: push ecx
- 0x5a4110 bytes=e8eb1d2200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a40df: mov esi, edx
    5a40e1: lea ecx, [esi + 1]
    5a40e4: mov dword ptr [esp + 0x60], ecx
    5a40e8: fild qword ptr [esp + 0x60]
    5a40ec: fstp qword ptr [esp + 0x58]
    5a40f0: mov ecx, 0xabe890
    5a40f5: call 0x65c780
    5a40fa: mov dword ptr [esp + 0x60], eax
    5a40fe: mov dword ptr [esp + 0x64], ebx
    5a4102: fild qword ptr [esp + 0x60]
    5a4106: fmul qword ptr [esp + 0x58]
    5a410a: fmul qword ptr [0x7ed898]
- 0x5a4177 bytes=e8841d2200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a4144: lea edx, [edi + 1]
    5a4147: mov dword ptr [esp + 0x64], ebx
    5a414b: mov dword ptr [esp + 0x60], edx
    5a414f: fild qword ptr [esp + 0x60]
    5a4153: fstp qword ptr [esp + 0x40]
    5a4157: mov ecx, 0xabe890
    5a415c: call 0x65c780
    5a4161: mov dword ptr [esp + 0x58], eax
    5a4165: mov dword ptr [esp + 0x5c], ebx
    5a4169: fild qword ptr [esp + 0x58]
    5a416d: fmul qword ptr [esp + 0x40]
    5a4171: fmul qword ptr [0x7ed898]
- 0x5a41fa bytes=e8011d2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a41c9: cmp dword ptr [esi + 0x44], -1
    5a41cd: jne 0x5a4262
    5a41d3: mov ecx, esi
    5a41d5: call 0x486790
    5a41da: test al, al
    5a41dc: je 0x5a420b
    5a41de: mov ecx, 0xabe890
    5a41e3: call 0x65c780
    5a41e8: mov dword ptr [esp + 0x50], eax
    5a41ec: mov dword ptr [esp + 0x54], ebx
    5a41f0: fild qword ptr [esp + 0x50]
    5a41f4: fmul qword ptr [0x7edab0]
- 0x5a423d bytes=e8be1c2200 call 0x7c5f00 形态=[none] 前序(12条):
    5a4212: test al, al
    5a4214: jne 0x5a4221
    5a4216: mov ecx, esi
    5a4218: call 0x4867b0
    5a421d: test al, al
    5a421f: je 0x5a424f
    5a4221: mov ecx, 0xabe890
    5a4226: call 0x65c780
    5a422b: mov dword ptr [esp + 0x48], eax
    5a422f: mov dword ptr [esp + 0x4c], ebx
    5a4233: fild qword ptr [esp + 0x48]
    5a4237: fmul qword ptr [0x7edab0]
- 0x5a43c2 bytes=e8391b2200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a439e: fcomp qword ptr [0x7e3cc8]
    5a43a4: fnstsw ax
    5a43a6: test ah, 1
    5a43a9: jne 0x5a4384
    5a43ab: fld qword ptr [esp + 0x30]
    5a43af: fcomp qword ptr [0x7e1728]
    5a43b5: fnstsw ax
    5a43b7: test ah, 0x41
    5a43ba: je 0x5a4384
    5a43bc: fld qword ptr [esp + 0x30]
    5a43c0: push ebx
    5a43c1: push edi
- 0x5a443d bytes=e8be1a2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a440a: call 0x47ca80
    5a440f: mov ecx, 0x87f7e8
    5a4414: call 0x578290
    5a4419: cmp eax, ebx
    5a441b: jne 0x5a4408
    5a441d: fild dword ptr [edi + 0x64]
    5a4420: fmul qword ptr [0x7e3860]
    5a4426: fadd qword ptr [0x7edac0]
    5a442c: fild dword ptr [edi + 0x5c]
    5a442f: fmul qword ptr [0x7e3808]
    5a4435: fmulp st(1)
    5a4437: fimul dword ptr [edi + 0x2fc]
- 0x5a449d bytes=e85e1a2200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a446a: lea ecx, [edi + 1]
    5a446d: mov dword ptr [esp + 0x44], ebx
    5a4471: mov dword ptr [esp + 0x40], ecx
    5a4475: fild qword ptr [esp + 0x40]
    5a4479: fstp qword ptr [esp + 0x38]
    5a447d: mov ecx, 0xabe890
    5a4482: call 0x65c780
    5a4487: mov dword ptr [esp + 0x48], eax
    5a448b: mov dword ptr [esp + 0x4c], ebx
    5a448f: fild qword ptr [esp + 0x48]
    5a4493: fmul qword ptr [esp + 0x38]
    5a4497: fmul qword ptr [0x7ed898]
- 0x5a459b bytes=e860192200 call 0x7c5f00 形态=[fld] 前序(12条):
    5a4577: test ah, 1
    5a457a: jne 0x5a4555
    5a457c: fld qword ptr [esp + 0x38]
    5a4580: fcomp qword ptr [0x7eda10]
    5a4586: fnstsw ax
    5a4588: test ah, 0x41
    5a458b: je 0x5a4555
    5a458d: mov edx, dword ptr [esp + 0x34]
    5a4591: mov eax, dword ptr [esp + 0x30]
    5a4595: fld qword ptr [esp + 0x38]
    5a4599: push edx
    5a459a: push eax
- 0x5a483e bytes=e8bd162200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a4808: fmul qword ptr [0x7ed898]
    5a480e: fcomp qword ptr [ebp + 0x10]
    5a4811: fnstsw ax
    5a4813: test ah, 1
    5a4816: je 0x5a48b3
    5a481c: mov ecx, 0xabe890
    5a4821: call 0x65c780
    5a4826: mov dword ptr [esp + 0x44], eax
    5a482a: mov dword ptr [esp + 0x48], edi
    5a482e: fild qword ptr [esp + 0x44]
    5a4832: fmul qword ptr [0x7edad8]
    5a4838: fadd qword ptr [0x7e1718]
- 0x5a5042 bytes=e8b90e2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a5021: mov ebp, esp
    5a5023: and esp, 0xfffffff8
    5a5026: sub esp, 0x48
    5a5029: push ebx
    5a502a: mov ebx, ecx
    5a502c: push ebp
    5a502d: push esi
    5a502e: fild dword ptr [ebx + 0x60]
    5a5031: push edi
    5a5032: mov dword ptr [esp + 0x1c], ebx
    5a5036: fadd qword ptr [0x7edaf0]
    5a503c: fmul qword ptr [0x7e3d90]
- 0x5a52fb bytes=e8000c2200 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a52cf: mov ecx, 0xabdfb8
    5a52d4: call 0x5980c0
    5a52d9: fmul qword ptr [esp + 0x48]
    5a52dd: fadd qword ptr [esp + 0x30]
    5a52e1: fcom qword ptr [0x7e2ac0]
    5a52e7: fnstsw ax
    5a52e9: test ah, 1
    5a52ec: jne 0x5a52cd
    5a52ee: fcom qword ptr [0x7edae0]
    5a52f4: fnstsw ax
    5a52f6: test ah, 0x41
    5a52f9: je 0x5a52cd
- 0x5a59ac bytes=e84f052200 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a597c: dec esi
    5a597d: lea ecx, [esi + 1]
    5a5980: mov dword ptr [esp + 0x50], ecx
    5a5984: fild qword ptr [esp + 0x50]
    5a5988: fstp qword ptr [esp + 0x38]
    5a598c: mov ecx, 0xabe890
    5a5991: call 0x65c780
    5a5996: mov dword ptr [esp + 0x28], eax
    5a599a: mov dword ptr [esp + 0x2c], ebx
    5a599e: fild qword ptr [esp + 0x28]
    5a59a2: fmul qword ptr [esp + 0x38]
    5a59a6: fmul qword ptr [0x7ed898]
- 0x5a59db bytes=e820052200 call 0x7c5f00 形态=[none] 前序(12条):
    5a59ac: call 0x7c5f00
    5a59b1: cmp eax, esi
    5a59b3: ja 0x5a598c
    5a59b5: mov edx, dword ptr [edi + 4]
    5a59b8: mov eax, dword ptr [edx + eax*4]
    5a59bb: mov dword ptr [esp + 0x48], eax
    5a59bf: mov ecx, 0xabe890
    5a59c4: call 0x65c780
    5a59c9: mov dword ptr [esp + 0x20], eax
    5a59cd: mov dword ptr [esp + 0x24], ebx
    5a59d1: fild qword ptr [esp + 0x20]
    5a59d5: fmul qword ptr [0x7edaf8]
- 0x5a5c8a bytes=e871022200 call 0x7c5f00 形态=[none] 前序(12条):
    5a5c4c: mov dword ptr [esp + 0x80], eax
    5a5c53: mov dword ptr [esp + 0x88], 4
    5a5c5e: mov dword ptr [esp + 0x8c], edi
    5a5c65: call 0x5a7250
    5a5c6a: test al, al
    5a5c6c: je 0x5a5cc8
    5a5c6e: mov ecx, 0xabe890
    5a5c73: call 0x65c780
    5a5c78: mov dword ptr [esp + 0x10], eax
    5a5c7c: mov dword ptr [esp + 0x14], ebp
    5a5c80: fild qword ptr [esp + 0x10]
    5a5c84: fmul qword ptr [0x7ed8b0]
- 0x5a5d98 bytes=e863012200 call 0x7c5f00 形态=[none] 前序(12条):
    5a5d56: mov dword ptr [esp + 0x70], eax
    5a5d5a: mov dword ptr [esp + 0x78], 4
    5a5d62: mov dword ptr [esp + 0x7c], 3
    5a5d6a: call 0x5a7250
    5a5d6f: test al, al
    5a5d71: je 0x5a5db8
    5a5d73: mov ecx, 0xabe890
    5a5d78: call 0x65c780
    5a5d7d: mov dword ptr [esp + 0x8c], eax
    5a5d84: mov dword ptr [esp + 0x90], ebp
    5a5d8b: fild qword ptr [esp + 0x8c]
    5a5d92: fmul qword ptr [0x7ed8b0]
- 0x5a5f8e bytes=e86dff2100 call 0x7c5f00 形态=[none] 前序(12条):
    5a5f4c: lea ecx, [esp + 0xe8]
    5a5f53: mov dword ptr [esp + 0xf0], 3
    5a5f5e: mov dword ptr [esp + 0xf4], edi
    5a5f65: call 0x5a7250
    5a5f6a: test al, al
    5a5f6c: je 0x5a5ff8
    5a5f72: mov ecx, 0xabe890
    5a5f77: call 0x65c780
    5a5f7c: mov dword ptr [esp + 0x6c], eax
    5a5f80: mov dword ptr [esp + 0x70], ebp
    5a5f84: fild qword ptr [esp + 0x6c]
    5a5f88: fmul qword ptr [0x7ed8b0]
- 0x5a6487 bytes=e874fa2100 call 0x7c5f00 形态=[none] 前序(12条):
    5a6446: mov dword ptr [esp + 0x9c], eax
    5a644d: mov dword ptr [esp + 0xa0], edi
    5a6454: mov dword ptr [esp + 0xa4], 4
    5a645f: call 0x5a7250
    5a6464: test al, al
    5a6466: je 0x5a64ad
    5a6468: mov ecx, 0xabe890
    5a646d: call 0x65c780
    5a6472: mov dword ptr [esp + 0x7c], eax
    5a6476: mov dword ptr [esp + 0x80], ebp
    5a647d: fild qword ptr [esp + 0x7c]
    5a6481: fmul qword ptr [0x7ed8b0]
- 0x5a658d bytes=e86ef92100 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a6559: mov dword ptr [esp + 0x38], edi
    5a655d: fstp qword ptr [esp + 0x54]
    5a6561: fild qword ptr [esp + 0x34]
    5a6565: fstp qword ptr [esp + 0x4c]
    5a6569: mov ecx, 0xabe890
    5a656e: call 0x65c780
    5a6573: mov dword ptr [esp + 0x34], eax
    5a6577: mov dword ptr [esp + 0x38], edi
    5a657b: fild qword ptr [esp + 0x34]
    5a657f: fmul qword ptr [esp + 0x54]
    5a6583: fmul qword ptr [0x7ed898]
    5a6589: fadd qword ptr [esp + 0x4c]
- 0x5a6695 bytes=e866f82100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a6662: mov dword ptr [esp + 0x40], edi
    5a6666: lea eax, [esi + 1]
    5a6669: mov dword ptr [esp + 0x3c], eax
    5a666d: fild qword ptr [esp + 0x3c]
    5a6671: fstp qword ptr [esp + 0x34]
    5a6675: mov ecx, 0xabe890
    5a667a: call 0x65c780
    5a667f: mov dword ptr [esp + 0x44], eax
    5a6683: mov dword ptr [esp + 0x48], edi
    5a6687: fild qword ptr [esp + 0x44]
    5a668b: fmul qword ptr [esp + 0x34]
    5a668f: fmul qword ptr [0x7ed898]
- 0x5a673e bytes=e8bdf72100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a670e: dec esi
    5a670f: lea edx, [esi + 1]
    5a6712: mov dword ptr [esp + 0x4c], edx
    5a6716: fild qword ptr [esp + 0x4c]
    5a671a: fstp qword ptr [esp + 0x34]
    5a671e: mov ecx, 0xabe890
    5a6723: call 0x65c780
    5a6728: mov dword ptr [esp + 0x54], eax
    5a672c: mov dword ptr [esp + 0x58], edi
    5a6730: fild qword ptr [esp + 0x54]
    5a6734: fmul qword ptr [esp + 0x34]
    5a6738: fmul qword ptr [0x7ed898]
- 0x5a6962 bytes=e899f52100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a6931: mov ecx, eax
    5a6933: call 0x502d30
    5a6938: mov ebp, eax
    5a693a: xor ebx, ebx
    5a693c: mov dword ptr [esp + 0x28], ebp
    5a6940: mov ecx, 0xabe890
    5a6945: call 0x65c780
    5a694a: mov dword ptr [esp + 0x20], eax
    5a694e: mov dword ptr [esp + 0x24], ebx
    5a6952: fild qword ptr [esp + 0x20]
    5a6956: fmul qword ptr [0x7edab0]
    5a695c: fadd qword ptr [0x7e1718]
- 0x5a69b4 bytes=e847f52100 call 0x7c5f00 形态=[none] 前序(12条):
    5a6982: mov ebp, dword ptr [esp + 0x28]
    5a6986: mov eax, dword ptr [esp + 0x1c]
    5a698a: mov ecx, dword ptr [esp + 0x18]
    5a698e: add eax, eax
    5a6990: cmp ecx, eax
    5a6992: jge 0x5a6b96
    5a6998: mov ecx, 0xabe890
    5a699d: call 0x65c780
    5a69a2: mov dword ptr [esp + 0x2c], eax
    5a69a6: mov dword ptr [esp + 0x30], ebx
    5a69aa: fild qword ptr [esp + 0x2c]
    5a69ae: fmul qword ptr [0x7edaf8]
- 0x5a6a7b bytes=e880f42100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a6a4b: dec edi
    5a6a4c: lea ecx, [edi + 1]
    5a6a4f: mov dword ptr [esp + 0x34], ecx
    5a6a53: fild qword ptr [esp + 0x34]
    5a6a57: fstp qword ptr [esp + 0x4c]
    5a6a5b: mov ecx, 0xabe890
    5a6a60: call 0x65c780
    5a6a65: mov dword ptr [esp + 0x3c], eax
    5a6a69: mov dword ptr [esp + 0x40], ebx
    5a6a6d: fild qword ptr [esp + 0x3c]
    5a6a71: fmul qword ptr [esp + 0x4c]
    5a6a75: fmul qword ptr [0x7ed898]
- 0x5a6ae2 bytes=e819f42100 call 0x7c5f00 形态=[none] 前序(12条):
    5a6aab: lea ecx, [esp + 0x14]
    5a6aaf: push ecx
    5a6ab0: mov ecx, 0x87f7e8
    5a6ab5: call 0x5657a0
    5a6aba: cmp dword ptr [eax + 0xe4], ebx
    5a6ac0: jne 0x5a6b5b
    5a6ac6: mov ecx, 0xabe890
    5a6acb: call 0x65c780
    5a6ad0: mov dword ptr [esp + 0x44], eax
    5a6ad4: mov dword ptr [esp + 0x48], ebx
    5a6ad8: fild qword ptr [esp + 0x44]
    5a6adc: fmul qword ptr [0x7edb08]
- 0x5a6fb9 bytes=e842ef2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a6f7e: lea eax, [esi + 1]
    5a6f81: mov dword ptr [esp + 0x24], 0
    5a6f89: mov dword ptr [esp + 0x20], eax
    5a6f8d: fild qword ptr [esp + 0x20]
    5a6f91: fstp qword ptr [esp + 0x28]
    5a6f95: mov ecx, 0xabe890
    5a6f9a: call 0x65c780
    5a6f9f: mov dword ptr [esp + 0x20], eax
    5a6fa3: mov dword ptr [esp + 0x24], 0
    5a6fab: fild qword ptr [esp + 0x20]
    5a6faf: fmul qword ptr [esp + 0x28]
    5a6fb3: fmul qword ptr [0x7ed898]
- 0x5a7206 bytes=e8f5ec2100 call 0x7c5f00 形态=[none] 前序(12条):
    5a71db: mov dword ptr [esp + 0x2c], edi
    5a71df: jg 0x5a71e3
    5a71e1: mov eax, ecx
    5a71e3: cmp eax, 6
    5a71e6: jle 0x5a7239
    5a71e8: xor ebx, ebx
    5a71ea: mov ecx, 0xabe890
    5a71ef: call 0x65c780
    5a71f4: mov dword ptr [esp + 0x24], eax
    5a71f8: mov dword ptr [esp + 0x28], ebx
    5a71fc: fild qword ptr [esp + 0x24]
    5a7200: fmul qword ptr [0x7eda38]
- 0x5a79f7 bytes=e804e52100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a79c3: dec ebx
    5a79c4: lea ecx, [ebx + 1]
    5a79c7: mov dword ptr [esp + 0x4c], ecx
    5a79cb: fild qword ptr [esp + 0x4c]
    5a79cf: fstp qword ptr [esp + 0x14]
    5a79d3: mov ecx, 0xabe890
    5a79d8: call 0x65c780
    5a79dd: mov dword ptr [esp + 0x44], eax
    5a79e1: mov dword ptr [esp + 0x48], 0
    5a79e9: fild qword ptr [esp + 0x44]
    5a79ed: fmul qword ptr [esp + 0x14]
    5a79f1: fmul qword ptr [0x7ed898]
- 0x5a7a91 bytes=e86ae42100 call 0x7c5f00 形态=[none] 前序(12条):
    5a7a5f: test bl, bl
    5a7a61: mov dword ptr [esp + 0x14], ecx
    5a7a65: je 0x5a7a32
    5a7a67: jmp 0x5a7a71
    5a7a69: test bl, bl
    5a7a6b: je 0x5a7b1b
    5a7a71: mov ecx, 0xabe890
    5a7a76: call 0x65c780
    5a7a7b: mov dword ptr [esp + 0x3c], eax
    5a7a7f: mov dword ptr [esp + 0x40], 0
    5a7a87: fild qword ptr [esp + 0x3c]
    5a7a8b: fmul qword ptr [0x7eda40]
- 0x5a8104 bytes=e8f7dd2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a80dc: mov edx, dword ptr [0xabbec0]
    5a80e2: xor ecx, ecx
    5a80e4: mov eax, 0xabe834
    5a80e9: lea edi, [edx + ecx]
    5a80ec: inc ecx
    5a80ed: mov dword ptr [eax], edi
    5a80ef: add eax, 0xc
    5a80f2: cmp eax, 0xabe894
    5a80f7: jl 0x5a80e9
    5a80f9: fild dword ptr [esi + 0x60]
    5a80fc: fadd qword ptr [0x7edb10]
    5a8102: fadd st(0), st(0)
- 0x5a8176 bytes=e885dd2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a8143: lea ecx, [edi + 1]
    5a8146: mov dword ptr [esp + 0x40], ebx
    5a814a: mov dword ptr [esp + 0x3c], ecx
    5a814e: fild qword ptr [esp + 0x3c]
    5a8152: fstp qword ptr [esp + 0x24]
    5a8156: mov ecx, 0xabe890
    5a815b: call 0x65c780
    5a8160: mov dword ptr [esp + 0x44], eax
    5a8164: mov dword ptr [esp + 0x48], ebx
    5a8168: fild qword ptr [esp + 0x44]
    5a816c: fmul qword ptr [esp + 0x24]
    5a8170: fmul qword ptr [0x7ed898]
- 0x5a8312 bytes=e8e9db2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a82e6: push ebx
    5a82e7: push ebp
    5a82e8: push esi
    5a82e9: push edi
    5a82ea: mov esi, ecx
    5a82ec: mov ecx, 0xabe890
    5a82f1: call 0x65c780
    5a82f6: mov dword ptr [esp + 0x58], eax
    5a82fa: mov dword ptr [esp + 0x5c], 0
    5a8302: fild qword ptr [esp + 0x58]
    5a8306: fmul qword ptr [0x7edab0]
    5a830c: fadd qword ptr [0x7e48e0]
- 0x5a846b bytes=e890da2100 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a8434: fild qword ptr [esp + 0x7c]
    5a8438: fstp qword ptr [esp + 0x60]
    5a843c: fild qword ptr [esp + 0x84]
    5a8443: fstp qword ptr [esp + 0x40]
    5a8447: mov ecx, 0xabe890
    5a844c: call 0x65c780
    5a8451: mov dword ptr [esp + 0x6c], eax
    5a8455: mov dword ptr [esp + 0x70], ebx
    5a8459: fild qword ptr [esp + 0x6c]
    5a845d: fmul qword ptr [esp + 0x60]
    5a8461: fmul qword ptr [0x7ed898]
    5a8467: fadd qword ptr [esp + 0x40]
- 0x5a850e bytes=e8edd92100 call 0x7c5f00 形态=[none] 前序(12条):
    5a84d1: mov byte ptr [esp + 0x12], 0
    5a84d6: jmp 0x5a84de
    5a84d8: mov ebp, dword ptr [esp + 0x14]
    5a84dc: xor ebx, ebx
    5a84de: cmp dword ptr [esp + 0x40], 0x3c
    5a84e3: jge 0x5a86be
    5a84e9: mov ecx, 0xabe890
    5a84ee: call 0x65c780
    5a84f3: mov dword ptr [esp + 0x8c], eax
    5a84fa: mov dword ptr [esp + 0x90], ebx
    5a8501: fild qword ptr [esp + 0x8c]
    5a8508: fmul qword ptr [0x7edb18]
- 0x5a8536 bytes=e8c5d92100 call 0x7c5f00 形态=[none] 前序(12条):
    5a8501: fild qword ptr [esp + 0x8c]
    5a8508: fmul qword ptr [0x7edb18]
    5a850e: call 0x7c5f00
    5a8513: mov esi, eax
    5a8515: cmp esi, 0xe
    5a8518: ja 0x5a84e9
    5a851a: mov ecx, 0xabe890
    5a851f: call 0x65c780
    5a8524: mov dword ptr [esp + 0x74], eax
    5a8528: mov dword ptr [esp + 0x78], ebx
    5a852c: fild qword ptr [esp + 0x74]
    5a8530: fmul qword ptr [0x7edb18]
- 0x5a8762 bytes=e899d72100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a8731: mov ecx, eax
    5a8733: call 0x502d30
    5a8738: mov ebp, eax
    5a873a: xor ebx, ebx
    5a873c: mov dword ptr [esp + 0x2c], ebp
    5a8740: mov ecx, 0xabe890
    5a8745: call 0x65c780
    5a874a: mov dword ptr [esp + 0x24], eax
    5a874e: mov dword ptr [esp + 0x28], ebx
    5a8752: fild qword ptr [esp + 0x24]
    5a8756: fmul qword ptr [0x7eda38]
    5a875c: fadd qword ptr [0x7e1718]
- 0x5a87b4 bytes=e847d72100 call 0x7c5f00 形态=[none] 前序(12条):
    5a8782: mov ebp, dword ptr [esp + 0x2c]
    5a8786: mov eax, dword ptr [esp + 0x1c]
    5a878a: mov ecx, dword ptr [esp + 0x18]
    5a878e: add eax, eax
    5a8790: cmp ecx, eax
    5a8792: jge 0x5a89bb
    5a8798: mov ecx, 0xabe890
    5a879d: call 0x65c780
    5a87a2: mov dword ptr [esp + 0x30], eax
    5a87a6: mov dword ptr [esp + 0x34], ebx
    5a87aa: fild qword ptr [esp + 0x30]
    5a87ae: fmul qword ptr [0x7eda40]
- 0x5a885c bytes=e89fd62100 call 0x7c5f00 形态=[none] 前序(12条):
    5a882d: jmp 0x5a8831
    5a882f: xor esi, esi
    5a8831: xor ebp, ebp
    5a8833: mov byte ptr [esp + 0x13], bl
    5a8837: cmp ebp, 0x3c
    5a883a: jge 0x5a898f
    5a8840: mov ecx, 0xabe890
    5a8845: call 0x65c780
    5a884a: mov dword ptr [esp + 0x38], eax
    5a884e: mov dword ptr [esp + 0x3c], ebx
    5a8852: fild qword ptr [esp + 0x38]
    5a8856: fmul qword ptr [0x7edb20]
- 0x5a8884 bytes=e877d62100 call 0x7c5f00 形态=[none] 前序(12条):
    5a8852: fild qword ptr [esp + 0x38]
    5a8856: fmul qword ptr [0x7edb20]
    5a885c: call 0x7c5f00
    5a8861: mov edi, eax
    5a8863: cmp edi, 0x10
    5a8866: ja 0x5a8840
    5a8868: mov ecx, 0xabe890
    5a886d: call 0x65c780
    5a8872: mov dword ptr [esp + 0x40], eax
    5a8876: mov dword ptr [esp + 0x44], ebx
    5a887a: fild qword ptr [esp + 0x40]
    5a887e: fmul qword ptr [0x7edb20]
- 0x5a8907 bytes=e8f4d52100 call 0x7c5f00 形态=[none] 前序(12条):
    5a88d0: lea eax, [esp + 0x14]
    5a88d4: mov ecx, 0x87f7e8
    5a88d9: push eax
    5a88da: call 0x5657a0
    5a88df: cmp dword ptr [eax + 0xe4], ebx
    5a88e5: jne 0x5a8980
    5a88eb: mov ecx, 0xabe890
    5a88f0: call 0x65c780
    5a88f5: mov dword ptr [esp + 0x48], eax
    5a88f9: mov dword ptr [esp + 0x4c], ebx
    5a88fd: fild qword ptr [esp + 0x48]
    5a8901: fmul qword ptr [0x7edb08]
- 0x5a8a26 bytes=e8d5d42100 call 0x7c5f00 形态=[none] 前序(12条):
    5a89f7: dec edi
    5a89f8: jne 0x5a89ed
    5a89fa: mov dword ptr [esp + 0x5c], ebx
    5a89fe: mov dword ptr [esp + 0x60], ebx
    5a8a02: mov dword ptr [esp + 0x64], ebx
    5a8a06: mov dword ptr [esp + 0x30], ebx
    5a8a0a: mov ecx, 0xabe890
    5a8a0f: call 0x65c780
    5a8a14: mov dword ptr [esp + 0x48], eax
    5a8a18: mov dword ptr [esp + 0x4c], ebx
    5a8a1c: fild qword ptr [esp + 0x48]
    5a8a20: fmul qword ptr [0x7edb28]
- 0x5a8fad bytes=e84ecf2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a8f83: mov ecx, 0xabdfb8
    5a8f88: call 0x5980c0
    5a8f8d: fmul qword ptr [esp + 0x38]
    5a8f91: fadd qword ptr [esp + 0x30]
    5a8f95: fcom qword ptr [0x7e1708]
    5a8f9b: fnstsw ax
    5a8f9d: test ah, 1
    5a8fa0: jne 0x5a8f81
    5a8fa2: fcom qword ptr [esp + 0x24]
    5a8fa6: fnstsw ax
    5a8fa8: test ah, 0x41
    5a8fab: je 0x5a8f81
- 0x5a9044 bytes=e8b7ce2100 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a900f: lea edx, [esi - 6]
    5a9012: mov dword ptr [esp + 0x48], edx
    5a9016: fild qword ptr [esp + 0x48]
    5a901a: fstp qword ptr [esp + 0x14]
    5a901e: mov ecx, 0xabe890
    5a9023: call 0x65c780
    5a9028: mov dword ptr [esp + 0x50], eax
    5a902c: mov dword ptr [esp + 0x54], ebx
    5a9030: fild qword ptr [esp + 0x50]
    5a9034: fmul qword ptr [esp + 0x14]
    5a9038: fmul qword ptr [0x7ed898]
    5a903e: fadd qword ptr [0x7e7fb0]
- 0x5a9087 bytes=e874ce2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a9054: mov dword ptr [esp + 0x5c], ebx
    5a9058: lea eax, [esi + 1]
    5a905b: mov dword ptr [esp + 0x58], eax
    5a905f: fild qword ptr [esp + 0x58]
    5a9063: fstp qword ptr [esp + 0x14]
    5a9067: mov ecx, 0xabe890
    5a906c: call 0x65c780
    5a9071: mov dword ptr [esp + 0x60], eax
    5a9075: mov dword ptr [esp + 0x64], ebx
    5a9079: fild qword ptr [esp + 0x60]
    5a907d: fmul qword ptr [esp + 0x14]
    5a9081: fmul qword ptr [0x7ed898]
- 0x5a9318 bytes=e8e3cb2100 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a92e2: mov dword ptr [esp + 0x78], eax
    5a92e6: mov dword ptr [esp + 0x74], edx
    5a92ea: fild dword ptr [esp + 0x78]
    5a92ee: fstp qword ptr [esp + 0x60]
    5a92f2: fild dword ptr [esp + 0x74]
    5a92f6: fstp qword ptr [esp + 0x68]
    5a92fa: fild dword ptr [esp + 0x18]
    5a92fe: fmul qword ptr [0x7e3cc0]
    5a9304: fdiv qword ptr [esp + 0x48]
    5a9308: fadd qword ptr [esp + 0x58]
    5a930c: fsub qword ptr [0x7e2820]
    5a9312: fmul qword ptr [0x7e2818]
- 0x5a9351 bytes=e8aacb2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a9320: sub ecx, 0x3fff
    5a9326: mov dword ptr [esp + 0x18], ecx
    5a932a: fild dword ptr [esp + 0x18]
    5a932e: fmul qword ptr [0x7e2810]
    5a9334: fstp qword ptr [esp + 0x18]
    5a9338: mov esi, dword ptr [esp + 0x1c]
    5a933c: mov edi, dword ptr [esp + 0x18]
    5a9340: push esi
    5a9341: push edi
    5a9342: call 0x4cacb0
    5a9347: fmul qword ptr [0x7edb30]
    5a934d: fsubr qword ptr [esp + 0x68]
- 0x5a936c bytes=e88fcb2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a9341: push edi
    5a9342: call 0x4cacb0
    5a9347: fmul qword ptr [0x7edb30]
    5a934d: fsubr qword ptr [esp + 0x68]
    5a9351: call 0x7c5f00
    5a9356: push esi
    5a9357: push edi
    5a9358: mov ebp, eax
    5a935a: call 0x4cad00
    5a935f: fmul qword ptr [0x7edb30]
    5a9365: add esp, 0x10
    5a9368: fadd qword ptr [esp + 0x68]
- 0x5a9462 bytes=e899ca2100 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    5a9420: mov dword ptr [esp + 0x84], eax
    5a9427: mov dword ptr [esp + 0x80], edx
    5a942e: fild dword ptr [esp + 0x84]
    5a9435: fstp qword ptr [esp + 0x68]
    5a9439: fild dword ptr [esp + 0x80]
    5a9440: fstp qword ptr [esp + 0x60]
    5a9444: fild dword ptr [esp + 0x18]
    5a9448: fmul qword ptr [0x7e3cc0]
    5a944e: fdiv qword ptr [esp + 0x48]
    5a9452: fadd qword ptr [esp + 0x58]
    5a9456: fsub qword ptr [0x7e2820]
    5a945c: fmul qword ptr [0x7e2818]
- 0x5a949b bytes=e860ca2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a946a: sub ecx, 0x3fff
    5a9470: mov dword ptr [esp + 0x18], ecx
    5a9474: fild dword ptr [esp + 0x18]
    5a9478: fmul qword ptr [0x7e2810]
    5a947e: fstp qword ptr [esp + 0x18]
    5a9482: mov esi, dword ptr [esp + 0x1c]
    5a9486: mov edi, dword ptr [esp + 0x18]
    5a948a: push esi
    5a948b: push edi
    5a948c: call 0x4cacb0
    5a9491: fmul qword ptr [0x7edb30]
    5a9497: fsubr qword ptr [esp + 0x70]
- 0x5a94b3 bytes=e848ca2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5a948a: push esi
    5a948b: push edi
    5a948c: call 0x4cacb0
    5a9491: fmul qword ptr [0x7edb30]
    5a9497: fsubr qword ptr [esp + 0x70]
    5a949b: call 0x7c5f00
    5a94a0: push esi
    5a94a1: push edi
    5a94a2: mov ebp, eax
    5a94a4: call 0x4cad00
    5a94a9: fmul qword ptr [0x7edb30]
    5a94af: fadd qword ptr [esp + 0x70]
- 0x5a95df bytes=e81cc92100 call 0x7c5f00 形态=[none] 前序(12条):
    5a95b6: cmp eax, 2
    5a95b9: push ebx
    5a95ba: push ebp
    5a95bb: push esi
    5a95bc: push edi
    5a95bd: jne 0x5a9630
    5a95bf: mov ecx, 0xabe890
    5a95c4: call 0x65c780
    5a95c9: mov dword ptr [esp + 0x3c], eax
    5a95cd: mov dword ptr [esp + 0x40], 0
    5a95d5: fild qword ptr [esp + 0x3c]
    5a95d9: fmul qword ptr [0x7ed8c0]
- 0x5a9665 bytes=e896c82100 call 0x7c5f00 形态=[none] 前序(12条):
    5a962f: ret 
    5a9630: mov ecx, 0x82ba08
    5a9635: call 0x5117d0
    5a963a: mov ecx, eax
    5a963c: call 0x502d30
    5a9641: mov dword ptr [esp + 0x2c], eax
    5a9645: mov ecx, 0xabe890
    5a964a: call 0x65c780
    5a964f: mov dword ptr [esp + 0x3c], eax
    5a9653: mov dword ptr [esp + 0x40], 0
    5a965b: fild qword ptr [esp + 0x3c]
    5a965f: fmul qword ptr [0x7edab0]
- 0x5a96d8 bytes=e823c82100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5a96a8: dec esi
    5a96a9: lea ecx, [esi + 1]
    5a96ac: mov dword ptr [esp + 0x44], ecx
    5a96b0: fild qword ptr [esp + 0x44]
    5a96b4: fstp qword ptr [esp + 0x30]
    5a96b8: mov ecx, 0xabe890
    5a96bd: call 0x65c780
    5a96c2: mov dword ptr [esp + 0x4c], eax
    5a96c6: mov dword ptr [esp + 0x50], ebp
    5a96ca: fild qword ptr [esp + 0x4c]
    5a96ce: fmul qword ptr [esp + 0x30]
    5a96d2: fmul qword ptr [0x7ed898]
- 0x5adc16 bytes=e8e5822100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5adbec: nop 
    5adbed: nop 
    5adbee: nop 
    5adbef: nop 
    5adbf0: fld qword ptr [0xabed58]
    5adbf6: fsub qword ptr [0xabed80]
    5adbfc: sub esp, 8
    5adbff: fstp qword ptr [esp]
    5adc02: call 0x4cad50
    5adc07: fmul qword ptr [0xabed78]
    5adc0d: add esp, 8
    5adc10: fmul qword ptr [0x7e1738]
- 0x5adcab bytes=e850822100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5adc88: add esp, 0xc
    5adc8b: ret 
    5adc8c: nop 
    5adc8d: nop 
    5adc8e: nop 
    5adc8f: nop 
    5adc90: push ecx
    5adc91: mov eax, dword ptr [0xabedd0]
    5adc96: lea ecx, [eax*4]
    5adc9d: mov dword ptr [esp], ecx
    5adca1: fild dword ptr [esp]
    5adca5: fadd qword ptr [0x7e1738]
- 0x5afdd6 bytes=e825612100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5afdac: nop 
    5afdad: nop 
    5afdae: nop 
    5afdaf: nop 
    5afdb0: fld qword ptr [0xabedd8]
    5afdb6: fsub qword ptr [0xabee00]
    5afdbc: sub esp, 8
    5afdbf: fstp qword ptr [esp]
    5afdc2: call 0x4cad50
    5afdc7: fmul qword ptr [0xabedf8]
    5afdcd: add esp, 8
    5afdd0: fmul qword ptr [0x7e1738]
- 0x5afe6b bytes=e890602100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5afe48: add esp, 0xc
    5afe4b: ret 
    5afe4c: nop 
    5afe4d: nop 
    5afe4e: nop 
    5afe4f: nop 
    5afe50: push ecx
    5afe51: mov eax, dword ptr [0xabee50]
    5afe56: lea ecx, [eax*4]
    5afe5d: mov dword ptr [esp], ecx
    5afe61: fild dword ptr [esp]
    5afe65: fadd qword ptr [0x7e1738]
- 0x5b0292 bytes=e8695c2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b026d: je 0x5b0280
    5b026f: mov eax, dword ptr [ecx]
    5b0271: call dword ptr [eax + 0x548]
    5b0277: pop edi
    5b0278: pop esi
    5b0279: pop ebx
    5b027a: mov esp, ebp
    5b027c: pop ebp
    5b027d: ret 4
    5b0280: mov ecx, dword ptr [0x8871e0]
    5b0286: fld qword ptr [ecx + 0x1760]
    5b028c: fmul qword ptr [0x7e27f8]
- 0x5b0a94 bytes=e867542100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5b0a77: fld st(2)
    5b0a79: fmul st(3)
    5b0a7b: faddp st(1)
    5b0a7d: fld st(3)
    5b0a7f: fmul st(4)
    5b0a81: faddp st(1)
    5b0a83: fstp qword ptr [esp]
    5b0a86: fstp st(0)
    5b0a88: fstp st(0)
    5b0a8a: fstp st(0)
    5b0a8c: call 0x4cac40
    5b0a91: add esp, 8
- 0x5b0cba bytes=e841522100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b0c8a: mov word ptr [esp + 0x2a], ax
    5b0c8f: mov eax, dword ptr [esp + 0x28]
    5b0c93: push edx
    5b0c94: push 0
    5b0c96: push eax
    5b0c97: mov ecx, esi
    5b0c99: call 0x4d3920
    5b0c9e: mov ecx, dword ptr [0x8871e0]
    5b0ca4: mov esi, dword ptr [0xa8ed84]
    5b0caa: mov byte ptr [esp + 0x13], al
    5b0cae: fld qword ptr [ecx + 0x1760]
    5b0cb4: fmul qword ptr [0x7e27f8]
- 0x5b0d6d bytes=e88e512100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b0d3d: sub esp, 8
    5b0d40: mov dword ptr [esp + 0x38], ecx
    5b0d44: sub esp, 8
    5b0d47: fisub dword ptr [esp + 0x40]
    5b0d4b: fstp qword ptr [esp + 8]
    5b0d4f: fild dword ptr [eax + 4]
    5b0d52: fisub dword ptr [esp + 0x2c]
    5b0d56: fstp qword ptr [esp]
    5b0d59: call 0x4cae30
    5b0d5e: fsub qword ptr [0x7e2820]
    5b0d64: add esp, 0x10
    5b0d67: fmul qword ptr [0x7e2818]
- 0x5b10e1 bytes=e81a4e2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b10b2: fild dword ptr [esp + 0x30]
    5b10b6: sub esp, 8
    5b10b9: sub esp, 8
    5b10bc: fisub dword ptr [esp + 0x38]
    5b10c0: fstp qword ptr [esp + 8]
    5b10c4: fild dword ptr [eax + 4]
    5b10c7: fisub dword ptr [ebx + 0x28]
    5b10ca: fstp qword ptr [esp]
    5b10cd: call 0x4cae30
    5b10d2: fsub qword ptr [0x7e2820]
    5b10d8: add esp, 0x10
    5b10db: fmul qword ptr [0x7e2818]
- 0x5b11d5 bytes=e8264d2100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5b11b5: fild dword ptr [esp + 0x48]
    5b11b9: sub esp, 8
    5b11bc: fld st(0)
    5b11be: fmul st(1)
    5b11c0: fld st(2)
    5b11c2: fmul st(3)
    5b11c4: faddp st(1)
    5b11c6: fstp qword ptr [esp]
    5b11c9: fstp st(0)
    5b11cb: fstp st(0)
    5b11cd: call 0x4cac40
    5b11d2: add esp, 8
- 0x5b1511 bytes=e8ea492100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b14e2: fild dword ptr [esp + 0x30]
    5b14e6: sub esp, 8
    5b14e9: sub esp, 8
    5b14ec: fisub dword ptr [esp + 0x38]
    5b14f0: fstp qword ptr [esp + 8]
    5b14f4: fild dword ptr [eax + 4]
    5b14f7: fisub dword ptr [ebx + 0x28]
    5b14fa: fstp qword ptr [esp]
    5b14fd: call 0x4cae30
    5b1502: fsub qword ptr [0x7e2820]
    5b1508: add esp, 0x10
    5b150b: fmul qword ptr [0x7e2818]
- 0x5b1605 bytes=e8f6482100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b15da: fstp qword ptr [esp + 0x30]
    5b15de: fild dword ptr [esp + 0x18]
    5b15e2: mov eax, dword ptr [esp + 0x34]
    5b15e6: mov ecx, dword ptr [esp + 0x30]
    5b15ea: push eax
    5b15eb: push ecx
    5b15ec: fstp qword ptr [esp + 0x30]
    5b15f0: fild dword ptr [esp + 0x68]
    5b15f4: fstp qword ptr [esp + 0x20]
    5b15f8: call 0x4cacb0
    5b15fd: fmul qword ptr [esp + 0x30]
    5b1601: fsubr qword ptr [esp + 0x20]
- 0x5b1626 bytes=e8d5482100 call 0x7c5f00 形态=[none] 前序(12条):
    5b15fd: fmul qword ptr [esp + 0x30]
    5b1601: fsubr qword ptr [esp + 0x20]
    5b1605: call 0x7c5f00
    5b160a: mov edx, dword ptr [esp + 0x3c]
    5b160e: mov esi, eax
    5b1610: mov eax, dword ptr [esp + 0x38]
    5b1614: push edx
    5b1615: push eax
    5b1616: call 0x4cad00
    5b161b: fmul qword ptr [esp + 0x38]
    5b161f: add esp, 0x10
    5b1622: fiadd dword ptr [esp + 0x5c]
- 0x5b1c96 bytes=e865422100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b1c6c: nop 
    5b1c6d: nop 
    5b1c6e: nop 
    5b1c6f: nop 
    5b1c70: fld qword ptr [0xabee58]
    5b1c76: fsub qword ptr [0xabee80]
    5b1c7c: sub esp, 8
    5b1c7f: fstp qword ptr [esp]
    5b1c82: call 0x4cad50
    5b1c87: fmul qword ptr [0xabee78]
    5b1c8d: add esp, 8
    5b1c90: fmul qword ptr [0x7e1738]
- 0x5b1d2b bytes=e8d0412100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5b1d08: add esp, 0xc
    5b1d0b: ret 
    5b1d0c: nop 
    5b1d0d: nop 
    5b1d0e: nop 
    5b1d0f: nop 
    5b1d10: push ecx
    5b1d11: mov eax, dword ptr [0xabeed0]
    5b1d16: lea ecx, [eax*4]
    5b1d1d: mov dword ptr [esp], ecx
    5b1d21: fild dword ptr [esp]
    5b1d25: fadd qword ptr [0x7e1738]
- 0x5b1ff6 bytes=e8053f2100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b1fcc: nop 
    5b1fcd: nop 
    5b1fce: nop 
    5b1fcf: nop 
    5b1fd0: fld qword ptr [0xabeed8]
    5b1fd6: fsub qword ptr [0xabef00]
    5b1fdc: sub esp, 8
    5b1fdf: fstp qword ptr [esp]
    5b1fe2: call 0x4cad50
    5b1fe7: fmul qword ptr [0xabeef8]
    5b1fed: add esp, 8
    5b1ff0: fmul qword ptr [0x7e1738]
- 0x5b208b bytes=e8703e2100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5b2068: add esp, 0xc
    5b206b: ret 
    5b206c: nop 
    5b206d: nop 
    5b206e: nop 
    5b206f: nop 
    5b2070: push ecx
    5b2071: mov eax, dword ptr [0xabef50]
    5b2076: lea ecx, [eax*4]
    5b207d: mov dword ptr [esp], ecx
    5b2081: fild dword ptr [esp]
    5b2085: fadd qword ptr [0x7e1738]
- 0x5b2163 bytes=e8983d2100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b213a: mov ecx, esi
    5b213c: call 0x41c350
    5b2141: mov eax, dword ptr [esi + 0x14]
    5b2144: mov ecx, dword ptr [esi + 0x10]
    5b2147: sub esp, 8
    5b214a: fstp qword ptr [esp]
    5b214d: push eax
    5b214e: push ecx
    5b214f: call 0x4cae30
    5b2154: fsub qword ptr [0x7e2820]
    5b215a: add esp, 0x10
    5b215d: fmul qword ptr [0x7e2818]
- 0x5b22cd bytes=e82e3c2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b22a6: mov ecx, esi
    5b22a8: add esp, 8
    5b22ab: mov edx, dword ptr [ecx]
    5b22ad: fst qword ptr [esi + 0x10]
    5b22b0: mov eax, dword ptr [ecx + 4]
    5b22b3: mov dword ptr [esp + 0x68], edx
    5b22b7: mov dword ptr [esp + 0x6c], eax
    5b22bb: mov edx, dword ptr [ecx + 8]
    5b22be: fld qword ptr [esp + 0x68]
    5b22c2: mov eax, dword ptr [ecx + 0xc]
    5b22c5: mov dword ptr [esp + 0x70], edx
    5b22c9: mov dword ptr [esp + 0x74], eax
- 0x5b22d8 bytes=e8233c2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b22ad: fst qword ptr [esi + 0x10]
    5b22b0: mov eax, dword ptr [ecx + 4]
    5b22b3: mov dword ptr [esp + 0x68], edx
    5b22b7: mov dword ptr [esp + 0x6c], eax
    5b22bb: mov edx, dword ptr [ecx + 8]
    5b22be: fld qword ptr [esp + 0x68]
    5b22c2: mov eax, dword ptr [ecx + 0xc]
    5b22c5: mov dword ptr [esp + 0x70], edx
    5b22c9: mov dword ptr [esp + 0x74], eax
    5b22cd: call 0x7c5f00
    5b22d2: fld qword ptr [esp + 0x70]
    5b22d6: mov edi, eax
- 0x5b22e1 bytes=e81a3c2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b22b3: mov dword ptr [esp + 0x68], edx
    5b22b7: mov dword ptr [esp + 0x6c], eax
    5b22bb: mov edx, dword ptr [ecx + 8]
    5b22be: fld qword ptr [esp + 0x68]
    5b22c2: mov eax, dword ptr [ecx + 0xc]
    5b22c5: mov dword ptr [esp + 0x70], edx
    5b22c9: mov dword ptr [esp + 0x74], eax
    5b22cd: call 0x7c5f00
    5b22d2: fld qword ptr [esp + 0x70]
    5b22d6: mov edi, eax
    5b22d8: call 0x7c5f00
    5b22dd: mov dword ptr [esp + 0x6c], eax
- 0x5b2342 bytes=e8b93b2100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5b2324: fmul st(2)
    5b2326: faddp st(1)
    5b2328: fld st(3)
    5b232a: fmul st(4)
    5b232c: faddp st(1)
    5b232e: sub esp, 8
    5b2331: fstp qword ptr [esp]
    5b2334: fstp st(0)
    5b2336: fstp st(0)
    5b2338: fstp st(0)
    5b233a: call 0x4cac40
    5b233f: add esp, 8
- 0x5b2374 bytes=e8873b2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b234d: ret 0x18
    5b2350: mov eax, esi
    5b2352: fld qword ptr [esi + 0x10]
    5b2355: mov ecx, dword ptr [eax]
    5b2357: mov dword ptr [esp + 0x68], ecx
    5b235b: mov edx, dword ptr [eax + 4]
    5b235e: mov dword ptr [esp + 0x6c], edx
    5b2362: mov ecx, dword ptr [eax + 8]
    5b2365: fld qword ptr [esp + 0x68]
    5b2369: mov edx, dword ptr [eax + 0xc]
    5b236c: mov dword ptr [esp + 0x70], ecx
    5b2370: mov dword ptr [esp + 0x74], edx
- 0x5b237f bytes=e87c3b2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b2355: mov ecx, dword ptr [eax]
    5b2357: mov dword ptr [esp + 0x68], ecx
    5b235b: mov edx, dword ptr [eax + 4]
    5b235e: mov dword ptr [esp + 0x6c], edx
    5b2362: mov ecx, dword ptr [eax + 8]
    5b2365: fld qword ptr [esp + 0x68]
    5b2369: mov edx, dword ptr [eax + 0xc]
    5b236c: mov dword ptr [esp + 0x70], ecx
    5b2370: mov dword ptr [esp + 0x74], edx
    5b2374: call 0x7c5f00
    5b2379: fld qword ptr [esp + 0x70]
    5b237d: mov esi, eax
- 0x5b2388 bytes=e8733b2100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b235b: mov edx, dword ptr [eax + 4]
    5b235e: mov dword ptr [esp + 0x6c], edx
    5b2362: mov ecx, dword ptr [eax + 8]
    5b2365: fld qword ptr [esp + 0x68]
    5b2369: mov edx, dword ptr [eax + 0xc]
    5b236c: mov dword ptr [esp + 0x70], ecx
    5b2370: mov dword ptr [esp + 0x74], edx
    5b2374: call 0x7c5f00
    5b2379: fld qword ptr [esp + 0x70]
    5b237d: mov esi, eax
    5b237f: call 0x7c5f00
    5b2384: mov dword ptr [esp + 0x6c], eax
- 0x5b24b9 bytes=e8423a2100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b2493: mov edx, dword ptr [esi + 4]
    5b2496: mov eax, dword ptr [esi]
    5b2498: fld qword ptr [esi + 8]
    5b249b: push edx
    5b249c: push eax
    5b249d: sub esp, 8
    5b24a0: fchs 
    5b24a2: fstp qword ptr [esp]
    5b24a5: call 0x4cae30
    5b24aa: fsub qword ptr [0x7e2820]
    5b24b0: add esp, 0x10
    5b24b3: fmul qword ptr [0x7e2818]
- 0x5b24fe bytes=e8fd392100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b24d1: mov ecx, dword ptr [esp + 0x34]
    5b24d5: fld qword ptr [esp + 0x88]
    5b24dc: push edx
    5b24dd: push eax
    5b24de: sub esp, 8
    5b24e1: mov dword ptr [esp + 0x24], ecx
    5b24e5: fchs 
    5b24e7: fstp qword ptr [esp]
    5b24ea: call 0x4cae30
    5b24ef: fsub qword ptr [0x7e2820]
    5b24f5: add esp, 0x10
    5b24f8: fmul qword ptr [0x7e2818]
- 0x5b25e7 bytes=e814392100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b25bd: fstp qword ptr [esi + 8]
    5b25c0: call 0x41c350
    5b25c5: mov eax, dword ptr [esi + 0x14]
    5b25c8: mov ecx, dword ptr [esi + 0x10]
    5b25cb: sub esp, 8
    5b25ce: fstp qword ptr [esp]
    5b25d1: push eax
    5b25d2: push ecx
    5b25d3: call 0x4cae30
    5b25d8: fsub qword ptr [0x7e2820]
    5b25de: add esp, 0x10
    5b25e1: fmul qword ptr [0x7e2818]
- 0x5b2662 bytes=e899382100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b2638: jle 0x5b289c
    5b263e: mov edx, esi
    5b2640: fld qword ptr [esi + 0x10]
    5b2643: mov eax, dword ptr [edx]
    5b2645: mov dword ptr [esp + 0x50], eax
    5b2649: mov ecx, dword ptr [edx + 4]
    5b264c: mov dword ptr [esp + 0x54], ecx
    5b2650: mov eax, dword ptr [edx + 8]
    5b2653: fld qword ptr [esp + 0x50]
    5b2657: mov ecx, dword ptr [edx + 0xc]
    5b265a: mov dword ptr [esp + 0x58], eax
    5b265e: mov dword ptr [esp + 0x5c], ecx
- 0x5b266d bytes=e88e382100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b2643: mov eax, dword ptr [edx]
    5b2645: mov dword ptr [esp + 0x50], eax
    5b2649: mov ecx, dword ptr [edx + 4]
    5b264c: mov dword ptr [esp + 0x54], ecx
    5b2650: mov eax, dword ptr [edx + 8]
    5b2653: fld qword ptr [esp + 0x50]
    5b2657: mov ecx, dword ptr [edx + 0xc]
    5b265a: mov dword ptr [esp + 0x58], eax
    5b265e: mov dword ptr [esp + 0x5c], ecx
    5b2662: call 0x7c5f00
    5b2667: fld qword ptr [esp + 0x58]
    5b266b: mov edi, eax
- 0x5b2676 bytes=e885382100 call 0x7c5f00 形态=[fld] 前序(12条):
    5b2649: mov ecx, dword ptr [edx + 4]
    5b264c: mov dword ptr [esp + 0x54], ecx
    5b2650: mov eax, dword ptr [edx + 8]
    5b2653: fld qword ptr [esp + 0x50]
    5b2657: mov ecx, dword ptr [edx + 0xc]
    5b265a: mov dword ptr [esp + 0x58], eax
    5b265e: mov dword ptr [esp + 0x5c], ecx
    5b2662: call 0x7c5f00
    5b2667: fld qword ptr [esp + 0x58]
    5b266b: mov edi, eax
    5b266d: call 0x7c5f00
    5b2672: mov dword ptr [esp + 0x54], eax
- 0x5b2a83 bytes=e878342100 call 0x7c5f00 形态=[fstp] 前序(12条):
    5b2a5c: mov edx, dword ptr [esi + 0x14]
    5b2a5f: fstp qword ptr [esp + 0x18]
    5b2a63: mov eax, dword ptr [esp + 0x1c]
    5b2a67: mov ecx, dword ptr [esp + 0x18]
    5b2a6b: push eax
    5b2a6c: mov eax, dword ptr [esi + 0x10]
    5b2a6f: push ecx
    5b2a70: push edx
    5b2a71: push eax
    5b2a72: call 0x4cae30
    5b2a77: fsub qword ptr [0x7e2820]
    5b2a7d: fmul qword ptr [0x7e2818]
- 0x5b2c86 bytes=e875322100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b2c5c: nop 
    5b2c5d: nop 
    5b2c5e: nop 
    5b2c5f: nop 
    5b2c60: fld qword ptr [0xabef58]
    5b2c66: fsub qword ptr [0xabef80]
    5b2c6c: sub esp, 8
    5b2c6f: fstp qword ptr [esp]
    5b2c72: call 0x4cad50
    5b2c77: fmul qword ptr [0xabef78]
    5b2c7d: add esp, 8
    5b2c80: fmul qword ptr [0x7e1738]
- 0x5b2d1b bytes=e8e0312100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5b2cf8: add esp, 0xc
    5b2cfb: ret 
    5b2cfc: nop 
    5b2cfd: nop 
    5b2cfe: nop 
    5b2cff: nop 
    5b2d00: push ecx
    5b2d01: mov eax, dword ptr [0xabefd0]
    5b2d06: lea ecx, [eax*4]
    5b2d0d: mov dword ptr [esp], ecx
    5b2d11: fild dword ptr [esp]
    5b2d15: fadd qword ptr [0x7e1738]
- 0x5b48b6 bytes=e845162100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b488c: nop 
    5b488d: nop 
    5b488e: nop 
    5b488f: nop 
    5b4890: fld qword ptr [0xabf010]
    5b4896: fsub qword ptr [0xabf038]
    5b489c: sub esp, 8
    5b489f: fstp qword ptr [esp]
    5b48a2: call 0x4cad50
    5b48a7: fmul qword ptr [0xabf030]
    5b48ad: add esp, 8
    5b48b0: fmul qword ptr [0x7e1738]
- 0x5b494b bytes=e8b0152100 call 0x7c5f00 形态=[fadd] 前序(12条):
    5b4928: add esp, 0xc
    5b492b: ret 
    5b492c: nop 
    5b492d: nop 
    5b492e: nop 
    5b492f: nop 
    5b4930: push ecx
    5b4931: mov eax, dword ptr [0xabf088]
    5b4936: lea ecx, [eax*4]
    5b493d: mov dword ptr [esp], ecx
    5b4941: fild dword ptr [esp]
    5b4945: fadd qword ptr [0x7e1738]
- 0x5b76e6 bytes=e815e82000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5b76bc: nop 
    5b76bd: nop 
    5b76be: nop 
    5b76bf: nop 
    5b76c0: fld qword ptr [0xabf090]
    5b76c6: fsub qword ptr [0xabf0b8]
    5b76cc: sub esp, 8
    5b76cf: fstp qword ptr [esp]
    5b76d2: call 0x4cad50
    5b76d7: fmul qword ptr [0xabf0b0]
    5b76dd: add esp, 8
    5b76e0: fmul qword ptr [0x7e1738]
- 0x5b777b bytes=e880e72000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5b7758: add esp, 0xc
    5b775b: ret 
    5b775c: nop 
    5b775d: nop 
    5b775e: nop 
    5b775f: nop 
    5b7760: push ecx
    5b7761: mov eax, dword ptr [0xabf108]
    5b7766: lea ecx, [eax*4]
    5b776d: mov dword ptr [esp], ecx
    5b7771: fild dword ptr [esp]
    5b7775: fadd qword ptr [0x7e1738]
- 0x5bc086 bytes=e8759e2000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5bc05c: nop 
    5bc05d: nop 
    5bc05e: nop 
    5bc05f: nop 
    5bc060: fld qword ptr [0xabf130]
    5bc066: fsub qword ptr [0xabf158]
    5bc06c: sub esp, 8
    5bc06f: fstp qword ptr [esp]
    5bc072: call 0x4cad50
    5bc077: fmul qword ptr [0xabf150]
    5bc07d: add esp, 8
    5bc080: fmul qword ptr [0x7e1738]
- 0x5bc11b bytes=e8e09d2000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5bc0f8: add esp, 0xc
    5bc0fb: ret 
    5bc0fc: nop 
    5bc0fd: nop 
    5bc0fe: nop 
    5bc0ff: nop 
    5bc100: push ecx
    5bc101: mov eax, dword ptr [0xabf218]
    5bc106: lea ecx, [eax*4]
    5bc10d: mov dword ptr [esp], ecx
    5bc111: fild dword ptr [esp]
    5bc115: fadd qword ptr [0x7e1738]
- 0x5bd8d6 bytes=e825862000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5bd8ac: nop 
    5bd8ad: nop 
    5bd8ae: nop 
    5bd8af: nop 
    5bd8b0: fld qword ptr [0xabf248]
    5bd8b6: fsub qword ptr [0xabf278]
    5bd8bc: sub esp, 8
    5bd8bf: fstp qword ptr [esp]
    5bd8c2: call 0x4cad50
    5bd8c7: fmul qword ptr [0xabf270]
    5bd8cd: add esp, 8
    5bd8d0: fmul qword ptr [0x7e1738]
- 0x5bd96b bytes=e890852000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5bd948: add esp, 0xc
    5bd94b: ret 
    5bd94c: nop 
    5bd94d: nop 
    5bd94e: nop 
    5bd94f: nop 
    5bd950: push ecx
    5bd951: mov eax, dword ptr [0xabf2d8]
    5bd956: lea ecx, [eax*4]
    5bd95d: mov dword ptr [esp], ecx
    5bd961: fild dword ptr [esp]
    5bd965: fadd qword ptr [0x7e1738]
- 0x5bebc6 bytes=e835732000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5beb9c: nop 
    5beb9d: nop 
    5beb9e: nop 
    5beb9f: nop 
    5beba0: fld qword ptr [0xabf2e0]
    5beba6: fsub qword ptr [0xabf308]
    5bebac: sub esp, 8
    5bebaf: fstp qword ptr [esp]
    5bebb2: call 0x4cad50
    5bebb7: fmul qword ptr [0xabf300]
    5bebbd: add esp, 8
    5bebc0: fmul qword ptr [0x7e1738]
- 0x5bec5b bytes=e8a0722000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5bec38: add esp, 0xc
    5bec3b: ret 
    5bec3c: nop 
    5bec3d: nop 
    5bec3e: nop 
    5bec3f: nop 
    5bec40: push ecx
    5bec41: mov eax, dword ptr [0xabf358]
    5bec46: lea ecx, [eax*4]
    5bec4d: mov dword ptr [esp], ecx
    5bec51: fild dword ptr [esp]
    5bec55: fadd qword ptr [0x7e1738]
- 0x5bef24 bytes=e8d76f2000 call 0x7c5f00 形态=[fld] 前序(12条):
    5beefa: pop ebp
    5beefb: pop ebx
    5beefc: add esp, 0x140
    5bef02: ret 0x10
    5bef05: mov ecx, dword ptr [0x87f770]
    5bef0b: call 0x54f720
    5bef10: fld dword ptr [0xa8eb9c]
    5bef16: fmul qword ptr [0x7eaa50]
    5bef1c: xor esi, esi
    5bef1e: xor edi, edi
    5bef20: xor ebp, ebp
    5bef22: push 1
- 0x5bf001 bytes=e8fa6e2000 call 0x7c5f00 形态=[none] 前序(12条):
    5befd7: mov dword ptr [esp + 0x14], edi
    5befdb: jge 0x5bf033
    5befdd: mov ebp, dword ptr [esi + 0x30]
    5befe0: mov ecx, dword ptr [0x886fbc]
    5befe6: cmp ebp, ecx
    5befe8: mov dword ptr [esp + 0x18], ebp
    5befec: jge 0x5bf033
    5befee: fild dword ptr [0x886fb8]
    5beff4: mov dword ptr [esi + 0x3c], eax
    5beff7: fidiv dword ptr [esp + 0x14]
    5beffb: fild dword ptr [esp + 0x18]
    5befff: fmul st(1)
- 0x5bf6d6 bytes=e825682000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5bf6ac: nop 
    5bf6ad: nop 
    5bf6ae: nop 
    5bf6af: nop 
    5bf6b0: fld qword ptr [0xabf360]
    5bf6b6: fsub qword ptr [0xabf388]
    5bf6bc: sub esp, 8
    5bf6bf: fstp qword ptr [esp]
    5bf6c2: call 0x4cad50
    5bf6c7: fmul qword ptr [0xabf380]
    5bf6cd: add esp, 8
    5bf6d0: fmul qword ptr [0x7e1738]
- 0x5bf76b bytes=e890672000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5bf748: add esp, 0xc
    5bf74b: ret 
    5bf74c: nop 
    5bf74d: nop 
    5bf74e: nop 
    5bf74f: nop 
    5bf750: push ecx
    5bf751: mov eax, dword ptr [0xabf3f0]
    5bf756: lea ecx, [eax*4]
    5bf75d: mov dword ptr [esp], ecx
    5bf761: fild dword ptr [esp]
    5bf765: fadd qword ptr [0x7e1738]
- 0x5c11e6 bytes=e8154d2000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5c11bc: nop 
    5c11bd: nop 
    5c11be: nop 
    5c11bf: nop 
    5c11c0: fld qword ptr [0xabf400]
    5c11c6: fsub qword ptr [0xabf428]
    5c11cc: sub esp, 8
    5c11cf: fstp qword ptr [esp]
    5c11d2: call 0x4cad50
    5c11d7: fmul qword ptr [0xabf420]
    5c11dd: add esp, 8
    5c11e0: fmul qword ptr [0x7e1738]
- 0x5c127b bytes=e8804c2000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5c1258: add esp, 0xc
    5c125b: ret 
    5c125c: nop 
    5c125d: nop 
    5c125e: nop 
    5c125f: nop 
    5c1260: push ecx
    5c1261: mov eax, dword ptr [0xabf498]
    5c1266: lea ecx, [eax*4]
    5c126d: mov dword ptr [esp], ecx
    5c1271: fild dword ptr [esp]
    5c1275: fadd qword ptr [0x7e1738]
- 0x5c37c9 bytes=e832272000 call 0x7c5f00 形态=[fld] 前序(12条):
    5c379a: mov esi, eax
    5c379c: test ecx, ecx
    5c379e: je 0x5c3824
    5c37a4: call 0x49b930
    5c37a9: mov ecx, dword ptr [ebp + 0x40]
    5c37ac: call 0x49c5a0
    5c37b1: test al, al
    5c37b3: push 0
    5c37b5: je 0x5c37e5
    5c37b7: mov edx, dword ptr [0x8871e0]
    5c37bd: fld qword ptr [edx + 0x14c0]
    5c37c3: fmul qword ptr [0x7e27f8]
- 0x5c37f6 bytes=e805272000 call 0x7c5f00 形态=[fld] 前序(12条):
    5c37c9: call 0x7c5f00
    5c37ce: push eax
    5c37cf: push 0x16
    5c37d1: push esi
    5c37d2: push 0x5a8
    5c37d7: push 0x82dc4c
    5c37dc: xor edx, edx
    5c37de: mov ecx, 0x82dec0
    5c37e3: jmp 0x5c3810
    5c37e5: mov eax, dword ptr [0x8871e0]
    5c37ea: fld qword ptr [eax + 0x14c0]
    5c37f0: fmul qword ptr [0x7e27f8]
- 0x5c5be6 bytes=e815032000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5c5bbc: nop 
    5c5bbd: nop 
    5c5bbe: nop 
    5c5bbf: nop 
    5c5bc0: fld qword ptr [0xabf4a0]
    5c5bc6: fsub qword ptr [0xabf4c8]
    5c5bcc: sub esp, 8
    5c5bcf: fstp qword ptr [esp]
    5c5bd2: call 0x4cad50
    5c5bd7: fmul qword ptr [0xabf4c0]
    5c5bdd: add esp, 8
    5c5be0: fmul qword ptr [0x7e1738]
- 0x5c5c7b bytes=e880022000 call 0x7c5f00 形态=[fadd] 前序(12条):
    5c5c58: add esp, 0xc
    5c5c5b: ret 
    5c5c5c: nop 
    5c5c5d: nop 
    5c5c5e: nop 
    5c5c5f: nop 
    5c5c60: push ecx
    5c5c61: mov eax, dword ptr [0xabf518]
    5c5c66: lea ecx, [eax*4]
    5c5c6d: mov dword ptr [esp], ecx
    5c5c71: fild dword ptr [esp]
    5c5c75: fadd qword ptr [0x7e1738]
- 0x5c5f86 bytes=e875ff1f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5c5f5c: nop 
    5c5f5d: nop 
    5c5f5e: nop 
    5c5f5f: nop 
    5c5f60: fld qword ptr [0xabf520]
    5c5f66: fsub qword ptr [0xabf548]
    5c5f6c: sub esp, 8
    5c5f6f: fstp qword ptr [esp]
    5c5f72: call 0x4cad50
    5c5f77: fmul qword ptr [0xabf540]
    5c5f7d: add esp, 8
    5c5f80: fmul qword ptr [0x7e1738]
- 0x5c601b bytes=e8e0fe1f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5c5ff8: add esp, 0xc
    5c5ffb: ret 
    5c5ffc: nop 
    5c5ffd: nop 
    5c5ffe: nop 
    5c5fff: nop 
    5c6000: push ecx
    5c6001: mov eax, dword ptr [0xabf598]
    5c6006: lea ecx, [eax*4]
    5c600d: mov dword ptr [esp], ecx
    5c6011: fild dword ptr [esp]
    5c6015: fadd qword ptr [0x7e1738]
- 0x5c92e6 bytes=e815cc1f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5c92bc: nop 
    5c92bd: nop 
    5c92be: nop 
    5c92bf: nop 
    5c92c0: fld qword ptr [0xabf8d8]
    5c92c6: fsub qword ptr [0xabf900]
    5c92cc: sub esp, 8
    5c92cf: fstp qword ptr [esp]
    5c92d2: call 0x4cad50
    5c92d7: fmul qword ptr [0xabf8f8]
    5c92dd: add esp, 8
    5c92e0: fmul qword ptr [0x7e1738]
- 0x5c937b bytes=e880cb1f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5c9358: add esp, 0xc
    5c935b: ret 
    5c935c: nop 
    5c935d: nop 
    5c935e: nop 
    5c935f: nop 
    5c9360: push ecx
    5c9361: mov eax, dword ptr [0xabf950]
    5c9366: lea ecx, [eax*4]
    5c936d: mov dword ptr [esp], ecx
    5c9371: fild dword ptr [esp]
    5c9375: fadd qword ptr [0x7e1738]
- 0x5c9606 bytes=e8f5c81f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5c95dc: nop 
    5c95dd: nop 
    5c95de: nop 
    5c95df: nop 
    5c95e0: fld qword ptr [0xabf978]
    5c95e6: fsub qword ptr [0xabf9a0]
    5c95ec: sub esp, 8
    5c95ef: fstp qword ptr [esp]
    5c95f2: call 0x4cad50
    5c95f7: fmul qword ptr [0xabf998]
    5c95fd: add esp, 8
    5c9600: fmul qword ptr [0x7e1738]
- 0x5c969b bytes=e860c81f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5c9678: add esp, 0xc
    5c967b: ret 
    5c967c: nop 
    5c967d: nop 
    5c967e: nop 
    5c967f: nop 
    5c9680: push ecx
    5c9681: mov eax, dword ptr [0xabf9f0]
    5c9686: lea ecx, [eax*4]
    5c968d: mov dword ptr [esp], ecx
    5c9691: fild dword ptr [esp]
    5c9695: fadd qword ptr [0x7e1738]
- 0x5ca516 bytes=e8e5b91f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5ca4ec: nop 
    5ca4ed: nop 
    5ca4ee: nop 
    5ca4ef: nop 
    5ca4f0: fld qword ptr [0xabfa00]
    5ca4f6: fsub qword ptr [0xabfa28]
    5ca4fc: sub esp, 8
    5ca4ff: fstp qword ptr [esp]
    5ca502: call 0x4cad50
    5ca507: fmul qword ptr [0xabfa20]
    5ca50d: add esp, 8
    5ca510: fmul qword ptr [0x7e1738]
- 0x5ca5ab bytes=e850b91f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5ca588: add esp, 0xc
    5ca58b: ret 
    5ca58c: nop 
    5ca58d: nop 
    5ca58e: nop 
    5ca58f: nop 
    5ca590: push ecx
    5ca591: mov eax, dword ptr [0xabfa78]
    5ca596: lea ecx, [eax*4]
    5ca59d: mov dword ptr [esp], ecx
    5ca5a1: fild dword ptr [esp]
    5ca5a5: fadd qword ptr [0x7e1738]
- 0x5cad16 bytes=e8e5b11f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5cacec: nop 
    5caced: nop 
    5cacee: nop 
    5cacef: nop 
    5cacf0: fld qword ptr [0xabfa80]
    5cacf6: fsub qword ptr [0xabfaa8]
    5cacfc: sub esp, 8
    5cacff: fstp qword ptr [esp]
    5cad02: call 0x4cad50
    5cad07: fmul qword ptr [0xabfaa0]
    5cad0d: add esp, 8
    5cad10: fmul qword ptr [0x7e1738]
- 0x5cadab bytes=e850b11f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5cad88: add esp, 0xc
    5cad8b: ret 
    5cad8c: nop 
    5cad8d: nop 
    5cad8e: nop 
    5cad8f: nop 
    5cad90: push ecx
    5cad91: mov eax, dword ptr [0xabfaf8]
    5cad96: lea ecx, [eax*4]
    5cad9d: mov dword ptr [esp], ecx
    5cada1: fild dword ptr [esp]
    5cada5: fadd qword ptr [0x7e1738]
- 0x5cb286 bytes=e875ac1f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5cb25c: nop 
    5cb25d: nop 
    5cb25e: nop 
    5cb25f: nop 
    5cb260: fld qword ptr [0xabfb08]
    5cb266: fsub qword ptr [0xabfb30]
    5cb26c: sub esp, 8
    5cb26f: fstp qword ptr [esp]
    5cb272: call 0x4cad50
    5cb277: fmul qword ptr [0xabfb28]
    5cb27d: add esp, 8
    5cb280: fmul qword ptr [0x7e1738]
- 0x5cb31b bytes=e8e0ab1f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5cb2f8: add esp, 0xc
    5cb2fb: ret 
    5cb2fc: nop 
    5cb2fd: nop 
    5cb2fe: nop 
    5cb2ff: nop 
    5cb300: push ecx
    5cb301: mov eax, dword ptr [0xabfb80]
    5cb306: lea ecx, [eax*4]
    5cb30d: mov dword ptr [esp], ecx
    5cb311: fild dword ptr [esp]
    5cb315: fadd qword ptr [0x7e1738]
- 0x5cca9b bytes=e860941f00 call 0x7c5f00 形态=[fld] 前序(12条):
    5cca6b: mov dword ptr [esi + 0x28], ebx
    5cca6e: mov byte ptr [esi + 0x2d], bl
    5cca71: mov dword ptr [esi], 0x7ee9b0
    5cca77: call 0x7b47f0
    5cca7c: test al, al
    5cca7e: je 0x5ccc15
    5cca84: cmp edi, ebx
    5cca86: je 0x5ccc15
    5cca8c: fld dword ptr [0xa8eb98]
    5cca92: fmul qword ptr [0x7eaa50]
    5cca98: xor ebp, ebp
    5cca9a: push ebx
- 0x5cccab bytes=e850921f00 call 0x7c5f00 形态=[fld] 前序(12条):
    5ccc7b: mov dword ptr [esi + 0x28], ebx
    5ccc7e: mov byte ptr [esi + 0x2d], bl
    5ccc81: mov dword ptr [esi], 0x7ee9b0
    5ccc87: call 0x7b47f0
    5ccc8c: test al, al
    5ccc8e: je 0x5cce2a
    5ccc94: cmp edi, ebx
    5ccc96: je 0x5cce2a
    5ccc9c: fld dword ptr [0xa8eb98]
    5ccca2: fmul qword ptr [0x7eaa50]
    5ccca8: xor ebp, ebp
    5cccaa: push ebx
- 0x5ce130 bytes=e8cb7d1f00 call 0x7c5f00 形态=[fld] 前序(12条):
    5ce103: call 0x6c8c40
    5ce108: mov dword ptr [esi + 0x10], eax
    5ce10b: mov eax, dword ptr [esp + 0x10]
    5ce10f: mov dword ptr [esi + 0x14], eax
    5ce112: mov dword ptr [esi + 0x18], edi
    5ce115: lea edi, [esi + 0x1c]
    5ce118: mov ecx, edi
    5ce11a: call 0x7b71b0
    5ce11f: cmp dword ptr [esi + 0x20], eax
    5ce122: jb 0x5ce14c
    5ce124: fld dword ptr [0xa8eb98]
    5ce12a: fmul dword ptr [0x7eea24]
- 0x5ce228 bytes=e8d37c1f00 call 0x7c5f00 形态=[fld] 前序(12条):
    5ce200: cmp ecx, 2
    5ce203: jne 0x5ce249
    5ce205: xor eax, eax
    5ce207: cmp di, 0xa
    5ce20b: mov dword ptr [esi + 0x54], eax
    5ce20e: mov dword ptr [esi + 0x58], eax
    5ce211: mov dword ptr [esi + 0x5c], eax
    5ce214: mov dword ptr [esi + 0x60], eax
    5ce217: mov dword ptr [esi + 0x20], ebp
    5ce21a: jne 0x5ce265
    5ce21c: fld dword ptr [0xa8eb98]
    5ce222: fmul dword ptr [0x7eea24]
- 0x5d269f bytes=e85c381f00 call 0x7c5f00 形态=[none] 前序(12条):
    5d2684: je 0x5d2695
    5d2686: mov eax, dword ptr [ebx + 0x40]
    5d2689: inc esi
    5d268a: cmp esi, eax
    5d268c: jl 0x5d2670
    5d268e: pop edi
    5d268f: pop esi
    5d2690: pop ebp
    5d2691: pop ebx
    5d2692: ret 8
    5d2695: fild dword ptr [esp + 0x18]
    5d2699: fmul dword ptr [0xa8eb98]
- 0x5d38d6 bytes=e825261f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5d38ac: nop 
    5d38ad: nop 
    5d38ae: nop 
    5d38af: nop 
    5d38b0: fld qword ptr [0xabfc10]
    5d38b6: fsub qword ptr [0xabfc38]
    5d38bc: sub esp, 8
    5d38bf: fstp qword ptr [esp]
    5d38c2: call 0x4cad50
    5d38c7: fmul qword ptr [0xabfc30]
    5d38cd: add esp, 8
    5d38d0: fmul qword ptr [0x7e1738]
- 0x5d396b bytes=e890251f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5d3948: add esp, 0xc
    5d394b: ret 
    5d394c: nop 
    5d394d: nop 
    5d394e: nop 
    5d394f: nop 
    5d3950: push ecx
    5d3951: mov eax, dword ptr [0xabfc88]
    5d3956: lea ecx, [eax*4]
    5d395d: mov dword ptr [esp], ecx
    5d3961: fild dword ptr [esp]
    5d3965: fadd qword ptr [0x7e1738]
- 0x5d59a6 bytes=e855051f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5d597c: nop 
    5d597d: nop 
    5d597e: nop 
    5d597f: nop 
    5d5980: fld qword ptr [0xabfd38]
    5d5986: fsub qword ptr [0xabfd60]
    5d598c: sub esp, 8
    5d598f: fstp qword ptr [esp]
    5d5992: call 0x4cad50
    5d5997: fmul qword ptr [0xabfd58]
    5d599d: add esp, 8
    5d59a0: fmul qword ptr [0x7e1738]
- 0x5d5a3b bytes=e8c0041f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5d5a18: add esp, 0xc
    5d5a1b: ret 
    5d5a1c: nop 
    5d5a1d: nop 
    5d5a1e: nop 
    5d5a1f: nop 
    5d5a20: push ecx
    5d5a21: mov eax, dword ptr [0xabfdd0]
    5d5a26: lea ecx, [eax*4]
    5d5a2d: mov dword ptr [esp], ecx
    5d5a31: fild dword ptr [esp]
    5d5a35: fadd qword ptr [0x7e1738]
- 0x5d6b06 bytes=e8f5f31e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5d6ae5: mov dword ptr [esp + 0x24], ecx
    5d6ae9: fild dword ptr [esp + 0x24]
    5d6aed: fld st(0)
    5d6aef: fmul st(1)
    5d6af1: fld st(2)
    5d6af3: fmul st(3)
    5d6af5: faddp st(1)
    5d6af7: fstp qword ptr [esp]
    5d6afa: fstp st(0)
    5d6afc: fstp st(0)
    5d6afe: call 0x4cac40
    5d6b03: add esp, 8
- 0x5d8b56 bytes=e8a5d31e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5d8b2c: nop 
    5d8b2d: nop 
    5d8b2e: nop 
    5d8b2f: nop 
    5d8b30: fld qword ptr [0xabfdd8]
    5d8b36: fsub qword ptr [0xabfe00]
    5d8b3c: sub esp, 8
    5d8b3f: fstp qword ptr [esp]
    5d8b42: call 0x4cad50
    5d8b47: fmul qword ptr [0xabfdf8]
    5d8b4d: add esp, 8
    5d8b50: fmul qword ptr [0x7e1738]
- 0x5d8beb bytes=e810d31e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5d8bc8: add esp, 0xc
    5d8bcb: ret 
    5d8bcc: nop 
    5d8bcd: nop 
    5d8bce: nop 
    5d8bcf: nop 
    5d8bd0: push ecx
    5d8bd1: mov eax, dword ptr [0xabfe50]
    5d8bd6: lea ecx, [eax*4]
    5d8bdd: mov dword ptr [esp], ecx
    5d8be1: fild dword ptr [esp]
    5d8be5: fadd qword ptr [0x7e1738]
- 0x5d8e76 bytes=e885d01e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5d8e4c: nop 
    5d8e4d: nop 
    5d8e4e: nop 
    5d8e4f: nop 
    5d8e50: fld qword ptr [0xabfe58]
    5d8e56: fsub qword ptr [0xabfe80]
    5d8e5c: sub esp, 8
    5d8e5f: fstp qword ptr [esp]
    5d8e62: call 0x4cad50
    5d8e67: fmul qword ptr [0xabfe78]
    5d8e6d: add esp, 8
    5d8e70: fmul qword ptr [0x7e1738]
- 0x5d8f0b bytes=e8f0cf1e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5d8ee8: add esp, 0xc
    5d8eeb: ret 
    5d8eec: nop 
    5d8eed: nop 
    5d8eee: nop 
    5d8eef: nop 
    5d8ef0: push ecx
    5d8ef1: mov eax, dword ptr [0xabfee8]
    5d8ef6: lea ecx, [eax*4]
    5d8efd: mov dword ptr [esp], ecx
    5d8f01: fild dword ptr [esp]
    5d8f05: fadd qword ptr [0x7e1738]
- 0x5da5c6 bytes=e835b91e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5da59c: nop 
    5da59d: nop 
    5da59e: nop 
    5da59f: nop 
    5da5a0: fld qword ptr [0xabfef0]
    5da5a6: fsub qword ptr [0xabff18]
    5da5ac: sub esp, 8
    5da5af: fstp qword ptr [esp]
    5da5b2: call 0x4cad50
    5da5b7: fmul qword ptr [0xabff10]
    5da5bd: add esp, 8
    5da5c0: fmul qword ptr [0x7e1738]
- 0x5da65b bytes=e8a0b81e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5da638: add esp, 0xc
    5da63b: ret 
    5da63c: nop 
    5da63d: nop 
    5da63e: nop 
    5da63f: nop 
    5da640: push ecx
    5da641: mov eax, dword ptr [0xabff68]
    5da646: lea ecx, [eax*4]
    5da64d: mov dword ptr [esp], ecx
    5da651: fild dword ptr [esp]
    5da655: fadd qword ptr [0x7e1738]
- 0x5da822 bytes=e8d9b61e00 call 0x7c5f00 形态=[fld] 前序(12条):
    5da7f5: call 0x7ca564
    5da7fa: add esp, 0xc
    5da7fd: lea eax, [esp + 0x1c]
    5da801: push eax
    5da802: call 0x7ca405
    5da807: add esp, 4
    5da80a: test eax, eax
    5da80c: je 0x5da856
    5da80e: mov ecx, dword ptr [0x8871e0]
    5da814: push 0
    5da816: fld qword ptr [ecx + 0x14c0]
    5da81c: fmul qword ptr [0x7e27f8]
- 0x5dade6 bytes=e815b11e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5dadbc: nop 
    5dadbd: nop 
    5dadbe: nop 
    5dadbf: nop 
    5dadc0: fld qword ptr [0xac0198]
    5dadc6: fsub qword ptr [0xac01c8]
    5dadcc: sub esp, 8
    5dadcf: fstp qword ptr [esp]
    5dadd2: call 0x4cad50
    5dadd7: fmul qword ptr [0xac01c0]
    5daddd: add esp, 8
    5dade0: fmul qword ptr [0x7e1738]
- 0x5dae7b bytes=e880b01e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5dae58: add esp, 0xc
    5dae5b: ret 
    5dae5c: nop 
    5dae5d: nop 
    5dae5e: nop 
    5dae5f: nop 
    5dae60: push ecx
    5dae61: mov eax, dword ptr [0xac0258]
    5dae66: lea ecx, [eax*4]
    5dae6d: mov dword ptr [esp], ecx
    5dae71: fild dword ptr [esp]
    5dae75: fadd qword ptr [0x7e1738]
- 0x5e2526 bytes=e8d5391e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5e24fc: nop 
    5e24fd: nop 
    5e24fe: nop 
    5e24ff: nop 
    5e2500: fld qword ptr [0xac0ac0]
    5e2506: fsub qword ptr [0xac0d28]
    5e250c: sub esp, 8
    5e250f: fstp qword ptr [esp]
    5e2512: call 0x4cad50
    5e2517: fmul qword ptr [0xac0ce8]
    5e251d: add esp, 8
    5e2520: fmul qword ptr [0x7e1738]
- 0x5e25bb bytes=e840391e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5e2598: add esp, 0xc
    5e259b: ret 
    5e259c: nop 
    5e259d: nop 
    5e259e: nop 
    5e259f: nop 
    5e25a0: push ecx
    5e25a1: mov eax, dword ptr [0xac1168]
    5e25a6: lea ecx, [eax*4]
    5e25ad: mov dword ptr [esp], ecx
    5e25b1: fild dword ptr [esp]
    5e25b5: fadd qword ptr [0x7e1738]
- 0x5ee853 bytes=e8a8761d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5ee832: mov dword ptr [esp + 0x2c], eax
    5ee836: fild dword ptr [esp + 0x2c]
    5ee83a: fld st(0)
    5ee83c: fmul st(1)
    5ee83e: fld st(2)
    5ee840: fmul st(3)
    5ee842: faddp st(1)
    5ee844: fstp qword ptr [esp]
    5ee847: fstp st(0)
    5ee849: fstp st(0)
    5ee84b: call 0x4cac40
    5ee850: add esp, 8
- 0x5ee95e bytes=e89d751d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5ee93d: mov dword ptr [esp + 0x2c], ecx
    5ee941: fild dword ptr [esp + 0x2c]
    5ee945: fld st(0)
    5ee947: fmul st(1)
    5ee949: fld st(2)
    5ee94b: fmul st(3)
    5ee94d: faddp st(1)
    5ee94f: fstp qword ptr [esp]
    5ee952: fstp st(0)
    5ee954: fstp st(0)
    5ee956: call 0x4cac40
    5ee95b: add esp, 8
- 0x5ef3e6 bytes=e8156b1d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5ef3bc: nop 
    5ef3bd: nop 
    5ef3be: nop 
    5ef3bf: nop 
    5ef3c0: fld qword ptr [0xac11d0]
    5ef3c6: fsub qword ptr [0xac1218]
    5ef3cc: sub esp, 8
    5ef3cf: fstp qword ptr [esp]
    5ef3d2: call 0x4cad50
    5ef3d7: fmul qword ptr [0xac1210]
    5ef3dd: add esp, 8
    5ef3e0: fmul qword ptr [0x7e1738]
- 0x5ef47b bytes=e8806a1d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5ef458: add esp, 0xc
    5ef45b: ret 
    5ef45c: nop 
    5ef45d: nop 
    5ef45e: nop 
    5ef45f: nop 
    5ef460: push ecx
    5ef461: mov eax, dword ptr [0xac1268]
    5ef466: lea ecx, [eax*4]
    5ef46d: mov dword ptr [esp], ecx
    5ef471: fild dword ptr [esp]
    5ef475: fadd qword ptr [0x7e1738]
- 0x5f0250 bytes=e8ab5c1d00 call 0x7c5f00 形态=[fld] 前序(12条):
    5f0222: mov ecx, 0xa8ea70
    5f0227: call 0x5f1960
    5f022c: lea edx, [esp + 4]
    5f0230: push edx
    5f0231: call 0x7ca405
    5f0236: add esp, 4
    5f0239: test eax, eax
    5f023b: je 0x5f0284
    5f023d: mov eax, dword ptr [0x8871e0]
    5f0242: push 0
    5f0244: fld qword ptr [eax + 0x14c0]
    5f024a: fmul qword ptr [0x7e27f8]
- 0x5f036e bytes=e88d5b1d00 call 0x7c5f00 形态=[fld] 前序(12条):
    5f033d: mov ecx, 0x831ea0
    5f0342: call 0x734e60
    5f0347: push eax
    5f0348: lea eax, [esp + 8]
    5f034c: push 0x8240b4
    5f0351: push eax
    5f0352: call 0x7ca564
    5f0357: mov ecx, dword ptr [0x8871e0]
    5f035d: add esp, 0xc
    5f0360: fld qword ptr [ecx + 0x14c0]
    5f0366: fmul qword ptr [0x7e27f8]
    5f036c: push 0
- 0x5f14c6 bytes=e8354a1d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5f149c: nop 
    5f149d: nop 
    5f149e: nop 
    5f149f: nop 
    5f14a0: fld qword ptr [0xac1270]
    5f14a6: fsub qword ptr [0xac12f0]
    5f14ac: sub esp, 8
    5f14af: fstp qword ptr [esp]
    5f14b2: call 0x4cad50
    5f14b7: fmul qword ptr [0xac12e0]
    5f14bd: add esp, 8
    5f14c0: fmul qword ptr [0x7e1738]
- 0x5f155b bytes=e8a0491d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5f1538: add esp, 0xc
    5f153b: ret 
    5f153c: nop 
    5f153d: nop 
    5f153e: nop 
    5f153f: nop 
    5f1540: push ecx
    5f1541: mov eax, dword ptr [0xac1340]
    5f1546: lea ecx, [eax*4]
    5f154d: mov dword ptr [esp], ecx
    5f1551: fild dword ptr [esp]
    5f1555: fadd qword ptr [0x7e1738]
- 0x5f37e6 bytes=e815271d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5f37bc: nop 
    5f37bd: nop 
    5f37be: nop 
    5f37bf: nop 
    5f37c0: fld qword ptr [0xac1348]
    5f37c6: fsub qword ptr [0xac1370]
    5f37cc: sub esp, 8
    5f37cf: fstp qword ptr [esp]
    5f37d2: call 0x4cad50
    5f37d7: fmul qword ptr [0xac1368]
    5f37dd: add esp, 8
    5f37e0: fmul qword ptr [0x7e1738]
- 0x5f387b bytes=e880261d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5f3858: add esp, 0xc
    5f385b: ret 
    5f385c: nop 
    5f385d: nop 
    5f385e: nop 
    5f385f: nop 
    5f3860: push ecx
    5f3861: mov eax, dword ptr [0xac13c8]
    5f3866: lea ecx, [eax*4]
    5f386d: mov dword ptr [esp], ecx
    5f3871: fild dword ptr [esp]
    5f3875: fadd qword ptr [0x7e1738]
- 0x5f3e0e bytes=e8ed201d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    5f3ddf: fild dword ptr [esp + 0x2c]
    5f3de3: sub esp, 8
    5f3de6: sub esp, 8
    5f3de9: fisub dword ptr [esp + 0x18]
    5f3ded: fstp qword ptr [esp + 8]
    5f3df1: fild dword ptr [eax + 4]
    5f3df4: fisub dword ptr [edi + 4]
    5f3df7: fstp qword ptr [esp]
    5f3dfa: call 0x4cae30
    5f3dff: fsub qword ptr [0x7e2820]
    5f3e05: add esp, 0x10
    5f3e08: fmul qword ptr [0x7e2818]
- 0x5f3fe0 bytes=e81b1f1d00 call 0x7c5f00 形态=[none] 前序(12条):
    5f3fba: je 0x5f3fd7
    5f3fbc: mov edi, dword ptr [esi + 0x2c]
    5f3fbf: dec edi
    5f3fc0: mov dword ptr [esi + 0x2c], edi
    5f3fc3: mov ecx, dword ptr [0x8871e0]
    5f3fc9: mov eax, edi
    5f3fcb: mov ecx, dword ptr [ecx + 0x7b8]
    5f3fd1: cmp eax, ecx
    5f3fd3: jg 0x5f3ffa
    5f3fd5: jmp 0x5f3ff8
    5f3fd7: fild dword ptr [esi + 0x2c]
    5f3fda: fsub qword ptr [0x7ef248]
- 0x5f55b3 bytes=e848091d00 call 0x7c5f00 形态=[none] 前序(12条):
    5f5581: lea edx, [esp + 0x2c]
    5f5585: mov ecx, dword ptr [ecx + 8]
    5f5588: push edx
    5f5589: mov dword ptr [esp + 0x38], ecx
    5f558d: mov ecx, dword ptr [0x8871e0]
    5f5593: mov edx, dword ptr [ecx + 0x9c]
    5f5599: mov ecx, eax
    5f559b: push edx
    5f559c: call 0x421ea0
    5f55a1: mov eax, dword ptr [esi + 0x6c0]
    5f55a7: fild dword ptr [eax + 0xa0]
    5f55ad: fmul qword ptr [0x7ef250]
- 0x5f5ca6 bytes=e855021d00 call 0x7c5f00 形态=[fld] 前序(12条):
    5f5c7f: ret 
    5f5c80: fld qword ptr [esp + 4]
    5f5c84: fcomp qword ptr [0x7e2800]
    5f5c8a: push esi
    5f5c8b: mov esi, ecx
    5f5c8d: fnstsw ax
    5f5c8f: test ah, 0x41
    5f5c92: jne 0x5f5cbd
    5f5c94: mov eax, dword ptr [esi]
    5f5c96: call dword ptr [eax + 0x88]
    5f5c9c: fild dword ptr [eax + 0xa0]
    5f5ca2: fmul qword ptr [esp + 8]
- 0x5f63e6 bytes=e815fb1c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5f63c9: fld st(2)
    5f63cb: fmul st(3)
    5f63cd: faddp st(1)
    5f63cf: fld st(3)
    5f63d1: fmul st(4)
    5f63d3: faddp st(1)
    5f63d5: fstp qword ptr [esp]
    5f63d8: fstp st(0)
    5f63da: fstp st(0)
    5f63dc: fstp st(0)
    5f63de: call 0x4cac40
    5f63e3: add esp, 8
- 0x5f64ad bytes=e84efa1c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5f648d: fild dword ptr [esp + 0x10]
    5f6491: sub esp, 8
    5f6494: fld st(0)
    5f6496: fmul st(1)
    5f6498: fld st(2)
    5f649a: fmul st(3)
    5f649c: faddp st(1)
    5f649e: fstp qword ptr [esp]
    5f64a1: fstp st(0)
    5f64a3: fstp st(0)
    5f64a5: call 0x4cac40
    5f64aa: add esp, 8
- 0x5f689d bytes=e85ef61c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5f6880: fld st(3)
    5f6882: fmul st(4)
    5f6884: faddp st(1)
    5f6886: fld st(1)
    5f6888: fmul st(2)
    5f688a: faddp st(1)
    5f688c: fstp qword ptr [esp]
    5f688f: fstp st(0)
    5f6891: fstp st(0)
    5f6893: fstp st(0)
    5f6895: call 0x4cac40
    5f689a: add esp, 8
- 0x5f690b bytes=e8f0f51c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    5f68ee: fld st(2)
    5f68f0: fmul st(3)
    5f68f2: faddp st(1)
    5f68f4: fld st(3)
    5f68f6: fmul st(4)
    5f68f8: faddp st(1)
    5f68fa: fstp qword ptr [esp]
    5f68fd: fstp st(0)
    5f68ff: fstp st(0)
    5f6901: fstp st(0)
    5f6903: call 0x4cac40
    5f6908: add esp, 8
- 0x5f6ed6 bytes=e825f01c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5f6eac: nop 
    5f6ead: nop 
    5f6eae: nop 
    5f6eaf: nop 
    5f6eb0: fld qword ptr [0xac13d0]
    5f6eb6: fsub qword ptr [0xac13f8]
    5f6ebc: sub esp, 8
    5f6ebf: fstp qword ptr [esp]
    5f6ec2: call 0x4cad50
    5f6ec7: fmul qword ptr [0xac13f0]
    5f6ecd: add esp, 8
    5f6ed0: fmul qword ptr [0x7e1738]
- 0x5f6f6b bytes=e890ef1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5f6f48: add esp, 0xc
    5f6f4b: ret 
    5f6f4c: nop 
    5f6f4d: nop 
    5f6f4e: nop 
    5f6f4f: nop 
    5f6f50: push ecx
    5f6f51: mov eax, dword ptr [0xac1474]
    5f6f56: lea ecx, [eax*4]
    5f6f5d: mov dword ptr [esp], ecx
    5f6f61: fild dword ptr [esp]
    5f6f65: fadd qword ptr [0x7e1738]
- 0x5fa1c6 bytes=e835bd1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fa19c: nop 
    5fa19d: nop 
    5fa19e: nop 
    5fa19f: nop 
    5fa1a0: fld qword ptr [0xac1490]
    5fa1a6: fsub qword ptr [0xac14b8]
    5fa1ac: sub esp, 8
    5fa1af: fstp qword ptr [esp]
    5fa1b2: call 0x4cad50
    5fa1b7: fmul qword ptr [0xac14b0]
    5fa1bd: add esp, 8
    5fa1c0: fmul qword ptr [0x7e1738]
- 0x5fa25b bytes=e8a0bc1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5fa238: add esp, 0xc
    5fa23b: ret 
    5fa23c: nop 
    5fa23d: nop 
    5fa23e: nop 
    5fa23f: nop 
    5fa240: push ecx
    5fa241: mov eax, dword ptr [0xac1508]
    5fa246: lea ecx, [eax*4]
    5fa24d: mov dword ptr [esp], ecx
    5fa251: fild dword ptr [esp]
    5fa255: fadd qword ptr [0x7e1738]
- 0x5fa4c9 bytes=e832ba1c00 call 0x7c5f00 形态=[fld] 前序(12条):
    5fa4a0: fld dword ptr [esp + 4]
    5fa4a4: fcomp qword ptr [0x7e1718]
    5fa4aa: push esi
    5fa4ab: mov esi, ecx
    5fa4ad: fnstsw ax
    5fa4af: test ah, 1
    5fa4b2: je 0x5fa4ba
    5fa4b4: fld dword ptr [esp + 8]
    5fa4b8: jmp 0x5fa4c0
    5fa4ba: fld qword ptr [0x7e1718]
    5fa4c0: fst dword ptr [esi + 0x40]
    5fa4c3: fmul dword ptr [0x7ef38c]
- 0x5fa4e4 bytes=e817ba1c00 call 0x7c5f00 形态=[fld] 前序(12条):
    5fa4b2: je 0x5fa4ba
    5fa4b4: fld dword ptr [esp + 8]
    5fa4b8: jmp 0x5fa4c0
    5fa4ba: fld qword ptr [0x7e1718]
    5fa4c0: fst dword ptr [esi + 0x40]
    5fa4c3: fmul dword ptr [0x7ef38c]
    5fa4c9: call 0x7c5f00
    5fa4ce: mov ecx, dword ptr [0x87e744]
    5fa4d4: mov edx, eax
    5fa4d6: call 0x407150
    5fa4db: fld dword ptr [esi + 0x40]
    5fa4de: fmul qword ptr [0x7eaa50]
- 0x5fa539 bytes=e8c2b91c00 call 0x7c5f00 形态=[fld] 前序(12条):
    5fa510: fld dword ptr [esp + 4]
    5fa514: fcomp qword ptr [0x7e1718]
    5fa51a: push esi
    5fa51b: mov esi, ecx
    5fa51d: fnstsw ax
    5fa51f: test ah, 1
    5fa522: je 0x5fa52a
    5fa524: fld dword ptr [esp + 8]
    5fa528: jmp 0x5fa530
    5fa52a: fld qword ptr [0x7e1718]
    5fa530: fst dword ptr [esi + 0x38]
    5fa533: fmul dword ptr [0x7ef38c]
- 0x5fa5b9 bytes=e842b91c00 call 0x7c5f00 形态=[fld] 前序(12条):
    5fa590: fld dword ptr [esp + 4]
    5fa594: fcomp qword ptr [0x7e1718]
    5fa59a: push esi
    5fa59b: mov esi, ecx
    5fa59d: fnstsw ax
    5fa59f: test ah, 1
    5fa5a2: je 0x5fa5aa
    5fa5a4: fld dword ptr [esp + 8]
    5fa5a8: jmp 0x5fa5b0
    5fa5aa: fld qword ptr [0x7e1718]
    5fa5b0: fst dword ptr [esi + 0x3c]
    5fa5b3: fmul qword ptr [0x7eaa50]
- 0x5fa5ce bytes=e82db91c00 call 0x7c5f00 形态=[fld] 前序(12条):
    5fa59f: test ah, 1
    5fa5a2: je 0x5fa5aa
    5fa5a4: fld dword ptr [esp + 8]
    5fa5a8: jmp 0x5fa5b0
    5fa5aa: fld qword ptr [0x7e1718]
    5fa5b0: fst dword ptr [esi + 0x3c]
    5fa5b3: fmul qword ptr [0x7eaa50]
    5fa5b9: call 0x7c5f00
    5fa5be: mov ecx, eax
    5fa5c0: call 0x752ab0
    5fa5c5: fld dword ptr [esi + 0x3c]
    5fa5c8: fmul dword ptr [0x7ef38c]
- 0x5fa9eb bytes=e810b51c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fa9bb: fstp qword ptr [esp]
    5fa9be: push 0x8330bc
    5fa9c3: push 0x8330b4
    5fa9c8: call 0x5283d0
    5fa9cd: fcom qword ptr [0x7e1718]
    5fa9d3: fnstsw ax
    5fa9d5: test ah, 1
    5fa9d8: jne 0x5fa9e2
    5fa9da: fstp st(0)
    5fa9dc: fld qword ptr [0x7e1718]
    5fa9e2: fst dword ptr [esi + 0x38]
    5fa9e5: fmul dword ptr [0x7ef38c]
- 0x5faa4b bytes=e8b0b41c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5faa1b: fstp qword ptr [esp]
    5faa1e: push 0x8330a8
    5faa23: push 0x8330b4
    5faa28: call 0x5283d0
    5faa2d: fcom qword ptr [0x7e1718]
    5faa33: fnstsw ax
    5faa35: test ah, 1
    5faa38: jne 0x5faa42
    5faa3a: fstp st(0)
    5faa3c: fld qword ptr [0x7e1718]
    5faa42: fst dword ptr [esi + 0x3c]
    5faa45: fmul qword ptr [0x7eaa50]
- 0x5faa60 bytes=e89bb41c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5faa33: fnstsw ax
    5faa35: test ah, 1
    5faa38: jne 0x5faa42
    5faa3a: fstp st(0)
    5faa3c: fld qword ptr [0x7e1718]
    5faa42: fst dword ptr [esi + 0x3c]
    5faa45: fmul qword ptr [0x7eaa50]
    5faa4b: call 0x7c5f00
    5faa50: mov ecx, eax
    5faa52: call 0x752ab0
    5faa57: fld dword ptr [esi + 0x3c]
    5faa5a: fmul dword ptr [0x7ef38c]
- 0x5faac0 bytes=e83bb41c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5faa90: fstp qword ptr [esp]
    5faa93: push 0x83309c
    5faa98: push 0x8330b4
    5faa9d: call 0x5283d0
    5faaa2: fcom qword ptr [0x7e1718]
    5faaa8: fnstsw ax
    5faaaa: test ah, 1
    5faaad: jne 0x5faab7
    5faaaf: fstp st(0)
    5faab1: fld qword ptr [0x7e1718]
    5faab7: fst dword ptr [esi + 0x40]
    5faaba: fmul dword ptr [0x7ef38c]
- 0x5faadb bytes=e820b41c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5faaaa: test ah, 1
    5faaad: jne 0x5faab7
    5faaaf: fstp st(0)
    5faab1: fld qword ptr [0x7e1718]
    5faab7: fst dword ptr [esi + 0x40]
    5faaba: fmul dword ptr [0x7ef38c]
    5faac0: call 0x7c5f00
    5faac5: mov ecx, dword ptr [0x87e744]
    5faacb: mov edx, eax
    5faacd: call 0x407150
    5faad2: fld dword ptr [esi + 0x40]
    5faad5: fmul qword ptr [0x7eaa50]
- 0x5fb184 bytes=e877ad1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fb15f: nop 
    5fb160: push esi
    5fb161: mov esi, ecx
    5fb163: fld dword ptr [esi + 0x38]
    5fb166: fcom qword ptr [0x7e1718]
    5fb16c: fnstsw ax
    5fb16e: test ah, 1
    5fb171: jne 0x5fb17b
    5fb173: fstp st(0)
    5fb175: fld qword ptr [0x7e1718]
    5fb17b: fst dword ptr [esi + 0x38]
    5fb17e: fmul dword ptr [0x7ef38c]
- 0x5fb1cd bytes=e82ead1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fb19f: push 0x832fb0
    5fb1a4: call 0x4068e0
    5fb1a9: fld dword ptr [esi + 0x3c]
    5fb1ac: fcom qword ptr [0x7e1718]
    5fb1b2: add esp, 0xc
    5fb1b5: fnstsw ax
    5fb1b7: test ah, 1
    5fb1ba: jne 0x5fb1c4
    5fb1bc: fstp st(0)
    5fb1be: fld qword ptr [0x7e1718]
    5fb1c4: fst dword ptr [esi + 0x3c]
    5fb1c7: fmul qword ptr [0x7eaa50]
- 0x5fb1e2 bytes=e819ad1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fb1b5: fnstsw ax
    5fb1b7: test ah, 1
    5fb1ba: jne 0x5fb1c4
    5fb1bc: fstp st(0)
    5fb1be: fld qword ptr [0x7e1718]
    5fb1c4: fst dword ptr [esi + 0x3c]
    5fb1c7: fmul qword ptr [0x7eaa50]
    5fb1cd: call 0x7c5f00
    5fb1d2: mov ecx, eax
    5fb1d4: call 0x752ab0
    5fb1d9: fld dword ptr [esi + 0x3c]
    5fb1dc: fmul dword ptr [0x7ef38c]
- 0x5fb22b bytes=e8d0ac1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fb1fd: push 0x832fc4
    5fb202: call 0x4068e0
    5fb207: fld dword ptr [esi + 0x40]
    5fb20a: fcom qword ptr [0x7e1718]
    5fb210: add esp, 0xc
    5fb213: fnstsw ax
    5fb215: test ah, 1
    5fb218: jne 0x5fb222
    5fb21a: fstp st(0)
    5fb21c: fld qword ptr [0x7e1718]
    5fb222: fst dword ptr [esi + 0x40]
    5fb225: fmul dword ptr [0x7ef38c]
- 0x5fb246 bytes=e8b5ac1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fb215: test ah, 1
    5fb218: jne 0x5fb222
    5fb21a: fstp st(0)
    5fb21c: fld qword ptr [0x7e1718]
    5fb222: fst dword ptr [esi + 0x40]
    5fb225: fmul dword ptr [0x7ef38c]
    5fb22b: call 0x7c5f00
    5fb230: mov ecx, dword ptr [0x87e744]
    5fb236: mov edx, eax
    5fb238: call 0x407150
    5fb23d: fld dword ptr [esi + 0x40]
    5fb240: fmul qword ptr [0x7eaa50]
- 0x5fb317 bytes=e8e4ab1c00 call 0x7c5f00 形态=[none] 前序(12条):
    5fb306: nop 
    5fb307: nop 
    5fb308: nop 
    5fb309: nop 
    5fb30a: nop 
    5fb30b: nop 
    5fb30c: nop 
    5fb30d: nop 
    5fb30e: nop 
    5fb30f: nop 
    5fb310: fild dword ptr [esp + 4]
    5fb314: fmul dword ptr [ecx + 0x38]
- 0x5fc266 bytes=e8959c1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fc23c: nop 
    5fc23d: nop 
    5fc23e: nop 
    5fc23f: nop 
    5fc240: fld qword ptr [0xac1510]
    5fc246: fsub qword ptr [0xac1538]
    5fc24c: sub esp, 8
    5fc24f: fstp qword ptr [esp]
    5fc252: call 0x4cad50
    5fc257: fmul qword ptr [0xac1530]
    5fc25d: add esp, 8
    5fc260: fmul qword ptr [0x7e1738]
- 0x5fc2fb bytes=e8009c1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5fc2d8: add esp, 0xc
    5fc2db: ret 
    5fc2dc: nop 
    5fc2dd: nop 
    5fc2de: nop 
    5fc2df: nop 
    5fc2e0: push ecx
    5fc2e1: mov eax, dword ptr [0xac15e0]
    5fc2e6: lea ecx, [eax*4]
    5fc2ed: mov dword ptr [esp], ecx
    5fc2f1: fild dword ptr [esp]
    5fc2f5: fadd qword ptr [0x7e1738]
- 0x5fe156 bytes=e8a57d1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5fe12c: nop 
    5fe12d: nop 
    5fe12e: nop 
    5fe12f: nop 
    5fe130: fld qword ptr [0xac15f0]
    5fe136: fsub qword ptr [0xac1618]
    5fe13c: sub esp, 8
    5fe13f: fstp qword ptr [esp]
    5fe142: call 0x4cad50
    5fe147: fmul qword ptr [0xac1610]
    5fe14d: add esp, 8
    5fe150: fmul qword ptr [0x7e1738]
- 0x5fe1eb bytes=e8107d1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5fe1c8: add esp, 0xc
    5fe1cb: ret 
    5fe1cc: nop 
    5fe1cd: nop 
    5fe1ce: nop 
    5fe1cf: nop 
    5fe1d0: push ecx
    5fe1d1: mov eax, dword ptr [0xac1670]
    5fe1d6: lea ecx, [eax*4]
    5fe1dd: mov dword ptr [esp], ecx
    5fe1e1: fild dword ptr [esp]
    5fe1e5: fadd qword ptr [0x7e1738]
- 0x5ff0b6 bytes=e8456e1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    5ff08c: nop 
    5ff08d: nop 
    5ff08e: nop 
    5ff08f: nop 
    5ff090: fld qword ptr [0xac1690]
    5ff096: fsub qword ptr [0xac17e0]
    5ff09c: sub esp, 8
    5ff09f: fstp qword ptr [esp]
    5ff0a2: call 0x4cad50
    5ff0a7: fmul qword ptr [0xac17d8]
    5ff0ad: add esp, 8
    5ff0b0: fmul qword ptr [0x7e1738]
- 0x5ff14b bytes=e8b06d1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    5ff128: add esp, 0xc
    5ff12b: ret 
    5ff12c: nop 
    5ff12d: nop 
    5ff12e: nop 
    5ff12f: nop 
    5ff130: push ecx
    5ff131: mov eax, dword ptr [0xac1830]
    5ff136: lea ecx, [eax*4]
    5ff13d: mov dword ptr [esp], ecx
    5ff141: fild dword ptr [esp]
    5ff145: fadd qword ptr [0x7e1738]
- 0x5ff692 bytes=e869681c00 call 0x7c5f00 形态=[none] 前序(12条):
    5ff665: mov dword ptr [ecx], eax
    5ff667: mov dword ptr [ecx + 4], eax
    5ff66a: mov eax, 0xff
    5ff66f: mov dword ptr [ecx + 8], eax
    5ff672: mov dword ptr [ecx + 0xc], eax
    5ff675: mov eax, dword ptr [edx + 0x7a8]
    5ff67b: lea eax, [eax + eax*2]
    5ff67e: lea eax, [eax + eax*4]
    5ff681: shl eax, 2
    5ff684: mov dword ptr [esp + 0x2c], eax
    5ff688: fild dword ptr [esp + 0x2c]
    5ff68c: fmul qword ptr [0x7ef6f8]
- 0x600436 bytes=e8c55a1c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    60040c: nop 
    60040d: nop 
    60040e: nop 
    60040f: nop 
    600410: fld qword ptr [0xac1898]
    600416: fsub qword ptr [0xac1b88]
    60041c: sub esp, 8
    60041f: fstp qword ptr [esp]
    600422: call 0x4cad50
    600427: fmul qword ptr [0xac1b40]
    60042d: add esp, 8
    600430: fmul qword ptr [0x7e1738]
- 0x6004cb bytes=e8305a1c00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6004a8: add esp, 0xc
    6004ab: ret 
    6004ac: nop 
    6004ad: nop 
    6004ae: nop 
    6004af: nop 
    6004b0: push ecx
    6004b1: mov eax, dword ptr [0xac48ac]
    6004b6: lea ecx, [eax*4]
    6004bd: mov dword ptr [esp], ecx
    6004c1: fild dword ptr [esp]
    6004c5: fadd qword ptr [0x7e1738]
- 0x61c839 bytes=e8c2961a00 call 0x7c5f00 形态=[fld] 前序(12条):
    61c80c: mov dword ptr [esp + 0x20], edi
    61c810: mov dword ptr [esp + 0x18], eax
    61c814: mov eax, dword ptr [esp + 0x14]
    61c818: fild dword ptr [esp + 0x18]
    61c81c: inc eax
    61c81d: mov dword ptr [esp + 0x8c], eax
    61c824: fldln2 
    61c826: fild dword ptr [esp + 0x8c]
    61c82d: fyl2x 
    61c82f: fmul st(1)
    61c831: fmul qword ptr [0x7e3548]
    61c837: fsubr st(1)
- 0x629076 bytes=e885ce1900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62904c: nop 
    62904d: nop 
    62904e: nop 
    62904f: nop 
    629050: fld qword ptr [0xac48f8]
    629056: fsub qword ptr [0xac4938]
    62905c: sub esp, 8
    62905f: fstp qword ptr [esp]
    629062: call 0x4cad50
    629067: fmul qword ptr [0xac4930]
    62906d: add esp, 8
    629070: fmul qword ptr [0x7e1738]
- 0x62910b bytes=e8f0cd1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    6290e8: add esp, 0xc
    6290eb: ret 
    6290ec: nop 
    6290ed: nop 
    6290ee: nop 
    6290ef: nop 
    6290f0: push ecx
    6290f1: mov eax, dword ptr [0xac4988]
    6290f6: lea ecx, [eax*4]
    6290fd: mov dword ptr [esp], ecx
    629101: fild dword ptr [esp]
    629105: fadd qword ptr [0x7e1738]
- 0x629b13 bytes=e8e8c31900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    629aea: fstp qword ptr [esp + 0x40]
    629aee: call 0x65c7e0
    629af3: test eax, eax
    629af5: je 0x629aff
    629af7: fld qword ptr [0x7ef8f0]
    629afd: jmp 0x629b03
    629aff: fld qword ptr [esp + 0x30]
    629b03: fld qword ptr [esp + 0x38]
    629b07: fmul qword ptr [esp + 0x48]
    629b0b: fld st(1)
    629b0d: fmul qword ptr [esp + 0x40]
    629b11: fsubp st(1)
- 0x629b2a bytes=e8d1c31900 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    629b03: fld qword ptr [esp + 0x38]
    629b07: fmul qword ptr [esp + 0x48]
    629b0b: fld st(1)
    629b0d: fmul qword ptr [esp + 0x40]
    629b11: fsubp st(1)
    629b13: call 0x7c5f00
    629b18: fld qword ptr [esp + 0x38]
    629b1c: fmul qword ptr [esp + 0x40]
    629b20: fxch st(1)
    629b22: fmul qword ptr [esp + 0x48]
    629b26: mov edi, eax
    629b28: faddp st(1)
- 0x629f4b bytes=e8b0bf1900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    629f20: push 0x40
    629f22: push -0x40
    629f24: lea ecx, [eax + 0x218]
    629f2a: fstp qword ptr [esp + 0x20]
    629f2e: call 0x65c7e0
    629f33: mov dword ptr [esp + 0x10], eax
    629f37: fild dword ptr [esp + 0x10]
    629f3b: fld qword ptr [esp + 0x18]
    629f3f: fmul qword ptr [esp + 0x28]
    629f43: fld st(1)
    629f45: fmul qword ptr [esp + 0x20]
    629f49: fsubp st(1)
- 0x629f62 bytes=e899bf1900 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    629f3b: fld qword ptr [esp + 0x18]
    629f3f: fmul qword ptr [esp + 0x28]
    629f43: fld st(1)
    629f45: fmul qword ptr [esp + 0x20]
    629f49: fsubp st(1)
    629f4b: call 0x7c5f00
    629f50: fld qword ptr [esp + 0x18]
    629f54: fmul qword ptr [esp + 0x20]
    629f58: fxch st(1)
    629f5a: fmul qword ptr [esp + 0x28]
    629f5e: mov esi, eax
    629f60: faddp st(1)
- 0x62a1d7 bytes=e824bd1900 call 0x7c5f00 形态=[fstp] 前序(12条):
    62a1ac: fstp qword ptr [esp + 0x14]
    62a1b0: fild dword ptr [esp + 0x38]
    62a1b4: mov ebp, dword ptr [esp + 0x18]
    62a1b8: mov edx, dword ptr [esp + 0x14]
    62a1bc: push ebp
    62a1bd: push edx
    62a1be: fstp qword ptr [esp + 0x34]
    62a1c2: fild dword ptr [esp + 0x24]
    62a1c6: fstp qword ptr [esp + 0x2c]
    62a1ca: call 0x4cacb0
    62a1cf: fmul qword ptr [esp + 0x2c]
    62a1d3: fsubr qword ptr [esp + 0x34]
- 0x62a1f6 bytes=e805bd1900 call 0x7c5f00 形态=[none] 前序(12条):
    62a1ca: call 0x4cacb0
    62a1cf: fmul qword ptr [esp + 0x2c]
    62a1d3: fsubr qword ptr [esp + 0x34]
    62a1d7: call 0x7c5f00
    62a1dc: mov dword ptr [esp + 0x24], eax
    62a1e0: mov eax, dword ptr [esp + 0x1c]
    62a1e4: push ebp
    62a1e5: push eax
    62a1e6: call 0x4cad00
    62a1eb: fmul qword ptr [esp + 0x34]
    62a1ef: add esp, 0x10
    62a1f2: fiadd dword ptr [esp + 0x34]
- 0x62b4c6 bytes=e835aa1900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62b49c: nop 
    62b49d: nop 
    62b49e: nop 
    62b49f: nop 
    62b4a0: fld qword ptr [0xac4990]
    62b4a6: fsub qword ptr [0xac49c0]
    62b4ac: sub esp, 8
    62b4af: fstp qword ptr [esp]
    62b4b2: call 0x4cad50
    62b4b7: fmul qword ptr [0xac49b8]
    62b4bd: add esp, 8
    62b4c0: fmul qword ptr [0x7e1738]
- 0x62b55b bytes=e8a0a91900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62b538: add esp, 0xc
    62b53b: ret 
    62b53c: nop 
    62b53d: nop 
    62b53e: nop 
    62b53f: nop 
    62b540: push ecx
    62b541: mov eax, dword ptr [0xac4a18]
    62b546: lea ecx, [eax*4]
    62b54d: mov dword ptr [esp], ecx
    62b551: fild dword ptr [esp]
    62b555: fadd qword ptr [0x7e1738]
- 0x62b987 bytes=e874a51900 call 0x7c5f00 形态=[fld] 前序(12条):
    62b95c: cmp byte ptr [eax + 0x30f], bl
    62b962: je 0x62ba51
    62b968: mov ecx, dword ptr [esp + 0x34]
    62b96c: mov eax, dword ptr [edi]
    62b96e: fld dword ptr [ebp]
    62b971: mov edx, dword ptr [ecx]
    62b973: mov edi, dword ptr [edi + 4]
    62b976: fmul dword ptr [esi + 0xe4]
    62b97c: sub eax, edx
    62b97e: mov dword ptr [esp + 0x1c], eax
    62b982: mov eax, dword ptr [ecx + 4]
    62b985: sub edi, eax
- 0x62b9a9 bytes=e852a51900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62b97e: mov dword ptr [esp + 0x1c], eax
    62b982: mov eax, dword ptr [ecx + 4]
    62b985: sub edi, eax
    62b987: call 0x7c5f00
    62b98c: cdq 
    62b98d: xor eax, edx
    62b98f: sub eax, edx
    62b991: mov dword ptr [esp + 0x34], eax
    62b995: fild dword ptr [esp + 0x34]
    62b999: fstp dword ptr [esp + 0x34]
    62b99d: fld dword ptr [esi + 0x110]
    62b9a3: fmul dword ptr [esi + 0xe4]
- 0x62ba44 bytes=e8b7a41900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62ba19: fnstsw ax
    62ba1b: test ah, 1
    62ba1e: jne 0x62ba26
    62ba20: fstp st(0)
    62ba22: fld dword ptr [esp + 0x34]
    62ba26: mov eax, dword ptr [esi + 0xac]
    62ba2c: movsx ecx, byte ptr [eax + 0x30c]
    62ba33: inc ecx
    62ba34: mov dword ptr [esp + 0x34], ecx
    62ba38: fild dword ptr [esp + 0x34]
    62ba3c: fdivr st(1)
    62ba3e: fadd qword ptr [0x7e1718]
- 0x62bec4 bytes=e837a01900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62be92: fild dword ptr [esp + 0x1c]
    62be96: mov dword ptr [esp + 0x1c], 0xc0000000
    62be9e: mov eax, dword ptr [esp + 0x1c]
    62bea2: mov dword ptr [edx + 4], ecx
    62bea5: fstp dword ptr [esp + 0x30]
    62bea9: mov dword ptr [edx + 8], eax
    62beac: mov ecx, dword ptr [0x8871e0]
    62beb2: fld dword ptr [ebx + 8]
    62beb5: fild dword ptr [ecx + 0x16b8]
    62bebb: fsubp st(1)
    62bebd: fstp dword ptr [ebx + 8]
    62bec0: fld dword ptr [esp + 0x30]
- 0x62bece bytes=e82da01900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62bea2: mov dword ptr [edx + 4], ecx
    62bea5: fstp dword ptr [esp + 0x30]
    62bea9: mov dword ptr [edx + 8], eax
    62beac: mov ecx, dword ptr [0x8871e0]
    62beb2: fld dword ptr [ebx + 8]
    62beb5: fild dword ptr [ecx + 0x16b8]
    62bebb: fsubp st(1)
    62bebd: fstp dword ptr [ebx + 8]
    62bec0: fld dword ptr [esp + 0x30]
    62bec4: call 0x7c5f00
    62bec9: fld dword ptr [esp + 0x2c]
    62becd: push eax
- 0x62bed8 bytes=e823a01900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62beac: mov ecx, dword ptr [0x8871e0]
    62beb2: fld dword ptr [ebx + 8]
    62beb5: fild dword ptr [ecx + 0x16b8]
    62bebb: fsubp st(1)
    62bebd: fstp dword ptr [ebx + 8]
    62bec0: fld dword ptr [esp + 0x30]
    62bec4: call 0x7c5f00
    62bec9: fld dword ptr [esp + 0x2c]
    62becd: push eax
    62bece: call 0x7c5f00
    62bed3: fld dword ptr [esp + 0x2c]
    62bed7: push eax
- 0x62bef5 bytes=e806a01900 call 0x7c5f00 形态=[fld] 前序(12条):
    62becd: push eax
    62bece: call 0x7c5f00
    62bed3: fld dword ptr [esp + 0x2c]
    62bed7: push eax
    62bed8: call 0x7c5f00
    62bedd: push eax
    62bede: lea ecx, [esp + 0x44]
    62bee2: call 0x437090
    62bee7: push ebx
    62bee8: lea ecx, [esp + 0x2c]
    62beec: call 0x43a100
    62bef1: fld dword ptr [esp + 0x30]
- 0x62beff bytes=e8fc9f1900 call 0x7c5f00 形态=[fld] 前序(12条):
    62bed7: push eax
    62bed8: call 0x7c5f00
    62bedd: push eax
    62bede: lea ecx, [esp + 0x44]
    62bee2: call 0x437090
    62bee7: push ebx
    62bee8: lea ecx, [esp + 0x2c]
    62beec: call 0x43a100
    62bef1: fld dword ptr [esp + 0x30]
    62bef5: call 0x7c5f00
    62befa: fld dword ptr [esp + 0x2c]
    62befe: push eax
- 0x62bf09 bytes=e8f29f1900 call 0x7c5f00 形态=[fld] 前序(12条):
    62bede: lea ecx, [esp + 0x44]
    62bee2: call 0x437090
    62bee7: push ebx
    62bee8: lea ecx, [esp + 0x2c]
    62beec: call 0x43a100
    62bef1: fld dword ptr [esp + 0x30]
    62bef5: call 0x7c5f00
    62befa: fld dword ptr [esp + 0x2c]
    62befe: push eax
    62beff: call 0x7c5f00
    62bf04: fld dword ptr [esp + 0x2c]
    62bf08: push eax
- 0x62c45e bytes=e89d9a1900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62c41c: fadd dword ptr [esi + 0xe4]
    62c422: fstp dword ptr [esi + 0xe4]
    62c428: fld dword ptr [esp + 8]
    62c42c: fadd dword ptr [esi + 0x118]
    62c432: fstp dword ptr [esi + 0x118]
    62c438: fld dword ptr [esp + 0xc]
    62c43c: fadd dword ptr [esi + 0x11c]
    62c442: fstp dword ptr [esi + 0x11c]
    62c448: fld dword ptr [esp + 0x10]
    62c44c: fadd dword ptr [esi + 0x120]
    62c452: fstp dword ptr [esi + 0x120]
    62c458: fld dword ptr [esi + 0x118]
- 0x62c46d bytes=e88e9a1900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62c42c: fadd dword ptr [esi + 0x118]
    62c432: fstp dword ptr [esi + 0x118]
    62c438: fld dword ptr [esp + 0xc]
    62c43c: fadd dword ptr [esi + 0x11c]
    62c442: fstp dword ptr [esi + 0x11c]
    62c448: fld dword ptr [esp + 0x10]
    62c44c: fadd dword ptr [esi + 0x120]
    62c452: fstp dword ptr [esi + 0x120]
    62c458: fld dword ptr [esi + 0x118]
    62c45e: call 0x7c5f00
    62c463: fld dword ptr [esi + 0x11c]
    62c469: mov dword ptr [esp + 0x14], eax
- 0x62c47c bytes=e87f9a1900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62c43c: fadd dword ptr [esi + 0x11c]
    62c442: fstp dword ptr [esi + 0x11c]
    62c448: fld dword ptr [esp + 0x10]
    62c44c: fadd dword ptr [esi + 0x120]
    62c452: fstp dword ptr [esi + 0x120]
    62c458: fld dword ptr [esi + 0x118]
    62c45e: call 0x7c5f00
    62c463: fld dword ptr [esi + 0x11c]
    62c469: mov dword ptr [esp + 0x14], eax
    62c46d: call 0x7c5f00
    62c472: fld dword ptr [esi + 0x120]
    62c478: mov dword ptr [esp + 0x18], eax
- 0x62c772 bytes=e889971900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62c740: fild dword ptr [esp + 0x14]
    62c744: mov edx, dword ptr [0x8871e0]
    62c74a: fstp dword ptr [esp + 0x24]
    62c74e: fild dword ptr [esp + 0x18]
    62c752: fstp dword ptr [esp + 0x28]
    62c756: fild dword ptr [esp + 0x1c]
    62c75a: fstp dword ptr [esp + 0x2c]
    62c75e: fld dword ptr [esp + 0x3c]
    62c762: fild dword ptr [edx + 0x16b8]
    62c768: fsubp st(1)
    62c76a: fstp dword ptr [esp + 0x3c]
    62c76e: fld dword ptr [esp + 0x2c]
- 0x62c77c bytes=e87f971900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62c74e: fild dword ptr [esp + 0x18]
    62c752: fstp dword ptr [esp + 0x28]
    62c756: fild dword ptr [esp + 0x1c]
    62c75a: fstp dword ptr [esp + 0x2c]
    62c75e: fld dword ptr [esp + 0x3c]
    62c762: fild dword ptr [edx + 0x16b8]
    62c768: fsubp st(1)
    62c76a: fstp dword ptr [esp + 0x3c]
    62c76e: fld dword ptr [esp + 0x2c]
    62c772: call 0x7c5f00
    62c777: fld dword ptr [esp + 0x28]
    62c77b: push eax
- 0x62c786 bytes=e875971900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62c75a: fstp dword ptr [esp + 0x2c]
    62c75e: fld dword ptr [esp + 0x3c]
    62c762: fild dword ptr [edx + 0x16b8]
    62c768: fsubp st(1)
    62c76a: fstp dword ptr [esp + 0x3c]
    62c76e: fld dword ptr [esp + 0x2c]
    62c772: call 0x7c5f00
    62c777: fld dword ptr [esp + 0x28]
    62c77b: push eax
    62c77c: call 0x7c5f00
    62c781: fld dword ptr [esp + 0x28]
    62c785: push eax
- 0x62c7a7 bytes=e854971900 call 0x7c5f00 形态=[fld] 前序(12条):
    62c77c: call 0x7c5f00
    62c781: fld dword ptr [esp + 0x28]
    62c785: push eax
    62c786: call 0x7c5f00
    62c78b: push eax
    62c78c: lea ecx, [esp + 0x50]
    62c790: call 0x437090
    62c795: lea eax, [esp + 0x34]
    62c799: lea ecx, [esp + 0x24]
    62c79d: push eax
    62c79e: call 0x43a100
    62c7a3: fld dword ptr [esp + 0x2c]
- 0x62c7b1 bytes=e84a971900 call 0x7c5f00 形态=[fld] 前序(12条):
    62c786: call 0x7c5f00
    62c78b: push eax
    62c78c: lea ecx, [esp + 0x50]
    62c790: call 0x437090
    62c795: lea eax, [esp + 0x34]
    62c799: lea ecx, [esp + 0x24]
    62c79d: push eax
    62c79e: call 0x43a100
    62c7a3: fld dword ptr [esp + 0x2c]
    62c7a7: call 0x7c5f00
    62c7ac: fld dword ptr [esp + 0x28]
    62c7b0: push eax
- 0x62c7bb bytes=e840971900 call 0x7c5f00 形态=[fld] 前序(12条):
    62c790: call 0x437090
    62c795: lea eax, [esp + 0x34]
    62c799: lea ecx, [esp + 0x24]
    62c79d: push eax
    62c79e: call 0x43a100
    62c7a3: fld dword ptr [esp + 0x2c]
    62c7a7: call 0x7c5f00
    62c7ac: fld dword ptr [esp + 0x28]
    62c7b0: push eax
    62c7b1: call 0x7c5f00
    62c7b6: fld dword ptr [esp + 0x28]
    62c7ba: push eax
- 0x62ca3f bytes=e8bc941900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62ca12: mov edx, dword ptr [eax + 4]
    62ca15: mov dword ptr [esp + 0x18], edx
    62ca19: mov eax, dword ptr [eax + 8]
    62ca1c: mov dword ptr [esp + 0x34], ecx
    62ca20: fld dword ptr [esp + 0x18]
    62ca24: fchs 
    62ca26: fstp dword ptr [esp + 0x38]
    62ca2a: mov edx, eax
    62ca2c: mov dword ptr [esp + 0x1c], eax
    62ca30: mov dword ptr [esp + 0x3c], edx
    62ca34: mov byte ptr [ebp + 0x131], 1
    62ca3b: fld dword ptr [esp + 0x2c]
- 0x62ca49 bytes=e8b2941900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62ca1c: mov dword ptr [esp + 0x34], ecx
    62ca20: fld dword ptr [esp + 0x18]
    62ca24: fchs 
    62ca26: fstp dword ptr [esp + 0x38]
    62ca2a: mov edx, eax
    62ca2c: mov dword ptr [esp + 0x1c], eax
    62ca30: mov dword ptr [esp + 0x3c], edx
    62ca34: mov byte ptr [ebp + 0x131], 1
    62ca3b: fld dword ptr [esp + 0x2c]
    62ca3f: call 0x7c5f00
    62ca44: fld dword ptr [esp + 0x28]
    62ca48: push eax
- 0x62ca53 bytes=e8a8941900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62ca26: fstp dword ptr [esp + 0x38]
    62ca2a: mov edx, eax
    62ca2c: mov dword ptr [esp + 0x1c], eax
    62ca30: mov dword ptr [esp + 0x3c], edx
    62ca34: mov byte ptr [ebp + 0x131], 1
    62ca3b: fld dword ptr [esp + 0x2c]
    62ca3f: call 0x7c5f00
    62ca44: fld dword ptr [esp + 0x28]
    62ca48: push eax
    62ca49: call 0x7c5f00
    62ca4e: fld dword ptr [esp + 0x28]
    62ca52: push eax
- 0x62cb8d bytes=e86e931900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62cb55: fild dword ptr [esp + 0x10]
    62cb59: fmul qword ptr [0x7efb40]
    62cb5f: fadd qword ptr [0x7e1718]
    62cb65: fld st(0)
    62cb67: fmul dword ptr [esi + 0x10c]
    62cb6d: fstp dword ptr [esp + 0x14]
    62cb71: fld st(0)
    62cb73: fmul dword ptr [esi + 0x110]
    62cb79: fstp dword ptr [esp + 0x18]
    62cb7d: fmul dword ptr [esi + 0x114]
    62cb83: fld dword ptr [esp + 0x14]
    62cb87: fmul dword ptr [esi + 0xe4]
- 0x62cb9e bytes=e85d931900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62cb67: fmul dword ptr [esi + 0x10c]
    62cb6d: fstp dword ptr [esp + 0x14]
    62cb71: fld st(0)
    62cb73: fmul dword ptr [esi + 0x110]
    62cb79: fstp dword ptr [esp + 0x18]
    62cb7d: fmul dword ptr [esi + 0x114]
    62cb83: fld dword ptr [esp + 0x14]
    62cb87: fmul dword ptr [esi + 0xe4]
    62cb8d: call 0x7c5f00
    62cb92: fld dword ptr [esp + 0x18]
    62cb96: fmul dword ptr [esi + 0xe4]
    62cb9c: mov edi, eax
- 0x62cbab bytes=e850931900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62cb73: fmul dword ptr [esi + 0x110]
    62cb79: fstp dword ptr [esp + 0x18]
    62cb7d: fmul dword ptr [esi + 0x114]
    62cb83: fld dword ptr [esp + 0x14]
    62cb87: fmul dword ptr [esi + 0xe4]
    62cb8d: call 0x7c5f00
    62cb92: fld dword ptr [esp + 0x18]
    62cb96: fmul dword ptr [esi + 0xe4]
    62cb9c: mov edi, eax
    62cb9e: call 0x7c5f00
    62cba3: fmul dword ptr [esi + 0xe4]
    62cba9: mov ebx, eax
- 0x62cda3 bytes=e858911900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62cd86: fld st(2)
    62cd88: fmul st(3)
    62cd8a: faddp st(1)
    62cd8c: fld st(3)
    62cd8e: fmul st(4)
    62cd90: faddp st(1)
    62cd92: fstp qword ptr [esp]
    62cd95: fstp st(0)
    62cd97: fstp st(0)
    62cd99: fstp st(0)
    62cd9b: call 0x4cac40
    62cda0: add esp, 8
- 0x62d1ac bytes=e84f8d1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62d17b: mov eax, dword ptr [esp + 0x1c]
    62d17f: mov byte ptr [esp + 0x12], cl
    62d183: mov edx, dword ptr [esp + 0x10]
    62d187: and eax, 0xff
    62d18c: and edx, 0xff
    62d192: mov dword ptr [esp + 0x3c], edx
    62d196: fild dword ptr [esp + 0x3c]
    62d19a: mov dword ptr [esp + 0x3c], eax
    62d19e: fmul qword ptr [edi + 0xb8]
    62d1a4: fild dword ptr [esp + 0x3c]
    62d1a8: fmul st(2)
    62d1aa: faddp st(1)
- 0x62d1e1 bytes=e81a8d1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62d1b1: mov ecx, dword ptr [esp + 0x11]
    62d1b5: mov edx, dword ptr [esp + 0x1d]
    62d1b9: and ecx, 0xff
    62d1bf: and edx, 0xff
    62d1c5: mov dword ptr [esp + 0x3c], ecx
    62d1c9: mov esi, eax
    62d1cb: fild dword ptr [esp + 0x3c]
    62d1cf: mov dword ptr [esp + 0x3c], edx
    62d1d3: fmul qword ptr [edi + 0xb8]
    62d1d9: fild dword ptr [esp + 0x3c]
    62d1dd: fmul st(2)
    62d1df: faddp st(1)
- 0x62d215 bytes=e8e68c1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62d1e6: mov ecx, dword ptr [esp + 0x1e]
    62d1ea: mov ebp, eax
    62d1ec: mov eax, dword ptr [esp + 0x12]
    62d1f0: and ecx, 0xff
    62d1f6: and eax, 0xff
    62d1fb: mov dword ptr [esp + 0x3c], eax
    62d1ff: fild dword ptr [esp + 0x3c]
    62d203: mov dword ptr [esp + 0x3c], ecx
    62d207: fmul qword ptr [edi + 0xb8]
    62d20d: fild dword ptr [esp + 0x3c]
    62d211: fmul st(2)
    62d213: faddp st(1)
- 0x62d330 bytes=e8cb8b1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62d2fe: shl eax, 2
    62d301: mov ecx, dword ptr [eax + 0x836664]
    62d307: mov eax, dword ptr [eax + 0x836684]
    62d30d: add edx, ecx
    62d30f: mov ecx, dword ptr [esp + 0xc]
    62d313: add ecx, eax
    62d315: mov dword ptr [esp + 8], edx
    62d319: mov dword ptr [esp + 0xc], ecx
    62d31d: test bl, 1
    62d320: je 0x62d3d5
    62d326: fild dword ptr [esp + 8]
    62d32a: fadd dword ptr [esi + 0xcc]
- 0x62d343 bytes=e8b88b1900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62d30f: mov ecx, dword ptr [esp + 0xc]
    62d313: add ecx, eax
    62d315: mov dword ptr [esp + 8], edx
    62d319: mov dword ptr [esp + 0xc], ecx
    62d31d: test bl, 1
    62d320: je 0x62d3d5
    62d326: fild dword ptr [esp + 8]
    62d32a: fadd dword ptr [esi + 0xcc]
    62d330: call 0x7c5f00
    62d335: fild dword ptr [esp + 0xc]
    62d339: mov dword ptr [esp + 8], eax
    62d33d: fadd dword ptr [esi + 0xd0]
- 0x62d460 bytes=e89b8a1900 call 0x7c5f00 形态=[fld] 前序(12条):
    62d42b: mov ecx, dword ptr [0x8871e0]
    62d431: mov dword ptr [esp + 0x1c], ebp
    62d435: mov edx, dword ptr [eax + 0x2f8]
    62d43b: mov eax, dword ptr [ecx + 0x7ac]
    62d441: shl eax, 2
    62d444: fld dword ptr [esi + 0xe4]
    62d44a: mov ecx, dword ptr [eax + 0x8366a4]
    62d450: mov eax, dword ptr [eax + 0x8366c4]
    62d456: imul ecx, edx
    62d459: imul eax, edx
    62d45c: add edi, ecx
    62d45e: add ebx, eax
- 0x62db36 bytes=e8c5831900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62db0c: nop 
    62db0d: nop 
    62db0e: nop 
    62db0f: nop 
    62db10: fld qword ptr [0xac4a20]
    62db16: fsub qword ptr [0xac4a48]
    62db1c: sub esp, 8
    62db1f: fstp qword ptr [esp]
    62db22: call 0x4cad50
    62db27: fmul qword ptr [0xac4a40]
    62db2d: add esp, 8
    62db30: fmul qword ptr [0x7e1738]
- 0x62dbcb bytes=e830831900 call 0x7c5f00 形态=[fadd] 前序(12条):
    62dba8: add esp, 0xc
    62dbab: ret 
    62dbac: nop 
    62dbad: nop 
    62dbae: nop 
    62dbaf: nop 
    62dbb0: push ecx
    62dbb1: mov eax, dword ptr [0xac4a98]
    62dbb6: lea ecx, [eax*4]
    62dbbd: mov dword ptr [esp], ecx
    62dbc1: fild dword ptr [esp]
    62dbc5: fadd qword ptr [0x7e1738]
- 0x62e314 bytes=e8e77b1900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    62e2ed: je 0x62e2f9
    62e2ef: fstp st(0)
    62e2f1: fld qword ptr [0x7e3550]
    62e2f7: jmp 0x62e310
    62e2f9: fld dword ptr [0x7e2ac8]
    62e2ff: fcomp st(1)
    62e301: fnstsw ax
    62e303: test ah, 1
    62e306: je 0x62e310
    62e308: fstp st(0)
    62e30a: fld dword ptr [0x7e2ac8]
    62e310: fimul dword ptr [esp + 0xc]
- 0x62f069 bytes=e8926e1900 call 0x7c5f00 形态=[fld] 前序(12条):
    62f035: mov ecx, edi
    62f037: call 0x62d5e0
    62f03c: dec ebx
    62f03d: mov dword ptr [esp + 0x28], ebx
    62f041: jns 0x62edf1
    62f047: mov al, byte ptr [esi + 0xf8]
    62f04d: test al, al
    62f04f: jne 0x62f1f3
    62f055: mov al, byte ptr [esi + 0x90]
    62f05b: test al, al
    62f05d: je 0x62f1f3
    62f063: fld dword ptr [esi + 0xe8]
- 0x62f2c7 bytes=e8346c1900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62f2a1: fild dword ptr [esp + 0x44]
    62f2a5: fst qword ptr [esp + 0x50]
    62f2a9: fmul qword ptr [esp + 0x50]
    62f2ad: fld qword ptr [esp + 0x28]
    62f2b1: fmul qword ptr [esp + 0x28]
    62f2b5: faddp st(1)
    62f2b7: fld st(1)
    62f2b9: fmul st(2)
    62f2bb: faddp st(1)
    62f2bd: fstp qword ptr [esp]
    62f2c0: fstp st(0)
    62f2c2: call 0x4cac40
- 0x62f2f1 bytes=e80a6c1900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62f2d0: fld qword ptr [esp + 0x50]
    62f2d4: fld st(1)
    62f2d6: fmul st(2)
    62f2d8: fld st(1)
    62f2da: fmul st(2)
    62f2dc: mov dword ptr [esp + 0x1c], eax
    62f2e0: faddp st(1)
    62f2e2: fstp qword ptr [esp]
    62f2e5: fstp st(0)
    62f2e7: fstp st(0)
    62f2e9: call 0x4cac40
    62f2ee: add esp, 8
- 0x62f33e bytes=e8bd6b1900 call 0x7c5f00 形态=[none] 前序(12条):
    62f316: mov dword ptr [esp + 0x1c], ecx
    62f31a: cmp ebx, eax
    62f31c: jl 0x62f324
    62f31e: mov ebx, eax
    62f320: mov dword ptr [esp + 0x18], ebx
    62f324: neg eax
    62f326: cmp ebx, eax
    62f328: jg 0x62f32e
    62f32a: mov dword ptr [esp + 0x18], eax
    62f32e: fild dword ptr [esp + 0x14]
    62f332: mov eax, dword ptr [edi + 0xac]
    62f338: fmul qword ptr [eax + 0x2c8]
- 0x62f58e bytes=e86d691900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62f551: fadd dword ptr [esp + 0x3c]
    62f555: fld dword ptr [esp + 0x94]
    62f55c: fadd dword ptr [esp + 0x60]
    62f560: mov edx, dword ptr [eax + 4]
    62f563: mov dword ptr [esp + 0x84], ecx
    62f56a: mov dword ptr [esp + 0x88], edx
    62f571: mov eax, dword ptr [eax + 8]
    62f574: fstp dword ptr [esp + 0x60]
    62f578: fld dword ptr [esp + 0x98]
    62f57f: fadd dword ptr [esp + 0x64]
    62f583: mov dword ptr [esp + 0x8c], eax
    62f58a: fstp dword ptr [esp + 0x64]
- 0x62f599 bytes=e862691900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62f560: mov edx, dword ptr [eax + 4]
    62f563: mov dword ptr [esp + 0x84], ecx
    62f56a: mov dword ptr [esp + 0x88], edx
    62f571: mov eax, dword ptr [eax + 8]
    62f574: fstp dword ptr [esp + 0x60]
    62f578: fld dword ptr [esp + 0x98]
    62f57f: fadd dword ptr [esp + 0x64]
    62f583: mov dword ptr [esp + 0x8c], eax
    62f58a: fstp dword ptr [esp + 0x64]
    62f58e: call 0x7c5f00
    62f593: fld dword ptr [esp + 0x60]
    62f597: mov esi, eax
- 0x62f5a4 bytes=e857691900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62f571: mov eax, dword ptr [eax + 8]
    62f574: fstp dword ptr [esp + 0x60]
    62f578: fld dword ptr [esp + 0x98]
    62f57f: fadd dword ptr [esp + 0x64]
    62f583: mov dword ptr [esp + 0x8c], eax
    62f58a: fstp dword ptr [esp + 0x64]
    62f58e: call 0x7c5f00
    62f593: fld dword ptr [esp + 0x60]
    62f597: mov esi, eax
    62f599: call 0x7c5f00
    62f59e: fld dword ptr [esp + 0x64]
    62f5a2: mov ebp, eax
- 0x62fac3 bytes=e838641900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    62faa6: fld st(2)
    62faa8: fmul st(3)
    62faaa: faddp st(1)
    62faac: fld st(3)
    62faae: fmul st(4)
    62fab0: faddp st(1)
    62fab2: fstp qword ptr [esp]
    62fab5: fstp st(0)
    62fab7: fstp st(0)
    62fab9: fstp st(0)
    62fabb: call 0x4cac40
    62fac0: add esp, 8
- 0x62fb2e bytes=e8cd631900 call 0x7c5f00 形态=[fstp] 前序(12条):
    62fb03: fstp qword ptr [esp + 0x10]
    62fb07: fild dword ptr [esp + 0x18]
    62fb0b: mov eax, dword ptr [esp + 0x14]
    62fb0f: mov ecx, dword ptr [esp + 0x10]
    62fb13: push eax
    62fb14: push ecx
    62fb15: fstp qword ptr [esp + 0x38]
    62fb19: fild dword ptr [esp + 0x4c]
    62fb1d: fstp qword ptr [esp + 0x20]
    62fb21: call 0x4cacb0
    62fb26: fmul qword ptr [esp + 0x38]
    62fb2a: fsubr qword ptr [esp + 0x20]
- 0x62fb51 bytes=e8aa631900 call 0x7c5f00 形态=[none] 前序(12条):
    62fb26: fmul qword ptr [esp + 0x38]
    62fb2a: fsubr qword ptr [esp + 0x20]
    62fb2e: call 0x7c5f00
    62fb33: mov edx, dword ptr [esp + 0x1c]
    62fb37: mov dword ptr [esp + 0x20], eax
    62fb3b: mov eax, dword ptr [esp + 0x18]
    62fb3f: push edx
    62fb40: push eax
    62fb41: call 0x4cad00
    62fb46: fmul qword ptr [esp + 0x40]
    62fb4a: add esp, 0x10
    62fb4d: fiadd dword ptr [esp + 0x40]
- 0x62fcb2 bytes=e849621900 call 0x7c5f00 形态=[none] 前序(12条):
    62fc81: fnstsw ax
    62fc83: test ah, 1
    62fc86: jne 0x62fc90
    62fc88: mov dword ptr [esp + 0x10], 1
    62fc90: movsx eax, word ptr [ebx*2 + 0xb46254]
    62fc98: lea eax, [eax + eax*2]
    62fc9b: shl eax, 2
    62fc9e: mov dword ptr [esp + 0x18], eax
    62fca2: fild dword ptr [esp + 0x18]
    62fca6: fild dword ptr [esp + 0x10]
    62fcaa: fmul dword ptr [0x7efd84]
    62fcb0: fdivp st(1)
- 0x630a96 bytes=e865541900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    630a6c: nop 
    630a6d: nop 
    630a6e: nop 
    630a6f: nop 
    630a70: fld qword ptr [0xac4ab0]
    630a76: fsub qword ptr [0xac4ad8]
    630a7c: sub esp, 8
    630a7f: fstp qword ptr [esp]
    630a82: call 0x4cad50
    630a87: fmul qword ptr [0xac4ad0]
    630a8d: add esp, 8
    630a90: fmul qword ptr [0x7e1738]
- 0x630b2b bytes=e8d0531900 call 0x7c5f00 形态=[fadd] 前序(12条):
    630b08: add esp, 0xc
    630b0b: ret 
    630b0c: nop 
    630b0d: nop 
    630b0e: nop 
    630b0f: nop 
    630b10: push ecx
    630b11: mov eax, dword ptr [0xac4b28]
    630b16: lea ecx, [eax*4]
    630b1d: mov dword ptr [esp], ecx
    630b21: fild dword ptr [esp]
    630b25: fadd qword ptr [0x7e1738]
- 0x6334c6 bytes=e8352a1900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    63349c: nop 
    63349d: nop 
    63349e: nop 
    63349f: nop 
    6334a0: fld qword ptr [0xac4b68]
    6334a6: fsub qword ptr [0xac4c10]
    6334ac: sub esp, 8
    6334af: fstp qword ptr [esp]
    6334b2: call 0x4cad50
    6334b7: fmul qword ptr [0xac4be8]
    6334bd: add esp, 8
    6334c0: fmul qword ptr [0x7e1738]
- 0x63355b bytes=e8a0291900 call 0x7c5f00 形态=[fadd] 前序(12条):
    633538: add esp, 0xc
    63353b: ret 
    63353c: nop 
    63353d: nop 
    63353e: nop 
    63353f: nop 
    633540: push ecx
    633541: mov eax, dword ptr [0xac4cf0]
    633546: lea ecx, [eax*4]
    63354d: mov dword ptr [esp], ecx
    633551: fild dword ptr [esp]
    633555: fadd qword ptr [0x7e1738]
- 0x63d5ad bytes=e84e891800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    63d58d: sub esp, 8
    63d590: fild dword ptr [esp + 0x1c]
    63d594: fld st(0)
    63d596: fmul st(1)
    63d598: fld st(2)
    63d59a: fmul st(3)
    63d59c: faddp st(1)
    63d59e: fstp qword ptr [esp]
    63d5a1: fstp st(0)
    63d5a3: fstp st(0)
    63d5a5: call 0x4cac40
    63d5aa: add esp, 8
- 0x63d683 bytes=e878881800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    63d662: fild dword ptr [esp + 0x24]
    63d666: mov dword ptr [esp + 0x1c], edx
    63d66a: fld st(0)
    63d66c: fmul st(1)
    63d66e: fld st(2)
    63d670: fmul st(3)
    63d672: faddp st(1)
    63d674: fstp qword ptr [esp]
    63d677: fstp st(0)
    63d679: fstp st(0)
    63d67b: call 0x4cac40
    63d680: add esp, 8
- 0x63f5b6 bytes=e845691800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    63f58c: nop 
    63f58d: nop 
    63f58e: nop 
    63f58f: nop 
    63f590: fld qword ptr [0xac4cf8]
    63f596: fsub qword ptr [0xac4d20]
    63f59c: sub esp, 8
    63f59f: fstp qword ptr [esp]
    63f5a2: call 0x4cad50
    63f5a7: fmul qword ptr [0xac4d18]
    63f5ad: add esp, 8
    63f5b0: fmul qword ptr [0x7e1738]
- 0x63f64b bytes=e8b0681800 call 0x7c5f00 形态=[fadd] 前序(12条):
    63f628: add esp, 0xc
    63f62b: ret 
    63f62c: nop 
    63f62d: nop 
    63f62e: nop 
    63f62f: nop 
    63f630: push ecx
    63f631: mov eax, dword ptr [0xac4e70]
    63f636: lea ecx, [eax*4]
    63f63d: mov dword ptr [esp], ecx
    63f641: fild dword ptr [esp]
    63f645: fadd qword ptr [0x7e1738]
- 0x63f8c3 bytes=e838661800 call 0x7c5f00 形态=[fadd] 前序(12条):
    63f89c: mov ebp, dword ptr [eax + 0xee0]
    63f8a2: add edx, ebp
    63f8a4: dec edi
    63f8a5: jne 0x63f889
    63f8a7: pop edi
    63f8a8: pop ebp
    63f8a9: add edx, ecx
    63f8ab: mov dword ptr [esp + 8], edx
    63f8af: fild dword ptr [esp + 8]
    63f8b3: fadd qword ptr [0x7ed8c8]
    63f8b9: fdivr qword ptr [0x7ed8c8]
    63f8bf: fimul dword ptr [esp + 0xc]
- 0x63f930 bytes=e8cb651800 call 0x7c5f00 形态=[none] 前序(12条):
    63f907: add ecx, edx
    63f909: mov edx, dword ptr [esi + 0x152c]
    63f90f: add ecx, edx
    63f911: mov dword ptr [esp + 8], eax
    63f915: cmp ecx, eax
    63f917: mov dword ptr [esp + 4], ecx
    63f91b: pop esi
    63f91c: jle 0x63f922
    63f91e: mov dword ptr [esp], eax
    63f922: fild dword ptr [esp]
    63f926: fidiv dword ptr [esp + 4]
    63f92a: fmul qword ptr [0x7e3568]
- 0x63fab4 bytes=e847641800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    63fa8a: fld qword ptr [esp + 0x20]
    63fa8e: fdiv qword ptr [esp + 0x28]
    63fa92: fld qword ptr [esp + 0x18]
    63fa96: fdiv qword ptr [esp + 0x28]
    63fa9a: fstp qword ptr [esp + 0x30]
    63fa9e: jmp 0x63faa8
    63faa0: fld qword ptr [esp + 0x38]
    63faa4: fld qword ptr [esp + 0x40]
    63faa8: fild dword ptr [esp + 0x14]
    63faac: fld st(0)
    63faae: fmul st(3)
    63fab0: fst qword ptr [esp + 0x38]
- 0x63fac8 bytes=e833641800 call 0x7c5f00 形态=[fld] 前序(12条):
    63faa0: fld qword ptr [esp + 0x38]
    63faa4: fld qword ptr [esp + 0x40]
    63faa8: fild dword ptr [esp + 0x14]
    63faac: fld st(0)
    63faae: fmul st(3)
    63fab0: fst qword ptr [esp + 0x38]
    63fab4: call 0x7c5f00
    63fab9: mov esi, dword ptr [ebp + 0x10]
    63fabc: fld st(0)
    63fabe: fmul qword ptr [esp + 0x30]
    63fac2: mov dword ptr [esi], eax
    63fac4: fst qword ptr [esp + 0x40]
- 0x63fada bytes=e821641800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    63fab9: mov esi, dword ptr [ebp + 0x10]
    63fabc: fld st(0)
    63fabe: fmul qword ptr [esp + 0x30]
    63fac2: mov dword ptr [esi], eax
    63fac4: fst qword ptr [esp + 0x40]
    63fac8: call 0x7c5f00
    63facd: mov ebx, dword ptr [ebp + 0xc]
    63fad0: fmul st(1)
    63fad2: mov dword ptr [ebx], eax
    63fad4: fstp st(2)
    63fad6: fstp st(0)
    63fad8: fld st(0)
- 0x63fb08 bytes=e8f3631800 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    63fae6: mov dword ptr [edx], eax
    63fae8: fild dword ptr [esi]
    63faea: fild dword ptr [ebx]
    63faec: fsubr qword ptr [esp + 0x40]
    63faf0: fild dword ptr [esp + 0x14]
    63faf4: fsubr st(3)
    63faf6: faddp st(1)
    63faf8: fld qword ptr [esp + 0x38]
    63fafc: fsub st(2)
    63fafe: faddp st(1)
    63fb00: fadd st(1)
    63fb02: fadd qword ptr [0x7e3808]
- 0x64036a bytes=e8915b1800 call 0x7c5f00 形态=[none] 前序(12条):
    64033f: add ecx, edi
    640341: mov dword ptr [esp + 0x18], eax
    640345: cmp ecx, eax
    640347: mov dword ptr [esp + 0xc], ecx
    64034b: jle 0x640351
    64034d: mov dword ptr [esp + 0xc], eax
    640351: lea ecx, [esp + 0x28]
    640355: call 0x6c8c40
    64035a: fild dword ptr [esp + 0xc]
    64035e: mov edi, eax
    640360: fidiv dword ptr [esp + 0x18]
    640364: fmul qword ptr [0x7e3568]
- 0x6405e6 bytes=e815591800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6405bc: nop 
    6405bd: nop 
    6405be: nop 
    6405bf: nop 
    6405c0: fld qword ptr [0xac4e88]
    6405c6: fsub qword ptr [0xac4eb8]
    6405cc: sub esp, 8
    6405cf: fstp qword ptr [esp]
    6405d2: call 0x4cad50
    6405d7: fmul qword ptr [0xac4eb0]
    6405dd: add esp, 8
    6405e0: fmul qword ptr [0x7e1738]
- 0x64067b bytes=e880581800 call 0x7c5f00 形态=[fadd] 前序(12条):
    640658: add esp, 0xc
    64065b: ret 
    64065c: nop 
    64065d: nop 
    64065e: nop 
    64065f: nop 
    640660: push ecx
    640661: mov eax, dword ptr [0xac4f08]
    640666: lea ecx, [eax*4]
    64066d: mov dword ptr [esp], ecx
    640671: fild dword ptr [esp]
    640675: fadd qword ptr [0x7e1738]
- 0x642886 bytes=e875361800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    64285c: nop 
    64285d: nop 
    64285e: nop 
    64285f: nop 
    642860: fld qword ptr [0xac4f10]
    642866: fsub qword ptr [0xac4f38]
    64286c: sub esp, 8
    64286f: fstp qword ptr [esp]
    642872: call 0x4cad50
    642877: fmul qword ptr [0xac4f30]
    64287d: add esp, 8
    642880: fmul qword ptr [0x7e1738]
- 0x64291b bytes=e8e0351800 call 0x7c5f00 形态=[fadd] 前序(12条):
    6428f8: add esp, 0xc
    6428fb: ret 
    6428fc: nop 
    6428fd: nop 
    6428fe: nop 
    6428ff: nop 
    642900: push ecx
    642901: mov eax, dword ptr [0xac5010]
    642906: lea ecx, [eax*4]
    64290d: mov dword ptr [esp], ecx
    642911: fild dword ptr [esp]
    642915: fadd qword ptr [0x7e1738]
- 0x64354c bytes=e8af291800 call 0x7c5f00 形态=[none] 前序(12条):
    643525: push edx
    643526: push ecx
    643527: mov ecx, ebx
    643529: call dword ptr [eax + 0x58]
    64352c: fild dword ptr [esp + 0x20]
    643530: mov edx, dword ptr [esp + 0x18]
    643534: mov eax, dword ptr [esp + 0x1c]
    643538: mov dword ptr [esp + 0x38], edx
    64353c: mov dword ptr [esp + 0x3c], eax
    643540: fmul qword ptr [esp + 0x64]
    643544: mov dword ptr [esp + 0x40], edi
    643548: mov dword ptr [esp + 0x44], ebp
- 0x643c88 bytes=e873221800 call 0x7c5f00 形态=[fadd] 前序(12条):
    643c66: test ecx, ecx
    643c68: mov dword ptr [esp + 4], ecx
    643c6c: jle 0x643c79
    643c6e: lea eax, [esi + 8]
    643c71: fadd qword ptr [eax]
    643c73: add eax, 8
    643c76: dec ecx
    643c77: jne 0x643c71
    643c79: fild dword ptr [esp + 4]
    643c7d: fdivr st(1)
    643c7f: fdiv qword ptr [esi + 0x48]
    643c82: fmul qword ptr [0x7e2ac0]
- 0x643cff bytes=e8fc211800 call 0x7c5f00 形态=[fadd] 前序(12条):
    643cdb: mov dword ptr [esp + 4], ecx
    643cdf: jle 0x643cec
    643ce1: lea eax, [esi + 8]
    643ce4: fadd qword ptr [eax]
    643ce6: add eax, 8
    643ce9: dec ecx
    643cea: jne 0x643ce4
    643cec: fild dword ptr [esp + 4]
    643cf0: mov dword ptr [esp + 8], edx
    643cf4: fdivr st(1)
    643cf6: fdiv qword ptr [esi + 0x48]
    643cf9: fmul qword ptr [0x7e2ac0]
- 0x643d99 bytes=e862211800 call 0x7c5f00 形态=[fadd] 前序(12条):
    643d78: push edi
    643d79: mov dword ptr [esp + 0xc], ecx
    643d7d: jle 0x643d8a
    643d7f: lea eax, [esi + 8]
    643d82: fadd qword ptr [eax]
    643d84: add eax, 8
    643d87: dec ecx
    643d88: jne 0x643d82
    643d8a: fild dword ptr [esp + 0xc]
    643d8e: fdivr st(1)
    643d90: fdiv qword ptr [esi + 0x48]
    643d93: fmul qword ptr [0x7e2ac0]
- 0x643e35 bytes=e8c6201800 call 0x7c5f00 形态=[fadd] 前序(12条):
    643e11: mov dword ptr [esp + 0xc], ecx
    643e15: jle 0x643e22
    643e17: lea eax, [esi + 8]
    643e1a: fadd qword ptr [eax]
    643e1c: add eax, 8
    643e1f: dec ecx
    643e20: jne 0x643e1a
    643e22: fild dword ptr [esp + 0xc]
    643e26: mov dword ptr [esp + 0x10], edi
    643e2a: fdivr st(1)
    643e2c: fdiv qword ptr [esi + 0x48]
    643e2f: fmul qword ptr [0x7e2ac0]
- 0x643fa6 bytes=e8551f1800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    643f7c: nop 
    643f7d: nop 
    643f7e: nop 
    643f7f: nop 
    643f80: fld qword ptr [0xac5018]
    643f86: fsub qword ptr [0xac5030]
    643f8c: sub esp, 8
    643f8f: fstp qword ptr [esp]
    643f92: call 0x4cad50
    643f97: fmul qword ptr [0xac5028]
    643f9d: add esp, 8
    643fa0: fmul qword ptr [0x7e1738]
- 0x64403b bytes=e8c01e1800 call 0x7c5f00 形态=[fadd] 前序(12条):
    644018: add esp, 0xc
    64401b: ret 
    64401c: nop 
    64401d: nop 
    64401e: nop 
    64401f: nop 
    644020: push ecx
    644021: mov eax, dword ptr [0xac5080]
    644026: lea ecx, [eax*4]
    64402d: mov dword ptr [esp], ecx
    644031: fild dword ptr [esp]
    644035: fadd qword ptr [0x7e1738]
- 0x644ae6 bytes=e815141800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    644abc: nop 
    644abd: nop 
    644abe: nop 
    644abf: nop 
    644ac0: fld qword ptr [0xac5088]
    644ac6: fsub qword ptr [0xac50a0]
    644acc: sub esp, 8
    644acf: fstp qword ptr [esp]
    644ad2: call 0x4cad50
    644ad7: fmul qword ptr [0xac5098]
    644add: add esp, 8
    644ae0: fmul qword ptr [0x7e1738]
- 0x644b7b bytes=e880131800 call 0x7c5f00 形态=[fadd] 前序(12条):
    644b58: add esp, 0xc
    644b5b: ret 
    644b5c: nop 
    644b5d: nop 
    644b5e: nop 
    644b5f: nop 
    644b60: push ecx
    644b61: mov eax, dword ptr [0xac50f0]
    644b66: lea ecx, [eax*4]
    644b6d: mov dword ptr [esp], ecx
    644b71: fild dword ptr [esp]
    644b75: fadd qword ptr [0x7e1738]
- 0x646b76 bytes=e885f31700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    646b4c: nop 
    646b4d: nop 
    646b4e: nop 
    646b4f: nop 
    646b50: fld qword ptr [0xac5208]
    646b56: fsub qword ptr [0xafa260]
    646b5c: sub esp, 8
    646b5f: fstp qword ptr [esp]
    646b62: call 0x4cad50
    646b67: fmul qword ptr [0xac6650]
    646b6d: add esp, 8
    646b70: fmul qword ptr [0x7e1738]
- 0x646c0b bytes=e8f0f21700 call 0x7c5f00 形态=[fadd] 前序(12条):
    646be8: add esp, 0xc
    646beb: ret 
    646bec: nop 
    646bed: nop 
    646bee: nop 
    646bef: nop 
    646bf0: push ecx
    646bf1: mov eax, dword ptr [0xb0446c]
    646bf6: lea ecx, [eax*4]
    646bfd: mov dword ptr [esp], ecx
    646c01: fild dword ptr [esp]
    646c05: fadd qword ptr [0x7e1738]
- 0x64a68e bytes=e86db81700 call 0x7c5f00 形态=[fld] 前序(12条):
    64a663: cmp eax, 0x68
    64a666: jne 0x64a734
    64a66c: push ebx
    64a66d: lea ebx, [esi + 4]
    64a670: push ebp
    64a671: mov ecx, ebx
    64a673: call 0x735120
    64a678: mov ebp, eax
    64a67a: mov eax, dword ptr [0x8871e0]
    64a67f: lea edi, [esi + 0x19]
    64a682: fld qword ptr [eax + 0x14c0]
    64a688: fmul qword ptr [0x7e27f8]
- 0x64a6cd bytes=e82eb81700 call 0x7c5f00 形态=[fld] 前序(12条):
    64a6a6: test eax, eax
    64a6a8: jne 0x64a703
    64a6aa: mov ecx, ebx
    64a6ac: call 0x735120
    64a6b1: mov ebx, eax
    64a6b3: mov eax, dword ptr [0x8871e0]
    64a6b8: xor edx, edx
    64a6ba: push 0
    64a6bc: fld qword ptr [eax + 0x14c0]
    64a6c2: fmul qword ptr [0x7e27f8]
    64a6c8: mov dl, byte ptr [esi + 0x18]
    64a6cb: mov esi, edx
- 0x64d4a0 bytes=e85b8a1700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    64d44c: fadd dword ptr [esp + 0xb4]
    64d453: mov edx, dword ptr [esp + 0xa4]
    64d45a: mov dword ptr [esp + 0xb0], edx
    64d461: fstp dword ptr [esp + 0xa8]
    64d468: fld dword ptr [esp + 0xc4]
    64d46f: fadd dword ptr [esp + 0xb8]
    64d476: mov eax, dword ptr [esp + 0xa8]
    64d47d: mov dword ptr [esp + 0xb4], eax
    64d484: fstp dword ptr [esp + 0xac]
    64d48b: mov ecx, dword ptr [esp + 0xac]
    64d492: fld dword ptr [esp + 0xa4]
    64d499: mov dword ptr [esp + 0xb8], ecx
- 0x64d4b4 bytes=e8478a1700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    64d461: fstp dword ptr [esp + 0xa8]
    64d468: fld dword ptr [esp + 0xc4]
    64d46f: fadd dword ptr [esp + 0xb8]
    64d476: mov eax, dword ptr [esp + 0xa8]
    64d47d: mov dword ptr [esp + 0xb4], eax
    64d484: fstp dword ptr [esp + 0xac]
    64d48b: mov ecx, dword ptr [esp + 0xac]
    64d492: fld dword ptr [esp + 0xa4]
    64d499: mov dword ptr [esp + 0xb8], ecx
    64d4a0: call 0x7c5f00
    64d4a5: fld dword ptr [esp + 0xa8]
    64d4ac: mov word ptr [esp + 0xd4], ax
- 0x64d660 bytes=e89b881700 call 0x7c5f00 形态=[fld] 前序(12条):
    64d639: shr eax, 8
    64d63c: and al, 1
    64d63e: lea edx, [esp + 0x24]
    64d642: push eax
    64d643: push ebp
    64d644: push ecx
    64d645: push edx
    64d646: mov ecx, 0x87e8b8
    64d64b: call 0x42d170
    64d650: lea eax, [esp + 0xd8]
    64d657: jmp 0x64d688
    64d659: fld dword ptr [esp + 0xa4]
- 0x64d674 bytes=e887881700 call 0x7c5f00 形态=[fld] 前序(12条):
    64d642: push eax
    64d643: push ebp
    64d644: push ecx
    64d645: push edx
    64d646: mov ecx, 0x87e8b8
    64d64b: call 0x42d170
    64d650: lea eax, [esp + 0xd8]
    64d657: jmp 0x64d688
    64d659: fld dword ptr [esp + 0xa4]
    64d660: call 0x7c5f00
    64d665: fld dword ptr [esp + 0xa8]
    64d66c: mov word ptr [esp + 0xc8], ax
- 0x64e4a2 bytes=e8597a1700 call 0x7c5f00 形态=[fld] 前序(12条):
    64e47b: fld qword ptr [edi + 0x578]
    64e481: mov edx, dword ptr [esp + 0x28]
    64e485: mov eax, dword ptr [esp + 0x48]
    64e489: fmul qword ptr [0x7e1710]
    64e48f: mov ecx, dword ptr [esp + 0x44]
    64e493: push edx
    64e494: shr ebp, 7
    64e497: inc ebp
    64e498: push eax
    64e499: shr ebp, 1
    64e49b: and ebp, 0xff
    64e4a1: push ecx
- 0x650dbc bytes=e83f511700 call 0x7c5f00 形态=[fld] 前序(12条):
    650d8d: shr eax, 7
    650d90: inc eax
    650d91: shr eax, 1
    650d93: mov byte ptr [esi + 0x64], al
    650d96: mov edx, dword ptr [edi]
    650d98: call dword ptr [edx + 0x184]
    650d9e: mov byte ptr [esi + 0x66], al
    650da1: mov eax, dword ptr [edi + 0x6c0]
    650da7: mov ecx, dword ptr [eax + 0xdf8]
    650dad: mov dword ptr [esi + 4], ecx
    650db0: fld qword ptr [edi + 0x578]
    650db6: fmul qword ptr [0x7e1710]
- 0x650fac bytes=e84f4f1700 call 0x7c5f00 形态=[fld] 前序(12条):
    650f7d: shr edx, 7
    650f80: inc edx
    650f81: shr edx, 1
    650f83: mov byte ptr [esi + 0x65], dl
    650f86: mov eax, dword ptr [edi]
    650f88: call dword ptr [eax + 0x184]
    650f8e: mov byte ptr [esi + 0x66], al
    650f91: mov ecx, dword ptr [edi + 0x6c4]
    650f97: mov edx, dword ptr [ecx + 0xdf8]
    650f9d: mov dword ptr [esi + 4], edx
    650fa0: fld qword ptr [edi + 0x578]
    650fa6: fmul qword ptr [0x7e1710]
- 0x6511ff bytes=e8fc4c1700 call 0x7c5f00 形态=[fld] 前序(12条):
    6511d0: shr eax, 7
    6511d3: inc eax
    6511d4: shr eax, 1
    6511d6: mov byte ptr [esi + 0x64], al
    6511d9: mov edx, dword ptr [edi]
    6511db: call dword ptr [edx + 0x184]
    6511e1: mov byte ptr [esi + 0x66], al
    6511e4: mov eax, dword ptr [edi + 0x6c4]
    6511ea: mov ecx, dword ptr [eax + 0xdf8]
    6511f0: mov dword ptr [esi + 4], ecx
    6511f3: fld qword ptr [edi + 0x578]
    6511f9: fmul qword ptr [0x7e1710]
- 0x652168 bytes=e8933d1700 call 0x7c5f00 形态=[none] 前序(12条):
    652135: mov ebx, dword ptr [ecx + eax*8]
    652138: lea edi, [ecx + eax*8]
    65213b: mov al, byte ptr [0xa8dba0]
    652140: test al, al
    652142: je 0x652187
    652144: mov ecx, dword ptr [0xa8b554]
    65214a: mov dword ptr [esp + 0x10], 0
    652152: fild dword ptr [0xa8b558]
    652158: mov dword ptr [esp + 0xc], ecx
    65215c: fild qword ptr [esp + 0xc]
    652160: fdivp st(1)
    652162: fdivr dword ptr [0x7f02a4]
- 0x652776 bytes=e885371700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65274c: nop 
    65274d: nop 
    65274e: nop 
    65274f: nop 
    652750: fld qword ptr [0xb048a0]
    652756: fsub qword ptr [0xb048e8]
    65275c: sub esp, 8
    65275f: fstp qword ptr [esp]
    652762: call 0x4cad50
    652767: fmul qword ptr [0xb048d8]
    65276d: add esp, 8
    652770: fmul qword ptr [0x7e1738]
- 0x65280b bytes=e8f0361700 call 0x7c5f00 形态=[fadd] 前序(12条):
    6527e8: add esp, 0xc
    6527eb: ret 
    6527ec: nop 
    6527ed: nop 
    6527ee: nop 
    6527ef: nop 
    6527f0: push ecx
    6527f1: mov eax, dword ptr [0xb04a34]
    6527f6: lea ecx, [eax*4]
    6527fd: mov dword ptr [esp], ecx
    652801: fild dword ptr [esp]
    652805: fadd qword ptr [0x7e1738]
- 0x6548f7 bytes=e804161700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6548c9: fld st(0)
    6548cb: fmul dword ptr [esp + 0x8c]
    6548d2: fst dword ptr [esp + 0x60]
    6548d6: fcomp dword ptr [0x7f041c]
    6548dc: fnstsw ax
    6548de: test ah, 1
    6548e1: je 0x654902
    6548e3: fstp st(0)
    6548e5: fstp st(0)
    6548e7: fld dword ptr [esp + 0x60]
    6548eb: mov edi, 0x8c
    6548f0: mov dword ptr [esp + 0x84], edi
- 0x65491a bytes=e8e1151700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6548e5: fstp st(0)
    6548e7: fld dword ptr [esp + 0x60]
    6548eb: mov edi, 0x8c
    6548f0: mov dword ptr [esp + 0x84], edi
    6548f7: call 0x7c5f00
    6548fc: mov dword ptr [esp + 0x10], eax
    654900: jmp 0x654930
    654902: fld dword ptr [0x7f041c]
    654908: fdiv st(1)
    65490a: fstp dword ptr [esp + 0x8c]
    654911: fstp st(0)
    654913: fmul dword ptr [esp + 0x8c]
- 0x654a0e bytes=e8ed141700 call 0x7c5f00 形态=[fstp] 前序(12条):
    6549d7: fild dword ptr [ebp + 0xc]
    6549da: fidiv dword ptr [esp + 0x18]
    6549de: fst dword ptr [esp + 0x28]
    6549e2: fmul dword ptr [esp + 0x2c]
    6549e6: fdivr qword ptr [0x7e1718]
    6549ec: fstp dword ptr [esp + 0x78]
    6549f0: call dword ptr [edi + 0x5c]
    6549f3: mov ebp, dword ptr [esi]
    6549f5: mov dword ptr [esp + 0x60], eax
    6549f9: mov dword ptr [esp + 0x88], ebp
    654a00: fild dword ptr [esp + 0x88]
    654a07: fmul dword ptr [esp + 0x8c]
- 0x654a33 bytes=e8c8141700 call 0x7c5f00 形态=[none] 前序(12条):
    6549f5: mov dword ptr [esp + 0x60], eax
    6549f9: mov dword ptr [esp + 0x88], ebp
    654a00: fild dword ptr [esp + 0x88]
    654a07: fmul dword ptr [esp + 0x8c]
    654a0e: call 0x7c5f00
    654a13: mov edi, eax
    654a15: mov eax, dword ptr [esi + 8]
    654a18: add eax, ebp
    654a1a: mov dword ptr [esp + 0x44], edi
    654a1e: mov dword ptr [esp + 0x88], eax
    654a25: fild dword ptr [esp + 0x88]
    654a2c: fmul dword ptr [esp + 0x8c]
- 0x654a64 bytes=e897141700 call 0x7c5f00 形态=[none] 前序(12条):
    654a2c: fmul dword ptr [esp + 0x8c]
    654a33: call 0x7c5f00
    654a38: mov ecx, dword ptr [esp + 0x84]
    654a3f: inc eax
    654a40: cmp eax, ecx
    654a42: mov dword ptr [esp + 0x48], eax
    654a46: jl 0x654a4c
    654a48: mov dword ptr [esp + 0x48], ecx
    654a4c: mov ebp, dword ptr [esi + 4]
    654a4f: mov dword ptr [esp + 0x88], ebp
    654a56: fild dword ptr [esp + 0x88]
    654a5d: fmul dword ptr [esp + 0x8c]
- 0x654a87 bytes=e874141700 call 0x7c5f00 形态=[none] 前序(12条):
    654a48: mov dword ptr [esp + 0x48], ecx
    654a4c: mov ebp, dword ptr [esi + 4]
    654a4f: mov dword ptr [esp + 0x88], ebp
    654a56: fild dword ptr [esp + 0x88]
    654a5d: fmul dword ptr [esp + 0x8c]
    654a64: call 0x7c5f00
    654a69: mov ecx, dword ptr [esi + 0xc]
    654a6c: mov dword ptr [esp + 0x4c], eax
    654a70: add ecx, ebp
    654a72: mov dword ptr [esp + 0x88], ecx
    654a79: fild dword ptr [esp + 0x88]
    654a80: fmul dword ptr [esp + 0x8c]
- 0x654af9 bytes=e802141700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    654ac7: fdiv dword ptr [esp + 0x8c]
    654ace: fstp dword ptr [esp + 0x1c]
    654ad2: jge 0x654e0d
    654ad8: mov ecx, eax
    654ada: mov edx, dword ptr [esp + 0x60]
    654ade: imul ecx, dword ptr [esp + 0x84]
    654ae6: add ecx, edi
    654ae8: sub ebp, eax
    654aea: mov dword ptr [esp + 0x60], ebp
    654aee: lea ecx, [edx + ecx*2]
    654af1: mov dword ptr [esp + 0x3c], ecx
    654af5: fld dword ptr [esp + 0x1c]
- 0x654b20 bytes=e8db131700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    654af9: call 0x7c5f00
    654afe: mov esi, dword ptr [ebx + 0x1244]
    654b04: cmp esi, eax
    654b06: jge 0x654b10
    654b08: mov ebp, esi
    654b0a: mov dword ptr [esp + 0x18], ebp
    654b0e: jmp 0x654b16
    654b10: mov dword ptr [esp + 0x18], eax
    654b14: mov ebp, eax
    654b16: fld dword ptr [esp + 0x1c]
    654b1a: fadd dword ptr [esp + 0x20]
    654b1e: fld st(0)
- 0x654b65 bytes=e896131700 call 0x7c5f00 形态=[fld] 前序(12条):
    654b2e: mov dword ptr [esp + 0x14], eax
    654b32: mov eax, dword ptr [esp + 0x48]
    654b36: cmp edi, eax
    654b38: jge 0x654dd3
    654b3e: mov edx, dword ptr [esp + 0x3c]
    654b42: sub eax, edi
    654b44: mov dword ptr [esp + 0x54], edx
    654b48: mov dword ptr [esp + 0x58], eax
    654b4c: fld dword ptr [0x7e1748]
    654b52: fld dword ptr [0x7e1748]
    654b58: fld dword ptr [0x7e1748]
    654b5e: fld dword ptr [esp + 0x88]
- 0x654b9b bytes=e860131700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    654b6a: mov esi, dword ptr [ebx + 0x1240]
    654b70: cmp esi, eax
    654b72: mov dword ptr [esp + 0x68], esi
    654b76: jge 0x654b83
    654b78: mov edi, esi
    654b7a: mov dword ptr [esp + 0x8c], edi
    654b81: jmp 0x654b8c
    654b83: mov dword ptr [esp + 0x8c], eax
    654b8a: mov edi, eax
    654b8c: fld dword ptr [esp + 0x88]
    654b93: fadd dword ptr [esp + 0x24]
    654b97: fst dword ptr [esp + 0x38]
- 0x654d2f bytes=e8cc111700 call 0x7c5f00 形态=[fadd] 前序(12条):
    654d04: add eax, ecx
    654d06: mov ecx, dword ptr [esp + 0x34]
    654d0a: mov dword ptr [esp + 0x30], eax
    654d0e: mov eax, dword ptr [esp + 0x14]
    654d12: inc esi
    654d13: add ecx, ebp
    654d15: cmp esi, eax
    654d17: mov dword ptr [esp + 0x2c], esi
    654d1b: mov dword ptr [esp + 0x34], ecx
    654d1f: jl 0x654be3
    654d25: mov ebp, dword ptr [esp + 0x18]
    654d29: fadd qword ptr [0x7e1738]
- 0x654d48 bytes=e8b3111700 call 0x7c5f00 形态=[fadd] 前序(12条):
    654d15: cmp esi, eax
    654d17: mov dword ptr [esp + 0x2c], esi
    654d1b: mov dword ptr [esp + 0x34], ecx
    654d1f: jl 0x654be3
    654d25: mov ebp, dword ptr [esp + 0x18]
    654d29: fadd qword ptr [0x7e1738]
    654d2f: call 0x7c5f00
    654d34: cmp eax, 0xff
    654d39: mov edi, 0xff
    654d3e: jg 0x654d42
    654d40: mov edi, eax
    654d42: fadd qword ptr [0x7e1738]
- 0x654d61 bytes=e89a111700 call 0x7c5f00 形态=[fadd] 前序(12条):
    654d2f: call 0x7c5f00
    654d34: cmp eax, 0xff
    654d39: mov edi, 0xff
    654d3e: jg 0x654d42
    654d40: mov edi, eax
    654d42: fadd qword ptr [0x7e1738]
    654d48: call 0x7c5f00
    654d4d: cmp eax, 0xff
    654d52: mov esi, 0xff
    654d57: jg 0x654d5b
    654d59: mov esi, eax
    654d5b: fadd qword ptr [0x7e1738]
- 0x6550f8 bytes=e8030e1700 call 0x7c5f00 形态=[none] 前序(12条):
    6550cb: push edi
    6550cc: mov esi, ecx
    6550ce: movsx edi, word ptr [eax + 2]
    6550d2: mov ecx, dword ptr [esi + 0x1490]
    6550d8: mov eax, dword ptr [esi + 0x149c]
    6550de: sub ecx, edi
    6550e0: mov dword ptr [esp + 0x1c], eax
    6550e4: add ecx, ebp
    6550e6: mov dword ptr [esp + 0x10], ecx
    6550ea: fild dword ptr [esp + 0x10]
    6550ee: fmul dword ptr [esi + 0x1488]
    6550f4: fiadd dword ptr [esp + 0x1c]
- 0x65511d bytes=e8de0d1700 call 0x7c5f00 形态=[none] 前序(12条):
    6550ea: fild dword ptr [esp + 0x10]
    6550ee: fmul dword ptr [esi + 0x1488]
    6550f4: fiadd dword ptr [esp + 0x1c]
    6550f8: call 0x7c5f00
    6550fd: mov ebx, eax
    6550ff: mov eax, dword ptr [esi + 0x1498]
    655105: sub edi, eax
    655107: add edi, ebp
    655109: mov dword ptr [esp + 0x10], edi
    65510d: fild dword ptr [esp + 0x10]
    655111: fmul dword ptr [esi + 0x1488]
    655117: fiadd dword ptr [esi + 0x14a0]
- 0x655181 bytes=e87a0d1700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    65514f: nop 
    655150: mov eax, dword ptr [esp + 8]
    655154: fild dword ptr [eax]
    655156: fdiv dword ptr [ecx + 0x1488]
    65515c: fisub dword ptr [ecx + 0x1490]
    655162: fild dword ptr [eax + 4]
    655165: fdiv dword ptr [ecx + 0x1488]
    65516b: fiadd dword ptr [ecx + 0x1498]
    655171: fld st(0)
    655173: fadd st(2)
    655175: fmul dword ptr [0x7e5168]
    65517b: fadd qword ptr [0x7e1738]
- 0x655199 bytes=e8620d1700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    655162: fild dword ptr [eax + 4]
    655165: fdiv dword ptr [ecx + 0x1488]
    65516b: fiadd dword ptr [ecx + 0x1498]
    655171: fld st(0)
    655173: fadd st(2)
    655175: fmul dword ptr [0x7e5168]
    65517b: fadd qword ptr [0x7e1738]
    655181: call 0x7c5f00
    655186: fsub st(1)
    655188: mov word ptr [esp + 8], ax
    65518d: fmul dword ptr [0x7e5168]
    655193: fadd qword ptr [0x7e1738]
- 0x655820 bytes=e8db061700 call 0x7c5f00 形态=[none] 前序(12条):
    6557f7: mov ebx, dword ptr [eax]
    6557f9: mov esi, dword ptr [eax + 4]
    6557fc: push edi
    6557fd: mov edi, ecx
    6557ff: mov eax, dword ptr [edi + 0x1490]
    655805: shl eax, 8
    655808: sub eax, esi
    65580a: add eax, ebx
    65580c: mov dword ptr [esp + 0x18], eax
    655810: fild dword ptr [esp + 0x18]
    655814: fmul dword ptr [edi + 0x1488]
    65581a: fmul dword ptr [0x7f0424]
- 0x655848 bytes=e8b3061700 call 0x7c5f00 形态=[none] 前序(12条):
    655814: fmul dword ptr [edi + 0x1488]
    65581a: fmul dword ptr [0x7f0424]
    655820: call 0x7c5f00
    655825: mov ecx, dword ptr [edi + 0x1498]
    65582b: mov ebp, eax
    65582d: shl ecx, 8
    655830: sub esi, ecx
    655832: add esi, ebx
    655834: mov dword ptr [esp + 0x18], esi
    655838: fild dword ptr [esp + 0x18]
    65583c: fmul dword ptr [edi + 0x1488]
    655842: fmul dword ptr [0x7f0424]
- 0x655ce8 bytes=e813021700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    655cb0: cmp ecx, eax
    655cb2: jge 0x656138
    655cb8: fild dword ptr [esp + 0x44]
    655cbc: fdiv dword ptr [esi + 0x1488]
    655cc2: fisub dword ptr [esi + 0x1490]
    655cc8: fild dword ptr [esp + 0x14]
    655ccc: fdiv dword ptr [esi + 0x1488]
    655cd2: fiadd dword ptr [esi + 0x1498]
    655cd8: fld st(0)
    655cda: fadd st(2)
    655cdc: fmul dword ptr [0x7e5168]
    655ce2: fadd qword ptr [0x7e1738]
- 0x655cfe bytes=e8fd011700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    655cc8: fild dword ptr [esp + 0x14]
    655ccc: fdiv dword ptr [esi + 0x1488]
    655cd2: fiadd dword ptr [esi + 0x1498]
    655cd8: fld st(0)
    655cda: fadd st(2)
    655cdc: fmul dword ptr [0x7e5168]
    655ce2: fadd qword ptr [0x7e1738]
    655ce8: call 0x7c5f00
    655ced: fsub st(1)
    655cef: mov bx, ax
    655cf2: fmul dword ptr [0x7e5168]
    655cf8: fadd qword ptr [0x7e1738]
- 0x656412 bytes=e8e9fa1600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6563e5: mov dword ptr [esp + 0x1c], eax
    6563e9: mov dword ptr [esp + 0x18], edi
    6563ed: jne 0x65641f
    6563ef: fld dword ptr [ebp + 0x1488]
    6563f5: fadd qword ptr [0x7e1738]
    6563fb: fld qword ptr [0x7e1718]
    656401: fcomp st(1)
    656403: fnstsw ax
    656405: test ah, 0x41
    656408: jne 0x656412
    65640a: fstp st(0)
    65640c: fld qword ptr [0x7e1718]
- 0x656446 bytes=e8b5fa1600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    656419: mov dword ptr [esp + 0x14], ebp
    65641d: jmp 0x656451
    65641f: fild dword ptr [esp + 0x1c]
    656423: fmul dword ptr [ebp + 0x1488]
    656429: fadd qword ptr [0x7e1738]
    65642f: fld qword ptr [0x7e1708]
    656435: fcomp st(1)
    656437: fnstsw ax
    656439: test ah, 0x41
    65643c: jne 0x656446
    65643e: fstp st(0)
    656440: fld qword ptr [0x7e1708]
- 0x6564aa bytes=e851fa1600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65647d: jmp 0x6564aa
    65647f: fild dword ptr [esp + 0x18]
    656483: mov edx, dword ptr [esp + 0x10]
    656487: fmul dword ptr [edx + 0x1488]
    65648d: fadd qword ptr [0x7e1738]
    656493: fld qword ptr [0x7e1708]
    656499: fcomp st(1)
    65649b: fnstsw ax
    65649d: test ah, 0x41
    6564a0: jne 0x6564aa
    6564a2: fstp st(0)
    6564a4: fld qword ptr [0x7e1708]
- 0x656696 bytes=e865f81600 call 0x7c5f00 形态=[none] 前序(12条):
    656662: mov ecx, dword ptr [esi + 0x121c]
    656668: mov edi, eax
    65666a: mov edx, dword ptr [ecx]
    65666c: call dword ptr [edx + 0x80]
    656672: mov ebx, dword ptr [esp + 0x2c]
    656676: mov dword ptr [esp + 0x10], eax
    65667a: cmp ebx, ebp
    65667c: jle 0x656744
    656682: cmp dword ptr [esp + 0x30], ebp
    656686: jle 0x656744
    65668c: fild dword ptr [esp + 0x24]
    656690: fmul dword ptr [esi + 0x1488]
- 0x6566be bytes=e83df81600 call 0x7c5f00 形态=[none] 前序(12条):
    65669b: mov edx, dword ptr [esp + 0x24]
    65669f: dec eax
    6566a0: xor ecx, ecx
    6566a2: cmp eax, ebp
    6566a4: setl cl
    6566a7: add ebx, edx
    6566a9: dec ecx
    6566aa: mov dword ptr [esp + 0x48], ebx
    6566ae: and ecx, eax
    6566b0: fild dword ptr [esp + 0x48]
    6566b4: mov dword ptr [esp + 0x20], ecx
    6566b8: fmul dword ptr [esi + 0x1488]
- 0x6566d6 bytes=e825f81600 call 0x7c5f00 形态=[none] 前序(12条):
    6566ae: and ecx, eax
    6566b0: fild dword ptr [esp + 0x48]
    6566b4: mov dword ptr [esp + 0x20], ecx
    6566b8: fmul dword ptr [esi + 0x1488]
    6566be: call 0x7c5f00
    6566c3: inc eax
    6566c4: cmp eax, edi
    6566c6: mov ebp, eax
    6566c8: jl 0x6566cc
    6566ca: mov ebp, edi
    6566cc: fild dword ptr [esp + 0x28]
    6566d0: fmul dword ptr [esi + 0x1488]
- 0x6566fe bytes=e8fdf71600 call 0x7c5f00 形态=[none] 前序(12条):
    6566db: dec eax
    6566dc: xor ebx, ebx
    6566de: mov ecx, dword ptr [esp + 0x30]
    6566e2: test eax, eax
    6566e4: setl bl
    6566e7: dec ebx
    6566e8: and ebx, eax
    6566ea: mov eax, dword ptr [esp + 0x28]
    6566ee: add ecx, eax
    6566f0: mov dword ptr [esp + 0x48], ecx
    6566f4: fild dword ptr [esp + 0x48]
    6566f8: fmul dword ptr [esi + 0x1488]
- 0x656860 bytes=e89bf61600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    65682a: add esp, 0x14
    65682d: ret 0xc
    656830: fild dword ptr [esp]
    656834: fdiv dword ptr [ecx + 0x1488]
    65683a: fisub dword ptr [ecx + 0x1490]
    656840: fild dword ptr [esp + 4]
    656844: fdiv dword ptr [ecx + 0x1488]
    65684a: fiadd dword ptr [ecx + 0x1498]
    656850: fld st(0)
    656852: fadd st(2)
    656854: fmul dword ptr [0x7e5168]
    65685a: fadd qword ptr [0x7e1738]
- 0x656878 bytes=e883f61600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    656840: fild dword ptr [esp + 4]
    656844: fdiv dword ptr [ecx + 0x1488]
    65684a: fiadd dword ptr [ecx + 0x1498]
    656850: fld st(0)
    656852: fadd st(2)
    656854: fmul dword ptr [0x7e5168]
    65685a: fadd qword ptr [0x7e1738]
    656860: call 0x7c5f00
    656865: fsub st(1)
    656867: mov word ptr [esp + 0x20], ax
    65686c: fmul dword ptr [0x7e5168]
    656872: fadd qword ptr [0x7e1738]
- 0x656f9d bytes=e85eef1600 call 0x7c5f00 形态=[none] 前序(12条):
    656f6b: mov edx, dword ptr [esi + 0x149c]
    656f71: movsx ebp, word ptr [esp + 0x26]
    656f76: movsx eax, ax
    656f79: sub ecx, ebp
    656f7b: lea edi, [esi + 0x149c]
    656f81: add ecx, eax
    656f83: mov dword ptr [esp + 0x24], edx
    656f87: mov dword ptr [esp + 0x14], ecx
    656f8b: mov dword ptr [esp + 0x38], eax
    656f8f: fild dword ptr [esp + 0x14]
    656f93: fmul dword ptr [esi + 0x1488]
    656f99: fiadd dword ptr [esp + 0x24]
- 0x656fc8 bytes=e833ef1600 call 0x7c5f00 形态=[none] 前序(12条):
    656f93: fmul dword ptr [esi + 0x1488]
    656f99: fiadd dword ptr [esp + 0x24]
    656f9d: call 0x7c5f00
    656fa2: mov edx, dword ptr [esi + 0x1498]
    656fa8: mov ecx, dword ptr [esp + 0x38]
    656fac: sub ebp, edx
    656fae: mov dword ptr [esp + 0x14], eax
    656fb2: add ebp, ecx
    656fb4: mov dword ptr [esp + 0x38], ebp
    656fb8: fild dword ptr [esp + 0x38]
    656fbc: fmul dword ptr [esi + 0x1488]
    656fc2: fiadd dword ptr [esi + 0x14a0]
- 0x65702c bytes=e8cfee1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    657000: mov dword ptr [esp + 0x30], ecx
    657004: mov dword ptr [eax], edx
    657006: mov edx, dword ptr [esp + 0x38]
    65700a: mov dword ptr [eax + 4], edx
    65700d: mov dword ptr [eax + 8], ecx
    657010: mov dword ptr [eax + 0xc], ecx
    657013: mov edx, dword ptr [0x886fa8]
    657019: lea eax, [edx + edx]
    65701c: mov dword ptr [esp + 0x38], eax
    657020: fild dword ptr [esp + 0x38]
    657024: fdiv st(1)
    657026: fadd dword ptr [0x7e2ac8]
- 0x65705c bytes=e89fee1600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    657024: fdiv st(1)
    657026: fadd dword ptr [0x7e2ac8]
    65702c: call 0x7c5f00
    657031: fld dword ptr [0x7f0468]
    657037: fdiv dword ptr [esi + 0x1488]
    65703d: mov dword ptr [esi + 0x14e4], eax
    657043: mov ecx, dword ptr [0x886fac]
    657049: lea edx, [ecx + ecx]
    65704c: mov dword ptr [esp + 0x38], edx
    657050: fstp dword ptr [esp + 0x24]
    657054: fild dword ptr [esp + 0x38]
    657058: fdiv dword ptr [esp + 0x24]
- 0x65706f bytes=e88cee1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    657037: fdiv dword ptr [esi + 0x1488]
    65703d: mov dword ptr [esi + 0x14e4], eax
    657043: mov ecx, dword ptr [0x886fac]
    657049: lea edx, [ecx + ecx]
    65704c: mov dword ptr [esp + 0x38], edx
    657050: fstp dword ptr [esp + 0x24]
    657054: fild dword ptr [esp + 0x38]
    657058: fdiv dword ptr [esp + 0x24]
    65705c: call 0x7c5f00
    657061: mov dword ptr [esi + 0x14e8], eax
    657067: fild dword ptr [0x886fa8]
    65706d: fdiv st(1)
- 0x657094 bytes=e867ee1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    657061: mov dword ptr [esi + 0x14e8], eax
    657067: fild dword ptr [0x886fa8]
    65706d: fdiv st(1)
    65706f: call 0x7c5f00
    657074: mov dword ptr [esp + 0x14], eax
    657078: mov eax, dword ptr [0x886fac]
    65707d: fstp st(0)
    65707f: lea ecx, [eax + eax]
    657082: mov dword ptr [esp + 0x38], ecx
    657086: fild dword ptr [esp + 0x38]
    65708a: fdiv dword ptr [esp + 0x24]
    65708e: fmul dword ptr [0x7e5168]
- 0x658f76 bytes=e885cf1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    658f4c: nop 
    658f4d: nop 
    658f4e: nop 
    658f4f: nop 
    658f50: fld qword ptr [0xb04a40]
    658f56: fsub qword ptr [0xb04a80]
    658f5c: sub esp, 8
    658f5f: fstp qword ptr [esp]
    658f62: call 0x4cad50
    658f67: fmul qword ptr [0xb04a78]
    658f6d: add esp, 8
    658f70: fmul qword ptr [0x7e1738]
- 0x65900b bytes=e8f0ce1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    658fe8: add esp, 0xc
    658feb: ret 
    658fec: nop 
    658fed: nop 
    658fee: nop 
    658fef: nop 
    658ff0: push ecx
    658ff1: mov eax, dword ptr [0xb04ad0]
    658ff6: lea ecx, [eax*4]
    658ffd: mov dword ptr [esp], ecx
    659001: fild dword ptr [esp]
    659005: fadd qword ptr [0x7e1738]
- 0x65929b bytes=e860cc1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65926c: fstp qword ptr [esp + 0x20]
    659270: fstp st(0)
    659272: jl 0x6593dc
    659278: mov ebp, 0x64
    65927d: mov eax, dword ptr [0xb04a64]
    659282: mov esi, dword ptr [eax + edi*4]
    659285: mov dword ptr [esp + 0x14], esi
    659289: mov eax, dword ptr [esi + 0x10]
    65928c: cmp eax, 1
    65928f: jne 0x6592cd
    659291: fld qword ptr [esp + 0x20]
    659295: fmul qword ptr [0x7e44a8]
- 0x6592f4 bytes=e807cc1600 call 0x7c5f00 形态=[fld] 前序(12条):
    6592cb: jmp 0x65930f
    6592cd: cmp eax, 2
    6592d0: jne 0x6593d5
    6592d6: cmp byte ptr [esi + 9], bl
    6592d9: je 0x659308
    6592db: push 0x63
    6592dd: push ebx
    6592de: mov ecx, 0x886b88
    6592e3: call 0x65c7e0
    6592e8: mov esi, eax
    6592ea: fld qword ptr [esp + 0x28]
    6592ee: fmul qword ptr [0x7e2ac0]
- 0x65979d bytes=e85ec71600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    659774: add edx, ecx
    659776: mov dword ptr [esp + 0x18], edx
    65977a: fild dword ptr [esp + 0x18]
    65977e: fstp qword ptr [esp]
    659781: call 0x4cac40
    659786: fstp qword ptr [esi + 0x68]
    659789: add esp, 8
    65978c: mov al, byte ptr [esi + 9]
    65978f: test al, al
    659791: je 0x659968
    659797: fld qword ptr [esi + 0x68]
    65979a: fdiv qword ptr [esi + 0x18]
- 0x659a3c bytes=e8bfc41600 call 0x7c5f00 形态=[fld] 前序(12条):
    659a2b: nop 
    659a2c: nop 
    659a2d: nop 
    659a2e: nop 
    659a2f: nop 
    659a30: push ebx
    659a31: push ebp
    659a32: push esi
    659a33: mov esi, ecx
    659a35: push edi
    659a36: fld qword ptr [esi + 0x68]
    659a39: fdiv qword ptr [esi + 0x18]
- 0x659b23 bytes=e8d8c31600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    659af1: fild dword ptr [esi + 0x88]
    659af7: fstp qword ptr [esp + 0x10]
    659afb: fild dword ptr [esi + 0x8c]
    659b01: fdivr qword ptr [esp + 0x10]
    659b05: fmulp st(1)
    659b07: fld qword ptr [0x839530]
    659b0d: fmul st(1)
    659b0f: fstp qword ptr [esp]
    659b12: fstp st(0)
    659b14: call 0x4cacb0
    659b19: fmul qword ptr [esi + 0x80]
    659b1f: fld qword ptr [esp + 0x10]
- 0x659b6c bytes=e88fc31600 call 0x7c5f00 形态=[fadd] 前序(12条):
    659b43: mov eax, dword ptr [esi + 0x24]
    659b46: add eax, ecx
    659b48: mov ecx, dword ptr [esi + 0x28]
    659b4b: add ecx, edx
    659b4d: mov edx, dword ptr [esi + 0x2c]
    659b50: add edx, edi
    659b52: lea edi, [esi + 0x9c]
    659b58: mov dword ptr [esi + 0x9c], eax
    659b5e: mov dword ptr [edi + 4], ecx
    659b61: mov dword ptr [edi + 8], edx
    659b64: fild dword ptr [esi + 0xa4]
    659b6a: fadd st(1)
- 0x659bb9 bytes=e842c31600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    659b88: fstp qword ptr [esp + 0x10]
    659b8c: fild dword ptr [esi + 0x8c]
    659b92: fdivr qword ptr [esp + 0x10]
    659b96: fmul qword ptr [esp + 0x18]
    659b9a: fld qword ptr [0x839530]
    659ba0: fmul st(1)
    659ba2: fstp qword ptr [esp]
    659ba5: fstp st(0)
    659ba7: call 0x4cacb0
    659bac: fmul qword ptr [esi + 0x80]
    659bb2: fld qword ptr [esp + 0x10]
    659bb6: add esp, 8
- 0x659c02 bytes=e8f9c21600 call 0x7c5f00 形态=[fadd] 前序(12条):
    659bd9: mov eax, dword ptr [esi + 0x24]
    659bdc: add ecx, eax
    659bde: mov eax, dword ptr [esi + 0x28]
    659be1: add eax, edx
    659be3: mov edx, dword ptr [esi + 0x2c]
    659be6: add edx, edi
    659be8: lea edi, [esi + 0xa8]
    659bee: mov dword ptr [esi + 0xa8], ecx
    659bf4: mov dword ptr [edi + 4], eax
    659bf7: mov dword ptr [edi + 8], edx
    659bfa: fild dword ptr [esi + 0xb0]
    659c00: fadd st(1)
- 0x659c0d bytes=e8eec21600 call 0x7c5f00 形态=[fadd] 前序(12条):
    659bde: mov eax, dword ptr [esi + 0x28]
    659be1: add eax, edx
    659be3: mov edx, dword ptr [esi + 0x2c]
    659be6: add edx, edi
    659be8: lea edi, [esi + 0xa8]
    659bee: mov dword ptr [esi + 0xa8], ecx
    659bf4: mov dword ptr [edi + 4], eax
    659bf7: mov dword ptr [edi + 8], edx
    659bfa: fild dword ptr [esi + 0xb0]
    659c00: fadd st(1)
    659c02: call 0x7c5f00
    659c07: mov dword ptr [esi + 0xb0], eax
- 0x659c69 bytes=e892c21600 call 0x7c5f00 形态=[fstp] 前序(12条):
    659c40: mov dl, byte ptr [esi + 0x22]
    659c43: mov dword ptr [esp + 8], ecx
    659c47: fild dword ptr [esp + 8]
    659c4b: mov dword ptr [esp + 8], edx
    659c4f: fmul st(1)
    659c51: fstp qword ptr [esp + 0x10]
    659c55: fild dword ptr [esp + 8]
    659c59: mov dword ptr [esp + 8], eax
    659c5d: fmul st(1)
    659c5f: fstp qword ptr [esp + 0x18]
    659c63: fild dword ptr [esp + 8]
    659c67: fmul st(1)
- 0x659c7a bytes=e881c21600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    659c4f: fmul st(1)
    659c51: fstp qword ptr [esp + 0x10]
    659c55: fild dword ptr [esp + 8]
    659c59: mov dword ptr [esp + 8], eax
    659c5d: fmul st(1)
    659c5f: fstp qword ptr [esp + 0x18]
    659c63: fild dword ptr [esp + 8]
    659c67: fmul st(1)
    659c69: call 0x7c5f00
    659c6e: fstp st(0)
    659c70: fld qword ptr [esp + 0x10]
    659c74: mov byte ptr [esi + 0xc0], al
- 0x659c89 bytes=e872c21600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    659c59: mov dword ptr [esp + 8], eax
    659c5d: fmul st(1)
    659c5f: fstp qword ptr [esp + 0x18]
    659c63: fild dword ptr [esp + 8]
    659c67: fmul st(1)
    659c69: call 0x7c5f00
    659c6e: fstp st(0)
    659c70: fld qword ptr [esp + 0x10]
    659c74: mov byte ptr [esi + 0xc0], al
    659c7a: call 0x7c5f00
    659c7f: fld qword ptr [esp + 0x18]
    659c83: mov byte ptr [esi + 0xc1], al
- 0x659e93 bytes=e868c01600 call 0x7c5f00 形态=[fstp] 前序(12条):
    659e6e: imul edx, ecx
    659e71: mov ecx, eax
    659e73: add ebx, edx
    659e75: imul ecx, eax
    659e78: add ebx, ecx
    659e7a: mov dword ptr [esp + 0x18], ebx
    659e7e: fild dword ptr [esp + 0x18]
    659e82: fstp qword ptr [esp]
    659e85: call 0x4cac40
    659e8a: fst qword ptr [esi + 0x68]
    659e8d: fdiv qword ptr [esi + 0x18]
    659e90: add esp, 8
- 0x659f3a bytes=e8c1bf1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    659f10: mov dword ptr [esp + 0x10], edi
    659f14: fild dword ptr [esp + 0x10]
    659f18: fild dword ptr [esp + 0x14]
    659f1c: mov edx, dword ptr [esi + 0x50]
    659f1f: imul edx, ecx
    659f22: fdivr st(1)
    659f24: mov dword ptr [esp + 0x14], edx
    659f28: fmul qword ptr [esi + 0x40]
    659f2b: fstp qword ptr [esi + 0x80]
    659f31: fstp st(0)
    659f33: fild dword ptr [esp + 0x14]
    659f37: fmul qword ptr [esi + 0x48]
- 0x659fa4 bytes=e857bf1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    659f7f: imul edx, ecx
    659f82: mov ecx, eax
    659f84: add ebx, edx
    659f86: imul ecx, eax
    659f89: add ebx, ecx
    659f8b: mov dword ptr [esp + 0x1c], ebx
    659f8f: fild dword ptr [esp + 0x1c]
    659f93: fstp qword ptr [esp]
    659f96: call 0x4cac40
    659f9b: fst qword ptr [esi + 0x68]
    659f9e: fdiv qword ptr [esi + 0x18]
    659fa1: add esp, 8
- 0x65a036 bytes=e8c5be1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65a003: sub esp, 8
    65a006: fstp qword ptr [esp + 0x10]
    65a00a: fild dword ptr [esi + 0x8c]
    65a010: fdivr qword ptr [esp + 0x10]
    65a014: fmul qword ptr [0x7e5f30]
    65a01a: fld qword ptr [0x839530]
    65a020: fmul st(1)
    65a022: fstp qword ptr [esp]
    65a025: fstp st(0)
    65a027: call 0x4cacb0
    65a02c: fmul qword ptr [esi + 0x80]
    65a032: fld qword ptr [esp + 0x10]
- 0x65a07f bytes=e87cbe1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65a056: mov eax, dword ptr [esi + 0x24]
    65a059: add eax, ecx
    65a05b: mov ecx, dword ptr [esi + 0x28]
    65a05e: add ecx, edx
    65a060: mov edx, dword ptr [esi + 0x2c]
    65a063: add edx, edi
    65a065: lea edi, [esi + 0x9c]
    65a06b: mov dword ptr [esi + 0x9c], eax
    65a071: mov dword ptr [edi + 4], ecx
    65a074: mov dword ptr [edi + 8], edx
    65a077: fild dword ptr [esi + 0xa4]
    65a07d: fadd st(1)
- 0x65a0ce bytes=e82dbe1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65a09b: fstp qword ptr [esp + 0x10]
    65a09f: fild dword ptr [esi + 0x8c]
    65a0a5: fdivr qword ptr [esp + 0x10]
    65a0a9: fmul qword ptr [0x7e5f30]
    65a0af: fld qword ptr [0x839530]
    65a0b5: fmul st(1)
    65a0b7: fstp qword ptr [esp]
    65a0ba: fstp st(0)
    65a0bc: call 0x4cacb0
    65a0c1: fmul qword ptr [esi + 0x80]
    65a0c7: fld qword ptr [esp + 0x10]
    65a0cb: add esp, 8
- 0x65a117 bytes=e8e4bd1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65a0ee: mov eax, dword ptr [esi + 0x24]
    65a0f1: add eax, ecx
    65a0f3: mov ecx, dword ptr [esi + 0x28]
    65a0f6: add ecx, edx
    65a0f8: mov edx, dword ptr [esi + 0x2c]
    65a0fb: add edx, edi
    65a0fd: lea edi, [esi + 0xa8]
    65a103: mov dword ptr [esi + 0xa8], eax
    65a109: mov dword ptr [edi + 4], ecx
    65a10c: mov dword ptr [edi + 8], edx
    65a10f: fild dword ptr [esi + 0xb0]
    65a115: fadd st(1)
- 0x65a122 bytes=e8d9bd1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65a0f3: mov ecx, dword ptr [esi + 0x28]
    65a0f6: add ecx, edx
    65a0f8: mov edx, dword ptr [esi + 0x2c]
    65a0fb: add edx, edi
    65a0fd: lea edi, [esi + 0xa8]
    65a103: mov dword ptr [esi + 0xa8], eax
    65a109: mov dword ptr [edi + 4], ecx
    65a10c: mov dword ptr [edi + 8], edx
    65a10f: fild dword ptr [esi + 0xb0]
    65a115: fadd st(1)
    65a117: call 0x7c5f00
    65a11c: mov dword ptr [esi + 0xb0], eax
- 0x65a17e bytes=e87dbd1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    65a155: mov dl, byte ptr [esi + 0x22]
    65a158: mov dword ptr [esp + 8], ecx
    65a15c: fild dword ptr [esp + 8]
    65a160: mov dword ptr [esp + 8], edx
    65a164: fmul st(1)
    65a166: fstp qword ptr [esp + 0x10]
    65a16a: fild dword ptr [esp + 8]
    65a16e: mov dword ptr [esp + 8], eax
    65a172: fmul st(1)
    65a174: fstp qword ptr [esp + 0x18]
    65a178: fild dword ptr [esp + 8]
    65a17c: fmul st(1)
- 0x65a18f bytes=e86cbd1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65a164: fmul st(1)
    65a166: fstp qword ptr [esp + 0x10]
    65a16a: fild dword ptr [esp + 8]
    65a16e: mov dword ptr [esp + 8], eax
    65a172: fmul st(1)
    65a174: fstp qword ptr [esp + 0x18]
    65a178: fild dword ptr [esp + 8]
    65a17c: fmul st(1)
    65a17e: call 0x7c5f00
    65a183: fstp st(0)
    65a185: fld qword ptr [esp + 0x10]
    65a189: mov byte ptr [esi + 0xc0], al
- 0x65a19e bytes=e85dbd1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65a16e: mov dword ptr [esp + 8], eax
    65a172: fmul st(1)
    65a174: fstp qword ptr [esp + 0x18]
    65a178: fild dword ptr [esp + 8]
    65a17c: fmul st(1)
    65a17e: call 0x7c5f00
    65a183: fstp st(0)
    65a185: fld qword ptr [esp + 0x10]
    65a189: mov byte ptr [esi + 0xc0], al
    65a18f: call 0x7c5f00
    65a194: fld qword ptr [esp + 0x18]
    65a198: mov byte ptr [esi + 0xc1], al
- 0x65a636 bytes=e8c5b81600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65a60c: nop 
    65a60d: nop 
    65a60e: nop 
    65a60f: nop 
    65a610: fld qword ptr [0xb04ad8]
    65a616: fsub qword ptr [0xb04b00]
    65a61c: sub esp, 8
    65a61f: fstp qword ptr [esp]
    65a622: call 0x4cad50
    65a627: fmul qword ptr [0xb04af8]
    65a62d: add esp, 8
    65a630: fmul qword ptr [0x7e1738]
- 0x65a6cb bytes=e830b81600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65a6a8: add esp, 0xc
    65a6ab: ret 
    65a6ac: nop 
    65a6ad: nop 
    65a6ae: nop 
    65a6af: nop 
    65a6b0: push ecx
    65a6b1: mov eax, dword ptr [0xb04b50]
    65a6b6: lea ecx, [eax*4]
    65a6bd: mov dword ptr [esp], ecx
    65a6c1: fild dword ptr [esp]
    65a6c5: fadd qword ptr [0x7e1738]
- 0x65b046 bytes=e8b5ae1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65b01c: nop 
    65b01d: nop 
    65b01e: nop 
    65b01f: nop 
    65b020: fld qword ptr [0xb04b58]
    65b026: fsub qword ptr [0xb04b80]
    65b02c: sub esp, 8
    65b02f: fstp qword ptr [esp]
    65b032: call 0x4cad50
    65b037: fmul qword ptr [0xb04b78]
    65b03d: add esp, 8
    65b040: fmul qword ptr [0x7e1738]
- 0x65b0db bytes=e820ae1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65b0b8: add esp, 0xc
    65b0bb: ret 
    65b0bc: nop 
    65b0bd: nop 
    65b0be: nop 
    65b0bf: nop 
    65b0c0: push ecx
    65b0c1: mov eax, dword ptr [0xb04be8]
    65b0c6: lea ecx, [eax*4]
    65b0cd: mov dword ptr [esp], ecx
    65b0d1: fild dword ptr [esp]
    65b0d5: fadd qword ptr [0x7e1738]
- 0x65b541 bytes=e8baa91600 call 0x7c5f00 形态=[none] 前序(12条):
    65b52c: nop 
    65b52d: nop 
    65b52e: nop 
    65b52f: nop 
    65b530: push esi
    65b531: mov esi, ecx
    65b533: push edi
    65b534: fild dword ptr [esi + 0x4c]
    65b537: fild dword ptr [esi + 0x70]
    65b53a: fmulp st(1)
    65b53c: fild dword ptr [esi + 0x6c]
    65b53f: fdivp st(1)
- 0x65b695 bytes=e866a81600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65b671: mov ecx, dword ptr [esi + 0x48]
    65b674: sar edx, 7
    65b677: mov eax, edx
    65b679: mov dword ptr [esp + 0x24], ecx
    65b67d: shr eax, 0x1f
    65b680: add edx, eax
    65b682: fnstsw ax
    65b684: mov dword ptr [esp + 0x18], edx
    65b688: test ah, 1
    65b68b: je 0x65b695
    65b68d: fstp st(0)
    65b68f: fld qword ptr [0x7edae0]
- 0x65b6bd bytes=e83ea81600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65b68f: fld qword ptr [0x7edae0]
    65b695: call 0x7c5f00
    65b69a: fild dword ptr [esp + 0x10]
    65b69e: mov ebx, eax
    65b6a0: fmul qword ptr [edi + 0x1828]
    65b6a6: fld qword ptr [0x7edae0]
    65b6ac: fcomp st(1)
    65b6ae: fnstsw ax
    65b6b0: test ah, 1
    65b6b3: je 0x65b6bd
    65b6b5: fstp st(0)
    65b6b7: fld qword ptr [0x7edae0]
- 0x65b6e7 bytes=e814a81600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65b6b7: fld qword ptr [0x7edae0]
    65b6bd: call 0x7c5f00
    65b6c2: fild dword ptr [esp + 0x14]
    65b6c6: mov dword ptr [esp + 0x10], eax
    65b6ca: fmul qword ptr [edi + 0x1828]
    65b6d0: fld qword ptr [0x7edae0]
    65b6d6: fcomp st(1)
    65b6d8: fnstsw ax
    65b6da: test ah, 1
    65b6dd: je 0x65b6e7
    65b6df: fstp st(0)
    65b6e1: fld qword ptr [0x7edae0]
- 0x65b70f bytes=e8eca71600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65b6e1: fld qword ptr [0x7edae0]
    65b6e7: call 0x7c5f00
    65b6ec: fild dword ptr [esp + 0x18]
    65b6f0: mov ebp, eax
    65b6f2: fmul qword ptr [edi + 0x1828]
    65b6f8: fld qword ptr [0x7edae0]
    65b6fe: fcomp st(1)
    65b700: fnstsw ax
    65b702: test ah, 1
    65b705: je 0x65b70f
    65b707: fstp st(0)
    65b709: fld qword ptr [0x7edae0]
- 0x65b98a bytes=e871a51600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65b96d: fld st(2)
    65b96f: fmul st(3)
    65b971: faddp st(1)
    65b973: fld st(3)
    65b975: fmul st(4)
    65b977: faddp st(1)
    65b979: fstp qword ptr [esp]
    65b97c: fstp st(0)
    65b97e: fstp st(0)
    65b980: fstp st(0)
    65b982: call 0x4cac40
    65b987: add esp, 8
- 0x65bab8 bytes=e843a41600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65ba9b: fld st(2)
    65ba9d: fmul st(3)
    65ba9f: faddp st(1)
    65baa1: fld st(3)
    65baa3: fmul st(4)
    65baa5: faddp st(1)
    65baa7: fstp qword ptr [esp]
    65baaa: fstp st(0)
    65baac: fstp st(0)
    65baae: fstp st(0)
    65bab0: call 0x4cac40
    65bab5: add esp, 8
- 0x65bc65 bytes=e896a21600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65bc48: fld st(2)
    65bc4a: fmul st(3)
    65bc4c: faddp st(1)
    65bc4e: fld st(3)
    65bc50: fmul st(4)
    65bc52: faddp st(1)
    65bc54: fstp qword ptr [esp]
    65bc57: fstp st(0)
    65bc59: fstp st(0)
    65bc5b: fstp st(0)
    65bc5d: call 0x4cac40
    65bc62: add esp, 8
- 0x65bdf8 bytes=e803a11600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65bddb: fld st(2)
    65bddd: fmul st(3)
    65bddf: faddp st(1)
    65bde1: fld st(3)
    65bde3: fmul st(4)
    65bde5: faddp st(1)
    65bde7: fstp qword ptr [esp]
    65bdea: fstp st(0)
    65bdec: fstp st(0)
    65bdee: fstp st(0)
    65bdf0: call 0x4cac40
    65bdf5: add esp, 8
- 0x65d7b6 bytes=e845871600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65d78c: nop 
    65d78d: nop 
    65d78e: nop 
    65d78f: nop 
    65d790: fld qword ptr [0xb04c20]
    65d796: fsub qword ptr [0xb04c48]
    65d79c: sub esp, 8
    65d79f: fstp qword ptr [esp]
    65d7a2: call 0x4cad50
    65d7a7: fmul qword ptr [0xb04c40]
    65d7ad: add esp, 8
    65d7b0: fmul qword ptr [0x7e1738]
- 0x65d84b bytes=e8b0861600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65d828: add esp, 0xc
    65d82b: ret 
    65d82c: nop 
    65d82d: nop 
    65d82e: nop 
    65d82f: nop 
    65d830: push ecx
    65d831: mov eax, dword ptr [0xb04c98]
    65d836: lea ecx, [eax*4]
    65d83d: mov dword ptr [esp], ecx
    65d841: fild dword ptr [esp]
    65d845: fadd qword ptr [0x7e1738]
- 0x65f426 bytes=e8d56a1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65f3fc: nop 
    65f3fd: nop 
    65f3fe: nop 
    65f3ff: nop 
    65f400: fld qword ptr [0xb04ca8]
    65f406: fsub qword ptr [0xb04cd0]
    65f40c: sub esp, 8
    65f40f: fstp qword ptr [esp]
    65f412: call 0x4cad50
    65f417: fmul qword ptr [0xb04cc8]
    65f41d: add esp, 8
    65f420: fmul qword ptr [0x7e1738]
- 0x65f4bb bytes=e8406a1600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65f498: add esp, 0xc
    65f49b: ret 
    65f49c: nop 
    65f49d: nop 
    65f49e: nop 
    65f49f: nop 
    65f4a0: push ecx
    65f4a1: mov eax, dword ptr [0xb04d20]
    65f4a6: lea ecx, [eax*4]
    65f4ad: mov dword ptr [esp], ecx
    65f4b1: fild dword ptr [esp]
    65f4b5: fadd qword ptr [0x7e1738]
- 0x65f896 bytes=e865661600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    65f86c: nop 
    65f86d: nop 
    65f86e: nop 
    65f86f: nop 
    65f870: fld qword ptr [0xb04d30]
    65f876: fsub qword ptr [0xb04d80]
    65f87c: sub esp, 8
    65f87f: fstp qword ptr [esp]
    65f882: call 0x4cad50
    65f887: fmul qword ptr [0xb04d70]
    65f88d: add esp, 8
    65f890: fmul qword ptr [0x7e1738]
- 0x65f92b bytes=e8d0651600 call 0x7c5f00 形态=[fadd] 前序(12条):
    65f908: add esp, 0xc
    65f90b: ret 
    65f90c: nop 
    65f90d: nop 
    65f90e: nop 
    65f90f: nop 
    65f910: push ecx
    65f911: mov eax, dword ptr [0xb04df8]
    65f916: lea ecx, [eax*4]
    65f91d: mov dword ptr [esp], ecx
    65f921: fild dword ptr [esp]
    65f925: fadd qword ptr [0x7e1738]
- 0x65fafc bytes=e8ff631600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65fadb: mov dword ptr [esp + 0x1c], edx
    65fadf: fild dword ptr [esp + 0x1c]
    65fae3: fld st(0)
    65fae5: fmul st(1)
    65fae7: fld st(2)
    65fae9: fmul st(3)
    65faeb: faddp st(1)
    65faed: fstp qword ptr [esp]
    65faf0: fstp st(0)
    65faf2: fstp st(0)
    65faf4: call 0x4cac40
    65faf9: add esp, 8
- 0x65fe7a bytes=e881601600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    65fe51: fstp dword ptr [esp + 4]
    65fe55: fcom dword ptr [esp + 4]
    65fe59: fnstsw ax
    65fe5b: test ah, 0x41
    65fe5e: je 0x65fe66
    65fe60: fstp st(0)
    65fe62: fld dword ptr [esp + 4]
    65fe66: fst dword ptr [esi + 0xc]
    65fe69: fld dword ptr [esi + 0x10]
    65fe6c: fadd qword ptr [0x7e3d88]
    65fe72: fld st(0)
    65fe74: fmul qword ptr [0x7e4410]
- 0x6604e7 bytes=e8145a1600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6604c6: mov dword ptr [esp + 0x18], eax
    6604ca: fild dword ptr [esp + 0x18]
    6604ce: fld st(0)
    6604d0: fmul st(1)
    6604d2: fld st(2)
    6604d4: fmul st(3)
    6604d6: faddp st(1)
    6604d8: fstp qword ptr [esp]
    6604db: fstp st(0)
    6604dd: fstp st(0)
    6604df: call 0x4cac40
    6604e4: add esp, 8
- 0x66078d bytes=e86e571600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    660758: lea ecx, [esp + 0x14]
    66075c: fstp dword ptr [esp + 8]
    660760: mov dword ptr [esp + 0xc], 0
    660768: mov dword ptr [esp + 0x10], 0
    660770: call 0x5afb80
    660775: mov edx, dword ptr [eax]
    660777: mov dword ptr [esp + 4], edx
    66077b: mov ecx, dword ptr [eax + 4]
    66077e: fld dword ptr [esp + 4]
    660782: mov dword ptr [esp + 8], ecx
    660786: mov edx, dword ptr [eax + 8]
    660789: mov dword ptr [esp + 0xc], edx
- 0x660798 bytes=e863571600 call 0x7c5f00 形态=[fld] 前序(12条):
    660768: mov dword ptr [esp + 0x10], 0
    660770: call 0x5afb80
    660775: mov edx, dword ptr [eax]
    660777: mov dword ptr [esp + 4], edx
    66077b: mov ecx, dword ptr [eax + 4]
    66077e: fld dword ptr [esp + 4]
    660782: mov dword ptr [esp + 8], ecx
    660786: mov edx, dword ptr [eax + 8]
    660789: mov dword ptr [esp + 0xc], edx
    66078d: call 0x7c5f00
    660792: fld dword ptr [esp + 8]
    660796: mov esi, eax
- 0x661096 bytes=e8654e1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661070: test ah, 0x41
    661073: jne 0x66107f
    661075: fstp st(0)
    661077: fld dword ptr [0x7e1748]
    66107d: jmp 0x661096
    66107f: fld dword ptr [0x7e2220]
    661085: fcomp st(1)
    661087: fnstsw ax
    661089: test ah, 1
    66108c: je 0x661096
    66108e: fstp st(0)
    661090: fld dword ptr [0x7e2220]
- 0x6610fe bytes=e8fd4d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6610d8: test ah, 0x41
    6610db: jne 0x6610e7
    6610dd: fstp st(0)
    6610df: fld dword ptr [0x7e1748]
    6610e5: jmp 0x6610fe
    6610e7: fld dword ptr [0x7e2220]
    6610ed: fcomp st(1)
    6610ef: fnstsw ax
    6610f1: test ah, 1
    6610f4: je 0x6610fe
    6610f6: fstp st(0)
    6610f8: fld dword ptr [0x7e2220]
- 0x66114c bytes=e8af4d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661126: fld dword ptr [0x7e2220]
    66112c: fcomp st(1)
    66112e: fnstsw ax
    661130: test ah, 1
    661133: jne 0x66115c
    661135: fld dword ptr [0x7e1748]
    66113b: fcomp st(1)
    66113d: fnstsw ax
    66113f: test ah, 0x41
    661142: jne 0x66115c
    661144: fstp st(0)
    661146: fld dword ptr [0x7e1748]
- 0x661173 bytes=e8884d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661154: mov eax, esi
    661156: pop edi
    661157: pop esi
    661158: pop ebx
    661159: ret 0xc
    66115c: fld dword ptr [0x7e2220]
    661162: fcomp st(1)
    661164: fnstsw ax
    661166: test ah, 1
    661169: je 0x661173
    66116b: fstp st(0)
    66116d: fld dword ptr [0x7e2220]
- 0x6611e7 bytes=e8144d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6611c1: test ah, 0x41
    6611c4: jne 0x6611d0
    6611c6: fstp st(0)
    6611c8: fld dword ptr [0x7e1748]
    6611ce: jmp 0x6611e7
    6611d0: fld dword ptr [0x7e2220]
    6611d6: fcomp st(1)
    6611d8: fnstsw ax
    6611da: test ah, 1
    6611dd: je 0x6611e7
    6611df: fstp st(0)
    6611e1: fld dword ptr [0x7e2220]
- 0x66123e bytes=e8bd4c1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661218: test ah, 0x41
    66121b: jne 0x661227
    66121d: fstp st(0)
    66121f: fld dword ptr [0x7e1748]
    661225: jmp 0x66123e
    661227: fld dword ptr [0x7e2220]
    66122d: fcomp st(1)
    66122f: fnstsw ax
    661231: test ah, 1
    661234: je 0x66123e
    661236: fstp st(0)
    661238: fld dword ptr [0x7e2220]
- 0x66127d bytes=e87e4c1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661257: fld dword ptr [0x7e2220]
    66125d: fcomp st(1)
    66125f: fnstsw ax
    661261: test ah, 1
    661264: jne 0x66128c
    661266: fld dword ptr [0x7e1748]
    66126c: fcomp st(1)
    66126e: fnstsw ax
    661270: test ah, 0x41
    661273: jne 0x66128c
    661275: fstp st(0)
    661277: fld dword ptr [0x7e1748]
- 0x6612a3 bytes=e8584c1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661282: mov byte ptr [esi + 2], al
    661285: mov eax, esi
    661287: pop edi
    661288: pop esi
    661289: ret 8
    66128c: fld dword ptr [0x7e2220]
    661292: fcomp st(1)
    661294: fnstsw ax
    661296: test ah, 1
    661299: je 0x6612a3
    66129b: fstp st(0)
    66129d: fld dword ptr [0x7e2220]
- 0x661da6 bytes=e855411600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661d7c: nop 
    661d7d: nop 
    661d7e: nop 
    661d7f: nop 
    661d80: fld qword ptr [0xb04e00]
    661d86: fsub qword ptr [0xb04e28]
    661d8c: sub esp, 8
    661d8f: fstp qword ptr [esp]
    661d92: call 0x4cad50
    661d97: fmul qword ptr [0xb04e20]
    661d9d: add esp, 8
    661da0: fmul qword ptr [0x7e1738]
- 0x661e3b bytes=e8c0401600 call 0x7c5f00 形态=[fadd] 前序(12条):
    661e18: add esp, 0xc
    661e1b: ret 
    661e1c: nop 
    661e1d: nop 
    661e1e: nop 
    661e1f: nop 
    661e20: push ecx
    661e21: mov eax, dword ptr [0xb04e78]
    661e26: lea ecx, [eax*4]
    661e2d: mov dword ptr [esp], ecx
    661e31: fild dword ptr [esp]
    661e35: fadd qword ptr [0x7e1738]
- 0x662026 bytes=e8d53e1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    661ffb: fld dword ptr [esi + 0x54]
    661ffe: add eax, 0x9c
    662003: fstp qword ptr [esp]
    662006: mov ecx, dword ptr [eax]
    662008: mov dword ptr [esp + 0x4c], ecx
    66200c: mov edx, dword ptr [eax + 4]
    66200f: mov dword ptr [esp + 0x50], edx
    662013: mov edi, dword ptr [eax + 8]
    662016: mov dword ptr [esp + 0x54], edi
    66201a: call 0x4cad00
    66201f: fmul qword ptr [esp + 0x40]
    662023: add esp, 8
- 0x662084 bytes=e8773e1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    662059: fstp qword ptr [esp + 0x10]
    66205d: fild dword ptr [esp + 0x18]
    662061: mov ebx, dword ptr [esp + 0x14]
    662065: mov edx, dword ptr [esp + 0x10]
    662069: push ebx
    66206a: push edx
    66206b: fstp qword ptr [esp + 0x30]
    66206f: fild dword ptr [esp + 0x50]
    662073: fstp qword ptr [esp + 0x20]
    662077: call 0x4cacb0
    66207c: fmul qword ptr [esp + 0x30]
    662080: fsubr qword ptr [esp + 0x20]
- 0x6620a0 bytes=e85b3e1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    662073: fstp qword ptr [esp + 0x20]
    662077: call 0x4cacb0
    66207c: fmul qword ptr [esp + 0x30]
    662080: fsubr qword ptr [esp + 0x20]
    662084: call 0x7c5f00
    662089: mov dword ptr [esp + 0x20], eax
    66208d: mov eax, dword ptr [esp + 0x18]
    662091: push ebx
    662092: push eax
    662093: call 0x4cad00
    662098: fmul qword ptr [esp + 0x38]
    66209c: fiadd dword ptr [esp + 0x54]
- 0x6620c4 bytes=e8373e1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    662098: fmul qword ptr [esp + 0x38]
    66209c: fiadd dword ptr [esp + 0x54]
    6620a0: call 0x7c5f00
    6620a5: fld dword ptr [esi + 0x54]
    6620a8: add esp, 8
    6620ab: mov ebx, eax
    6620ad: mov dword ptr [esp + 0x38], edi
    6620b1: fstp qword ptr [esp]
    6620b4: call 0x4cacb0
    6620b9: fmul qword ptr [esp + 0x40]
    6620bd: add esp, 8
    6620c0: fiadd dword ptr [esp + 0x4c]
- 0x662199 bytes=e8623d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    662175: push edi
    662176: push ebx
    662177: fstp st(0)
    662179: call 0x4cad00
    66217e: fstp st(0)
    662180: fld dword ptr [esi + 0x54]
    662183: add esp, 8
    662186: fstp qword ptr [esp]
    662189: call 0x4cacb0
    66218e: fimul dword ptr [esp + 0x24]
    662192: add esp, 8
    662195: fiadd dword ptr [esp + 0x2c]
- 0x6629ba bytes=e841351600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    66299a: fild dword ptr [esp + 0x1c]
    66299e: sub esp, 8
    6629a1: fld st(0)
    6629a3: fmul st(1)
    6629a5: fld st(2)
    6629a7: fmul st(3)
    6629a9: faddp st(1)
    6629ab: fstp qword ptr [esp]
    6629ae: fstp st(0)
    6629b0: fstp st(0)
    6629b2: call 0x4cac40
    6629b7: add esp, 8
- 0x662a99 bytes=e862341600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    662a78: sub esp, 8
    662a7b: mov dword ptr [esp + 0x34], eax
    662a7f: fild dword ptr [esp + 0x34]
    662a83: fld st(0)
    662a85: fmul st(1)
    662a87: fld st(2)
    662a89: fmul st(3)
    662a8b: faddp st(1)
    662a8d: fstp qword ptr [esp]
    662a90: fstp st(0)
    662a92: fstp st(0)
    662a94: call 0x4cac40
- 0x662c2a bytes=e8d1321600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    662c0d: fld st(2)
    662c0f: fmul st(3)
    662c11: faddp st(1)
    662c13: fld st(3)
    662c15: fmul st(4)
    662c17: faddp st(1)
    662c19: fstp qword ptr [esp]
    662c1c: fstp st(0)
    662c1e: fstp st(0)
    662c20: fstp st(0)
    662c22: call 0x4cac40
    662c27: add esp, 8
- 0x662c82 bytes=e879321600 call 0x7c5f00 形态=[fstp] 前序(12条):
    662c53: fild dword ptr [esp + 0x18]
    662c57: sub esp, 8
    662c5a: sub esp, 8
    662c5d: fisub dword ptr [esp + 0x38]
    662c61: fstp qword ptr [esp + 8]
    662c65: fild dword ptr [eax + 4]
    662c68: fisub dword ptr [edi + 4]
    662c6b: fstp qword ptr [esp]
    662c6e: call 0x4cae30
    662c73: fsub qword ptr [0x7e2820]
    662c79: add esp, 0x10
    662c7c: fmul qword ptr [0x7e2818]
- 0x662e2d bytes=e8ce301600 call 0x7c5f00 形态=[fld] 前序(12条):
    662dff: mov eax, dword ptr [0xa8ed84]
    662e04: mov edx, dword ptr [esp + 0x60]
    662e08: mov ecx, 3
    662e0d: mov dword ptr [esi + 0x30], eax
    662e10: mov dword ptr [esi + 0x34], edx
    662e13: mov dword ptr [esi + 0x38], ecx
    662e16: fld qword ptr [esi + 0x44]
    662e19: fcomp qword ptr [0x7e2800]
    662e1f: fnstsw ax
    662e21: test ah, 0x41
    662e24: jne 0x662fe6
    662e2a: fld qword ptr [esi + 0x44]
- 0x662e72 bytes=e889301600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    662e48: fstp qword ptr [esp + 0x20]
    662e4c: mov ecx, dword ptr [eax]
    662e4e: fld dword ptr [edi + 0x54]
    662e51: mov edx, dword ptr [eax + 4]
    662e54: mov dword ptr [esp + 0x30], ecx
    662e58: fstp qword ptr [esp]
    662e5b: mov eax, dword ptr [eax + 8]
    662e5e: mov dword ptr [esp + 0x34], edx
    662e62: mov dword ptr [esp + 0x38], eax
    662e66: call 0x4cad00
    662e6b: fmul qword ptr [esp + 0x20]
    662e6f: add esp, 8
- 0x662ed0 bytes=e82b301600 call 0x7c5f00 形态=[fstp] 前序(12条):
    662ea5: fstp qword ptr [esp + 0x70]
    662ea9: fild dword ptr [esp + 0x48]
    662ead: mov ebx, dword ptr [esp + 0x74]
    662eb1: mov eax, dword ptr [esp + 0x70]
    662eb5: push ebx
    662eb6: push eax
    662eb7: fstp qword ptr [esp + 0x50]
    662ebb: fild dword ptr [esp + 0x34]
    662ebf: fstp qword ptr [esp + 0x40]
    662ec3: call 0x4cacb0
    662ec8: fmul qword ptr [esp + 0x50]
    662ecc: fsubr qword ptr [esp + 0x40]
- 0x662eec bytes=e80f301600 call 0x7c5f00 形态=[fstp] 前序(12条):
    662ebf: fstp qword ptr [esp + 0x40]
    662ec3: call 0x4cacb0
    662ec8: fmul qword ptr [esp + 0x50]
    662ecc: fsubr qword ptr [esp + 0x40]
    662ed0: call 0x7c5f00
    662ed5: mov ecx, dword ptr [esp + 0x78]
    662ed9: push ebx
    662eda: push ecx
    662edb: mov dword ptr [esp + 0x24], eax
    662edf: call 0x4cad00
    662ee4: fmul qword ptr [esp + 0x58]
    662ee8: fiadd dword ptr [esp + 0x38]
- 0x662f22 bytes=e8d92f1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    662ef1: fld dword ptr [edi + 0x54]
    662ef4: mov edx, dword ptr [esp + 0x24]
    662ef8: add esp, 8
    662efb: mov ebx, eax
    662efd: mov eax, dword ptr [esp + 0x38]
    662f01: fstp qword ptr [esp]
    662f04: mov dword ptr [esp + 0x84], edx
    662f0b: mov dword ptr [esp + 0x88], eax
    662f12: call 0x4cacb0
    662f17: fmul qword ptr [esp + 0x20]
    662f1b: add esp, 8
    662f1e: fiadd dword ptr [esp + 0x30]
- 0x66311f bytes=e8dc2d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6630f3: mov dword ptr [esp + 0x5c], eax
    6630f7: fild dword ptr [esp + 0x20]
    6630fb: mov ecx, dword ptr [edx + 4]
    6630fe: mov dword ptr [esp + 0x60], ecx
    663102: fstp qword ptr [esp + 0x48]
    663106: fld dword ptr [esi + 0x54]
    663109: mov edx, dword ptr [edx + 8]
    66310c: fstp qword ptr [esp]
    66310f: mov dword ptr [esp + 0x64], edx
    663113: call 0x4cad00
    663118: fmul qword ptr [esp + 0x48]
    66311c: add esp, 8
- 0x66317d bytes=e87e2d1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    663152: fstp qword ptr [esp + 0x18]
    663156: fild dword ptr [esp + 0x20]
    66315a: mov edi, dword ptr [esp + 0x1c]
    66315e: mov ebx, dword ptr [esp + 0x18]
    663162: push edi
    663163: push ebx
    663164: fstp qword ptr [esp + 0x38]
    663168: fild dword ptr [esp + 0x60]
    66316c: fstp qword ptr [esp + 0x28]
    663170: call 0x4cacb0
    663175: fmul qword ptr [esp + 0x38]
    663179: fsubr qword ptr [esp + 0x28]
- 0x663195 bytes=e8662d1600 call 0x7c5f00 形态=[fstp] 前序(12条):
    663168: fild dword ptr [esp + 0x60]
    66316c: fstp qword ptr [esp + 0x28]
    663170: call 0x4cacb0
    663175: fmul qword ptr [esp + 0x38]
    663179: fsubr qword ptr [esp + 0x28]
    66317d: call 0x7c5f00
    663182: push edi
    663183: push ebx
    663184: mov dword ptr [esp + 0x30], eax
    663188: call 0x4cad00
    66318d: fmul qword ptr [esp + 0x40]
    663191: fiadd dword ptr [esp + 0x64]
- 0x6631c2 bytes=e8392d1600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    663195: call 0x7c5f00
    66319a: fld dword ptr [esi + 0x54]
    66319d: mov edx, dword ptr [esp + 0x6c]
    6631a1: mov ebx, dword ptr [esp + 0x30]
    6631a5: fstp qword ptr [esp + 8]
    6631a9: add esp, 8
    6631ac: mov edi, eax
    6631ae: mov dword ptr [esp + 0x40], edx
    6631b2: call 0x4cacb0
    6631b7: fmul qword ptr [esp + 0x48]
    6631bb: add esp, 8
    6631be: fiadd dword ptr [esp + 0x5c]
- 0x6636e6 bytes=e815281600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6636bc: nop 
    6636bd: nop 
    6636be: nop 
    6636bf: nop 
    6636c0: fld qword ptr [0xb04e80]
    6636c6: fsub qword ptr [0xb052b0]
    6636cc: sub esp, 8
    6636cf: fstp qword ptr [esp]
    6636d2: call 0x4cad50
    6636d7: fmul qword ptr [0xb052a0]
    6636dd: add esp, 8
    6636e0: fmul qword ptr [0x7e1738]
- 0x66377b bytes=e880271600 call 0x7c5f00 形态=[fadd] 前序(12条):
    663758: add esp, 0xc
    66375b: ret 
    66375c: nop 
    66375d: nop 
    66375e: nop 
    66375f: nop 
    663760: push ecx
    663761: mov eax, dword ptr [0xb05330]
    663766: lea ecx, [eax*4]
    66376d: mov dword ptr [esp], ecx
    663771: fild dword ptr [esp]
    663775: fadd qword ptr [0x7e1738]
- 0x664c06 bytes=e8f5121600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    664bdc: nop 
    664bdd: nop 
    664bde: nop 
    664bdf: nop 
    664be0: fld qword ptr [0xb05338]
    664be6: fsub qword ptr [0xb05360]
    664bec: sub esp, 8
    664bef: fstp qword ptr [esp]
    664bf2: call 0x4cad50
    664bf7: fmul qword ptr [0xb05358]
    664bfd: add esp, 8
    664c00: fmul qword ptr [0x7e1738]
- 0x664c9b bytes=e860121600 call 0x7c5f00 形态=[fadd] 前序(12条):
    664c78: add esp, 0xc
    664c7b: ret 
    664c7c: nop 
    664c7d: nop 
    664c7e: nop 
    664c7f: nop 
    664c80: push ecx
    664c81: mov eax, dword ptr [0xb053b0]
    664c86: lea ecx, [eax*4]
    664c8d: mov dword ptr [esp], ecx
    664c91: fild dword ptr [esp]
    664c95: fadd qword ptr [0x7e1738]
- 0x66b6b1 bytes=e84aa81500 call 0x7c5f00 形态=[fstp] 前序(12条):
    66b685: mov ecx, dword ptr [0x7f0c7c]
    66b68b: shr eax, 0x1f
    66b68e: add edx, eax
    66b690: sub esp, 8
    66b693: mov dword ptr [esp + 0x18], edx
    66b697: fild dword ptr [esp + 0x18]
    66b69b: fstp qword ptr [esp]
    66b69e: push 0x83a250
    66b6a3: push ecx
    66b6a4: mov ecx, edi
    66b6a6: call 0x5283d0
    66b6ab: fmul qword ptr [0x7e4658]
- 0x66b6fa bytes=e801a81500 call 0x7c5f00 形态=[fstp] 前序(12条):
    66b6cf: mov eax, edx
    66b6d1: mov ecx, dword ptr [0x7f0c7c]
    66b6d7: shr eax, 0x1f
    66b6da: add edx, eax
    66b6dc: mov dword ptr [esp + 0x18], edx
    66b6e0: fild dword ptr [esp + 0x18]
    66b6e4: fstp qword ptr [esp]
    66b6e7: push 0x83a23c
    66b6ec: push ecx
    66b6ed: mov ecx, edi
    66b6ef: call 0x5283d0
    66b6f4: fmul qword ptr [0x7e4658]
- 0x66b743 bytes=e8b8a71500 call 0x7c5f00 形态=[fstp] 前序(12条):
    66b717: mov ecx, dword ptr [0x7f0c7c]
    66b71d: shr eax, 0x1f
    66b720: add edx, eax
    66b722: sub esp, 8
    66b725: mov dword ptr [esp + 0x18], edx
    66b729: fild dword ptr [esp + 0x18]
    66b72d: fstp qword ptr [esp]
    66b730: push 0x83a228
    66b735: push ecx
    66b736: mov ecx, edi
    66b738: call 0x5283d0
    66b73d: fmul qword ptr [0x7e4658]
- 0x671174 bytes=e8874d1500 call 0x7c5f00 形态=[fstp] 前序(12条):
    671142: mov ecx, edi
    671144: call 0x67bce0
    671149: mov dword ptr [esi + 0x498], eax
    67114f: sub esp, 8
    671152: fild dword ptr [esi + 0x49c]
    671158: fstp qword ptr [esp]
    67115b: mov edx, dword ptr [0x7f0c9c]
    671161: push 0x83bbdc
    671166: push edx
    671167: mov ecx, edi
    671169: call 0x5283d0
    67116e: fmul qword ptr [0x7e2ac0]
- 0x6712c9 bytes=e8324c1500 call 0x7c5f00 形态=[fstp] 前序(12条):
    67129d: push edx
    67129e: mov ecx, edi
    6712a0: call 0x5283d0
    6712a5: fstp dword ptr [esi + 0x4c0]
    6712ab: fild dword ptr [esi + 0x4c4]
    6712b1: mov eax, dword ptr [0x7f0c9c]
    6712b6: sub esp, 8
    6712b9: mov ecx, edi
    6712bb: fstp qword ptr [esp]
    6712be: push 0x83bb10
    6712c3: push eax
    6712c4: call 0x5283d0
- 0x671483 bytes=e8784a1500 call 0x7c5f00 形态=[fstp] 前序(12条):
    671456: push ecx
    671457: mov ecx, edi
    671459: call 0x5283d0
    67145e: fstp dword ptr [esi + 0x4f4]
    671464: fild dword ptr [esi + 0x4f8]
    67146a: mov edx, dword ptr [0x7f0c9c]
    671470: sub esp, 8
    671473: mov ecx, edi
    671475: fstp qword ptr [esp]
    671478: push 0x83ba20
    67147d: push edx
    67147e: call 0x5283d0
- 0x67163c bytes=e8bf481500 call 0x7c5f00 形态=[fstp] 前序(12条):
    67160c: push 0x83b958
    671611: push eax
    671612: call 0x5283d0
    671617: fstp dword ptr [esi + 0x528]
    67161d: fild dword ptr [esi + 0x52c]
    671623: mov ecx, dword ptr [0x7f0c9c]
    671629: sub esp, 8
    67162c: fstp qword ptr [esp]
    67162f: push 0x83b948
    671634: push ecx
    671635: mov ecx, edi
    671637: call 0x5283d0
- 0x671e7c bytes=e87f401500 call 0x7c5f00 形态=[fstp] 前序(12条):
    671e47: mov dword ptr [esp + 0x2c], eax
    671e4b: mov dword ptr [esp + 0x30], 0
    671e53: fild qword ptr [esp + 0x2c]
    671e57: mov ecx, dword ptr [0x7f0c9c]
    671e5d: sub esp, 8
    671e60: fmul dword ptr [0x7f0db8]
    671e66: fstp qword ptr [esp]
    671e69: push 0x83b404
    671e6e: push ecx
    671e6f: mov ecx, edi
    671e71: call 0x5283d0
    671e76: fmul qword ptr [0x7e1728]
- 0x67c596 bytes=e865991400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    67c56c: nop 
    67c56d: nop 
    67c56e: nop 
    67c56f: nop 
    67c570: fld qword ptr [0xb053c0]
    67c576: fsub qword ptr [0xb053e8]
    67c57c: sub esp, 8
    67c57f: fstp qword ptr [esp]
    67c582: call 0x4cad50
    67c587: fmul qword ptr [0xb053e0]
    67c58d: add esp, 8
    67c590: fmul qword ptr [0x7e1738]
- 0x67c62b bytes=e8d0981400 call 0x7c5f00 形态=[fadd] 前序(12条):
    67c608: add esp, 0xc
    67c60b: ret 
    67c60c: nop 
    67c60d: nop 
    67c60e: nop 
    67c60f: nop 
    67c610: push ecx
    67c611: mov eax, dword ptr [0xb05438]
    67c616: lea ecx, [eax*4]
    67c61d: mov dword ptr [esp], ecx
    67c621: fild dword ptr [esp]
    67c625: fadd qword ptr [0x7e1738]
- 0x683166 bytes=e8952d1400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    68313c: nop 
    68313d: nop 
    68313e: nop 
    68313f: nop 
    683140: fld qword ptr [0xb05440]
    683146: fsub qword ptr [0xb05468]
    68314c: sub esp, 8
    68314f: fstp qword ptr [esp]
    683152: call 0x4cad50
    683157: fmul qword ptr [0xb05460]
    68315d: add esp, 8
    683160: fmul qword ptr [0x7e1738]
- 0x6831fb bytes=e8002d1400 call 0x7c5f00 形态=[fadd] 前序(12条):
    6831d8: add esp, 0xc
    6831db: ret 
    6831dc: nop 
    6831dd: nop 
    6831de: nop 
    6831df: nop 
    6831e0: push ecx
    6831e1: mov eax, dword ptr [0xb054c8]
    6831e6: lea ecx, [eax*4]
    6831ed: mov dword ptr [esp], ecx
    6831f1: fild dword ptr [esp]
    6831f5: fadd qword ptr [0x7e1738]
- 0x686a6b bytes=e890f41300 call 0x7c5f00 形态=[none] 前序(12条):
    686a39: push eax
    686a3a: mov ecx, dword ptr [eax]
    686a3c: call dword ptr [ecx + 0x18]
    686a3f: mov edx, dword ptr [0xa8022c]
    686a45: mov ecx, dword ptr [0x8871e0]
    686a4b: mov dword ptr [esp + 0x10], eax
    686a4f: mov edi, dword ptr [edx + esi*4]
    686a52: mov edx, dword ptr [ecx + 0x1308]
    686a58: mov eax, dword ptr [edi + 0x184]
    686a5e: fild dword ptr [edx + eax*4]
    686a61: fmul qword ptr [0x7e3808]
    686a67: fimul dword ptr [esp + 0x10]
- 0x688ab9 bytes=e842d41300 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    688a98: mov dword ptr [esp + 0x20], eax
    688a9c: fild dword ptr [esp + 0x20]
    688aa0: fld st(0)
    688aa2: fmul st(1)
    688aa4: fld st(2)
    688aa6: fmul st(3)
    688aa8: faddp st(1)
    688aaa: fstp qword ptr [esp]
    688aad: fstp st(0)
    688aaf: fstp st(0)
    688ab1: call 0x4cac40
    688ab6: add esp, 8
- 0x68a846 bytes=e8b5b61300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a810: mov ecx, edi
    68a812: call 0x528a10
    68a817: fild dword ptr [esi + 0x3528]
    68a81d: sub esp, 8
    68a820: mov ecx, edi
    68a822: fmul qword ptr [0x7e3808]
    68a828: fstp qword ptr [esp]
    68a82b: push 0x82bf94
    68a830: push 0x82bf88
    68a835: call 0x5283d0
    68a83a: fmul qword ptr [0x7e2ac0]
    68a840: fadd qword ptr [0x7e3808]
- 0x68a88c bytes=e86fb61300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a851: sub esp, 8
    68a854: mov ecx, edi
    68a856: mov dword ptr [esi + 0x3528], eax
    68a85c: mov dword ptr [esi + 0x352c], eax
    68a862: fmul qword ptr [0x7e3808]
    68a868: mov dword ptr [esi + 0x3530], eax
    68a86e: fstp qword ptr [esp]
    68a871: push 0x820538
    68a876: push 0x82bf88
    68a87b: call 0x5283d0
    68a880: fmul qword ptr [0x7e2ac0]
    68a886: fadd qword ptr [0x7e3808]
- 0x68a8c6 bytes=e835b61300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a88c: call 0x7c5f00
    68a891: fild dword ptr [esi + 0x3538]
    68a897: sub esp, 8
    68a89a: mov ecx, edi
    68a89c: mov dword ptr [esi + 0x3534], eax
    68a8a2: fmul qword ptr [0x7e3808]
    68a8a8: fstp qword ptr [esp]
    68a8ab: push 0x82053c
    68a8b0: push 0x82bf88
    68a8b5: call 0x5283d0
    68a8ba: fmul qword ptr [0x7e2ac0]
    68a8c0: fadd qword ptr [0x7e3808]
- 0x68a900 bytes=e8fbb51300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a8c6: call 0x7c5f00
    68a8cb: fild dword ptr [esi + 0x353c]
    68a8d1: sub esp, 8
    68a8d4: mov ecx, edi
    68a8d6: mov dword ptr [esi + 0x3538], eax
    68a8dc: fmul qword ptr [0x7e3808]
    68a8e2: fstp qword ptr [esp]
    68a8e5: push 0x8207dc
    68a8ea: push 0x82bf88
    68a8ef: call 0x5283d0
    68a8f4: fmul qword ptr [0x7e2ac0]
    68a8fa: fadd qword ptr [0x7e3808]
- 0x68a93a bytes=e8c1b51300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a900: call 0x7c5f00
    68a905: fild dword ptr [esi + 0x3540]
    68a90b: sub esp, 8
    68a90e: mov ecx, edi
    68a910: mov dword ptr [esi + 0x353c], eax
    68a916: fmul dword ptr [0x7f0e78]
    68a91c: fstp qword ptr [esp]
    68a91f: push 0x81db84
    68a924: push 0x82bf88
    68a929: call 0x5283d0
    68a92e: fmul qword ptr [0x7e4658]
    68a934: fadd qword ptr [0x7e3808]
- 0x68a974 bytes=e887b51300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a93a: call 0x7c5f00
    68a93f: fild dword ptr [esi + 0x3544]
    68a945: sub esp, 8
    68a948: mov ecx, edi
    68a94a: mov dword ptr [esi + 0x3540], eax
    68a950: fmul dword ptr [0x7f0e78]
    68a956: fstp qword ptr [esp]
    68a959: push 0x81b0d4
    68a95e: push 0x82bf88
    68a963: call 0x5283d0
    68a968: fmul qword ptr [0x7e4658]
    68a96e: fadd qword ptr [0x7e3808]
- 0x68a9ae bytes=e84db51300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a974: call 0x7c5f00
    68a979: fild dword ptr [esi + 0x3548]
    68a97f: sub esp, 8
    68a982: mov ecx, edi
    68a984: mov dword ptr [esi + 0x3544], eax
    68a98a: fmul qword ptr [0x7e3808]
    68a990: fstp qword ptr [esp]
    68a993: push 0x82bf5c
    68a998: push 0x82bf88
    68a99d: call 0x5283d0
    68a9a2: fmul qword ptr [0x7e2ac0]
    68a9a8: fadd qword ptr [0x7e3808]
- 0x68a9e8 bytes=e813b51300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a9ae: call 0x7c5f00
    68a9b3: fild dword ptr [esi + 0x354c]
    68a9b9: sub esp, 8
    68a9bc: mov ecx, edi
    68a9be: mov dword ptr [esi + 0x3548], eax
    68a9c4: fmul qword ptr [0x7e3808]
    68a9ca: fstp qword ptr [esp]
    68a9cd: push 0x82bf54
    68a9d2: push 0x82bf88
    68a9d7: call 0x5283d0
    68a9dc: fmul qword ptr [0x7e2ac0]
    68a9e2: fadd qword ptr [0x7e3808]
- 0x68aa22 bytes=e8d9b41300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68a9e8: call 0x7c5f00
    68a9ed: fild dword ptr [esi + 0x3550]
    68a9f3: sub esp, 8
    68a9f6: mov dword ptr [esi + 0x354c], eax
    68a9fc: mov ecx, edi
    68a9fe: fmul qword ptr [0x7e3808]
    68aa04: fstp qword ptr [esp]
    68aa07: push 0x82bf48
    68aa0c: push 0x82bf88
    68aa11: call 0x5283d0
    68aa16: fmul qword ptr [0x7e2ac0]
    68aa1c: fadd qword ptr [0x7e3808]
- 0x68aa5c bytes=e89fb41300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aa22: call 0x7c5f00
    68aa27: fild dword ptr [esi + 0x3554]
    68aa2d: sub esp, 8
    68aa30: mov ecx, edi
    68aa32: mov dword ptr [esi + 0x3550], eax
    68aa38: fmul qword ptr [0x7e3808]
    68aa3e: fstp qword ptr [esp]
    68aa41: push 0x82bf40
    68aa46: push 0x82bf88
    68aa4b: call 0x5283d0
    68aa50: fmul qword ptr [0x7e2ac0]
    68aa56: fadd qword ptr [0x7e3808]
- 0x68aa96 bytes=e865b41300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aa5c: call 0x7c5f00
    68aa61: fild dword ptr [esi + 0x3558]
    68aa67: sub esp, 8
    68aa6a: mov ecx, edi
    68aa6c: mov dword ptr [esi + 0x3554], eax
    68aa72: fmul dword ptr [0x7f0e78]
    68aa78: fstp qword ptr [esp]
    68aa7b: push 0x82bf34
    68aa80: push 0x82bf88
    68aa85: call 0x5283d0
    68aa8a: fmul qword ptr [0x7e4658]
    68aa90: fadd qword ptr [0x7e3808]
- 0x68aad0 bytes=e82bb41300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aa96: call 0x7c5f00
    68aa9b: fild dword ptr [esi + 0x355c]
    68aaa1: sub esp, 8
    68aaa4: mov ecx, edi
    68aaa6: mov dword ptr [esi + 0x3558], eax
    68aaac: fmul dword ptr [0x7f0e78]
    68aab2: fstp qword ptr [esp]
    68aab5: push 0x82bf28
    68aaba: push 0x82bf88
    68aabf: call 0x5283d0
    68aac4: fmul qword ptr [0x7e4658]
    68aaca: fadd qword ptr [0x7e3808]
- 0x68aaf8 bytes=e803b41300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aabf: call 0x5283d0
    68aac4: fmul qword ptr [0x7e4658]
    68aaca: fadd qword ptr [0x7e3808]
    68aad0: call 0x7c5f00
    68aad5: fild dword ptr [esi + 0x3578]
    68aadb: sub esp, 8
    68aade: mov ecx, edi
    68aae0: mov dword ptr [esi + 0x355c], eax
    68aae6: fstp qword ptr [esp]
    68aae9: push 0x83def8
    68aaee: push 0x82bf88
    68aaf3: call 0x5283d0
- 0x68ab32 bytes=e8c9b31300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aaf8: call 0x7c5f00
    68aafd: fild dword ptr [esi + 0x357c]
    68ab03: sub esp, 8
    68ab06: mov ecx, edi
    68ab08: mov dword ptr [esi + 0x3578], eax
    68ab0e: fmul qword ptr [0x7e3808]
    68ab14: fstp qword ptr [esp]
    68ab17: push 0x83dee4
    68ab1c: push 0x82bf88
    68ab21: call 0x5283d0
    68ab26: fmul qword ptr [0x7e2ac0]
    68ab2c: fadd qword ptr [0x7e3808]
- 0x68ab6c bytes=e88fb31300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68ab32: call 0x7c5f00
    68ab37: fild dword ptr [esi + 0x3580]
    68ab3d: sub esp, 8
    68ab40: mov ecx, edi
    68ab42: mov dword ptr [esi + 0x357c], eax
    68ab48: fmul qword ptr [0x7e3808]
    68ab4e: fstp qword ptr [esp]
    68ab51: push 0x83ded4
    68ab56: push 0x82bf88
    68ab5b: call 0x5283d0
    68ab60: fmul qword ptr [0x7e2ac0]
    68ab66: fadd qword ptr [0x7e3808]
- 0x68aba6 bytes=e855b31300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68ab6c: call 0x7c5f00
    68ab71: fild dword ptr [esi + 0x3584]
    68ab77: sub esp, 8
    68ab7a: mov dword ptr [esi + 0x3580], eax
    68ab80: mov ecx, edi
    68ab82: fmul qword ptr [0x7e3808]
    68ab88: fstp qword ptr [esp]
    68ab8b: push 0x83dec4
    68ab90: push 0x82bf88
    68ab95: call 0x5283d0
    68ab9a: fmul qword ptr [0x7e2ac0]
    68aba0: fadd qword ptr [0x7e3808]
- 0x68abe0 bytes=e81bb31300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68aba6: call 0x7c5f00
    68abab: fild dword ptr [esi + 0x3588]
    68abb1: sub esp, 8
    68abb4: mov ecx, edi
    68abb6: mov dword ptr [esi + 0x3584], eax
    68abbc: fmul qword ptr [0x7e3808]
    68abc2: fstp qword ptr [esp]
    68abc5: push 0x83deb4
    68abca: push 0x82bf88
    68abcf: call 0x5283d0
    68abd4: fmul qword ptr [0x7e2ac0]
    68abda: fadd qword ptr [0x7e3808]
- 0x68ac1a bytes=e8e1b21300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68abe0: call 0x7c5f00
    68abe5: fild dword ptr [esi + 0x358c]
    68abeb: sub esp, 8
    68abee: mov ecx, edi
    68abf0: mov dword ptr [esi + 0x3588], eax
    68abf6: fmul dword ptr [0x7f0e78]
    68abfc: fstp qword ptr [esp]
    68abff: push 0x83dea4
    68ac04: push 0x82bf88
    68ac09: call 0x5283d0
    68ac0e: fmul qword ptr [0x7e4658]
    68ac14: fadd qword ptr [0x7e3808]
- 0x68ac54 bytes=e8a7b21300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68ac1a: call 0x7c5f00
    68ac1f: fild dword ptr [esi + 0x3590]
    68ac25: sub esp, 8
    68ac28: mov ecx, edi
    68ac2a: mov dword ptr [esi + 0x358c], eax
    68ac30: fmul dword ptr [0x7f0e78]
    68ac36: fstp qword ptr [esp]
    68ac39: push 0x83de94
    68ac3e: push 0x82bf88
    68ac43: call 0x5283d0
    68ac48: fmul qword ptr [0x7e4658]
    68ac4e: fadd qword ptr [0x7e3808]
- 0x68ac8e bytes=e86db21300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68ac54: call 0x7c5f00
    68ac59: fild dword ptr [esi + 0x3594]
    68ac5f: sub esp, 8
    68ac62: mov ecx, edi
    68ac64: mov dword ptr [esi + 0x3590], eax
    68ac6a: fmul dword ptr [0x7f0e78]
    68ac70: fstp qword ptr [esp]
    68ac73: push 0x83de78
    68ac78: push 0x82bf88
    68ac7d: call 0x5283d0
    68ac82: fmul qword ptr [0x7e4658]
    68ac88: fadd qword ptr [0x7e3808]
- 0x68b8d1 bytes=e82aa61300 call 0x7c5f00 形态=[none] 前序(12条):
    68b8a0: sub esp, 0x18
    68b8a3: mov dword ptr [esp + 4], ecx
    68b8a7: push 0
    68b8a9: push 0
    68b8ab: lea edx, [esp + 0xb]
    68b8af: lea ecx, [esp + 0x14]
    68b8b3: mov dword ptr [esp + 0x10], 0
    68b8bb: call 0x4e6150
    68b8c0: cmp dword ptr [esp + 0xc], 5
    68b8c5: jle 0x68b8da
    68b8c7: fild dword ptr [esp + 4]
    68b8cb: fmul qword ptr [0x7f0e50]
- 0x68b91d bytes=e8dea51300 call 0x7c5f00 形态=[fadd] 前序(12条):
    68b8e9: jne 0x68b8ef
    68b8eb: test ecx, ecx
    68b8ed: je 0x68b926
    68b8ef: mov dword ptr [esp + 0x10], ecx
    68b8f3: mov dword ptr [esp + 0x14], 0
    68b8fb: fild qword ptr [esp + 0x10]
    68b8ff: mov dword ptr [esp + 0x10], eax
    68b903: mov dword ptr [esp + 0x14], 0
    68b90b: fmul qword ptr [0x7e51f8]
    68b911: fild qword ptr [esp + 0x10]
    68b915: faddp st(1)
    68b917: fmul qword ptr [0x7ef918]
- 0x68b934 bytes=e8c7a51300 call 0x7c5f00 形态=[fadd] 前序(12条):
    68b8fb: fild qword ptr [esp + 0x10]
    68b8ff: mov dword ptr [esp + 0x10], eax
    68b903: mov dword ptr [esp + 0x14], 0
    68b90b: fmul qword ptr [0x7e51f8]
    68b911: fild qword ptr [esp + 0x10]
    68b915: faddp st(1)
    68b917: fmul qword ptr [0x7ef918]
    68b91d: call 0x7c5f00
    68b922: mov dword ptr [esp + 8], eax
    68b926: fild dword ptr [esp + 4]
    68b92a: fmul qword ptr [0x7f0e58]
    68b930: fidiv dword ptr [esp + 8]
- 0x68c440 bytes=e8bb9a1300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68c40b: fmul qword ptr [0x7f0e88]
    68c411: fadd qword ptr [0x7f0e80]
    68c417: fstp qword ptr [esp + 0x20]
    68c41b: jne 0x68c42d
    68c41d: mov dword ptr [esp + 0x18], 0x54442d18
    68c425: mov dword ptr [esp + 0x1c], 0x3fc921fb
    68c42d: mov eax, dword ptr [esp + 0x24]
    68c431: mov ecx, dword ptr [esp + 0x20]
    68c435: push eax
    68c436: push ecx
    68c437: call 0x4cacb0
    68c43c: fmul qword ptr [esp + 0x30]
- 0x68c463 bytes=e8989a1300 call 0x7c5f00 形态=[none] 前序(12条):
    68c437: call 0x4cacb0
    68c43c: fmul qword ptr [esp + 0x30]
    68c440: call 0x7c5f00
    68c445: mov edx, dword ptr [esp + 0x24]
    68c449: mov byte ptr [esp + 0x19], al
    68c44d: mov eax, dword ptr [esp + 0x20]
    68c451: push edx
    68c452: push eax
    68c453: mov byte ptr [esp + 0x20], bl
    68c457: call 0x4cad00
    68c45c: fmul qword ptr [esp + 0x40]
    68c460: add esp, 0x10
- 0x68c595 bytes=e866991300 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    68c560: fmul qword ptr [0x7f0e88]
    68c566: fadd qword ptr [0x7f0e80]
    68c56c: fstp qword ptr [esp + 0x20]
    68c570: jne 0x68c582
    68c572: mov dword ptr [esp + 0x10], 0x54442d18
    68c57a: mov dword ptr [esp + 0x14], 0x3fc921fb
    68c582: mov eax, dword ptr [esp + 0x24]
    68c586: mov ecx, dword ptr [esp + 0x20]
    68c58a: push eax
    68c58b: push ecx
    68c58c: call 0x4cacb0
    68c591: fmul qword ptr [esp + 0x38]
- 0x68c5b8 bytes=e843991300 call 0x7c5f00 形态=[none] 前序(12条):
    68c58c: call 0x4cacb0
    68c591: fmul qword ptr [esp + 0x38]
    68c595: call 0x7c5f00
    68c59a: mov edx, dword ptr [esp + 0x1c]
    68c59e: mov byte ptr [esp + 0x15], al
    68c5a2: mov eax, dword ptr [esp + 0x18]
    68c5a6: push edx
    68c5a7: push eax
    68c5a8: mov byte ptr [esp + 0x1c], bl
    68c5ac: call 0x4cad00
    68c5b1: fmul qword ptr [esp + 0x38]
    68c5b5: add esp, 0x10
- 0x68cc26 bytes=e8d5921300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    68cbfc: nop 
    68cbfd: nop 
    68cbfe: nop 
    68cbff: nop 
    68cc00: fld qword ptr [0xb054e8]
    68cc06: fsub qword ptr [0xb05518]
    68cc0c: sub esp, 8
    68cc0f: fstp qword ptr [esp]
    68cc12: call 0x4cad50
    68cc17: fmul qword ptr [0xb05510]
    68cc1d: add esp, 8
    68cc20: fmul qword ptr [0x7e1738]
- 0x68ccbb bytes=e840921300 call 0x7c5f00 形态=[fadd] 前序(12条):
    68cc98: add esp, 0xc
    68cc9b: ret 
    68cc9c: nop 
    68cc9d: nop 
    68cc9e: nop 
    68cc9f: nop 
    68cca0: push ecx
    68cca1: mov eax, dword ptr [0xb05580]
    68cca6: lea ecx, [eax*4]
    68ccad: mov dword ptr [esp], ecx
    68ccb1: fild dword ptr [esp]
    68ccb5: fadd qword ptr [0x7e1738]
- 0x68eef1 bytes=e80a701300 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    68eebb: fstp dword ptr [esp + 0x1c]
    68eebf: jmp 0x68eec9
    68eec1: mov dword ptr [esp + 0x1c], 0
    68eec9: fld dword ptr [esp + 0x1c]
    68eecd: sub esp, 8
    68eed0: fstp qword ptr [esp]
    68eed3: push 0x83e4a0
    68eed8: call 0x4068e0
    68eedd: fld dword ptr [esp + 0x28]
    68eee1: fadd dword ptr [esp + 0x1c]
    68eee5: fmul qword ptr [0x7e1738]
    68eeeb: fmul qword ptr [0x7e2ac0]
- 0x6912a6 bytes=e8554c1300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    69127c: nop 
    69127d: nop 
    69127e: nop 
    69127f: nop 
    691280: fld qword ptr [0xb055a8]
    691286: fsub qword ptr [0xb055d0]
    69128c: sub esp, 8
    69128f: fstp qword ptr [esp]
    691292: call 0x4cad50
    691297: fmul qword ptr [0xb055c8]
    69129d: add esp, 8
    6912a0: fmul qword ptr [0x7e1738]
- 0x69133b bytes=e8c04b1300 call 0x7c5f00 形态=[fadd] 前序(12条):
    691318: add esp, 0xc
    69131b: ret 
    69131c: nop 
    69131d: nop 
    69131e: nop 
    69131f: nop 
    691320: push ecx
    691321: mov eax, dword ptr [0xb05620]
    691326: lea ecx, [eax*4]
    69132d: mov dword ptr [esp], ecx
    691331: fild dword ptr [esp]
    691335: fadd qword ptr [0x7e1738]
- 0x692146 bytes=e8b53d1300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    69211c: nop 
    69211d: nop 
    69211e: nop 
    69211f: nop 
    692120: fld qword ptr [0xb05630]
    692126: fsub qword ptr [0xb05668]
    69212c: sub esp, 8
    69212f: fstp qword ptr [esp]
    692132: call 0x4cad50
    692137: fmul qword ptr [0xb05660]
    69213d: add esp, 8
    692140: fmul qword ptr [0x7e1738]
- 0x6921db bytes=e8203d1300 call 0x7c5f00 形态=[fadd] 前序(12条):
    6921b8: add esp, 0xc
    6921bb: ret 
    6921bc: nop 
    6921bd: nop 
    6921be: nop 
    6921bf: nop 
    6921c0: push ecx
    6921c1: mov eax, dword ptr [0xb056c0]
    6921c6: lea ecx, [eax*4]
    6921cd: mov dword ptr [esp], ecx
    6921d1: fild dword ptr [esp]
    6921d5: fadd qword ptr [0x7e1738]
- 0x692d2f bytes=e8cc311300 call 0x7c5f00 形态=[fstp] 前序(12条):
    692d03: cdq 
    692d04: sub eax, edx
    692d06: sar eax, 1
    692d08: mov dword ptr [esp + 0x30], eax
    692d0c: fstp qword ptr [esp + 8]
    692d10: fild dword ptr [esp + 0x30]
    692d14: fisub dword ptr [esp + 0x24]
    692d18: fstp qword ptr [esp]
    692d1b: call 0x4cae30
    692d20: fsub qword ptr [0x7e2820]
    692d26: add esp, 0x10
    692d29: fmul qword ptr [0x7e2818]
- 0x692e25 bytes=e8d6301300 call 0x7c5f00 形态=[none] 前序(12条):
    692dfd: mov ecx, edi
    692dff: call dword ptr [edx + 0x4c]
    692e02: jmp 0x692ea2
    692e07: mov eax, dword ptr [edi]
    692e09: inc ebp
    692e0a: push 0
    692e0c: push ebp
    692e0d: mov ecx, edi
    692e0f: call dword ptr [eax + 0x4c]
    692e12: fild dword ptr [esi*4 + 0x83e748]
    692e19: mov ecx, dword ptr [0x8871e0]
    692e1f: fmul qword ptr [ecx + 0x5b8]
- 0x693652 bytes=e8a9281300 call 0x7c5f00 形态=[none] 前序(12条):
    693626: jne 0x693791
    69362c: mov eax, dword ptr [0xa8eb70]
    693631: neg edi
    693633: neg ebp
    693635: inc eax
    693636: mov dword ptr [esp + 0x28], edi
    69363a: mov dword ptr [esp + 0x1c], eax
    69363e: mov dword ptr [esp + 0x10], ebp
    693642: fild dword ptr [esp + 0x1c]
    693646: fdivr qword ptr [0x7ed8d8]
    69364c: fild dword ptr [esp + 0x28]
    693650: fmul st(1)
- 0x693668 bytes=e893281300 call 0x7c5f00 形态=[none] 前序(12条):
    693642: fild dword ptr [esp + 0x1c]
    693646: fdivr qword ptr [0x7ed8d8]
    69364c: fild dword ptr [esp + 0x28]
    693650: fmul st(1)
    693652: call 0x7c5f00
    693657: fild dword ptr [esp + 0x10]
    69365b: cdq 
    69365c: mov esi, eax
    69365e: xor esi, edx
    693660: fmul st(1)
    693662: sub esi, edx
    693664: mov dword ptr [esp + 0x18], esi
- 0x6936ed bytes=e80e281300 call 0x7c5f00 形态=[none] 前序(12条):
    6936bf: mov ecx, dword ptr [ebx + 0x5550]
    6936c5: add edx, ecx
    6936c7: push edx
    6936c8: call dword ptr [0x7e144c]
    6936ce: jmp 0x693791
    6936d3: mov eax, dword ptr [0xa8eb70]
    6936d8: inc eax
    6936d9: mov dword ptr [esp + 0x1c], eax
    6936dd: fild dword ptr [esp + 0x1c]
    6936e1: fdivr qword ptr [0x7ed8d8]
    6936e7: fild dword ptr [esp + 0x28]
    6936eb: fmul st(1)
- 0x693703 bytes=e8f8271300 call 0x7c5f00 形态=[none] 前序(12条):
    6936dd: fild dword ptr [esp + 0x1c]
    6936e1: fdivr qword ptr [0x7ed8d8]
    6936e7: fild dword ptr [esp + 0x28]
    6936eb: fmul st(1)
    6936ed: call 0x7c5f00
    6936f2: fild dword ptr [esp + 0x10]
    6936f6: cdq 
    6936f7: mov esi, eax
    6936f9: xor esi, edx
    6936fb: fmul st(1)
    6936fd: sub esi, edx
    6936ff: mov dword ptr [esp + 0x18], esi
- 0x69376d bytes=e88e271300 call 0x7c5f00 形态=[none] 前序(12条):
    693745: add eax, ecx
    693747: mov ecx, dword ptr [esp + 0x10]
    69374b: add eax, esi
    69374d: push eax
    69374e: jmp 0x6936b7
    693753: mov eax, dword ptr [0xa8eb70]
    693758: inc eax
    693759: mov dword ptr [esp + 0x1c], eax
    69375d: fild dword ptr [esp + 0x1c]
    693761: fdivr qword ptr [0x7e1718]
    693767: fild dword ptr [esp + 0x28]
    69376b: fmul st(1)
- 0x693781 bytes=e87a271300 call 0x7c5f00 形态=[none] 前序(12条):
    693759: mov dword ptr [esp + 0x1c], eax
    69375d: fild dword ptr [esp + 0x1c]
    693761: fdivr qword ptr [0x7e1718]
    693767: fild dword ptr [esp + 0x28]
    69376b: fmul st(1)
    69376d: call 0x7c5f00
    693772: fild dword ptr [esp + 0x10]
    693776: cdq 
    693777: xor eax, edx
    693779: fmul st(1)
    69377b: sub eax, edx
    69377d: mov dword ptr [esp + 0x18], eax
- 0x693a56 bytes=e8a5241300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    693a2c: nop 
    693a2d: nop 
    693a2e: nop 
    693a2f: nop 
    693a30: fld qword ptr [0xb056c8]
    693a36: fsub qword ptr [0xb056f0]
    693a3c: sub esp, 8
    693a3f: fstp qword ptr [esp]
    693a42: call 0x4cad50
    693a47: fmul qword ptr [0xb056e8]
    693a4d: add esp, 8
    693a50: fmul qword ptr [0x7e1738]
- 0x693aeb bytes=e810241300 call 0x7c5f00 形态=[fadd] 前序(12条):
    693ac8: add esp, 0xc
    693acb: ret 
    693acc: nop 
    693acd: nop 
    693ace: nop 
    693acf: nop 
    693ad0: push ecx
    693ad1: mov eax, dword ptr [0xb05740]
    693ad6: lea ecx, [eax*4]
    693add: mov dword ptr [esp], ecx
    693ae1: fild dword ptr [esp]
    693ae5: fadd qword ptr [0x7e1738]
- 0x6955d6 bytes=e825091300 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6955ac: nop 
    6955ad: nop 
    6955ae: nop 
    6955af: nop 
    6955b0: fld qword ptr [0xb05748]
    6955b6: fsub qword ptr [0xb05770]
    6955bc: sub esp, 8
    6955bf: fstp qword ptr [esp]
    6955c2: call 0x4cad50
    6955c7: fmul qword ptr [0xb05768]
    6955cd: add esp, 8
    6955d0: fmul qword ptr [0x7e1738]
- 0x69566b bytes=e890081300 call 0x7c5f00 形态=[fadd] 前序(12条):
    695648: add esp, 0xc
    69564b: ret 
    69564c: nop 
    69564d: nop 
    69564e: nop 
    69564f: nop 
    695650: push ecx
    695651: mov eax, dword ptr [0xb057c0]
    695656: lea ecx, [eax*4]
    69565d: mov dword ptr [esp], ecx
    695661: fild dword ptr [esp]
    695665: fadd qword ptr [0x7e1738]
- 0x696e16 bytes=e8e5f01200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    696dec: nop 
    696ded: nop 
    696dee: nop 
    696def: nop 
    696df0: fld qword ptr [0xb057c8]
    696df6: fsub qword ptr [0xb057f0]
    696dfc: sub esp, 8
    696dff: fstp qword ptr [esp]
    696e02: call 0x4cad50
    696e07: fmul qword ptr [0xb057e8]
    696e0d: add esp, 8
    696e10: fmul qword ptr [0x7e1738]
- 0x696eab bytes=e850f01200 call 0x7c5f00 形态=[fadd] 前序(12条):
    696e88: add esp, 0xc
    696e8b: ret 
    696e8c: nop 
    696e8d: nop 
    696e8e: nop 
    696e8f: nop 
    696e90: push ecx
    696e91: mov eax, dword ptr [0xb07780]
    696e96: lea ecx, [eax*4]
    696e9d: mov dword ptr [esp], ecx
    696ea1: fild dword ptr [esp]
    696ea5: fadd qword ptr [0x7e1738]
- 0x69af6f bytes=e88caf1200 call 0x7c5f00 形态=[none] 前序(12条):
    69af3e: jmp dword ptr [eax*4 + 0x69b15c]
    69af45: mov ecx, 0x71
    69af4a: xor eax, eax
    69af4c: lea edi, [esp + 0x20]
    69af50: push 0
    69af52: rep stosd dword ptr es:[edi], eax
    69af54: stosw word ptr es:[edi], ax
    69af56: stosb byte ptr es:[edi], al
    69af57: mov ecx, 0xac4f58
    69af5c: mov dword ptr [esp + 0x24], 0xf
    69af64: call 0x643e90
    69af69: fmul qword ptr [0x7e2ac0]
- 0x69b0b5 bytes=e846ae1200 call 0x7c5f00 形态=[none] 前序(12条):
    69b083: add esp, 0x1dc
    69b089: ret 4
    69b08c: mov ecx, 0x3e
    69b091: xor eax, eax
    69b093: lea edi, [esp + 0x20]
    69b097: push 0
    69b099: rep stosd dword ptr es:[edi], eax
    69b09b: stosw word ptr es:[edi], ax
    69b09d: mov ecx, 0xac4f58
    69b0a2: mov dword ptr [esp + 0x24], 0x6c
    69b0aa: call 0x643e90
    69b0af: fmul qword ptr [0x7e2ac0]
- 0x69eb36 bytes=e8c5731200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    69eb0c: nop 
    69eb0d: nop 
    69eb0e: nop 
    69eb0f: nop 
    69eb10: fld qword ptr [0xb077c0]
    69eb16: fsub qword ptr [0xb077e8]
    69eb1c: sub esp, 8
    69eb1f: fstp qword ptr [esp]
    69eb22: call 0x4cad50
    69eb27: fmul qword ptr [0xb077e0]
    69eb2d: add esp, 8
    69eb30: fmul qword ptr [0x7e1738]
- 0x69ebcb bytes=e830731200 call 0x7c5f00 形态=[fadd] 前序(12条):
    69eba8: add esp, 0xc
    69ebab: ret 
    69ebac: nop 
    69ebad: nop 
    69ebae: nop 
    69ebaf: nop 
    69ebb0: push ecx
    69ebb1: mov eax, dword ptr [0xb07838]
    69ebb6: lea ecx, [eax*4]
    69ebbd: mov dword ptr [esp], ecx
    69ebc1: fild dword ptr [esp]
    69ebc5: fadd qword ptr [0x7e1738]
- 0x69f7a5 bytes=e856671200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    69f77b: mov eax, dword ptr [esi + 8]
    69f77e: fstp dword ptr [esp + 0x18]
    69f782: fld dword ptr [eax + 0x328]
    69f788: fstp qword ptr [esp]
    69f78b: call 0x4cacb0
    69f790: fabs 
    69f792: fmul dword ptr [esp + 0x1c]
    69f796: fld dword ptr [esp + 0x24]
    69f79a: fabs 
    69f79c: fmul dword ptr [esp + 0x20]
    69f7a0: add esp, 8
    69f7a3: faddp st(1)
- 0x69f7b6 bytes=e845671200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    69f78b: call 0x4cacb0
    69f790: fabs 
    69f792: fmul dword ptr [esp + 0x1c]
    69f796: fld dword ptr [esp + 0x24]
    69f79a: fabs 
    69f79c: fmul dword ptr [esp + 0x20]
    69f7a0: add esp, 8
    69f7a3: faddp st(1)
    69f7a5: call 0x7c5f00
    69f7aa: fld dword ptr [esp + 0xc]
    69f7ae: fmul dword ptr [esp + 0x18]
    69f7b2: mov dword ptr [esp + 0x1c], eax
- 0x69f7c7 bytes=e834671200 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    69f79a: fabs 
    69f79c: fmul dword ptr [esp + 0x20]
    69f7a0: add esp, 8
    69f7a3: faddp st(1)
    69f7a5: call 0x7c5f00
    69f7aa: fld dword ptr [esp + 0xc]
    69f7ae: fmul dword ptr [esp + 0x18]
    69f7b2: mov dword ptr [esp + 0x1c], eax
    69f7b6: call 0x7c5f00
    69f7bb: mov dword ptr [esp + 0xc], eax
    69f7bf: fild dword ptr [esp + 0xc]
    69f7c3: fsubr dword ptr [esp + 0x18]
- 0x69f7da bytes=e821671200 call 0x7c5f00 形态=[fld] 前序(12条):
    69f7aa: fld dword ptr [esp + 0xc]
    69f7ae: fmul dword ptr [esp + 0x18]
    69f7b2: mov dword ptr [esp + 0x1c], eax
    69f7b6: call 0x7c5f00
    69f7bb: mov dword ptr [esp + 0xc], eax
    69f7bf: fild dword ptr [esp + 0xc]
    69f7c3: fsubr dword ptr [esp + 0x18]
    69f7c7: call 0x7c5f00
    69f7cc: fld dword ptr [esp + 0x10]
    69f7d0: fmul dword ptr [esp + 0x14]
    69f7d4: mov edi, eax
    69f7d6: mov dword ptr [esp + 0x18], edi
- 0x69f7eb bytes=e810671200 call 0x7c5f00 形态=[fld] 前序(12条):
    69f7bb: mov dword ptr [esp + 0xc], eax
    69f7bf: fild dword ptr [esp + 0xc]
    69f7c3: fsubr dword ptr [esp + 0x18]
    69f7c7: call 0x7c5f00
    69f7cc: fld dword ptr [esp + 0x10]
    69f7d0: fmul dword ptr [esp + 0x14]
    69f7d4: mov edi, eax
    69f7d6: mov dword ptr [esp + 0x18], edi
    69f7da: call 0x7c5f00
    69f7df: mov dword ptr [esp + 0x10], eax
    69f7e3: fild dword ptr [esp + 0x10]
    69f7e7: fsubr dword ptr [esp + 0x14]
- 0x6a074d bytes=e8ae571200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6a0730: fld st(2)
    6a0732: fmul st(3)
    6a0734: faddp st(1)
    6a0736: fld st(3)
    6a0738: fmul st(4)
    6a073a: faddp st(1)
    6a073c: fstp qword ptr [esp]
    6a073f: fstp st(0)
    6a0741: fstp st(0)
    6a0743: fstp st(0)
    6a0745: call 0x4cac40
    6a074a: add esp, 8
- 0x6a1629 bytes=e8d2481200 call 0x7c5f00 形态=[none] 前序(12条):
    6a1602: mov eax, ecx
    6a1604: xor ebx, edx
    6a1606: sub ebx, edx
    6a1608: cdq 
    6a1609: xor eax, edx
    6a160b: sub eax, edx
    6a160d: add ebx, eax
    6a160f: mov dword ptr [esp + 0x30], ebx
    6a1613: fild dword ptr [esp + 0x30]
    6a1617: fmul qword ptr [0x7e7fb8]
    6a161d: fsubr qword ptr [0x7e1718]
    6a1623: fmul qword ptr [0x7e7fb0]
- 0x6a1eac bytes=e84f401200 call 0x7c5f00 形态=[fld] 前序(12条):
    6a1e84: mov eax, dword ptr [esi + 8]
    6a1e87: je 0x6a1e93
    6a1e89: mov ecx, edi
    6a1e8b: sub ecx, edx
    6a1e8d: cmp ecx, eax
    6a1e8f: jge 0x6a1e9b
    6a1e91: sub eax, ecx
    6a1e93: test eax, eax
    6a1e95: jne 0x6a309c
    6a1e9b: mov eax, dword ptr [0x8871e0]
    6a1ea0: fld qword ptr [eax + 0x1760]
    6a1ea6: fmul qword ptr [0x7e27f8]
- 0x6a2e02 bytes=e8f9301200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6a2de5: fld st(2)
    6a2de7: fmul st(3)
    6a2de9: faddp st(1)
    6a2deb: fld st(3)
    6a2ded: fmul st(4)
    6a2def: faddp st(1)
    6a2df1: fstp qword ptr [esp]
    6a2df4: fstp st(0)
    6a2df6: fstp st(0)
    6a2df8: fstp st(0)
    6a2dfa: call 0x4cac40
    6a2dff: add esp, 8
- 0x6a30c0 bytes=e83b2e1200 call 0x7c5f00 形态=[fld] 前序(12条):
    6a3096: call dword ptr [eax + 0x480]
    6a309c: pop edi
    6a309d: pop esi
    6a309e: pop ebp
    6a309f: xor al, al
    6a30a1: pop ebx
    6a30a2: add esp, 0x4c
    6a30a5: ret 0xc
    6a30a8: mov ecx, dword ptr [0x8871e0]
    6a30ae: mov esi, dword ptr [0xa8ed84]
    6a30b4: fld qword ptr [ecx + 0x1760]
    6a30ba: fmul qword ptr [0x7e27f8]
- 0x6a352c bytes=e8cf291200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6a350f: fld st(2)
    6a3511: fmul st(3)
    6a3513: faddp st(1)
    6a3515: fld st(3)
    6a3517: fmul st(4)
    6a3519: faddp st(1)
    6a351b: fstp qword ptr [esp]
    6a351e: fstp st(0)
    6a3520: fstp st(0)
    6a3522: fstp st(0)
    6a3524: call 0x4cac40
    6a3529: add esp, 8
- 0x6a38fc bytes=e8ff251200 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6a38df: fld st(2)
    6a38e1: fmul st(3)
    6a38e3: faddp st(1)
    6a38e5: fld st(3)
    6a38e7: fmul st(4)
    6a38e9: faddp st(1)
    6a38eb: fstp qword ptr [esp]
    6a38ee: fstp st(0)
    6a38f0: fstp st(0)
    6a38f2: fstp st(0)
    6a38f4: call 0x4cac40
    6a38f9: add esp, 8
- 0x6a4456 bytes=e8a51a1200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6a442c: nop 
    6a442d: nop 
    6a442e: nop 
    6a442f: nop 
    6a4430: fld qword ptr [0xb07840]
    6a4436: fsub qword ptr [0xb07858]
    6a443c: sub esp, 8
    6a443f: fstp qword ptr [esp]
    6a4442: call 0x4cad50
    6a4447: fmul qword ptr [0xb07850]
    6a444d: add esp, 8
    6a4450: fmul qword ptr [0x7e1738]
- 0x6a44eb bytes=e8101a1200 call 0x7c5f00 形态=[fadd] 前序(12条):
    6a44c8: add esp, 0xc
    6a44cb: ret 
    6a44cc: nop 
    6a44cd: nop 
    6a44ce: nop 
    6a44cf: nop 
    6a44d0: push ecx
    6a44d1: mov eax, dword ptr [0xb078a8]
    6a44d6: lea ecx, [eax*4]
    6a44dd: mov dword ptr [esp], ecx
    6a44e1: fild dword ptr [esp]
    6a44e5: fadd qword ptr [0x7e1738]
- 0x6a4b16 bytes=e8e5131200 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6a4aec: nop 
    6a4aed: nop 
    6a4aee: nop 
    6a4aef: nop 
    6a4af0: fld qword ptr [0xb07bb8]
    6a4af6: fsub qword ptr [0xb07de8]
    6a4afc: sub esp, 8
    6a4aff: fstp qword ptr [esp]
    6a4b02: call 0x4cad50
    6a4b07: fmul qword ptr [0xb07de0]
    6a4b0d: add esp, 8
    6a4b10: fmul qword ptr [0x7e1738]
- 0x6a4bab bytes=e850131200 call 0x7c5f00 形态=[fadd] 前序(12条):
    6a4b88: add esp, 0xc
    6a4b8b: ret 
    6a4b8c: nop 
    6a4b8d: nop 
    6a4b8e: nop 
    6a4b8f: nop 
    6a4b90: push ecx
    6a4b91: mov eax, dword ptr [0xb0b400]
    6a4b96: lea ecx, [eax*4]
    6a4b9d: mov dword ptr [esp], ecx
    6a4ba1: fild dword ptr [esp]
    6a4ba5: fadd qword ptr [0x7e1738]
- 0x6ab8d5 bytes=e826a61100 call 0x7c5f00 形态=[none] 前序(12条):
    6ab8ab: mov eax, dword ptr [esi]
    6ab8ad: mov ecx, esi
    6ab8af: mov dword ptr [esp + 0x2c], edi
    6ab8b3: call dword ptr [eax + 0x2c]
    6ab8b6: cmp eax, 7
    6ab8b9: jne 0x6ab8dc
    6ab8bb: mov al, byte ptr [esi + 0x1571]
    6ab8c1: test al, al
    6ab8c3: je 0x6ab8dc
    6ab8c5: fild dword ptr [esp + 0x2c]
    6ab8c9: mov ecx, dword ptr [0x8871e0]
    6ab8cf: fmul qword ptr [ecx + 0x758]
- 0x6aca66 bytes=e895941100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6aca3c: nop 
    6aca3d: nop 
    6aca3e: nop 
    6aca3f: nop 
    6aca40: fld qword ptr [0xb0b520]
    6aca46: fsub qword ptr [0xb0b548]
    6aca4c: sub esp, 8
    6aca4f: fstp qword ptr [esp]
    6aca52: call 0x4cad50
    6aca57: fmul qword ptr [0xb0b540]
    6aca5d: add esp, 8
    6aca60: fmul qword ptr [0x7e1738]
- 0x6acafb bytes=e800941100 call 0x7c5f00 形态=[fadd] 前序(12条):
    6acad8: add esp, 0xc
    6acadb: ret 
    6acadc: nop 
    6acadd: nop 
    6acade: nop 
    6acadf: nop 
    6acae0: push ecx
    6acae1: mov eax, dword ptr [0xb0b598]
    6acae6: lea ecx, [eax*4]
    6acaed: mov dword ptr [esp], ecx
    6acaf1: fild dword ptr [esp]
    6acaf5: fadd qword ptr [0x7e1738]
- 0x6af006 bytes=e8f56e1100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6aefdc: nop 
    6aefdd: nop 
    6aefde: nop 
    6aefdf: nop 
    6aefe0: fld qword ptr [0xb0b5a0]
    6aefe6: fsub qword ptr [0xb0b5c8]
    6aefec: sub esp, 8
    6aefef: fstp qword ptr [esp]
    6aeff2: call 0x4cad50
    6aeff7: fmul qword ptr [0xb0b5c0]
    6aeffd: add esp, 8
    6af000: fmul qword ptr [0x7e1738]
- 0x6af09b bytes=e8606e1100 call 0x7c5f00 形态=[fadd] 前序(12条):
    6af078: add esp, 0xc
    6af07b: ret 
    6af07c: nop 
    6af07d: nop 
    6af07e: nop 
    6af07f: nop 
    6af080: push ecx
    6af081: mov eax, dword ptr [0xb0b630]
    6af086: lea ecx, [eax*4]
    6af08d: mov dword ptr [esp], ecx
    6af091: fild dword ptr [esp]
    6af095: fadd qword ptr [0x7e1738]
- 0x6b013c bytes=e8bf5d1100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6b011b: mov dword ptr [esp + 0x18], eax
    6b011f: fild dword ptr [esp + 0x18]
    6b0123: fld st(0)
    6b0125: fmul st(1)
    6b0127: fld st(2)
    6b0129: fmul st(3)
    6b012b: faddp st(1)
    6b012d: fstp qword ptr [esp]
    6b0130: fstp st(0)
    6b0132: fstp st(0)
    6b0134: call 0x4cac40
    6b0139: add esp, 8
- 0x6b0197 bytes=e8645d1100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6b0176: mov dword ptr [esp + 0x18], edx
    6b017a: fild dword ptr [esp + 0x18]
    6b017e: fld st(0)
    6b0180: fmul st(1)
    6b0182: fld st(2)
    6b0184: fmul st(3)
    6b0186: faddp st(1)
    6b0188: fstp qword ptr [esp]
    6b018b: fstp st(0)
    6b018d: fstp st(0)
    6b018f: call 0x4cac40
    6b0194: add esp, 8
- 0x6b1aa1 bytes=e85a441100 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6b1a7f: fild dword ptr [esp + 8]
    6b1a83: mov dword ptr [esp + 8], ecx
    6b1a87: fild dword ptr [esp + 8]
    6b1a8b: fld st(0)
    6b1a8d: fmul st(1)
    6b1a8f: fld st(2)
    6b1a91: fmul st(3)
    6b1a93: faddp st(1)
    6b1a95: fstp qword ptr [esp]
    6b1a98: fstp st(0)
    6b1a9a: fstp st(0)
    6b1a9c: call 0x4cac40
- 0x6b1c74 bytes=e887421100 call 0x7c5f00 形态=[fstp] 前序(12条):
    6b1c4e: je 0x6b1c55
    6b1c50: mov ebp, dword ptr [esi + 0x14]
    6b1c53: jmp 0x6b1c58
    6b1c55: mov ebp, dword ptr [esi + 0x18]
    6b1c58: fild dword ptr [esi + 0x30]
    6b1c5b: fild dword ptr [esi + 0x48]
    6b1c5e: mov dword ptr [esp + 0x34], ebp
    6b1c62: fdiv st(1)
    6b1c64: fstp qword ptr [esp + 0x18]
    6b1c68: fild dword ptr [esp + 0x34]
    6b1c6c: fst qword ptr [esp + 0x10]
    6b1c70: fmul qword ptr [esp + 0x18]
- 0x6b1c91 bytes=e86a421100 call 0x7c5f00 形态=[fld] 前序(12条):
    6b1c68: fild dword ptr [esp + 0x34]
    6b1c6c: fst qword ptr [esp + 0x10]
    6b1c70: fmul qword ptr [esp + 0x18]
    6b1c74: call 0x7c5f00
    6b1c79: cmp eax, 4
    6b1c7c: mov edi, eax
    6b1c7e: jg 0x6b1c85
    6b1c80: mov edi, 4
    6b1c85: fidivr dword ptr [esi + 0x34]
    6b1c88: mov dword ptr [esi + 0x4c], edi
    6b1c8b: fld st(0)
    6b1c8d: fmul qword ptr [esp + 0x10]
- 0x6b1cbd bytes=e83e421100 call 0x7c5f00 形态=[fld] 前序(12条):
    6b1c9c: jl 0x6b1ca0
    6b1c9e: mov eax, ecx
    6b1ca0: test bl, bl
    6b1ca2: mov dword ptr [esi + 0x50], eax
    6b1ca5: je 0x6b1cac
    6b1ca7: mov ebp, dword ptr [esi + 0x14]
    6b1caa: jmp 0x6b1caf
    6b1cac: mov ebp, dword ptr [esi + 0x18]
    6b1caf: mov dword ptr [esp + 0x34], ebp
    6b1cb3: fild dword ptr [esp + 0x34]
    6b1cb7: fld st(0)
    6b1cb9: fmul qword ptr [esp + 0x18]
- 0x6b1cd3 bytes=e828421100 call 0x7c5f00 形态=[fld] 前序(12条):
    6b1cac: mov ebp, dword ptr [esi + 0x18]
    6b1caf: mov dword ptr [esp + 0x34], ebp
    6b1cb3: fild dword ptr [esp + 0x34]
    6b1cb7: fld st(0)
    6b1cb9: fmul qword ptr [esp + 0x18]
    6b1cbd: call 0x7c5f00
    6b1cc2: cmp eax, 4
    6b1cc5: mov edi, eax
    6b1cc7: jg 0x6b1cce
    6b1cc9: mov edi, 4
    6b1cce: fmul st(1)
    6b1cd0: mov dword ptr [esi + 0x4c], edi
- 0x6b1d74 bytes=e887411100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1d55: test al, al
    6b1d57: push edi
    6b1d58: je 0x6b1d5f
    6b1d5a: mov ebx, dword ptr [esi + 0x14]
    6b1d5d: jmp 0x6b1d62
    6b1d5f: mov ebx, dword ptr [esi + 0x18]
    6b1d62: fild dword ptr [esi + 0x30]
    6b1d65: mov dword ptr [esp + 0x10], ebx
    6b1d69: fild dword ptr [esp + 0x10]
    6b1d6d: fild dword ptr [esi + 0x48]
    6b1d70: fdiv st(2)
    6b1d72: fmul st(1)
- 0x6b1d8f bytes=e86c411100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1d6d: fild dword ptr [esi + 0x48]
    6b1d70: fdiv st(2)
    6b1d72: fmul st(1)
    6b1d74: call 0x7c5f00
    6b1d79: cmp eax, 4
    6b1d7c: mov edi, eax
    6b1d7e: jg 0x6b1d85
    6b1d80: mov edi, 4
    6b1d85: fild dword ptr [esi + 0x34]
    6b1d88: mov dword ptr [esi + 0x4c], edi
    6b1d8b: fdiv st(2)
    6b1d8d: fmul st(1)
- 0x6b1e0a bytes=e8f1401100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1de9: mov al, byte ptr [esi + 0x2e]
    6b1dec: test al, al
    6b1dee: je 0x6b1df5
    6b1df0: mov ebx, dword ptr [esi + 0x14]
    6b1df3: jmp 0x6b1df8
    6b1df5: mov ebx, dword ptr [esi + 0x18]
    6b1df8: fild dword ptr [esi + 0x30]
    6b1dfb: mov dword ptr [esp + 0x10], ebx
    6b1dff: fild dword ptr [esp + 0x10]
    6b1e03: fild dword ptr [esi + 0x48]
    6b1e06: fdiv st(2)
    6b1e08: fmul st(1)
- 0x6b1e25 bytes=e8d6401100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1e03: fild dword ptr [esi + 0x48]
    6b1e06: fdiv st(2)
    6b1e08: fmul st(1)
    6b1e0a: call 0x7c5f00
    6b1e0f: cmp eax, 4
    6b1e12: mov edi, eax
    6b1e14: jg 0x6b1e1b
    6b1e16: mov edi, 4
    6b1e1b: fild dword ptr [esi + 0x34]
    6b1e1e: mov dword ptr [esi + 0x4c], edi
    6b1e21: fdiv st(2)
    6b1e23: fmul st(1)
- 0x6b1e94 bytes=e867401100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1e75: push ebx
    6b1e76: test al, al
    6b1e78: je 0x6b1e7f
    6b1e7a: mov ebx, dword ptr [esi + 0x14]
    6b1e7d: jmp 0x6b1e82
    6b1e7f: mov ebx, dword ptr [esi + 0x18]
    6b1e82: fild dword ptr [esi + 0x30]
    6b1e85: mov dword ptr [esp + 0x10], ebx
    6b1e89: fild dword ptr [esp + 0x10]
    6b1e8d: fild dword ptr [esi + 0x48]
    6b1e90: fdiv st(2)
    6b1e92: fmul st(1)
- 0x6b1eaf bytes=e84c401100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1e8d: fild dword ptr [esi + 0x48]
    6b1e90: fdiv st(2)
    6b1e92: fmul st(1)
    6b1e94: call 0x7c5f00
    6b1e99: cmp eax, 4
    6b1e9c: mov edi, eax
    6b1e9e: jg 0x6b1ea5
    6b1ea0: mov edi, 4
    6b1ea5: fild dword ptr [esi + 0x34]
    6b1ea8: mov dword ptr [esi + 0x4c], edi
    6b1eab: fdiv st(2)
    6b1ead: fmul st(1)
- 0x6b1f07 bytes=e8f43f1100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1ee6: mov al, byte ptr [esi + 0x2e]
    6b1ee9: test al, al
    6b1eeb: je 0x6b1ef2
    6b1eed: mov ebx, dword ptr [esi + 0x14]
    6b1ef0: jmp 0x6b1ef5
    6b1ef2: mov ebx, dword ptr [esi + 0x18]
    6b1ef5: fild dword ptr [esi + 0x30]
    6b1ef8: mov dword ptr [esp + 0xc], ebx
    6b1efc: fild dword ptr [esp + 0xc]
    6b1f00: fild dword ptr [esi + 0x48]
    6b1f03: fdiv st(2)
    6b1f05: fmul st(1)
- 0x6b1f22 bytes=e8d93f1100 call 0x7c5f00 形态=[none] 前序(12条):
    6b1f00: fild dword ptr [esi + 0x48]
    6b1f03: fdiv st(2)
    6b1f05: fmul st(1)
    6b1f07: call 0x7c5f00
    6b1f0c: cmp eax, 4
    6b1f0f: mov edi, eax
    6b1f11: jg 0x6b1f18
    6b1f13: mov edi, 4
    6b1f18: fild dword ptr [esi + 0x34]
    6b1f1b: mov dword ptr [esi + 0x4c], edi
    6b1f1e: fdiv st(2)
    6b1f20: fmul st(1)
- 0x6b2296 bytes=e8653c1100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6b226c: nop 
    6b226d: nop 
    6b226e: nop 
    6b226f: nop 
    6b2270: fld qword ptr [0xb0b648]
    6b2276: fsub qword ptr [0xb0b688]
    6b227c: sub esp, 8
    6b227f: fstp qword ptr [esp]
    6b2282: call 0x4cad50
    6b2287: fmul qword ptr [0xb0b680]
    6b228d: add esp, 8
    6b2290: fmul qword ptr [0x7e1738]
- 0x6b232b bytes=e8d03b1100 call 0x7c5f00 形态=[fadd] 前序(12条):
    6b2308: add esp, 0xc
    6b230b: ret 
    6b230c: nop 
    6b230d: nop 
    6b230e: nop 
    6b230f: nop 
    6b2310: push ecx
    6b2311: mov eax, dword ptr [0xb0b6d8]
    6b2316: lea ecx, [eax*4]
    6b231d: mov dword ptr [esp], ecx
    6b2321: fild dword ptr [esp]
    6b2325: fadd qword ptr [0x7e1738]
- 0x6b4936 bytes=e8c5151100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6b490c: nop 
    6b490d: nop 
    6b490e: nop 
    6b490f: nop 
    6b4910: fld qword ptr [0xb0b6f0]
    6b4916: fsub qword ptr [0xb0b718]
    6b491c: sub esp, 8
    6b491f: fstp qword ptr [esp]
    6b4922: call 0x4cad50
    6b4927: fmul qword ptr [0xb0b710]
    6b492d: add esp, 8
    6b4930: fmul qword ptr [0x7e1738]
- 0x6b49cb bytes=e830151100 call 0x7c5f00 形态=[fadd] 前序(12条):
    6b49a8: add esp, 0xc
    6b49ab: ret 
    6b49ac: nop 
    6b49ad: nop 
    6b49ae: nop 
    6b49af: nop 
    6b49b0: push ecx
    6b49b1: mov eax, dword ptr [0xb0b768]
    6b49b6: lea ecx, [eax*4]
    6b49bd: mov dword ptr [esp], ecx
    6b49c1: fild dword ptr [esp]
    6b49c5: fadd qword ptr [0x7e1738]
- 0x6b5166 bytes=e8950d1100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6b513c: nop 
    6b513d: nop 
    6b513e: nop 
    6b513f: nop 
    6b5140: fld qword ptr [0xb0b770]
    6b5146: fsub qword ptr [0xb0b798]
    6b514c: sub esp, 8
    6b514f: fstp qword ptr [esp]
    6b5152: call 0x4cad50
    6b5157: fmul qword ptr [0xb0b790]
    6b515d: add esp, 8
    6b5160: fmul qword ptr [0x7e1738]
- 0x6b51fb bytes=e8000d1100 call 0x7c5f00 形态=[fadd] 前序(12条):
    6b51d8: add esp, 0xc
    6b51db: ret 
    6b51dc: nop 
    6b51dd: nop 
    6b51de: nop 
    6b51df: nop 
    6b51e0: push ecx
    6b51e1: mov eax, dword ptr [0xb0b7e8]
    6b51e6: lea ecx, [eax*4]
    6b51ed: mov dword ptr [esp], ecx
    6b51f1: fild dword ptr [esp]
    6b51f5: fadd qword ptr [0x7e1738]
- 0x6b63af bytes=e84cfb1000 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    6b6384: push 0
    6b6386: push 0x4ae
    6b638b: push edi
    6b638c: call esi
    6b638e: push 0xa0000
    6b6393: push 1
    6b6395: push 0x406
    6b639a: push edi
    6b639b: call esi
    6b639d: fld dword ptr [0xa8eba0]
    6b63a3: fmul qword ptr [0x7e44a8]
    6b63a9: fadd qword ptr [0x7e1738]
- 0x6b6417 bytes=e8e4fa1000 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    6b63ec: push 0
    6b63ee: push 0x4ae
    6b63f3: push edi
    6b63f4: call esi
    6b63f6: push 0xa0000
    6b63fb: push 1
    6b63fd: push 0x406
    6b6402: push edi
    6b6403: call esi
    6b6405: fld dword ptr [0xa8eb98]
    6b640b: fmul qword ptr [0x7e44a8]
    6b6411: fadd qword ptr [0x7e1738]
- 0x6b6471 bytes=e88afa1000 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    6b6446: push 0
    6b6448: push 0x4ae
    6b644d: push edi
    6b644e: call esi
    6b6450: push 0xa0000
    6b6455: push 1
    6b6457: push 0x406
    6b645c: push edi
    6b645d: call esi
    6b645f: fld dword ptr [0xa8eb9c]
    6b6465: fmul qword ptr [0x7e44a8]
    6b646b: fadd qword ptr [0x7e1738]
- 0x6b6af6 bytes=e805f41000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6b6acc: nop 
    6b6acd: nop 
    6b6ace: nop 
    6b6acf: nop 
    6b6ad0: fld qword ptr [0xb0b808]
    6b6ad6: fsub qword ptr [0xb0b830]
    6b6adc: sub esp, 8
    6b6adf: fstp qword ptr [esp]
    6b6ae2: call 0x4cad50
    6b6ae7: fmul qword ptr [0xb0b828]
    6b6aed: add esp, 8
    6b6af0: fmul qword ptr [0x7e1738]
- 0x6b6b8b bytes=e870f31000 call 0x7c5f00 形态=[fadd] 前序(12条):
    6b6b68: add esp, 0xc
    6b6b6b: ret 
    6b6b6c: nop 
    6b6b6d: nop 
    6b6b6e: nop 
    6b6b6f: nop 
    6b6b70: push ecx
    6b6b71: mov eax, dword ptr [0xb0b898]
    6b6b76: lea ecx, [eax*4]
    6b6b7d: mov dword ptr [esp], ecx
    6b6b81: fild dword ptr [esp]
    6b6b85: fadd qword ptr [0x7e1738]
- 0x6b89e6 bytes=e815d51000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6b89bc: nop 
    6b89bd: nop 
    6b89be: nop 
    6b89bf: nop 
    6b89c0: fld qword ptr [0xb0b8a0]
    6b89c6: fsub qword ptr [0xb0b8c8]
    6b89cc: sub esp, 8
    6b89cf: fstp qword ptr [esp]
    6b89d2: call 0x4cad50
    6b89d7: fmul qword ptr [0xb0b8c0]
    6b89dd: add esp, 8
    6b89e0: fmul qword ptr [0x7e1738]
- 0x6b8a7b bytes=e880d41000 call 0x7c5f00 形态=[fadd] 前序(12条):
    6b8a58: add esp, 0xc
    6b8a5b: ret 
    6b8a5c: nop 
    6b8a5d: nop 
    6b8a5e: nop 
    6b8a5f: nop 
    6b8a60: push ecx
    6b8a61: mov eax, dword ptr [0xb0b918]
    6b8a66: lea ecx, [eax*4]
    6b8a6d: mov dword ptr [esp], ecx
    6b8a71: fild dword ptr [esp]
    6b8a75: fadd qword ptr [0x7e1738]
- 0x6bb166 bytes=e895ad1000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6bb13c: nop 
    6bb13d: nop 
    6bb13e: nop 
    6bb13f: nop 
    6bb140: fld qword ptr [0xb0bc50]
    6bb146: fsub qword ptr [0xb0bc78]
    6bb14c: sub esp, 8
    6bb14f: fstp qword ptr [esp]
    6bb152: call 0x4cad50
    6bb157: fmul qword ptr [0xb0bc70]
    6bb15d: add esp, 8
    6bb160: fmul qword ptr [0x7e1738]
- 0x6bb1fb bytes=e800ad1000 call 0x7c5f00 形态=[fadd] 前序(12条):
    6bb1d8: add esp, 0xc
    6bb1db: ret 
    6bb1dc: nop 
    6bb1dd: nop 
    6bb1de: nop 
    6bb1df: nop 
    6bb1e0: push ecx
    6bb1e1: mov eax, dword ptr [0xb0bce0]
    6bb1e6: lea ecx, [eax*4]
    6bb1ed: mov dword ptr [esp], ecx
    6bb1f1: fild dword ptr [esp]
    6bb1f5: fadd qword ptr [0x7e1738]
- 0x6c69b6 bytes=e845f50f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6c698c: nop 
    6c698d: nop 
    6c698e: nop 
    6c698f: nop 
    6c6990: fld qword ptr [0xb0bd08]
    6c6996: fsub qword ptr [0xb0bd38]
    6c699c: sub esp, 8
    6c699f: fstp qword ptr [esp]
    6c69a2: call 0x4cad50
    6c69a7: fmul qword ptr [0xb0bd30]
    6c69ad: add esp, 8
    6c69b0: fmul qword ptr [0x7e1738]
- 0x6c6a4b bytes=e8b0f40f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6c6a28: add esp, 0xc
    6c6a2b: ret 
    6c6a2c: nop 
    6c6a2d: nop 
    6c6a2e: nop 
    6c6a2f: nop 
    6c6a30: push ecx
    6c6a31: mov eax, dword ptr [0xb0bdb0]
    6c6a36: lea ecx, [eax*4]
    6c6a3d: mov dword ptr [esp], ecx
    6c6a41: fild dword ptr [esp]
    6c6a45: fadd qword ptr [0x7e1738]
- 0x6c8d76 bytes=e885d10f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6c8d4c: nop 
    6c8d4d: nop 
    6c8d4e: nop 
    6c8d4f: nop 
    6c8d50: fld qword ptr [0xb0bed0]
    6c8d56: fsub qword ptr [0xb0bef8]
    6c8d5c: sub esp, 8
    6c8d5f: fstp qword ptr [esp]
    6c8d62: call 0x4cad50
    6c8d67: fmul qword ptr [0xb0bef0]
    6c8d6d: add esp, 8
    6c8d70: fmul qword ptr [0x7e1738]
- 0x6c8e0b bytes=e8f0d00f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6c8de8: add esp, 0xc
    6c8deb: ret 
    6c8dec: nop 
    6c8ded: nop 
    6c8dee: nop 
    6c8def: nop 
    6c8df0: push ecx
    6c8df1: mov eax, dword ptr [0xb0bf60]
    6c8df6: lea ecx, [eax*4]
    6c8dfd: mov dword ptr [esp], ecx
    6c8e01: fild dword ptr [esp]
    6c8e05: fadd qword ptr [0x7e1738]
- 0x6c94e6 bytes=e815ca0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6c94bc: nop 
    6c94bd: nop 
    6c94be: nop 
    6c94bf: nop 
    6c94c0: fld qword ptr [0xb0bf68]
    6c94c6: fsub qword ptr [0xb0bf80]
    6c94cc: sub esp, 8
    6c94cf: fstp qword ptr [esp]
    6c94d2: call 0x4cad50
    6c94d7: fmul qword ptr [0xb0bf78]
    6c94dd: add esp, 8
    6c94e0: fmul qword ptr [0x7e1738]
- 0x6c957b bytes=e880c90f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6c9558: add esp, 0xc
    6c955b: ret 
    6c955c: nop 
    6c955d: nop 
    6c955e: nop 
    6c955f: nop 
    6c9560: push ecx
    6c9561: mov eax, dword ptr [0xb0bfd0]
    6c9566: lea ecx, [eax*4]
    6c956d: mov dword ptr [esp], ecx
    6c9571: fild dword ptr [esp]
    6c9575: fadd qword ptr [0x7e1738]
- 0x6c9637 bytes=e8c4c80f00 call 0x7c5f00 形态=[fld] 前序(12条):
    6c960e: mov dword ptr [esp + 0xc], edx
    6c9612: sub edi, ecx
    6c9614: mov ebx, 4
    6c9619: fld dword ptr [esi]
    6c961b: fcomp dword ptr [0x7e1748]
    6c9621: fnstsw ax
    6c9623: test ah, 0x41
    6c9626: jne 0x6c9642
    6c9628: mov eax, dword ptr [edi + esi]
    6c962b: fild dword ptr [eax + 0xb8]
    6c9631: fmul dword ptr [esi]
    6c9633: fiadd dword ptr [esp + 0xc]
- 0x6c9668 bytes=e893c80f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6c964c: pop ebx
    6c964d: pop ecx
    6c964e: ret 
    6c964f: nop 
    6c9650: push ecx
    6c9651: push esi
    6c9652: push edi
    6c9653: mov dword ptr [esp + 8], 0
    6c965b: mov esi, ecx
    6c965d: mov edi, 4
    6c9662: fild dword ptr [esp + 8]
    6c9666: fadd dword ptr [esi]
- 0x6cad06 bytes=e8f5b10f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6cacdc: nop 
    6cacdd: nop 
    6cacde: nop 
    6cacdf: nop 
    6cace0: fld qword ptr [0xb0bfe8]
    6cace6: fsub qword ptr [0xb0c010]
    6cacec: sub esp, 8
    6cacef: fstp qword ptr [esp]
    6cacf2: call 0x4cad50
    6cacf7: fmul qword ptr [0xb0c008]
    6cacfd: add esp, 8
    6cad00: fmul qword ptr [0x7e1738]
- 0x6cad9b bytes=e860b10f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6cad78: add esp, 0xc
    6cad7b: ret 
    6cad7c: nop 
    6cad7d: nop 
    6cad7e: nop 
    6cad7f: nop 
    6cad80: push ecx
    6cad81: mov eax, dword ptr [0xb0c088]
    6cad86: lea ecx, [eax*4]
    6cad8d: mov dword ptr [esp], ecx
    6cad91: fild dword ptr [esp]
    6cad95: fadd qword ptr [0x7e1738]
- 0x6cb9ab bytes=e850a50f00 call 0x7c5f00 形态=[none] 前序(12条):
    6cb985: je 0x6cb991
    6cb987: mov eax, edi
    6cb989: sub eax, edx
    6cb98b: cmp eax, ecx
    6cb98d: jge 0x6cb9c7
    6cb98f: sub ecx, eax
    6cb991: mov dword ptr [esp + 0x20], ecx
    6cb995: fild dword ptr [esp + 0x24]
    6cb999: fild dword ptr [esp + 0x20]
    6cb99d: mov edx, dword ptr [0x8871e0]
    6cb9a3: fdiv qword ptr [edx + 0x760]
    6cb9a9: fsubp st(1)
- 0x6cba23 bytes=e8d8a40f00 call 0x7c5f00 形态=[none] 前序(12条):
    6cba00: mov ecx, ebp
    6cba02: sub ecx, edx
    6cba04: cmp ecx, eax
    6cba06: jge 0x6cba0c
    6cba08: sub eax, ecx
    6cba0a: jmp 0x6cba0e
    6cba0c: xor eax, eax
    6cba0e: sub edi, eax
    6cba10: mov eax, dword ptr [0x8871e0]
    6cba15: mov dword ptr [esp + 0x10], edi
    6cba19: fild dword ptr [esp + 0x10]
    6cba1d: fmul qword ptr [eax + 0x760]
- 0x6cc04e bytes=e8ad9e0f00 call 0x7c5f00 形态=[none] 前序(12条):
    6cc023: xor eax, eax
    6cc025: cmp edi, -1
    6cc028: je 0x6cc030
    6cc02a: mov dword ptr [esp + 0x14], edi
    6cc02e: jmp 0x6cc03a
    6cc030: mov ecx, dword ptr [ebx + 0xb0]
    6cc036: mov dword ptr [esp + 0x14], ecx
    6cc03a: sub esi, eax
    6cc03c: mov dword ptr [esp + 0x10], esi
    6cc040: fild dword ptr [esp + 0x10]
    6cc044: fidiv dword ptr [esp + 0x14]
    6cc048: fmul qword ptr [0x7f4048]
- 0x6cc0af bytes=e84c9e0f00 call 0x7c5f00 形态=[none] 前序(12条):
    6cc086: mov al, byte ptr [esi + 0x6d]
    6cc089: test al, al
    6cc08b: je 0x6cc19b
    6cc091: push edi
    6cc092: mov edi, dword ptr [esi + 0x24]
    6cc095: cmp edi, -1
    6cc098: mov byte ptr [esi + 0x6f], 1
    6cc09c: jne 0x6cc0a7
    6cc09e: mov eax, dword ptr [esi + 0x28]
    6cc0a1: mov edi, dword ptr [eax + 0xb0]
    6cc0a7: mov dword ptr [esp + 8], edi
    6cc0ab: fild dword ptr [esp + 8]
- 0x6cc21e bytes=e8dd9c0f00 call 0x7c5f00 形态=[none] 前序(12条):
    6cc1f5: cmp eax, 0x64
    6cc1f8: jg 0x6cc251
    6cc1fa: push esi
    6cc1fb: mov esi, dword ptr [edi + 0x24]
    6cc1fe: cmp esi, -1
    6cc201: jne 0x6cc20c
    6cc203: mov eax, dword ptr [edi + 0x28]
    6cc206: mov esi, dword ptr [eax + 0xb0]
    6cc20c: fild dword ptr [esp + 0x1c]
    6cc210: mov dword ptr [esp + 8], esi
    6cc214: fmul dword ptr [0x7eaae0]
    6cc21a: fimul dword ptr [esp + 8]
- 0x6ce476 bytes=e8857a0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6ce44c: nop 
    6ce44d: nop 
    6ce44e: nop 
    6ce44f: nop 
    6ce450: fld qword ptr [0xb0c090]
    6ce456: fsub qword ptr [0xb0c0b8]
    6ce45c: sub esp, 8
    6ce45f: fstp qword ptr [esp]
    6ce462: call 0x4cad50
    6ce467: fmul qword ptr [0xb0c0b0]
    6ce46d: add esp, 8
    6ce470: fmul qword ptr [0x7e1738]
- 0x6ce50b bytes=e8f0790f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6ce4e8: add esp, 0xc
    6ce4eb: ret 
    6ce4ec: nop 
    6ce4ed: nop 
    6ce4ee: nop 
    6ce4ef: nop 
    6ce4f0: push ecx
    6ce4f1: mov eax, dword ptr [0xb0c108]
    6ce4f6: lea ecx, [eax*4]
    6ce4fd: mov dword ptr [esp], ecx
    6ce501: fild dword ptr [esp]
    6ce505: fadd qword ptr [0x7e1738]
- 0x6ced86 bytes=e875710f00 call 0x7c5f00 形态=[none] 前序(12条):
    6ced5c: push 0
    6ced5e: push 0
    6ced60: push 0x842634
    6ced65: push esi
    6ced66: mov ecx, ebx
    6ced68: mov byte ptr [ebp + 0xf5], al
    6ced6e: call 0x5283d0
    6ced73: fcom qword ptr [0x7e2800]
    6ced79: fnstsw ax
    6ced7b: test ah, 0x40
    6ced7e: jne 0x6ced93
    6ced80: fmul dword ptr [0x7f4100]
- 0x6cfaa6 bytes=e855640f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6cfa7c: nop 
    6cfa7d: nop 
    6cfa7e: nop 
    6cfa7f: nop 
    6cfa80: fld qword ptr [0xb0c1b0]
    6cfa86: fsub qword ptr [0xb0cb60]
    6cfa8c: sub esp, 8
    6cfa8f: fstp qword ptr [esp]
    6cfa92: call 0x4cad50
    6cfa97: fmul qword ptr [0xb0cb48]
    6cfa9d: add esp, 8
    6cfaa0: fmul qword ptr [0x7e1738]
- 0x6cfb3b bytes=e8c0630f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6cfb18: add esp, 0xc
    6cfb1b: ret 
    6cfb1c: nop 
    6cfb1d: nop 
    6cfb1e: nop 
    6cfb1f: nop 
    6cfb20: push ecx
    6cfb21: mov eax, dword ptr [0xb0cd3c]
    6cfb26: lea ecx, [eax*4]
    6cfb2d: mov dword ptr [esp], ecx
    6cfb31: fild dword ptr [esp]
    6cfb35: fadd qword ptr [0x7e1738]
- 0x6d1926 bytes=e8d5450f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d18fc: nop 
    6d18fd: nop 
    6d18fe: nop 
    6d18ff: nop 
    6d1900: fld qword ptr [0xb0cd50]
    6d1906: fsub qword ptr [0xb0cd88]
    6d190c: sub esp, 8
    6d190f: fstp qword ptr [esp]
    6d1912: call 0x4cad50
    6d1917: fmul qword ptr [0xb0cd78]
    6d191d: add esp, 8
    6d1920: fmul qword ptr [0x7e1738]
- 0x6d19bb bytes=e840450f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d1998: add esp, 0xc
    6d199b: ret 
    6d199c: nop 
    6d199d: nop 
    6d199e: nop 
    6d199f: nop 
    6d19a0: push ecx
    6d19a1: mov eax, dword ptr [0xb0cec0]
    6d19a6: lea ecx, [eax*4]
    6d19ad: mov dword ptr [esp], ecx
    6d19b1: fild dword ptr [esp]
    6d19b5: fadd qword ptr [0x7e1738]
- 0x6d1fbf bytes=e83c3f0f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d1f8b: and edx, 0xff
    6d1f91: add eax, edx
    6d1f93: mov esi, eax
    6d1f95: sar edi, 8
    6d1f98: sar esi, 8
    6d1f9b: cmp ebx, 0x2d8
    6d1fa1: jl 0x6d1fab
    6d1fa3: mov dword ptr [esp + 0x1c], 1
    6d1fab: fild dword ptr [esp + 0xc]
    6d1faf: fmul qword ptr [0xb0cd48]
    6d1fb5: fiadd dword ptr [esp + 0x1c]
    6d1fb9: fadd qword ptr [0x7e1738]
- 0x6d20b9 bytes=e8423e0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d2090: fild dword ptr [eax + 4]
    6d2093: lea eax, [esp + 4]
    6d2097: push eax
    6d2098: fstp dword ptr [esp + 0xc]
    6d209c: call 0x5afb80
    6d20a1: mov ecx, dword ptr [eax]
    6d20a3: mov dword ptr [esp + 4], ecx
    6d20a7: mov edx, dword ptr [eax + 4]
    6d20aa: fld dword ptr [esp + 4]
    6d20ae: mov dword ptr [esp + 8], edx
    6d20b2: mov eax, dword ptr [eax + 8]
    6d20b5: mov dword ptr [esp + 0xc], eax
- 0x6d20c4 bytes=e8373e0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d2098: fstp dword ptr [esp + 0xc]
    6d209c: call 0x5afb80
    6d20a1: mov ecx, dword ptr [eax]
    6d20a3: mov dword ptr [esp + 4], ecx
    6d20a7: mov edx, dword ptr [eax + 4]
    6d20aa: fld dword ptr [esp + 4]
    6d20ae: mov dword ptr [esp + 8], edx
    6d20b2: mov eax, dword ptr [eax + 8]
    6d20b5: mov dword ptr [esp + 0xc], eax
    6d20b9: call 0x7c5f00
    6d20be: fld dword ptr [esp + 8]
    6d20c2: mov esi, eax
- 0x6d2113 bytes=e8e83d0f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d20de: nop 
    6d20df: nop 
    6d20e0: sub esp, 8
    6d20e3: cmp ecx, 0x2d8
    6d20e9: mov dword ptr [esp + 4], ecx
    6d20ed: mov dword ptr [esp], 0
    6d20f5: jl 0x6d20ff
    6d20f7: mov dword ptr [esp], 1
    6d20ff: fild dword ptr [esp + 4]
    6d2103: fmul qword ptr [0xb0cd48]
    6d2109: fiadd dword ptr [esp]
    6d210d: fadd qword ptr [0x7e1738]
- 0x6d2135 bytes=e8c63d0f00 call 0x7c5f00 形态=[none] 前序(12条):
    6d2113: call 0x7c5f00
    6d2118: add esp, 8
    6d211b: ret 
    6d211c: nop 
    6d211d: nop 
    6d211e: nop 
    6d211f: nop 
    6d2120: push ecx
    6d2121: mov dword ptr [esp], ecx
    6d2125: fild dword ptr [esp]
    6d2129: fsub qword ptr [0x7e1738]
    6d212f: fmul qword ptr [0xb0cdd8]
- 0x6d21f2 bytes=e8093d0f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d21be: and edx, 0xff
    6d21c4: add eax, edx
    6d21c6: mov esi, eax
    6d21c8: sar edi, 8
    6d21cb: sar esi, 8
    6d21ce: cmp ebx, 0x2d8
    6d21d4: jl 0x6d21de
    6d21d6: mov dword ptr [esp + 0x1c], 1
    6d21de: fild dword ptr [esp + 0x10]
    6d21e2: fmul qword ptr [0xb0cd48]
    6d21e8: fiadd dword ptr [esp + 0x1c]
    6d21ec: fadd qword ptr [0x7e1738]
- 0x6d230d bytes=e8ee3b0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d22dc: fstp dword ptr [esp + 0x18]
    6d22e0: fild dword ptr [esp + 0x10]
    6d22e4: mov dword ptr [esp + 0x20], 0
    6d22ec: fstp dword ptr [esp + 0x1c]
    6d22f0: call 0x5afb80
    6d22f5: mov ecx, dword ptr [eax]
    6d22f7: mov dword ptr [esp + 0x14], ecx
    6d22fb: mov edx, dword ptr [eax + 4]
    6d22fe: fld dword ptr [esp + 0x14]
    6d2302: mov dword ptr [esp + 0x18], edx
    6d2306: mov eax, dword ptr [eax + 8]
    6d2309: mov dword ptr [esp + 0x1c], eax
- 0x6d2318 bytes=e8e33b0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d22ec: fstp dword ptr [esp + 0x1c]
    6d22f0: call 0x5afb80
    6d22f5: mov ecx, dword ptr [eax]
    6d22f7: mov dword ptr [esp + 0x14], ecx
    6d22fb: mov edx, dword ptr [eax + 4]
    6d22fe: fld dword ptr [esp + 0x14]
    6d2302: mov dword ptr [esp + 0x18], edx
    6d2306: mov eax, dword ptr [eax + 8]
    6d2309: mov dword ptr [esp + 0x1c], eax
    6d230d: call 0x7c5f00
    6d2312: fld dword ptr [esp + 0x18]
    6d2316: mov esi, eax
- 0x6d23cd bytes=e82e3b0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d239c: fild dword ptr [esp + 0xc]
    6d23a0: lea ecx, [esp + 0x1c]
    6d23a4: mov dword ptr [esp + 0x18], 0
    6d23ac: fstp dword ptr [esp + 0x14]
    6d23b0: call 0x5afb80
    6d23b5: mov ecx, dword ptr [eax]
    6d23b7: mov dword ptr [esp + 0xc], ecx
    6d23bb: mov edx, dword ptr [eax + 4]
    6d23be: fld dword ptr [esp + 0xc]
    6d23c2: mov dword ptr [esp + 0x10], edx
    6d23c6: mov eax, dword ptr [eax + 8]
    6d23c9: mov dword ptr [esp + 0x14], eax
- 0x6d23d8 bytes=e8233b0f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d23ac: fstp dword ptr [esp + 0x14]
    6d23b0: call 0x5afb80
    6d23b5: mov ecx, dword ptr [eax]
    6d23b7: mov dword ptr [esp + 0xc], ecx
    6d23bb: mov edx, dword ptr [eax + 4]
    6d23be: fld dword ptr [esp + 0xc]
    6d23c2: mov dword ptr [esp + 0x10], edx
    6d23c6: mov eax, dword ptr [eax + 8]
    6d23c9: mov dword ptr [esp + 0x14], eax
    6d23cd: call 0x7c5f00
    6d23d2: fld dword ptr [esp + 0x10]
    6d23d6: mov esi, eax
- 0x6d24ee bytes=e80d3a0f00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d24ba: and edx, 0xff
    6d24c0: add eax, edx
    6d24c2: mov edi, eax
    6d24c4: sar ebx, 8
    6d24c7: sar edi, 8
    6d24ca: cmp ebp, 0x2d8
    6d24d0: jl 0x6d24da
    6d24d2: mov dword ptr [esp + 0x20], 1
    6d24da: fild dword ptr [esp + 0x1c]
    6d24de: fmul qword ptr [0xb0cd48]
    6d24e4: fiadd dword ptr [esp + 0x20]
    6d24e8: fadd qword ptr [0x7e1738]
- 0x6d4886 bytes=e875160f00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6d485b: fild qword ptr [esp + 0x54]
    6d485f: mov edi, dword ptr [eax + 4]
    6d4862: mov edx, dword ptr [eax + 8]
    6d4865: fstp qword ptr [esp + 0x64]
    6d4869: mov eax, dword ptr [esp + 0x68]
    6d486d: mov ecx, dword ptr [esp + 0x64]
    6d4871: push eax
    6d4872: push ecx
    6d4873: mov dword ptr [esp + 0x54], edx
    6d4877: call 0x4cacb0
    6d487c: fmul qword ptr [0x7ece60]
    6d4882: fiadd dword ptr [esp + 0x54]
- 0x6d48a9 bytes=e852160f00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d4873: mov dword ptr [esp + 0x54], edx
    6d4877: call 0x4cacb0
    6d487c: fmul qword ptr [0x7ece60]
    6d4882: fiadd dword ptr [esp + 0x54]
    6d4886: call 0x7c5f00
    6d488b: fld qword ptr [esp + 0x6c]
    6d488f: fmul qword ptr [0x7f43b0]
    6d4895: mov ebx, eax
    6d4897: fstp qword ptr [esp]
    6d489a: call 0x4cad00
    6d489f: fmul qword ptr [0x7ece60]
    6d48a5: fiadd dword ptr [esp + 0x4c]
- 0x6d660e bytes=e8edf80e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d65e1: fstp dword ptr [esp + 0x50]
    6d65e5: fild dword ptr [esp + 0x44]
    6d65e9: lea ecx, [esp + 0x68]
    6d65ed: fstp dword ptr [esp + 0x54]
    6d65f1: call 0x5afb80
    6d65f6: mov ecx, dword ptr [eax]
    6d65f8: mov dword ptr [esp + 0x4c], ecx
    6d65fc: mov edx, dword ptr [eax + 4]
    6d65ff: fld dword ptr [esp + 0x4c]
    6d6603: mov dword ptr [esp + 0x50], edx
    6d6607: mov eax, dword ptr [eax + 8]
    6d660a: mov dword ptr [esp + 0x54], eax
- 0x6d6619 bytes=e8e2f80e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d65ed: fstp dword ptr [esp + 0x54]
    6d65f1: call 0x5afb80
    6d65f6: mov ecx, dword ptr [eax]
    6d65f8: mov dword ptr [esp + 0x4c], ecx
    6d65fc: mov edx, dword ptr [eax + 4]
    6d65ff: fld dword ptr [esp + 0x4c]
    6d6603: mov dword ptr [esp + 0x50], edx
    6d6607: mov eax, dword ptr [eax + 8]
    6d660a: mov dword ptr [esp + 0x54], eax
    6d660e: call 0x7c5f00
    6d6613: fld dword ptr [esp + 0x50]
    6d6617: mov esi, eax
- 0x6d670a bytes=e8f1f70e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d66d9: fild dword ptr [esp + 0x4c]
    6d66dd: lea ecx, [esp + 0x74]
    6d66e1: mov dword ptr [esp + 0x64], 0
    6d66e9: fstp dword ptr [esp + 0x60]
    6d66ed: call 0x5afb80
    6d66f2: mov ecx, dword ptr [eax]
    6d66f4: mov dword ptr [esp + 0x58], ecx
    6d66f8: mov edx, dword ptr [eax + 4]
    6d66fb: fld dword ptr [esp + 0x58]
    6d66ff: mov dword ptr [esp + 0x5c], edx
    6d6703: mov eax, dword ptr [eax + 8]
    6d6706: mov dword ptr [esp + 0x60], eax
- 0x6d6715 bytes=e8e6f70e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d66e9: fstp dword ptr [esp + 0x60]
    6d66ed: call 0x5afb80
    6d66f2: mov ecx, dword ptr [eax]
    6d66f4: mov dword ptr [esp + 0x58], ecx
    6d66f8: mov edx, dword ptr [eax + 4]
    6d66fb: fld dword ptr [esp + 0x58]
    6d66ff: mov dword ptr [esp + 0x5c], edx
    6d6703: mov eax, dword ptr [eax + 8]
    6d6706: mov dword ptr [esp + 0x60], eax
    6d670a: call 0x7c5f00
    6d670f: fld dword ptr [esp + 0x5c]
    6d6713: mov esi, eax
- 0x6d6d94 bytes=e867f10e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d6d67: fstp dword ptr [esp + 0x40]
    6d6d6b: fild dword ptr [esp + 0x24]
    6d6d6f: lea ecx, [esp + 0x4c]
    6d6d73: fstp dword ptr [esp + 0x44]
    6d6d77: call 0x5afb80
    6d6d7c: mov ecx, dword ptr [eax]
    6d6d7e: mov dword ptr [esp + 0x3c], ecx
    6d6d82: mov edx, dword ptr [eax + 4]
    6d6d85: fld dword ptr [esp + 0x3c]
    6d6d89: mov dword ptr [esp + 0x40], edx
    6d6d8d: mov eax, dword ptr [eax + 8]
    6d6d90: mov dword ptr [esp + 0x44], eax
- 0x6d6d9f bytes=e85cf10e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d6d73: fstp dword ptr [esp + 0x44]
    6d6d77: call 0x5afb80
    6d6d7c: mov ecx, dword ptr [eax]
    6d6d7e: mov dword ptr [esp + 0x3c], ecx
    6d6d82: mov edx, dword ptr [eax + 4]
    6d6d85: fld dword ptr [esp + 0x3c]
    6d6d89: mov dword ptr [esp + 0x40], edx
    6d6d8d: mov eax, dword ptr [eax + 8]
    6d6d90: mov dword ptr [esp + 0x44], eax
    6d6d94: call 0x7c5f00
    6d6d99: fld dword ptr [esp + 0x40]
    6d6d9d: mov ebx, eax
- 0x6d7268 bytes=e893ec0e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d723c: lea eax, [esp + 0x34]
    6d7240: lea edx, [esi + 0xde4]
    6d7246: push eax
    6d7247: lea ecx, [esp + 0x5c]
    6d724b: call 0x5afb80
    6d7250: mov ecx, dword ptr [eax]
    6d7252: mov dword ptr [esp + 0x34], ecx
    6d7256: mov edx, dword ptr [eax + 4]
    6d7259: fld dword ptr [esp + 0x34]
    6d725d: mov dword ptr [esp + 0x38], edx
    6d7261: mov eax, dword ptr [eax + 8]
    6d7264: mov dword ptr [esp + 0x3c], eax
- 0x6d7273 bytes=e888ec0e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d7247: lea ecx, [esp + 0x5c]
    6d724b: call 0x5afb80
    6d7250: mov ecx, dword ptr [eax]
    6d7252: mov dword ptr [esp + 0x34], ecx
    6d7256: mov edx, dword ptr [eax + 4]
    6d7259: fld dword ptr [esp + 0x34]
    6d725d: mov dword ptr [esp + 0x38], edx
    6d7261: mov eax, dword ptr [eax + 8]
    6d7264: mov dword ptr [esp + 0x3c], eax
    6d7268: call 0x7c5f00
    6d726d: fld dword ptr [esp + 0x38]
    6d7271: mov edi, eax
- 0x6d75e4 bytes=e817e90e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d75b7: fstp dword ptr [esp + 0x18]
    6d75bb: fild dword ptr [esp + 0x28]
    6d75bf: lea ecx, [esp + 0x58]
    6d75c3: fstp dword ptr [esp + 0x1c]
    6d75c7: call 0x5afb80
    6d75cc: mov ecx, dword ptr [eax]
    6d75ce: mov dword ptr [esp + 0x14], ecx
    6d75d2: mov edx, dword ptr [eax + 4]
    6d75d5: fld dword ptr [esp + 0x14]
    6d75d9: mov dword ptr [esp + 0x18], edx
    6d75dd: mov eax, dword ptr [eax + 8]
    6d75e0: mov dword ptr [esp + 0x1c], eax
- 0x6d75ef bytes=e80ce90e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d75c3: fstp dword ptr [esp + 0x1c]
    6d75c7: call 0x5afb80
    6d75cc: mov ecx, dword ptr [eax]
    6d75ce: mov dword ptr [esp + 0x14], ecx
    6d75d2: mov edx, dword ptr [eax + 4]
    6d75d5: fld dword ptr [esp + 0x14]
    6d75d9: mov dword ptr [esp + 0x18], edx
    6d75dd: mov eax, dword ptr [eax + 8]
    6d75e0: mov dword ptr [esp + 0x1c], eax
    6d75e4: call 0x7c5f00
    6d75e9: fld dword ptr [esp + 0x18]
    6d75ed: mov esi, eax
- 0x6d7945 bytes=e8b6e50e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d7912: lea edx, [edi + 0xde4]
    6d7918: lea ecx, [esp + 0x40]
    6d791c: mov dword ptr [esp + 0x3c], 0
    6d7924: fstp dword ptr [esp + 0x38]
    6d7928: call 0x5afb80
    6d792d: mov ecx, dword ptr [eax]
    6d792f: mov dword ptr [esp + 0x30], ecx
    6d7933: mov edx, dword ptr [eax + 4]
    6d7936: fld dword ptr [esp + 0x30]
    6d793a: mov dword ptr [esp + 0x34], edx
    6d793e: mov eax, dword ptr [eax + 8]
    6d7941: mov dword ptr [esp + 0x38], eax
- 0x6d7950 bytes=e8abe50e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d7924: fstp dword ptr [esp + 0x38]
    6d7928: call 0x5afb80
    6d792d: mov ecx, dword ptr [eax]
    6d792f: mov dword ptr [esp + 0x30], ecx
    6d7933: mov edx, dword ptr [eax + 4]
    6d7936: fld dword ptr [esp + 0x30]
    6d793a: mov dword ptr [esp + 0x34], edx
    6d793e: mov eax, dword ptr [eax + 8]
    6d7941: mov dword ptr [esp + 0x38], eax
    6d7945: call 0x7c5f00
    6d794a: fld dword ptr [esp + 0x34]
    6d794e: mov edi, eax
- 0x6d7c83 bytes=e878e20e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d7c5b: lea eax, [esp + 0x2c]
    6d7c5f: push eax
    6d7c60: mov edx, ebx
    6d7c62: lea ecx, [esp + 0x48]
    6d7c66: call 0x5afb80
    6d7c6b: mov ecx, dword ptr [eax]
    6d7c6d: mov dword ptr [esp + 0x2c], ecx
    6d7c71: mov edx, dword ptr [eax + 4]
    6d7c74: fld dword ptr [esp + 0x2c]
    6d7c78: mov dword ptr [esp + 0x30], edx
    6d7c7c: mov eax, dword ptr [eax + 8]
    6d7c7f: mov dword ptr [esp + 0x34], eax
- 0x6d7c8e bytes=e86de20e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d7c62: lea ecx, [esp + 0x48]
    6d7c66: call 0x5afb80
    6d7c6b: mov ecx, dword ptr [eax]
    6d7c6d: mov dword ptr [esp + 0x2c], ecx
    6d7c71: mov edx, dword ptr [eax + 4]
    6d7c74: fld dword ptr [esp + 0x2c]
    6d7c78: mov dword ptr [esp + 0x30], edx
    6d7c7c: mov eax, dword ptr [eax + 8]
    6d7c7f: mov dword ptr [esp + 0x34], eax
    6d7c83: call 0x7c5f00
    6d7c88: fld dword ptr [esp + 0x30]
    6d7c8c: mov ebp, eax
- 0x6d7d51 bytes=e8aae10e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d7d29: lea edx, [esp + 0x2c]
    6d7d2d: lea ecx, [esp + 0x44]
    6d7d31: push edx
    6d7d32: mov edx, ebx
    6d7d34: call 0x5afb80
    6d7d39: mov ecx, dword ptr [eax]
    6d7d3b: mov dword ptr [esp + 0x2c], ecx
    6d7d3f: mov edx, dword ptr [eax + 4]
    6d7d42: fld dword ptr [esp + 0x2c]
    6d7d46: mov dword ptr [esp + 0x30], edx
    6d7d4a: mov eax, dword ptr [eax + 8]
    6d7d4d: mov dword ptr [esp + 0x34], eax
- 0x6d7d5c bytes=e89fe10e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6d7d32: mov edx, ebx
    6d7d34: call 0x5afb80
    6d7d39: mov ecx, dword ptr [eax]
    6d7d3b: mov dword ptr [esp + 0x2c], ecx
    6d7d3f: mov edx, dword ptr [eax + 4]
    6d7d42: fld dword ptr [esp + 0x2c]
    6d7d46: mov dword ptr [esp + 0x30], edx
    6d7d4a: mov eax, dword ptr [eax + 8]
    6d7d4d: mov dword ptr [esp + 0x34], eax
    6d7d51: call 0x7c5f00
    6d7d56: fld dword ptr [esp + 0x30]
    6d7d5a: mov ebx, eax
- 0x6d82de bytes=e81ddc0e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d82b1: fstp dword ptr [esp + 0x44]
    6d82b5: fild dword ptr [esp + 0x38]
    6d82b9: lea ecx, [esp + 0x5c]
    6d82bd: fstp dword ptr [esp + 0x48]
    6d82c1: call 0x5afb80
    6d82c6: mov ecx, dword ptr [eax]
    6d82c8: mov dword ptr [esp + 0x40], ecx
    6d82cc: mov edx, dword ptr [eax + 4]
    6d82cf: fld dword ptr [esp + 0x40]
    6d82d3: mov dword ptr [esp + 0x44], edx
    6d82d7: mov eax, dword ptr [eax + 8]
    6d82da: mov dword ptr [esp + 0x48], eax
- 0x6d82e9 bytes=e812dc0e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d82bd: fstp dword ptr [esp + 0x48]
    6d82c1: call 0x5afb80
    6d82c6: mov ecx, dword ptr [eax]
    6d82c8: mov dword ptr [esp + 0x40], ecx
    6d82cc: mov edx, dword ptr [eax + 4]
    6d82cf: fld dword ptr [esp + 0x40]
    6d82d3: mov dword ptr [esp + 0x44], edx
    6d82d7: mov eax, dword ptr [eax + 8]
    6d82da: mov dword ptr [esp + 0x48], eax
    6d82de: call 0x7c5f00
    6d82e3: fld dword ptr [esp + 0x44]
    6d82e7: mov esi, eax
- 0x6d8bcf bytes=e82cd30e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8ba5: fild dword ptr [esp + 0xc]
    6d8ba9: push eax
    6d8baa: lea ecx, [esp + 0xc]
    6d8bae: fstp dword ptr [esp + 0x1c]
    6d8bb2: call 0x5afb80
    6d8bb7: mov ecx, dword ptr [eax]
    6d8bb9: mov dword ptr [esp + 0x14], ecx
    6d8bbd: mov edx, dword ptr [eax + 4]
    6d8bc0: fld dword ptr [esp + 0x14]
    6d8bc4: mov dword ptr [esp + 0x18], edx
    6d8bc8: mov eax, dword ptr [eax + 8]
    6d8bcb: mov dword ptr [esp + 0x1c], eax
- 0x6d8bda bytes=e821d30e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8bae: fstp dword ptr [esp + 0x1c]
    6d8bb2: call 0x5afb80
    6d8bb7: mov ecx, dword ptr [eax]
    6d8bb9: mov dword ptr [esp + 0x14], ecx
    6d8bbd: mov edx, dword ptr [eax + 4]
    6d8bc0: fld dword ptr [esp + 0x14]
    6d8bc4: mov dword ptr [esp + 0x18], edx
    6d8bc8: mov eax, dword ptr [eax + 8]
    6d8bcb: mov dword ptr [esp + 0x1c], eax
    6d8bcf: call 0x7c5f00
    6d8bd4: fld dword ptr [esp + 0x18]
    6d8bd8: mov edi, eax
- 0x6d8d21 bytes=e8dad10e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d8ced: and edx, 0xff
    6d8cf3: add eax, edx
    6d8cf5: mov esi, eax
    6d8cf7: sar edi, 8
    6d8cfa: sar esi, 8
    6d8cfd: cmp ebx, 0x2d8
    6d8d03: jl 0x6d8d0d
    6d8d05: mov dword ptr [esp + 0x10], 1
    6d8d0d: fild dword ptr [esp + 0x14]
    6d8d11: fmul qword ptr [0xb0cd48]
    6d8d17: fiadd dword ptr [esp + 0x10]
    6d8d1b: fadd qword ptr [0x7e1738]
- 0x6d8e31 bytes=e8cad00e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8e02: mov edx, ebp
    6d8e04: lea ecx, [esp + 0x6c]
    6d8e08: mov dword ptr [esp + 0x2c], 0
    6d8e10: fstp dword ptr [esp + 0x28]
    6d8e14: call 0x5afb80
    6d8e19: mov edx, dword ptr [eax]
    6d8e1b: mov dword ptr [esp + 0x20], edx
    6d8e1f: mov ecx, dword ptr [eax + 4]
    6d8e22: fld dword ptr [esp + 0x20]
    6d8e26: mov dword ptr [esp + 0x24], ecx
    6d8e2a: mov edx, dword ptr [eax + 8]
    6d8e2d: mov dword ptr [esp + 0x28], edx
- 0x6d8e3e bytes=e8bdd00e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8e10: fstp dword ptr [esp + 0x28]
    6d8e14: call 0x5afb80
    6d8e19: mov edx, dword ptr [eax]
    6d8e1b: mov dword ptr [esp + 0x20], edx
    6d8e1f: mov ecx, dword ptr [eax + 4]
    6d8e22: fld dword ptr [esp + 0x20]
    6d8e26: mov dword ptr [esp + 0x24], ecx
    6d8e2a: mov edx, dword ptr [eax + 8]
    6d8e2d: mov dword ptr [esp + 0x28], edx
    6d8e31: call 0x7c5f00
    6d8e36: fld dword ptr [esp + 0x24]
    6d8e3a: mov dword ptr [esp + 0x30], eax
- 0x6d8ea1 bytes=e85ad00e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8e70: lea ecx, [esp + 0x6c]
    6d8e74: mov dword ptr [esp + 0x18], edi
    6d8e78: mov dword ptr [esp + 0x2c], 0
    6d8e80: fstp dword ptr [esp + 0x28]
    6d8e84: call 0x5afb80
    6d8e89: mov edx, dword ptr [eax]
    6d8e8b: mov dword ptr [esp + 0x20], edx
    6d8e8f: mov ecx, dword ptr [eax + 4]
    6d8e92: fld dword ptr [esp + 0x20]
    6d8e96: mov dword ptr [esp + 0x24], ecx
    6d8e9a: mov edx, dword ptr [eax + 8]
    6d8e9d: mov dword ptr [esp + 0x28], edx
- 0x6d8ef6 bytes=e805d00e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6d8ec8: push ecx
    6d8ec9: lea ecx, [esp + 0x6c]
    6d8ecd: fstp dword ptr [esp + 0x28]
    6d8ed1: mov dword ptr [esp + 0x2c], 0
    6d8ed9: call 0x5afb80
    6d8ede: mov edx, dword ptr [eax]
    6d8ee0: mov dword ptr [esp + 0x20], edx
    6d8ee4: mov ecx, dword ptr [eax + 4]
    6d8ee7: mov dword ptr [esp + 0x24], ecx
    6d8eeb: mov edx, dword ptr [eax + 8]
    6d8eee: fld dword ptr [esp + 0x24]
    6d8ef2: mov dword ptr [esp + 0x28], edx
- 0x6d9721 bytes=e8dac70e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d96ed: and edx, 0xff
    6d96f3: add eax, edx
    6d96f5: mov esi, eax
    6d96f7: sar edi, 8
    6d96fa: sar esi, 8
    6d96fd: cmp ebp, 0x2d8
    6d9703: jl 0x6d970d
    6d9705: mov dword ptr [esp + 0x14], 1
    6d970d: fild dword ptr [esp + 0x48]
    6d9711: fmul qword ptr [0xb0cd48]
    6d9717: fiadd dword ptr [esp + 0x14]
    6d971b: fadd qword ptr [0x7e1738]
- 0x6d9c87 bytes=e874c20e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d9c53: and edx, 0xff
    6d9c59: add eax, edx
    6d9c5b: mov esi, eax
    6d9c5d: sar ebp, 8
    6d9c60: sar esi, 8
    6d9c63: cmp edi, 0x2d8
    6d9c69: jl 0x6d9c73
    6d9c6b: mov dword ptr [esp + 0x40], 1
    6d9c73: fild dword ptr [esp + 0x14]
    6d9c77: fmul qword ptr [0xb0cd48]
    6d9c7d: fiadd dword ptr [esp + 0x40]
    6d9c81: fadd qword ptr [0x7e1738]
- 0x6d9e15 bytes=e8e6c00e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6d9de1: and edx, 0xff
    6d9de7: add eax, edx
    6d9de9: mov edi, eax
    6d9deb: sar ebp, 8
    6d9dee: sar edi, 8
    6d9df1: cmp ebx, 0x2d8
    6d9df7: jl 0x6d9e01
    6d9df9: mov dword ptr [esp + 0x38], 1
    6d9e01: fild dword ptr [esp + 0x30]
    6d9e05: fmul qword ptr [0xb0cd48]
    6d9e0b: fiadd dword ptr [esp + 0x38]
    6d9e0f: fadd qword ptr [0x7e1738]
- 0x6da477 bytes=e884ba0e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6da451: sub ecx, edx
    6da453: sub eax, ebx
    6da455: mov edx, ecx
    6da457: imul edx, ecx
    6da45a: mov ecx, eax
    6da45c: mov dword ptr [esp + 0x28], edx
    6da460: fild dword ptr [esp + 0x28]
    6da464: imul ecx, eax
    6da467: fmul qword ptr [0x7e1738]
    6da46d: mov dword ptr [esp + 0x28], ecx
    6da471: fild dword ptr [esp + 0x28]
    6da475: faddp st(1)
- 0x6db0a5 bytes=e856ae0e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6db071: and edx, 0xff
    6db077: add eax, edx
    6db079: mov edi, eax
    6db07b: sar esi, 8
    6db07e: sar edi, 8
    6db081: cmp ebp, 0x2d8
    6db087: jl 0x6db091
    6db089: mov dword ptr [esp + 0x18], 1
    6db091: fild dword ptr [esp + 0x2c]
    6db095: fmul qword ptr [0xb0cd48]
    6db09b: fiadd dword ptr [esp + 0x18]
    6db09f: fadd qword ptr [0x7e1738]
- 0x6dbc83 bytes=e878a20e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6dbc52: cmp ebp, 0x2d8
    6dbc58: mov dword ptr [esp + 0x18], ebp
    6dbc5c: jl 0x6dbc62
    6dbc5e: mov dword ptr [esp + 0x38], ebx
    6dbc62: fild dword ptr [esp + 0x10]
    6dbc66: mov esi, dword ptr [0x887314]
    6dbc6c: mov edx, dword ptr [esp + 0x40]
    6dbc70: push edx
    6dbc71: fmul qword ptr [0xb0cd48]
    6dbc77: mov edi, dword ptr [esi]
    6dbc79: fiadd dword ptr [esp + 0x38]
    6dbc7d: fadd qword ptr [0x7e1738]
- 0x6dbca4 bytes=e857a20e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6dbc71: fmul qword ptr [0xb0cd48]
    6dbc77: mov edi, dword ptr [esi]
    6dbc79: fiadd dword ptr [esp + 0x38]
    6dbc7d: fadd qword ptr [0x7e1738]
    6dbc83: call 0x7c5f00
    6dbc88: fild dword ptr [esp + 0x1c]
    6dbc8c: mov ecx, 0xe
    6dbc91: sub ecx, eax
    6dbc93: fmul qword ptr [0xb0cd48]
    6dbc99: push ecx
    6dbc9a: fiadd dword ptr [esp + 0x40]
    6dbc9e: fadd qword ptr [0x7e1738]
- 0x6dc094 bytes=e8679e0e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6dc073: mov dword ptr [esp + 0x28], ecx
    6dc077: fild dword ptr [esp + 0x28]
    6dc07b: fld st(0)
    6dc07d: fmul st(1)
    6dc07f: fld st(2)
    6dc081: fmul st(3)
    6dc083: faddp st(1)
    6dc085: fstp qword ptr [esp]
    6dc088: fstp st(0)
    6dc08a: fstp st(0)
    6dc08c: call 0x4cac40
    6dc091: add esp, 8
- 0x6dc182 bytes=e8799d0e00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6dc161: mov dword ptr [esp + 0x28], eax
    6dc165: fild dword ptr [esp + 0x28]
    6dc169: fld st(0)
    6dc16b: fmul st(1)
    6dc16d: fld st(2)
    6dc16f: fmul st(3)
    6dc171: faddp st(1)
    6dc173: fstp qword ptr [esp]
    6dc176: fstp st(0)
    6dc178: fstp st(0)
    6dc17a: call 0x4cac40
    6dc17f: add esp, 8
- 0x6dce66 bytes=e895900e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6dce3c: nop 
    6dce3d: nop 
    6dce3e: nop 
    6dce3f: nop 
    6dce40: fld qword ptr [0xb0e650]
    6dce46: fsub qword ptr [0xb0e690]
    6dce4c: sub esp, 8
    6dce4f: fstp qword ptr [esp]
    6dce52: call 0x4cad50
    6dce57: fmul qword ptr [0xb0e688]
    6dce5d: add esp, 8
    6dce60: fmul qword ptr [0x7e1738]
- 0x6dcefb bytes=e800900e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6dced8: add esp, 0xc
    6dcedb: ret 
    6dcedc: nop 
    6dcedd: nop 
    6dcede: nop 
    6dcedf: nop 
    6dcee0: push ecx
    6dcee1: mov eax, dword ptr [0xb0e6e0]
    6dcee6: lea ecx, [eax*4]
    6dceed: mov dword ptr [esp], ecx
    6dcef1: fild dword ptr [esp]
    6dcef5: fadd qword ptr [0x7e1738]
- 0x6de0fb bytes=e8007e0e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6de0cf: and eax, 4
    6de0d2: inc eax
    6de0d3: push eax
    6de0d4: mov ecx, 0xa8b238
    6de0d9: call 0x69a310
    6de0de: cmp esi, ebp
    6de0e0: mov edi, eax
    6de0e2: je 0x6dfddb
    6de0e8: mov ecx, dword ptr [0x8871e0]
    6de0ee: push ebp
    6de0ef: fld qword ptr [ecx + 0x14c0]
    6de0f5: fmul qword ptr [0x7e27f8]
- 0x6e0db3 bytes=e848510e00 call 0x7c5f00 形态=[fld] 前序(12条):
    6e0d8b: and eax, 4
    6e0d8e: inc eax
    6e0d8f: push eax
    6e0d90: mov ecx, 0xa8b238
    6e0d95: call 0x69a310
    6e0d9a: test esi, esi
    6e0d9c: mov edi, eax
    6e0d9e: je 0x6e0de1
    6e0da0: mov eax, dword ptr [0x8871e0]
    6e0da5: push 0
    6e0da7: fld qword ptr [eax + 0x14c0]
    6e0dad: fmul qword ptr [0x7e27f8]
- 0x6e4c46 bytes=e8b5120e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6e4c1c: nop 
    6e4c1d: nop 
    6e4c1e: nop 
    6e4c1f: nop 
    6e4c20: fld qword ptr [0xb0e6e8]
    6e4c26: fsub qword ptr [0xb0e710]
    6e4c2c: sub esp, 8
    6e4c2f: fstp qword ptr [esp]
    6e4c32: call 0x4cad50
    6e4c37: fmul qword ptr [0xb0e708]
    6e4c3d: add esp, 8
    6e4c40: fmul qword ptr [0x7e1738]
- 0x6e4cdb bytes=e820120e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6e4cb8: add esp, 0xc
    6e4cbb: ret 
    6e4cbc: nop 
    6e4cbd: nop 
    6e4cbe: nop 
    6e4cbf: nop 
    6e4cc0: push ecx
    6e4cc1: mov eax, dword ptr [0xb0e778]
    6e4cc6: lea ecx, [eax*4]
    6e4ccd: mov dword ptr [esp], ecx
    6e4cd1: fild dword ptr [esp]
    6e4cd5: fadd qword ptr [0x7e1738]
- 0x6e59c6 bytes=e835050e00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6e599c: nop 
    6e599d: nop 
    6e599e: nop 
    6e599f: nop 
    6e59a0: fld qword ptr [0xb0e798]
    6e59a6: fsub qword ptr [0xb0e7c0]
    6e59ac: sub esp, 8
    6e59af: fstp qword ptr [esp]
    6e59b2: call 0x4cad50
    6e59b7: fmul qword ptr [0xb0e7b8]
    6e59bd: add esp, 8
    6e59c0: fmul qword ptr [0x7e1738]
- 0x6e5a5b bytes=e8a0040e00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6e5a38: add esp, 0xc
    6e5a3b: ret 
    6e5a3c: nop 
    6e5a3d: nop 
    6e5a3e: nop 
    6e5a3f: nop 
    6e5a40: push ecx
    6e5a41: mov eax, dword ptr [0xb0e810]
    6e5a46: lea ecx, [eax*4]
    6e5a4d: mov dword ptr [esp], ecx
    6e5a51: fild dword ptr [esp]
    6e5a55: fadd qword ptr [0x7e1738]
- 0x6e6936 bytes=e8c5f50d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6e690c: nop 
    6e690d: nop 
    6e690e: nop 
    6e690f: nop 
    6e6910: fld qword ptr [0xb0e818]
    6e6916: fsub qword ptr [0xb0e858]
    6e691c: sub esp, 8
    6e691f: fstp qword ptr [esp]
    6e6922: call 0x4cad50
    6e6927: fmul qword ptr [0xb0e838]
    6e692d: add esp, 8
    6e6930: fmul qword ptr [0x7e1738]
- 0x6e69cb bytes=e830f50d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6e69a8: add esp, 0xc
    6e69ab: ret 
    6e69ac: nop 
    6e69ad: nop 
    6e69ae: nop 
    6e69af: nop 
    6e69b0: push ecx
    6e69b1: mov eax, dword ptr [0xb0e8a8]
    6e69b6: lea ecx, [eax*4]
    6e69bd: mov dword ptr [esp], ecx
    6e69c1: fild dword ptr [esp]
    6e69c5: fadd qword ptr [0x7e1738]
- 0x6e7d66 bytes=e895e10d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6e7d3c: nop 
    6e7d3d: nop 
    6e7d3e: nop 
    6e7d3f: nop 
    6e7d40: fld qword ptr [0xb0e8b0]
    6e7d46: fsub qword ptr [0xb0e8d8]
    6e7d4c: sub esp, 8
    6e7d4f: fstp qword ptr [esp]
    6e7d52: call 0x4cad50
    6e7d57: fmul qword ptr [0xb0e8d0]
    6e7d5d: add esp, 8
    6e7d60: fmul qword ptr [0x7e1738]
- 0x6e7dfb bytes=e800e10d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6e7dd8: add esp, 0xc
    6e7ddb: ret 
    6e7ddc: nop 
    6e7ddd: nop 
    6e7dde: nop 
    6e7ddf: nop 
    6e7de0: push ecx
    6e7de1: mov eax, dword ptr [0xb0e928]
    6e7de6: lea ecx, [eax*4]
    6e7ded: mov dword ptr [esp], ecx
    6e7df1: fild dword ptr [esp]
    6e7df5: fadd qword ptr [0x7e1738]
- 0x6e8976 bytes=e885d50d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6e894c: nop 
    6e894d: nop 
    6e894e: nop 
    6e894f: nop 
    6e8950: fld qword ptr [0xb0e930]
    6e8956: fsub qword ptr [0xb0e958]
    6e895c: sub esp, 8
    6e895f: fstp qword ptr [esp]
    6e8962: call 0x4cad50
    6e8967: fmul qword ptr [0xb0e950]
    6e896d: add esp, 8
    6e8970: fmul qword ptr [0x7e1738]
- 0x6e8a0b bytes=e8f0d40d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6e89e8: add esp, 0xc
    6e89eb: ret 
    6e89ec: nop 
    6e89ed: nop 
    6e89ee: nop 
    6e89ef: nop 
    6e89f0: push ecx
    6e89f1: mov eax, dword ptr [0xb0e9a8]
    6e89f6: lea ecx, [eax*4]
    6e89fd: mov dword ptr [esp], ecx
    6e8a01: fild dword ptr [esp]
    6e8a05: fadd qword ptr [0x7e1738]
- 0x6ea251 bytes=e8aabc0d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6ea234: fld st(2)
    6ea236: fmul st(3)
    6ea238: faddp st(1)
    6ea23a: fld st(3)
    6ea23c: fmul st(4)
    6ea23e: faddp st(1)
    6ea240: fstp qword ptr [esp]
    6ea243: fstp st(0)
    6ea245: fstp st(0)
    6ea247: fstp st(0)
    6ea249: call 0x4cac40
    6ea24e: add esp, 8
- 0x6eb11c bytes=e8dfad0d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6eb0ff: fld st(2)
    6eb101: fmul st(3)
    6eb103: faddp st(1)
    6eb105: fld st(3)
    6eb107: fmul st(4)
    6eb109: faddp st(1)
    6eb10b: fstp qword ptr [esp]
    6eb10e: fstp st(0)
    6eb110: fstp st(0)
    6eb112: fstp st(0)
    6eb114: call 0x4cac40
    6eb119: add esp, 8
- 0x6ec0a3 bytes=e8589e0d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6ec086: fld st(2)
    6ec088: fmul st(3)
    6ec08a: faddp st(1)
    6ec08c: fld st(3)
    6ec08e: fmul st(4)
    6ec090: faddp st(1)
    6ec092: fstp qword ptr [esp]
    6ec095: fstp st(0)
    6ec097: fstp st(0)
    6ec099: fstp st(0)
    6ec09b: call 0x4cac40
    6ec0a0: add esp, 8
- 0x6ec2ce bytes=e82d9c0d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6ec2a1: push eax
    6ec2a2: mov ecx, esi
    6ec2a4: call 0x6ea870
    6ec2a9: mov eax, dword ptr [esi + 0x54]
    6ec2ac: test eax, eax
    6ec2ae: jne 0x6ec29d
    6ec2b0: mov byte ptr [esi + 0x7e], bl
    6ec2b3: mov byte ptr [esi + 0x7d], bl
    6ec2b6: mov ecx, dword ptr [0x8871e0]
    6ec2bc: mov edi, dword ptr [0xa8ed84]
    6ec2c2: fld qword ptr [ecx + 0x14e8]
    6ec2c8: fmul qword ptr [0x7e27f8]
- 0x6ecd52 bytes=e8a9910d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6ecd23: push edx
    6ecd24: call 0x691500
    6ecd29: mov ecx, dword ptr [eax]
    6ecd2b: mov dword ptr [esp + 0x18], ecx
    6ecd2f: cmp dword ptr [eax + 4], 0x2be
    6ecd36: jae 0x6ecd40
    6ecd38: push esi
    6ecd39: mov ecx, edi
    6ecd3b: call 0x6e9050
    6ecd40: mov edx, dword ptr [0x8871e0]
    6ecd46: fld qword ptr [edx + 0x1150]
    6ecd4c: fmul qword ptr [0x7e27f8]
- 0x6eeda4 bytes=e857710d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6eed87: fld st(2)
    6eed89: fmul st(3)
    6eed8b: faddp st(1)
    6eed8d: fld st(3)
    6eed8f: fmul st(4)
    6eed91: faddp st(1)
    6eed93: fstp qword ptr [esp]
    6eed96: fstp st(0)
    6eed98: fstp st(0)
    6eed9a: fstp st(0)
    6eed9c: call 0x4cac40
    6eeda1: add esp, 8
- 0x6eee1a bytes=e8e1700d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6eedfd: fld st(2)
    6eedff: fmul st(3)
    6eee01: faddp st(1)
    6eee03: fld st(3)
    6eee05: fmul st(4)
    6eee07: faddp st(1)
    6eee09: fstp qword ptr [esp]
    6eee0c: fstp st(0)
    6eee0e: fstp st(0)
    6eee10: fstp st(0)
    6eee12: call 0x4cac40
    6eee17: add esp, 8
- 0x6ef03c bytes=e8bf6e0d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6ef01f: fld st(2)
    6ef021: fmul st(3)
    6ef023: faddp st(1)
    6ef025: fld st(3)
    6ef027: fmul st(4)
    6ef029: faddp st(1)
    6ef02b: fstp qword ptr [esp]
    6ef02e: fstp st(0)
    6ef030: fstp st(0)
    6ef032: fstp st(0)
    6ef034: call 0x4cac40
    6ef039: add esp, 8
- 0x6ef0ba bytes=e8416e0d00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6ef09d: fld st(2)
    6ef09f: fmul st(3)
    6ef0a1: faddp st(1)
    6ef0a3: fld st(3)
    6ef0a5: fmul st(4)
    6ef0a7: faddp st(1)
    6ef0a9: fstp qword ptr [esp]
    6ef0ac: fstp st(0)
    6ef0ae: fstp st(0)
    6ef0b0: fstp st(0)
    6ef0b2: call 0x4cac40
    6ef0b7: add esp, 8
- 0x6ef886 bytes=e875660d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6ef857: mov dword ptr [esp + 0x3c], ecx
    6ef85b: sub esp, 8
    6ef85e: fild dword ptr [esp + 0x44]
    6ef862: neg eax
    6ef864: mov dword ptr [esp + 0x20], eax
    6ef868: fstp qword ptr [esp]
    6ef86b: fild dword ptr [esp + 0x20]
    6ef86f: sub esp, 8
    6ef872: fstp qword ptr [esp]
    6ef875: call 0x4cae30
    6ef87a: fsub qword ptr [0x7e2820]
    6ef880: fmul qword ptr [0x7e2818]
- 0x6ef8df bytes=e81c660d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6ef8b4: fstp qword ptr [esp + 0x28]
    6ef8b8: fild dword ptr [esp + 0x30]
    6ef8bc: mov esi, dword ptr [esp + 0x2c]
    6ef8c0: mov ebx, dword ptr [esp + 0x28]
    6ef8c4: push esi
    6ef8c5: push ebx
    6ef8c6: fstp qword ptr [esp + 0x40]
    6ef8ca: fild dword ptr [esp + 0x4c]
    6ef8ce: fstp qword ptr [esp + 0x38]
    6ef8d2: call 0x4cacb0
    6ef8d7: fmul qword ptr [esp + 0x40]
    6ef8db: fsubr qword ptr [esp + 0x38]
- 0x6ef8fa bytes=e801660d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6ef8ce: fstp qword ptr [esp + 0x38]
    6ef8d2: call 0x4cacb0
    6ef8d7: fmul qword ptr [esp + 0x40]
    6ef8db: fsubr qword ptr [esp + 0x38]
    6ef8df: call 0x7c5f00
    6ef8e4: push esi
    6ef8e5: push ebx
    6ef8e6: mov dword ptr [esp + 0x40], eax
    6ef8ea: call 0x4cad00
    6ef8ef: fmul qword ptr [esp + 0x48]
    6ef8f3: add esp, 0x20
    6ef8f6: fiadd dword ptr [esp + 0x30]
- 0x6efb45 bytes=e8b6630d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6efb14: mov dword ptr [esp + 0x38], eax
    6efb18: fild dword ptr [esp + 0x38]
    6efb1c: neg ecx
    6efb1e: mov dword ptr [esp + 0x20], ecx
    6efb22: mov dword ptr [esp + 0x40], edx
    6efb26: fstp qword ptr [esp + 8]
    6efb2a: fild dword ptr [esp + 0x20]
    6efb2e: fstp qword ptr [esp]
    6efb31: call 0x4cae30
    6efb36: fsub qword ptr [0x7e2820]
    6efb3c: add esp, 0x10
    6efb3f: fmul qword ptr [0x7e2818]
- 0x6efba7 bytes=e854630d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6efb7c: fstp qword ptr [esp + 0x10]
    6efb80: fild dword ptr [esp + 0x20]
    6efb84: mov esi, dword ptr [esp + 0x14]
    6efb88: mov ebx, dword ptr [esp + 0x10]
    6efb8c: push esi
    6efb8d: push ebx
    6efb8e: fstp qword ptr [esp + 0x30]
    6efb92: fild dword ptr [esp + 0x48]
    6efb96: fstp qword ptr [esp + 0x28]
    6efb9a: call 0x4cacb0
    6efb9f: fmul qword ptr [esp + 0x30]
    6efba3: fsubr qword ptr [esp + 0x28]
- 0x6efbc2 bytes=e839630d00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6efb96: fstp qword ptr [esp + 0x28]
    6efb9a: call 0x4cacb0
    6efb9f: fmul qword ptr [esp + 0x30]
    6efba3: fsubr qword ptr [esp + 0x28]
    6efba7: call 0x7c5f00
    6efbac: push esi
    6efbad: push ebx
    6efbae: mov dword ptr [esp + 0x30], eax
    6efbb2: call 0x4cad00
    6efbb7: fmul qword ptr [esp + 0x38]
    6efbbb: add esp, 0x10
    6efbbe: fiadd dword ptr [esp + 0x3c]
- 0x6f0566 bytes=e895590d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6f053c: nop 
    6f053d: nop 
    6f053e: nop 
    6f053f: nop 
    6f0540: fld qword ptr [0xb0e9b0]
    6f0546: fsub qword ptr [0xb0e9d8]
    6f054c: sub esp, 8
    6f054f: fstp qword ptr [esp]
    6f0552: call 0x4cad50
    6f0557: fmul qword ptr [0xb0e9d0]
    6f055d: add esp, 8
    6f0560: fmul qword ptr [0x7e1738]
- 0x6f05fb bytes=e800590d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6f05d8: add esp, 0xc
    6f05db: ret 
    6f05dc: nop 
    6f05dd: nop 
    6f05de: nop 
    6f05df: nop 
    6f05e0: push ecx
    6f05e1: mov eax, dword ptr [0xb0ea28]
    6f05e6: lea ecx, [eax*4]
    6f05ed: mov dword ptr [esp], ecx
    6f05f1: fild dword ptr [esp]
    6f05f5: fadd qword ptr [0x7e1738]
- 0x6f0c67 bytes=e894520d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f0c47: test esi, esi
    6f0c49: je 0x6f0cb6
    6f0c4b: mov edx, dword ptr [esp + 0x20]
    6f0c4f: mov eax, dword ptr [esp + 0x14]
    6f0c53: push ebp
    6f0c54: push edx
    6f0c55: push eax
    6f0c56: mov ecx, esi
    6f0c58: call 0x41e720
    6f0c5d: cmp al, 1
    6f0c5f: jne 0x6f0cb6
    6f0c61: fld qword ptr [esi + 0xb8]
- 0x6f2996 bytes=e865350d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6f296c: nop 
    6f296d: nop 
    6f296e: nop 
    6f296f: nop 
    6f2970: fld qword ptr [0xb0ea30]
    6f2976: fsub qword ptr [0xb0ea60]
    6f297c: sub esp, 8
    6f297f: fstp qword ptr [esp]
    6f2982: call 0x4cad50
    6f2987: fmul qword ptr [0xb0ea58]
    6f298d: add esp, 8
    6f2990: fmul qword ptr [0x7e1738]
- 0x6f2a2b bytes=e8d0340d00 call 0x7c5f00 形态=[fadd] 前序(12条):
    6f2a08: add esp, 0xc
    6f2a0b: ret 
    6f2a0c: nop 
    6f2a0d: nop 
    6f2a0e: nop 
    6f2a0f: nop 
    6f2a10: push ecx
    6f2a11: mov eax, dword ptr [0xb0eb34]
    6f2a16: lea ecx, [eax*4]
    6f2a1d: mov dword ptr [esp], ecx
    6f2a21: fild dword ptr [esp]
    6f2a25: fadd qword ptr [0x7e1738]
- 0x6f3d01 bytes=e8fa210d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3cc8: lea ecx, [esp + 0x40]
    6f3ccc: mov dword ptr [esp + 0x30], 0
    6f3cd4: mov dword ptr [esp + 0x34], 0
    6f3cdc: mov dword ptr [esp + 0x38], 0
    6f3ce4: call 0x5afb80
    6f3ce9: mov edx, dword ptr [eax]
    6f3ceb: mov dword ptr [esp + 0x18], edx
    6f3cef: mov ecx, dword ptr [eax + 4]
    6f3cf2: fld dword ptr [esp + 0x18]
    6f3cf6: mov edx, dword ptr [eax + 8]
    6f3cf9: mov dword ptr [esp + 0x1c], ecx
    6f3cfd: mov dword ptr [esp + 0x20], edx
- 0x6f3d0e bytes=e8ed210d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3ce4: call 0x5afb80
    6f3ce9: mov edx, dword ptr [eax]
    6f3ceb: mov dword ptr [esp + 0x18], edx
    6f3cef: mov ecx, dword ptr [eax + 4]
    6f3cf2: fld dword ptr [esp + 0x18]
    6f3cf6: mov edx, dword ptr [eax + 8]
    6f3cf9: mov dword ptr [esp + 0x1c], ecx
    6f3cfd: mov dword ptr [esp + 0x20], edx
    6f3d01: call 0x7c5f00
    6f3d06: fld dword ptr [esp + 0x1c]
    6f3d0a: fchs 
    6f3d0c: mov esi, eax
- 0x6f3d19 bytes=e8e2210d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3cef: mov ecx, dword ptr [eax + 4]
    6f3cf2: fld dword ptr [esp + 0x18]
    6f3cf6: mov edx, dword ptr [eax + 8]
    6f3cf9: mov dword ptr [esp + 0x1c], ecx
    6f3cfd: mov dword ptr [esp + 0x20], edx
    6f3d01: call 0x7c5f00
    6f3d06: fld dword ptr [esp + 0x1c]
    6f3d0a: fchs 
    6f3d0c: mov esi, eax
    6f3d0e: call 0x7c5f00
    6f3d13: fld dword ptr [esp + 0x20]
    6f3d17: mov edi, eax
- 0x6f3ed8 bytes=e823200d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3e9f: lea edx, [esp + 0x40]
    6f3ea3: mov dword ptr [esp + 0x24], 0
    6f3eab: mov dword ptr [esp + 0x28], 0
    6f3eb3: mov dword ptr [esp + 0x2c], 0
    6f3ebb: call 0x5afb80
    6f3ec0: mov ecx, dword ptr [eax]
    6f3ec2: mov dword ptr [esp + 0x14], ecx
    6f3ec6: mov edx, dword ptr [eax + 4]
    6f3ec9: fld dword ptr [esp + 0x14]
    6f3ecd: mov eax, dword ptr [eax + 8]
    6f3ed0: mov dword ptr [esp + 0x18], edx
    6f3ed4: mov dword ptr [esp + 0x1c], eax
- 0x6f3ee5 bytes=e816200d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3ebb: call 0x5afb80
    6f3ec0: mov ecx, dword ptr [eax]
    6f3ec2: mov dword ptr [esp + 0x14], ecx
    6f3ec6: mov edx, dword ptr [eax + 4]
    6f3ec9: fld dword ptr [esp + 0x14]
    6f3ecd: mov eax, dword ptr [eax + 8]
    6f3ed0: mov dword ptr [esp + 0x18], edx
    6f3ed4: mov dword ptr [esp + 0x1c], eax
    6f3ed8: call 0x7c5f00
    6f3edd: fld dword ptr [esp + 0x18]
    6f3ee1: fchs 
    6f3ee3: mov esi, eax
- 0x6f3ef0 bytes=e80b200d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f3ec6: mov edx, dword ptr [eax + 4]
    6f3ec9: fld dword ptr [esp + 0x14]
    6f3ecd: mov eax, dword ptr [eax + 8]
    6f3ed0: mov dword ptr [esp + 0x18], edx
    6f3ed4: mov dword ptr [esp + 0x1c], eax
    6f3ed8: call 0x7c5f00
    6f3edd: fld dword ptr [esp + 0x18]
    6f3ee1: fchs 
    6f3ee3: mov esi, eax
    6f3ee5: call 0x7c5f00
    6f3eea: fld dword ptr [esp + 0x1c]
    6f3eee: mov edi, eax
- 0x6f47d7 bytes=e824170d00 call 0x7c5f00 形态=[none] 前序(12条):
    6f47a9: call dword ptr [eax + 0x88]
    6f47af: mov edx, dword ptr [eax]
    6f47b1: mov ecx, eax
    6f47b3: call dword ptr [edx + 0x88]
    6f47b9: mov dword ptr [esp + 8], eax
    6f47bd: mov eax, dword ptr [esi]
    6f47bf: mov ecx, esi
    6f47c1: call dword ptr [eax + 0x84]
    6f47c7: mov ecx, dword ptr [esi + 0x21c]
    6f47cd: push eax
    6f47ce: call 0x50c0a0
    6f47d3: fimul dword ptr [esp + 8]
- 0x6f47f4 bytes=e807170d00 call 0x7c5f00 形态=[none] 前序(12条):
    6f47c1: call dword ptr [eax + 0x84]
    6f47c7: mov ecx, dword ptr [esi + 0x21c]
    6f47cd: push eax
    6f47ce: call 0x50c0a0
    6f47d3: fimul dword ptr [esp + 8]
    6f47d7: call 0x7c5f00
    6f47dc: mov edx, dword ptr [esi]
    6f47de: mov ecx, esi
    6f47e0: mov dword ptr [esp + 8], eax
    6f47e4: call dword ptr [edx + 0x84]
    6f47ea: fild dword ptr [esp + 8]
    6f47ee: fmul dword ptr [eax + 0x608]
- 0x6f4886 bytes=e875160d00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6f485e: test ah, 1
    6f4861: jne 0x6f486b
    6f4863: fstp st(0)
    6f4865: fld dword ptr [ecx + 0x574]
    6f486b: fcom dword ptr [0x7e1748]
    6f4871: fnstsw ax
    6f4873: test ah, 0x40
    6f4876: je 0x6f4880
    6f4878: fstp st(0)
    6f487a: fld dword ptr [0x7f4e34]
    6f4880: fild dword ptr [esp + 8]
    6f4884: fdiv st(1)
- 0x6f4908 bytes=e8f3150d00 call 0x7c5f00 形态=[fld] 前序(12条):
    6f48e5: fld dword ptr [esp + 0xc]
    6f48e9: fcomp dword ptr [0x7e1748]
    6f48ef: fnstsw ax
    6f48f1: test ah, 0x41
    6f48f4: jne 0x6f4917
    6f48f6: lea eax, [ecx - 1]
    6f48f9: test eax, eax
    6f48fb: jle 0x6f4917
    6f48fd: push edi
    6f48fe: mov edi, eax
    6f4900: fild dword ptr [esp + 0xc]
    6f4904: fmul dword ptr [esp + 0x10]
- 0x6f4943 bytes=e8b8150d00 call 0x7c5f00 形态=[none] 前序(12条):
    6f4917: mov eax, dword ptr [esi]
    6f4919: mov ecx, esi
    6f491b: call dword ptr [eax + 0x2c]
    6f491e: cmp eax, 6
    6f4921: jne 0x6f494e
    6f4923: mov ecx, dword ptr [esi + 0x520]
    6f4929: mov al, byte ptr [ecx + 0x1571]
    6f492f: test al, al
    6f4931: je 0x6f494e
    6f4933: fild dword ptr [esp + 8]
    6f4937: mov edx, dword ptr [0x8871e0]
    6f493d: fmul qword ptr [edx + 0x758]
- 0x6f65e0 bytes=e81bf90c00 call 0x7c5f00 形态=[none] 前序(12条):
    6f65be: sub eax, ebx
    6f65c0: mov dword ptr [esp + 0x28], edx
    6f65c4: cdq 
    6f65c5: sub eax, edx
    6f65c7: neg ecx
    6f65c9: mov ebx, eax
    6f65cb: mov dword ptr [esp + 0x44], ecx
    6f65cf: sar ebx, 1
    6f65d1: mov ecx, esi
    6f65d3: mov dword ptr [esp + 0x18], ebx
    6f65d7: call 0x5f5c60
    6f65dc: fimul dword ptr [esp + 0x18]
- 0x6f6985 bytes=e876f50c00 call 0x7c5f00 形态=[none] 前序(12条):
    6f6956: mov dword ptr [esp + 0x1c], eax
    6f695a: mov eax, dword ptr [esi]
    6f695c: mov dword ptr [esp + 0x20], ecx
    6f6960: mov ecx, esi
    6f6962: call dword ptr [eax + 0x84]
    6f6968: mov ebp, dword ptr [eax + 0x3e0]
    6f696e: mov ebx, 0x11
    6f6973: sub ebp, 0x19
    6f6976: mov ecx, esi
    6f6978: mov dword ptr [esp + 0x50], ebx
    6f697c: call 0x5f5c60
    6f6981: fimul dword ptr [esp + 0x50]
- 0x6f7090 bytes=e86bee0c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6f7064: fild dword ptr [esp + 0x20]
    6f7068: fmul qword ptr [esi + 0x1840]
    6f706e: fld qword ptr [esi + 0x1848]
    6f7074: fld st(1)
    6f7076: fcompp 
    6f7078: fnstsw ax
    6f707a: test ah, 1
    6f707d: jne 0x6f7087
    6f707f: fstp st(0)
    6f7081: fld qword ptr [esi + 0x1848]
    6f7087: mov esi, dword ptr [0xb0eb34]
    6f708d: imul esi, ecx
- 0x6f70ba bytes=e841ee0c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6f7095: shl eax, 8
    6f7098: mov edx, eax
    6f709a: sub esp, 8
    6f709d: imul edx, eax
    6f70a0: mov eax, esi
    6f70a2: imul eax, esi
    6f70a5: add edx, eax
    6f70a7: mov dword ptr [esp + 0x28], edx
    6f70ab: fild dword ptr [esp + 0x28]
    6f70af: fstp qword ptr [esp]
    6f70b2: call 0x4cac40
    6f70b7: add esp, 8
- 0x6f7203 bytes=e8f8ec0c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6f71d6: idiv dword ptr [ecx + 0x1838]
    6f71dc: mov dword ptr [esp + 0x20], eax
    6f71e0: fild dword ptr [esp + 0x20]
    6f71e4: fmul qword ptr [ecx + 0x1840]
    6f71ea: fld qword ptr [ecx + 0x1848]
    6f71f0: fld st(1)
    6f71f2: fcompp 
    6f71f4: fnstsw ax
    6f71f6: test ah, 1
    6f71f9: jne 0x6f7203
    6f71fb: fstp st(0)
    6f71fd: fld qword ptr [ecx + 0x1848]
- 0x6f73df bytes=e81ceb0c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f73c2: fld st(2)
    6f73c4: fmul st(3)
    6f73c6: faddp st(1)
    6f73c8: fld st(3)
    6f73ca: fmul st(4)
    6f73cc: faddp st(1)
    6f73ce: fstp qword ptr [esp]
    6f73d1: fstp st(0)
    6f73d3: fstp st(0)
    6f73d5: fstp st(0)
    6f73d7: call 0x4cac40
    6f73dc: add esp, 8
- 0x6f744a bytes=e8b1ea0c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f742b: sub eax, ecx
    6f742d: mov dword ptr [esp + 0x3c], eax
    6f7431: fld st(0)
    6f7433: fmul st(1)
    6f7435: fld st(2)
    6f7437: fmul st(3)
    6f7439: faddp st(1)
    6f743b: fstp qword ptr [esp]
    6f743e: fstp st(0)
    6f7440: fstp st(0)
    6f7442: call 0x4cac40
    6f7447: add esp, 8
- 0x6f75ed bytes=e80ee90c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f75cc: fild dword ptr [esp + 0x24]
    6f75d0: fild dword ptr [esp + 0x20]
    6f75d4: fld st(0)
    6f75d6: fmul st(1)
    6f75d8: fld st(2)
    6f75da: fmul st(3)
    6f75dc: faddp st(1)
    6f75de: fstp qword ptr [esp]
    6f75e1: fstp st(0)
    6f75e3: fstp st(0)
    6f75e5: call 0x4cac40
    6f75ea: add esp, 8
- 0x6f7752 bytes=e8a9e70c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f7731: mov dword ptr [esp + 0x34], edx
    6f7735: fild dword ptr [esp + 0x34]
    6f7739: fld st(0)
    6f773b: fmul st(1)
    6f773d: fld st(2)
    6f773f: fmul st(3)
    6f7741: faddp st(1)
    6f7743: fstp qword ptr [esp]
    6f7746: fstp st(0)
    6f7748: fstp st(0)
    6f774a: call 0x4cac40
    6f774f: add esp, 8
- 0x6f80cd bytes=e82ede0c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f80a7: sub esp, 8
    6f80aa: mov dword ptr [esp + 0x54], ecx
    6f80ae: fild dword ptr [esp + 0x54]
    6f80b2: fld st(0)
    6f80b4: fmul st(1)
    6f80b6: fld qword ptr [esp + 0x20]
    6f80ba: fmul qword ptr [esp + 0x20]
    6f80be: faddp st(1)
    6f80c0: fstp qword ptr [esp]
    6f80c3: fstp st(0)
    6f80c5: call 0x4cac40
    6f80ca: add esp, 8
- 0x6f815f bytes=e89cdd0c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f8142: fld st(2)
    6f8144: fmul st(3)
    6f8146: faddp st(1)
    6f8148: fld st(3)
    6f814a: fmul st(4)
    6f814c: faddp st(1)
    6f814e: fstp qword ptr [esp]
    6f8151: fstp st(0)
    6f8153: fstp st(0)
    6f8155: fstp st(0)
    6f8157: call 0x4cac40
    6f815c: add esp, 8
- 0x6f870b bytes=e8f0d70c00 call 0x7c5f00 形态=[none] 前序(12条):
    6f86e0: je 0x6f86fe
    6f86e2: test dword ptr [eax + 0x140], ebx
    6f86e8: je 0x6f86fe
    6f86ea: mov cl, byte ptr [edi + 0x8c]
    6f86f0: mov al, byte ptr [esi + 0x8c]
    6f86f6: cmp cl, al
    6f86f8: jne 0x6f894f
    6f86fe: mov edx, dword ptr [esp + 0x58]
    6f8702: mov ecx, edi
    6f8704: push edx
    6f8705: push esi
    6f8706: call 0x70cd10
- 0x6f891a bytes=e8e1d50c00 call 0x7c5f00 形态=[none] 前序(12条):
    6f88f3: mov word ptr [esp + 0x42], ax
    6f88f8: mov ecx, dword ptr [esp + 0x40]
    6f88fc: mov dword ptr [esp + 0x48], ecx
    6f8900: push edx
    6f8901: mov ecx, edi
    6f8903: call 0x6f79a0
    6f8908: fcom qword ptr [0x7e1718]
    6f890e: fnstsw ax
    6f8910: test ah, 0x40
    6f8913: jne 0x6f8926
    6f8915: fild dword ptr [ebp]
    6f8918: fmul st(1)
- 0x6f8dc5 bytes=e836d10c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6f8da8: fld st(2)
    6f8daa: fmul st(3)
    6f8dac: faddp st(1)
    6f8dae: fld st(3)
    6f8db0: fmul st(4)
    6f8db2: faddp st(1)
    6f8db4: fstp qword ptr [esp]
    6f8db7: fstp st(0)
    6f8db9: fstp st(0)
    6f8dbb: fstp st(0)
    6f8dbd: call 0x4cac40
    6f8dc2: add esp, 8
- 0x6fb9ef bytes=e80ca50c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6fb9b7: xor ecx, ecx
    6fb9b9: mov dword ptr [esi + 0x238], ebx
    6fb9bf: mov dword ptr [edx], eax
    6fb9c1: mov eax, dword ptr [esp + 0x14]
    6fb9c5: mov dword ptr [edx + 4], eax
    6fb9c8: mov dword ptr [edx + 8], ecx
    6fb9cb: mov dword ptr [esi + 0x224], ebx
    6fb9d1: mov dword ptr [esi + 0x220], ebx
    6fb9d7: mov ecx, dword ptr [0x8871e0]
    6fb9dd: mov edi, dword ptr [0xa8ed84]
    6fb9e3: fld qword ptr [ecx + 0x1410]
    6fb9e9: fmul qword ptr [0x7e27f8]
- 0x6fd0cf bytes=e82c8e0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fd09e: mov edx, dword ptr [0xa8b230]
    6fd0a4: push ebx
    6fd0a5: push ebp
    6fd0a6: push 2
    6fd0a8: push 0
    6fd0aa: lea ecx, [edx + 0x218]
    6fd0b0: call 0x65c7e0
    6fd0b5: fild dword ptr [edi + 0xb0]
    6fd0bb: mov dword ptr [esp + 0x14], eax
    6fd0bf: mov eax, dword ptr [esi + 0x21c]
    6fd0c5: fmul qword ptr [eax + 0x1a8]
    6fd0cb: fiadd dword ptr [esp + 0x14]
- 0x6fd145 bytes=e8b68d0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fd119: call 0x750010
    6fd11e: test al, al
    6fd120: je 0x6fd150
    6fd122: mov al, byte ptr [ebx + 0x2a0]
    6fd128: test al, al
    6fd12a: jne 0x6fd136
    6fd12c: mov al, byte ptr [ebx + 0x2b2]
    6fd132: test al, al
    6fd134: je 0x6fd150
    6fd136: fild dword ptr [esp + 0x14]
    6fd13a: mov eax, dword ptr [0x8871e0]
    6fd13f: fmul qword ptr [eax + 0x690]
- 0x6fd1a6 bytes=e8558d0c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6fd17a: cdq 
    6fd17b: idiv ecx
    6fd17d: mov ebp, eax
    6fd17f: mov dword ptr [esp + 0x14], ebp
    6fd183: mov ecx, dword ptr [0x8871e0]
    6fd189: fld dword ptr [ecx + 0xf44]
    6fd18f: fcomp dword ptr [0x7e1748]
    6fd195: fnstsw ax
    6fd197: test ah, 0x41
    6fd19a: jne 0x6fd1b1
    6fd19c: fild dword ptr [esp + 0x14]
    6fd1a0: fdiv dword ptr [ecx + 0xf44]
- 0x6fd1ea bytes=e8118d0c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6fd1bd: mov ecx, esi
    6fd1bf: call dword ptr [edx + 0x2c]
    6fd1c2: cmp eax, 6
    6fd1c5: je 0x6fd1f1
    6fd1c7: mov ecx, dword ptr [0x8871e0]
    6fd1cd: fld dword ptr [ecx + 0xf50]
    6fd1d3: fcomp dword ptr [0x7e1748]
    6fd1d9: fnstsw ax
    6fd1db: test ah, 0x40
    6fd1de: jne 0x6fd1f1
    6fd1e0: fild dword ptr [esp + 0x14]
    6fd1e4: fdiv dword ptr [ecx + 0xf50]
- 0x6fdb00 bytes=e8fb830c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6fdace: fstp qword ptr [esp + 0x14]
    6fdad2: fild dword ptr [esp + 0x20]
    6fdad6: fld qword ptr [0x7e1708]
    6fdadc: call 0x7c8fb0
    6fdae1: fild dword ptr [esp + 0x24]
    6fdae5: fld qword ptr [0x7e1708]
    6fdaeb: call 0x7c8fb0
    6fdaf0: faddp st(1)
    6fdaf2: sub esp, 8
    6fdaf5: fstp qword ptr [esp]
    6fdaf8: call 0x4cac40
    6fdafd: add esp, 8
- 0x6fdbdd bytes=e81e830c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6fdba9: jne 0x6fdd38
    6fdbaf: mov dl, byte ptr [ecx + 0x129]
    6fdbb5: test dl, dl
    6fdbb7: jne 0x6fdd38
    6fdbbd: test eax, eax
    6fdbbf: jle 0x6fdd3a
    6fdbc5: mov eax, dword ptr [esi + 0x21c]
    6fdbcb: push ebx
    6fdbcc: push ebp
    6fdbcd: fld qword ptr [eax + 0x188]
    6fdbd3: fmul qword ptr [esi + 0x160]
    6fdbd9: fimul dword ptr [esp + 0x1c]
- 0x6fdc51 bytes=e8aa820c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fdc25: call 0x750010
    6fdc2a: test al, al
    6fdc2c: je 0x6fdc5a
    6fdc2e: mov al, byte ptr [ebx + 0x29e]
    6fdc34: test al, al
    6fdc36: jne 0x6fdc42
    6fdc38: mov al, byte ptr [ebx + 0x2b0]
    6fdc3e: test al, al
    6fdc40: je 0x6fdc5a
    6fdc42: fild dword ptr [esp + 0x1c]
    6fdc46: mov eax, dword ptr [0x8871e0]
    6fdc4b: fmul qword ptr [eax + 0x670]
- 0x6fdc82 bytes=e879820c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fdc51: call 0x7c5f00
    6fdc56: mov dword ptr [esp + 0x1c], eax
    6fdc5a: fild dword ptr [esp + 0x1c]
    6fdc5e: mov edx, dword ptr [esi]
    6fdc60: mov ecx, esi
    6fdc62: fstp qword ptr [esp + 0x10]
    6fdc66: call dword ptr [edx + 0x84]
    6fdc6c: mov ecx, dword ptr [edi + 0x21c]
    6fdc72: push eax
    6fdc73: call 0x50bd30
    6fdc78: fmul qword ptr [esi + 0x158]
    6fdc7e: fdivr qword ptr [esp + 0x10]
- 0x6fdcf9 bytes=e802820c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fdccc: call 0x750010
    6fdcd1: test al, al
    6fdcd3: je 0x6fdd00
    6fdcd5: mov al, byte ptr [ebp + 0x29d]
    6fdcdb: test al, al
    6fdcdd: jne 0x6fdce9
    6fdcdf: mov al, byte ptr [ebp + 0x2af]
    6fdce5: test al, al
    6fdce7: je 0x6fdd00
    6fdce9: fild dword ptr [esp + 0x1c]
    6fdced: mov ecx, dword ptr [0x8871e0]
    6fdcf3: fdiv qword ptr [ecx + 0x688]
- 0x6fe34d bytes=e8ae7b0c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6fe31c: jne 0x6fe328
    6fe31e: mov al, byte ptr [ebx + 0x129]
    6fe324: test al, al
    6fe326: je 0x6fe32f
    6fe328: xor edi, edi
    6fe32a: jmp 0x6fe3df
    6fe32f: test edi, edi
    6fe331: jle 0x6fe3e3
    6fe337: mov ecx, dword ptr [esi + 0x21c]
    6fe33d: fld qword ptr [ecx + 0x188]
    6fe343: fmul qword ptr [esi + 0x160]
    6fe349: fimul dword ptr [esp + 0x18]
- 0x6fe3d8 bytes=e8237b0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe3ac: test al, al
    6fe3ae: je 0x6fe3e3
    6fe3b0: mov eax, dword ptr [esp + 0x28]
    6fe3b4: mov cl, byte ptr [eax + 0x29e]
    6fe3ba: test cl, cl
    6fe3bc: jne 0x6fe3c8
    6fe3be: mov cl, byte ptr [eax + 0x2b0]
    6fe3c4: test cl, cl
    6fe3c6: je 0x6fe3e3
    6fe3c8: fild dword ptr [esp + 0x2c]
    6fe3cc: mov ecx, dword ptr [0x8871e0]
    6fe3d2: fmul qword ptr [ecx + 0x670]
- 0x6fe400 bytes=e8fb7a0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe3d2: fmul qword ptr [ecx + 0x670]
    6fe3d8: call 0x7c5f00
    6fe3dd: mov edi, eax
    6fe3df: mov dword ptr [esp + 0x2c], edi
    6fe3e3: mov edx, dword ptr [esi]
    6fe3e5: mov ecx, esi
    6fe3e7: call dword ptr [edx + 0x400]
    6fe3ed: test al, al
    6fe3ef: je 0x6fe40b
    6fe3f1: fild dword ptr [esp + 0x2c]
    6fe3f5: mov eax, dword ptr [0x8871e0]
    6fe3fa: fmul dword ptr [eax + 0xf40]
- 0x6fe430 bytes=e8cb7a0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe407: mov dword ptr [esp + 0x2c], edi
    6fe40b: mov eax, dword ptr [esi + 0x2e4]
    6fe411: test eax, eax
    6fe413: je 0x6fe43b
    6fe415: mov edx, dword ptr [esi]
    6fe417: mov ecx, esi
    6fe419: call dword ptr [edx + 0x2c]
    6fe41c: cmp eax, 6
    6fe41f: je 0x6fe43b
    6fe421: fild dword ptr [esp + 0x2c]
    6fe425: mov eax, dword ptr [0x8871e0]
    6fe42a: fmul dword ptr [eax + 0xf4c]
- 0x6fe455 bytes=e8a67a0c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe421: fild dword ptr [esp + 0x2c]
    6fe425: mov eax, dword ptr [0x8871e0]
    6fe42a: fmul dword ptr [eax + 0xf4c]
    6fe430: call 0x7c5f00
    6fe435: mov edi, eax
    6fe437: mov dword ptr [esp + 0x2c], edi
    6fe43b: mov al, byte ptr [esi + 0x82]
    6fe441: test al, al
    6fe443: je 0x6fe460
    6fe445: fild dword ptr [esp + 0x2c]
    6fe449: mov ecx, dword ptr [0x8871e0]
    6fe44f: fmul dword ptr [ecx + 0xf58]
- 0x6fe532 bytes=e8c9790c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fe50e: sub esp, 8
    6fe511: sub ecx, edx
    6fe513: mov edx, eax
    6fe515: imul edx, eax
    6fe518: mov eax, ecx
    6fe51a: imul eax, ecx
    6fe51d: add edx, eax
    6fe51f: mov dword ptr [esp + 0x20], edx
    6fe523: fild dword ptr [esp + 0x20]
    6fe527: fstp qword ptr [esp]
    6fe52a: call 0x4cac40
    6fe52f: add esp, 8
- 0x6fe722 bytes=e8d9770c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    6fe6f1: call 0x4cac40
    6fe6f6: mov edx, dword ptr [0x8871e0]
    6fe6fc: add esp, 8
    6fe6ff: mov eax, dword ptr [edx + 0x1734]
    6fe705: fstp dword ptr [esp + 0x18]
    6fe709: push eax
    6fe70a: mov eax, dword ptr [0xa8b230]
    6fe70f: push 0
    6fe711: lea ecx, [eax + 0x218]
    6fe717: call 0x65c7e0
    6fe71c: fld dword ptr [esp + 0x18]
    6fe720: mov ebx, eax
- 0x6fe77b bytes=e880770c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe73f: mov edx, dword ptr [0xa8b230]
    6fe745: push 0x7ffffffe
    6fe74a: push 0
    6fe74c: lea ecx, [edx + 0x218]
    6fe752: mov dword ptr [esp + 0x18], eax
    6fe756: call 0x65c7e0
    6fe75b: mov dword ptr [esp + 0x18], eax
    6fe75f: fild dword ptr [esp + 0x18]
    6fe763: fmul qword ptr [0x7e3570]
    6fe769: fmul qword ptr [0x7e3cc0]
    6fe76f: fsub qword ptr [0x7e2820]
    6fe775: fmul qword ptr [0x7e2818]
- 0x6fe7c7 bytes=e834770c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fe796: fstp qword ptr [esp + 0x18]
    6fe79a: fild dword ptr [esp + 0x10]
    6fe79e: mov ebx, dword ptr [esp + 0x1c]
    6fe7a2: mov ecx, dword ptr [esp + 0x18]
    6fe7a6: push ebx
    6fe7a7: push ecx
    6fe7a8: fstp qword ptr [esp + 0x78]
    6fe7ac: fild dword ptr [esp + 0x3c]
    6fe7b0: fstp qword ptr [esp + 0xa8]
    6fe7b7: call 0x4cacb0
    6fe7bc: fmul qword ptr [esp + 0x78]
    6fe7c0: fsubr qword ptr [esp + 0xa8]
- 0x6fe7e9 bytes=e812770c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe7b7: call 0x4cacb0
    6fe7bc: fmul qword ptr [esp + 0x78]
    6fe7c0: fsubr qword ptr [esp + 0xa8]
    6fe7c7: call 0x7c5f00
    6fe7cc: mov edx, dword ptr [esp + 0x20]
    6fe7d0: push ebx
    6fe7d1: push edx
    6fe7d2: mov dword ptr [esp + 0x20], eax
    6fe7d6: call 0x4cad00
    6fe7db: fmul qword ptr [esp + 0x80]
    6fe7e2: add esp, 0x10
    6fe7e5: fiadd dword ptr [esp + 0x30]
- 0x6fe85d bytes=e89e760c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe821: mov edx, dword ptr [0xa8b230]
    6fe827: push 0x7ffffffe
    6fe82c: push 0
    6fe82e: mov dword ptr [esp + 0x20], eax
    6fe832: lea ecx, [edx + 0x218]
    6fe838: call 0x65c7e0
    6fe83d: mov dword ptr [esp + 0x10], eax
    6fe841: fild dword ptr [esp + 0x10]
    6fe845: fmul qword ptr [0x7e3570]
    6fe84b: fmul qword ptr [0x7e3cc0]
    6fe851: fsub qword ptr [0x7e2820]
    6fe857: fmul qword ptr [0x7e2818]
- 0x6fe8a9 bytes=e852760c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fe878: fstp qword ptr [esp + 0x70]
    6fe87c: fild dword ptr [esp + 0x18]
    6fe880: mov ebx, dword ptr [esp + 0x74]
    6fe884: mov ecx, dword ptr [esp + 0x70]
    6fe888: push ebx
    6fe889: push ecx
    6fe88a: fstp qword ptr [esp + 0x20]
    6fe88e: fild dword ptr [esp + 0x3c]
    6fe892: fstp qword ptr [esp + 0xa8]
    6fe899: call 0x4cacb0
    6fe89e: fmul qword ptr [esp + 0x20]
    6fe8a2: fsubr qword ptr [esp + 0xa8]
- 0x6fe8c8 bytes=e833760c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe899: call 0x4cacb0
    6fe89e: fmul qword ptr [esp + 0x20]
    6fe8a2: fsubr qword ptr [esp + 0xa8]
    6fe8a9: call 0x7c5f00
    6fe8ae: mov edx, dword ptr [esp + 0x78]
    6fe8b2: push ebx
    6fe8b3: push edx
    6fe8b4: mov dword ptr [esp + 0x20], eax
    6fe8b8: call 0x4cad00
    6fe8bd: fmul qword ptr [esp + 0x28]
    6fe8c1: add esp, 0x10
    6fe8c4: fiadd dword ptr [esp + 0x30]
- 0x6fe933 bytes=e8c8750c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fe902: fild dword ptr [esp + 0x94]
    6fe909: sub esp, 8
    6fe90c: neg eax
    6fe90e: fstp qword ptr [esp]
    6fe911: mov dword ptr [esp + 0x18], eax
    6fe915: sub esp, 8
    6fe918: fild dword ptr [esp + 0x20]
    6fe91c: fstp qword ptr [esp]
    6fe91f: call 0x4cae30
    6fe924: fsub qword ptr [0x7e2820]
    6fe92a: add esp, 0x10
    6fe92d: fmul qword ptr [0x7e2818]
- 0x6fe9d2 bytes=e829750c00 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    6fe9b2: faddp st(1)
    6fe9b4: fadd st(1)
    6fe9b6: fstp qword ptr [esp + 0x10]
    6fe9ba: mov eax, dword ptr [esp + 0x14]
    6fe9be: mov ecx, dword ptr [esp + 0x10]
    6fe9c2: fstp st(0)
    6fe9c4: fstp st(0)
    6fe9c6: push eax
    6fe9c7: push ecx
    6fe9c8: fstp st(0)
    6fe9ca: call 0x4cac40
    6fe9cf: add esp, 8
- 0x6fe9f6 bytes=e805750c00 call 0x7c5f00 形态=[none] 前序(12条):
    6fe9d7: mov ecx, dword ptr [esp + 0x28]
    6fe9db: cdq 
    6fe9dc: sub eax, edx
    6fe9de: sar eax, 1
    6fe9e0: cmp ecx, eax
    6fe9e2: jle 0x6fea04
    6fe9e4: mov edx, dword ptr [esp + 0x14]
    6fe9e8: mov eax, dword ptr [esp + 0x10]
    6fe9ec: push edx
    6fe9ed: push eax
    6fe9ee: call 0x4cac40
    6fe9f3: add esp, 8
- 0x6feb16 bytes=e8e5730c00 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    6feada: fimul dword ptr [esi + 0x43c]
    6feae0: fsub qword ptr [0x7e2820]
    6feae6: fstp qword ptr [esp + 0x74]
    6feaea: call 0x4c93d0
    6feaef: movsx ecx, word ptr [eax]
    6feaf2: sub ecx, 0x3fff
    6feaf8: mov dword ptr [esp + 0x10], ecx
    6feafc: fild dword ptr [esp + 0x10]
    6feb00: fmul qword ptr [0x7e2810]
    6feb06: fadd qword ptr [esp + 0x70]
    6feb0a: fsub qword ptr [0x7e2820]
    6feb10: fmul qword ptr [0x7e2818]
- 0x6fecf7 bytes=e804720c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6fecca: je 0x6fecd5
    6feccc: call 0x48acf0
    6fecd1: fstp qword ptr [esp + 0x70]
    6fecd5: fild dword ptr [esp + 0x98]
    6fecdc: sub esp, 8
    6fecdf: fld st(0)
    6fece1: fmul st(1)
    6fece3: fadd qword ptr [esp + 0xa8]
    6fecea: fstp qword ptr [esp]
    6feced: fstp st(0)
    6fecef: call 0x4cac40
    6fecf4: add esp, 8
- 0x6fee53 bytes=e8a8700c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    6fee1f: je 0x6fee31
    6fee21: mov dword ptr [esp + 0x18], 0
    6fee29: mov dword ptr [esp + 0x1c], 0
    6fee31: fild dword ptr [esp + 0x98]
    6fee38: sub esp, 8
    6fee3b: fld st(0)
    6fee3d: fmul st(1)
    6fee3f: fadd qword ptr [esp + 0xa8]
    6fee46: fstp qword ptr [esp]
    6fee49: fstp st(0)
    6fee4b: call 0x4cac40
    6fee50: add esp, 8
- 0x6fee9c bytes=e85f700c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6fee75: push ecx
    6fee76: fstp dword ptr [esp]
    6fee79: fild dword ptr [esp + 0x2c]
    6fee7d: push ecx
    6fee7e: fsub qword ptr [esp + 0x20]
    6fee82: fstp dword ptr [esp]
    6fee85: call 0x4cb3d0
    6fee8a: test edi, edi
    6fee8c: jge 0x6fee90
    6fee8e: fchs 
    6fee90: fsub qword ptr [0x7e2820]
    6fee96: fmul qword ptr [0x7e2818]
- 0x6feedf bytes=e81c700c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    6feeae: mov dword ptr [esp + 0x80], ecx
    6feeb5: lea ecx, [esp + 0x50]
    6feeb9: call 0x41c350
    6feebe: mov edx, dword ptr [esp + 0x64]
    6feec2: mov eax, dword ptr [esp + 0x60]
    6feec6: sub esp, 8
    6feec9: fstp qword ptr [esp]
    6feecc: push edx
    6feecd: push eax
    6feece: call 0x4cae30
    6feed3: fsub qword ptr [0x7e2820]
    6feed9: fmul qword ptr [0x7e2818]
- 0x6ff5e6 bytes=e815690c00 call 0x7c5f00 形态=[fld] 前序(12条):
    6ff5b7: call 0x6fd620
    6ff5bc: jmp 0x6ff656
    6ff5c1: push 0
    6ff5c3: push edi
    6ff5c4: mov ecx, esi
    6ff5c6: call 0x6fd620
    6ff5cb: jmp 0x6ff656
    6ff5d0: mov al, byte ptr [ebx + 0x155]
    6ff5d6: test al, al
    6ff5d8: je 0x6ff5f5
    6ff5da: mov eax, dword ptr [ebx + 0xac]
    6ff5e0: fld dword ptr [eax + 0x124]
- 0x70127f bytes=e87c4c0c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    701255: fild dword ptr [esp + 8]
    701259: fmul qword ptr [esp + 0x10]
    70125d: fld qword ptr [edx + 0x1848]
    701263: fld st(1)
    701265: fcompp 
    701267: fnstsw ax
    701269: test ah, 1
    70126c: jne 0x701276
    70126e: fstp st(0)
    701270: fld qword ptr [edx + 0x1848]
    701276: imul ecx, dword ptr [0xb0eb34]
    70127d: mov esi, ecx
- 0x7012a9 bytes=e8524c0c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    701284: shl eax, 8
    701287: mov ecx, eax
    701289: mov edx, esi
    70128b: imul ecx, eax
    70128e: imul edx, esi
    701291: add ecx, edx
    701293: sub esp, 8
    701296: mov dword ptr [esp + 0x10], ecx
    70129a: fild dword ptr [esp + 0x10]
    70129e: fstp qword ptr [esp]
    7012a1: call 0x4cac40
    7012a6: add esp, 8
- 0x701961 bytes=e89a450c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    701931: test al, al
    701933: jne 0x701a3b
    701939: fild dword ptr [esp + 0x14]
    70193d: mov eax, dword ptr [esi]
    70193f: mov ecx, esi
    701941: fstp qword ptr [esp + 0x14]
    701945: call dword ptr [eax + 0x84]
    70194b: mov ecx, dword ptr [esi + 0x21c]
    701951: push eax
    701952: call 0x50bd30
    701957: fmul qword ptr [esi + 0x158]
    70195d: fdivr qword ptr [esp + 0x14]
- 0x7019d1 bytes=e82a450c00 call 0x7c5f00 形态=[none] 前序(12条):
    7019a7: call 0x750010
    7019ac: test al, al
    7019ae: je 0x7019d8
    7019b0: mov al, byte ptr [ebp + 0x29d]
    7019b6: test al, al
    7019b8: jne 0x7019c4
    7019ba: mov al, byte ptr [ebp + 0x2af]
    7019c0: test al, al
    7019c2: je 0x7019d8
    7019c4: fild dword ptr [ebx]
    7019c6: mov eax, dword ptr [0x8871e0]
    7019cb: fdiv qword ptr [eax + 0x688]
- 0x701b47 bytes=e8b4430c00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    701b11: call dword ptr [eax + 0x84]
    701b17: fld dword ptr [eax + 0x6b4]
    701b1d: fmul qword ptr [esp + 0x14]
    701b21: mov edx, dword ptr [esi]
    701b23: mov ecx, esi
    701b25: fstp qword ptr [esp + 0x14]
    701b29: fild dword ptr [esi + 0x2fc]
    701b2f: fstp qword ptr [esp + 0x24]
    701b33: call dword ptr [edx + 0x84]
    701b39: fild dword ptr [eax + 0x684]
    701b3f: fmul qword ptr [esp + 0x14]
    701b43: fsubr qword ptr [esp + 0x24]
- 0x701e5c bytes=e89f400c00 call 0x7c5f00 形态=[fstp] 前序(12条):
    701e2c: mov ecx, esi
    701e2e: fstp qword ptr [esp + 0x18]
    701e32: call dword ptr [eax + 0x84]
    701e38: fild dword ptr [eax + 0xa0]
    701e3e: mov edx, dword ptr [edi]
    701e40: mov ecx, edi
    701e42: fdivr qword ptr [esp + 0x18]
    701e46: fstp qword ptr [esp + 0x28]
    701e4a: call dword ptr [edx + 0xac]
    701e50: mov dword ptr [esp + 0x18], eax
    701e54: fild dword ptr [esp + 0x18]
    701e58: fmul qword ptr [esp + 0x28]
- 0x701eee bytes=e80d400c00 call 0x7c5f00 形态=[fld] 前序(12条):
    701eba: and edi, esi
    701ebc: mov eax, dword ptr [edi + 0x520]
    701ec2: mov cl, byte ptr [eax + 0x1551]
    701ec8: test cl, cl
    701eca: je 0x701fa2
    701ed0: mov ecx, dword ptr [ebp + 0x134]
    701ed6: mov dword ptr [esp + 0x14], ecx
    701eda: fild dword ptr [esp + 0x14]
    701ede: fld dword ptr [ebp + 0x138]
    701ee4: fmul st(1)
    701ee6: fsub st(1)
    701ee8: fld dword ptr [ebp + 0x124]
- 0x701f09 bytes=e8f23f0c00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    701eda: fild dword ptr [esp + 0x14]
    701ede: fld dword ptr [ebp + 0x138]
    701ee4: fmul st(1)
    701ee6: fsub st(1)
    701ee8: fld dword ptr [ebp + 0x124]
    701eee: call 0x7c5f00
    701ef3: shl eax, 8
    701ef6: mov dword ptr [esp + 0x14], eax
    701efa: fild dword ptr [esp + 0x14]
    701efe: fdivp st(1)
    701f00: fimul dword ptr [esp + 0xcc]
    701f07: fadd st(1)
- 0x702af9 bytes=e802340c00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    702adc: fld st(2)
    702ade: fmul st(3)
    702ae0: faddp st(1)
    702ae2: fld st(3)
    702ae4: fmul st(4)
    702ae6: faddp st(1)
    702ae8: fstp qword ptr [esp]
    702aeb: fstp st(0)
    702aed: fstp st(0)
    702aef: fstp st(0)
    702af1: call 0x4cac40
    702af6: add esp, 8
- 0x703a8f bytes=e86c240c00 call 0x7c5f00 形态=[none] 前序(12条):
    703a5b: mov eax, 3
    703a60: pop esi
    703a61: add esp, 0xc
    703a64: ret 8
    703a67: mov eax, dword ptr [esi + 0x224]
    703a6d: test eax, eax
    703a6f: mov dword ptr [esp + 0x1c], eax
    703a73: jle 0x703b04
    703a79: fild dword ptr [esp + 0x1c]
    703a7d: mov edx, dword ptr [0x8871e0]
    703a83: fidiv dword ptr [edx + 0x628]
    703a89: fmul qword ptr [0x7e1710]
- 0x705114 bytes=e8e70d0c00 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7050ea: and edx, 0x1f
    7050ed: add eax, edx
    7050ef: sar eax, 5
    7050f2: fmul qword ptr [0x7f4e40]
    7050f8: mov dword ptr [esp + 0x20], eax
    7050fc: fild dword ptr [esp + 0x20]
    705100: fld st(1)
    705102: fmul st(2)
    705104: fchs 
    705106: fadd qword ptr [0x7e1718]
    70510c: fmul qword ptr [0x7ec050]
    705112: faddp st(1)
- 0x7071b5 bytes=e846ed0b00 call 0x7c5f00 形态=[fld] 前序(12条):
    707192: mov ecx, ebp
    707194: call dword ptr [eax + 0x1e4]
    70719a: mov esi, eax
    70719c: xor edx, edx
    70719e: test bl, 8
    7071a1: je 0x7071cb
    7071a3: mov ecx, dword ptr [ebp + 4]
    7071a6: lea eax, [ebp + 4]
    7071a9: push eax
    7071aa: call dword ptr [ecx + 0x10]
    7071ad: fld dword ptr [ebp + 0x24c]
    7071b3: mov edi, eax
- 0x707536 bytes=e8c5e90b00 call 0x7c5f00 形态=[fld] 前序(12条):
    70750c: mov ecx, eax
    70750e: call 0x490e50
    707513: test bl, 8
    707516: mov dword ptr [esp + 0x70], eax
    70751a: mov dword ptr [esp + 0x64], 0
    707522: je 0x707549
    707524: mov ecx, dword ptr [edi + 4]
    707527: lea eax, [edi + 4]
    70752a: push eax
    70752b: call dword ptr [ecx + 0x10]
    70752e: fld dword ptr [edi + 0x24c]
    707534: mov ebx, eax
- 0x708795 bytes=e866d70b00 call 0x7c5f00 形态=[fld] 前序(12条):
    708764: cmp eax, ecx
    708766: jle 0x7087ac
    708768: mov ebx, dword ptr [esp + 0x88]
    70876f: mov dl, byte ptr [ebx + 0x14]
    708772: shr dl, 2
    708775: and dl, 1
    708778: mov byte ptr [esp + 0x13], dl
    70877c: je 0x7087ac
    70877e: mov eax, dword ptr [0x8871e0]
    708783: mov esi, dword ptr [0xa8ed84]
    708789: fld qword ptr [eax + 0x14d8]
    70878f: fmul qword ptr [0x7e27f8]
- 0x708d25 bytes=e8d6d10b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    708cfa: mov ecx, esi
    708cfc: fstp qword ptr [esp + 0x10]
    708d00: call dword ptr [edx + 0x84]
    708d06: mov edx, dword ptr [eax]
    708d08: mov ecx, eax
    708d0a: call dword ptr [edx + 0x74]
    708d0d: mov dword ptr [esp + 4], eax
    708d11: fild dword ptr [esp + 4]
    708d15: fld qword ptr [esp + 8]
    708d19: fdiv qword ptr [esp + 0x10]
    708d1d: fmulp st(1)
    708d1f: fadd qword ptr [0x7e1738]
- 0x709eac bytes=e84fc00b00 call 0x7c5f00 形态=[fld] 前序(12条):
    709e82: test ebx, ebx
    709e84: je 0x709f50
    709e8a: mov edx, dword ptr [ebx]
    709e8c: mov ecx, ebx
    709e8e: call dword ptr [edx + 0x2c]
    709e91: cmp eax, 0xf
    709e94: jne 0x709edf
    709e96: mov eax, dword ptr [ebx]
    709e98: mov ecx, ebx
    709e9a: call dword ptr [eax + 0x84]
    709ea0: fld qword ptr [eax + 0x380]
    709ea6: fsub qword ptr [0x7e1718]
- 0x709f01 bytes=e8fabf0b00 call 0x7c5f00 形态=[fld] 前序(12条):
    709eda: mov dword ptr [ecx + edi*4], eax
    709edd: jmp 0x709f37
    709edf: mov edx, dword ptr [ebx]
    709ee1: mov ecx, ebx
    709ee3: call dword ptr [edx + 0x2c]
    709ee6: cmp eax, 1
    709ee9: jne 0x709f2c
    709eeb: mov eax, dword ptr [ebx]
    709eed: mov ecx, ebx
    709eef: call dword ptr [eax + 0x84]
    709ef5: fld qword ptr [eax + 0x380]
    709efb: fsub qword ptr [0x7e1718]
- 0x70a267 bytes=e894bc0b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    70a234: mov eax, dword ptr [ebp]
    70a237: mov ecx, ebp
    70a239: fstp qword ptr [esp + 0x40]
    70a23d: fld dword ptr [esp + 0x2c]
    70a241: fadd dword ptr [esp + 0x28]
    70a245: fadd dword ptr [esp + 0x24]
    70a249: fstp qword ptr [esp + 0x2c]
    70a24d: call dword ptr [eax + 0x84]
    70a253: fild dword ptr [eax + 0x800]
    70a259: fdivr qword ptr [esp + 0x2c]
    70a25d: fmul qword ptr [esp + 0x40]
    70a261: fadd qword ptr [0x7e1738]
- 0x70a297 bytes=e864bc0b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    70a261: fadd qword ptr [0x7e1738]
    70a267: call 0x7c5f00
    70a26c: fld dword ptr [esp + 0x20]
    70a270: mov edx, dword ptr [ebp]
    70a273: mov ecx, ebp
    70a275: fstp qword ptr [esp + 0x2c]
    70a279: mov dword ptr [esp + 0x24], eax
    70a27d: call dword ptr [edx + 0x84]
    70a283: fild dword ptr [eax + 0x800]
    70a289: fdivr qword ptr [esp + 0x2c]
    70a28d: fmul qword ptr [esp + 0x40]
    70a291: fadd qword ptr [0x7e1738]
- 0x70ae64 bytes=e897b00b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    70ae35: mov eax, dword ptr [esi]
    70ae37: push ebx
    70ae38: push ebp
    70ae39: mov ecx, esi
    70ae3b: call dword ptr [eax + 0x84]
    70ae41: movsx ecx, byte ptr [esi + 0x420]
    70ae48: fild dword ptr [eax + 0x5e8]
    70ae4e: mov dword ptr [esp + 0x10], ecx
    70ae52: fild dword ptr [esp + 0x10]
    70ae56: fmul qword ptr [0x7e3808]
    70ae5c: fadd qword ptr [0x7e1718]
    70ae62: fmulp st(1)
- 0x70aeec bytes=e80fb00b00 call 0x7c5f00 形态=[fld] 前序(12条):
    70aebd: jne 0x70aec9
    70aebf: mov al, byte ptr [ebp + 0x2b3]
    70aec5: test al, al
    70aec7: je 0x70aef5
    70aec9: mov ecx, dword ptr [0x8871e0]
    70aecf: fld qword ptr [ecx + 0x680]
    70aed5: fcomp qword ptr [0x7e2800]
    70aedb: fnstsw ax
    70aedd: test ah, 0x40
    70aee0: jne 0x70aef5
    70aee2: fild dword ptr [esp + 0x10]
    70aee6: fmul qword ptr [ecx + 0x680]
- 0x70b00b bytes=e8f0ae0b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    70afd7: mov byte ptr [esi + 0x420], al
    70afdd: mov eax, dword ptr [esi]
    70afdf: push ebp
    70afe0: mov ecx, esi
    70afe2: call dword ptr [eax + 0x84]
    70afe8: movsx ecx, byte ptr [esi + 0x420]
    70afef: fild dword ptr [eax + 0x5e8]
    70aff5: mov dword ptr [esp + 0x10], ecx
    70aff9: fild dword ptr [esp + 0x10]
    70affd: fmul qword ptr [0x7e3808]
    70b003: fadd qword ptr [0x7e1718]
    70b009: fmulp st(1)
- 0x70b09f bytes=e85cae0b00 call 0x7c5f00 形态=[fld] 前序(12条):
    70b070: jne 0x70b07c
    70b072: mov cl, byte ptr [eax + 0x2b3]
    70b078: test cl, cl
    70b07a: je 0x70b0a6
    70b07c: mov ecx, dword ptr [0x8871e0]
    70b082: fld qword ptr [ecx + 0x680]
    70b088: fcomp qword ptr [0x7e2800]
    70b08e: fnstsw ax
    70b090: test ah, 0x40
    70b093: jne 0x70b0a6
    70b095: fild dword ptr [esp + 0x14]
    70b099: fmul qword ptr [ecx + 0x680]
- 0x70bdac bytes=e84fa10b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    70bd7c: test ecx, ecx
    70bd7e: je 0x70be29
    70bd84: fild dword ptr [esp + 0x10]
    70bd88: mov eax, dword ptr [esp + 0x10]
    70bd8c: push eax
    70bd8d: fstp qword ptr [esp + 0x24]
    70bd91: call 0x773070
    70bd96: mov dword ptr [esp + 0x10], eax
    70bd9a: fild dword ptr [esp + 0x10]
    70bd9e: fmul qword ptr [0x7f4e80]
    70bda4: fdivr qword ptr [esp + 0x20]
    70bda8: fimul dword ptr [esp + 0x18]
- 0x70be07 bytes=e8f4a00b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    70bddc: fstp qword ptr [esp + 0x18]
    70bde0: fild dword ptr [esp + 0x10]
    70bde4: mov esi, dword ptr [esp + 0x1c]
    70bde8: mov ebx, dword ptr [esp + 0x18]
    70bdec: push esi
    70bded: push ebx
    70bdee: fstp qword ptr [esp + 0x18]
    70bdf2: fild dword ptr [esp + 0x40]
    70bdf6: fstp qword ptr [esp + 0x30]
    70bdfa: call 0x4cacb0
    70bdff: fmul qword ptr [esp + 0x18]
    70be03: fsubr qword ptr [esp + 0x30]
- 0x70be20 bytes=e8dba00b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    70bdf6: fstp qword ptr [esp + 0x30]
    70bdfa: call 0x4cacb0
    70bdff: fmul qword ptr [esp + 0x18]
    70be03: fsubr qword ptr [esp + 0x30]
    70be07: call 0x7c5f00
    70be0c: push esi
    70be0d: push ebx
    70be0e: mov ebp, eax
    70be10: call 0x4cad00
    70be15: fmul qword ptr [esp + 0x20]
    70be19: add esp, 0x10
    70be1c: fiadd dword ptr [esp + 0x34]
- 0x70be66 bytes=e895a00b00 call 0x7c5f00 形态=[fld] 前序(12条):
    70be4d: nop 
    70be4e: nop 
    70be4f: nop 
    70be50: push esi
    70be51: mov esi, ecx
    70be53: mov ecx, dword ptr [esi + 4]
    70be56: push edi
    70be57: lea eax, [esi + 4]
    70be5a: push eax
    70be5b: call dword ptr [ecx + 0x10]
    70be5e: fld dword ptr [esi + 0x24c]
    70be64: mov edi, eax
- 0x70bf0a bytes=e8f19f0b00 call 0x7c5f00 形态=[fld] 前序(12条):
    70bee7: jne 0x70bef9
    70bee9: mov al, byte ptr [edi + 0x2b7]
    70beef: test al, al
    70bef1: jne 0x70bef9
    70bef3: pop edi
    70bef4: pop esi
    70bef5: xor al, al
    70bef7: pop ebx
    70bef8: ret 
    70bef9: mov eax, dword ptr [0x8871e0]
    70befe: fld qword ptr [eax + 0x16e0]
    70bf04: fmul qword ptr [0x7e27f8]
- 0x70d01c bytes=e8df8e0b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    70cfff: fld st(2)
    70d001: fmul st(3)
    70d003: faddp st(1)
    70d005: fld st(3)
    70d007: fmul st(4)
    70d009: faddp st(1)
    70d00b: fstp qword ptr [esp]
    70d00e: fstp st(0)
    70d010: fstp st(0)
    70d012: fstp st(0)
    70d014: call 0x4cac40
    70d019: add esp, 8
- 0x70d08f bytes=e86c8e0b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    70d072: fld st(2)
    70d074: fmul st(3)
    70d076: faddp st(1)
    70d078: fld st(3)
    70d07a: fmul st(4)
    70d07c: faddp st(1)
    70d07e: fstp qword ptr [esp]
    70d081: fstp st(0)
    70d083: fstp st(0)
    70d085: fstp st(0)
    70d087: call 0x4cac40
    70d08c: add esp, 8
- 0x70d655 bytes=e8a6880b00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    70d635: sub esp, 8
    70d638: mov dword ptr [esp + 0x1c], esi
    70d63c: fld st(0)
    70d63e: fmul st(1)
    70d640: fld st(2)
    70d642: fmul st(3)
    70d644: faddp st(1)
    70d646: fstp qword ptr [esp]
    70d649: fstp st(0)
    70d64b: fstp st(0)
    70d64d: call 0x4cac40
    70d652: add esp, 8
- 0x70d6f7 bytes=e804880b00 call 0x7c5f00 形态=[none] 前序(12条):
    70d6ce: je 0x70d6fe
    70d6d0: cmp dword ptr [eax], 0
    70d6d3: je 0x70d6fe
    70d6d5: mov eax, dword ptr [esi]
    70d6d7: mov ecx, esi
    70d6d9: call dword ptr [eax + 0x3f4]
    70d6df: mov edx, dword ptr [esi]
    70d6e1: mov edi, dword ptr [eax]
    70d6e3: mov ecx, esi
    70d6e5: call dword ptr [edx + 0x84]
    70d6eb: fild dword ptr [edi + 0xa4]
    70d6f1: fmul dword ptr [eax + 0xd1c]
- 0x70d71f bytes=e8dc870b00 call 0x7c5f00 形态=[none] 前序(12条):
    70d6e5: call dword ptr [edx + 0x84]
    70d6eb: fild dword ptr [edi + 0xa4]
    70d6f1: fmul dword ptr [eax + 0xd1c]
    70d6f7: call 0x7c5f00
    70d6fc: jmp 0x70d724
    70d6fe: mov eax, dword ptr [0x8871e0]
    70d703: mov edx, dword ptr [esi]
    70d705: mov ecx, esi
    70d707: mov edi, dword ptr [eax + 0xfdc]
    70d70d: call dword ptr [edx + 0x84]
    70d713: fild dword ptr [eax + 0xa0]
    70d719: fmul qword ptr [0x7e1738]
- 0x7109d6 bytes=e825550b00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7109ac: nop 
    7109ad: nop 
    7109ae: nop 
    7109af: nop 
    7109b0: fld qword ptr [0xb0eb40]
    7109b6: fsub qword ptr [0xb0eb68]
    7109bc: sub esp, 8
    7109bf: fstp qword ptr [esp]
    7109c2: call 0x4cad50
    7109c7: fmul qword ptr [0xb0eb60]
    7109cd: add esp, 8
    7109d0: fmul qword ptr [0x7e1738]
- 0x710a6b bytes=e890540b00 call 0x7c5f00 形态=[fadd] 前序(12条):
    710a48: add esp, 0xc
    710a4b: ret 
    710a4c: nop 
    710a4d: nop 
    710a4e: nop 
    710a4f: nop 
    710a50: push ecx
    710a51: mov eax, dword ptr [0xb0ebb8]
    710a56: lea ecx, [eax*4]
    710a5d: mov dword ptr [esp], ecx
    710a61: fild dword ptr [esp]
    710a65: fadd qword ptr [0x7e1738]
- 0x711f41 bytes=e8ba3f0b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    711f17: fstp dword ptr [esp + 0xc]
    711f1b: push esi
    711f1c: mov ecx, edi
    711f1e: call 0x50beb0
    711f23: mov eax, dword ptr [esi]
    711f25: mov ecx, esi
    711f27: fstp dword ptr [esp + 8]
    711f2b: call dword ptr [eax + 0xac]
    711f31: mov dword ptr [esp + 0x14], eax
    711f35: fild dword ptr [esp + 0x14]
    711f39: fmul dword ptr [esp + 8]
    711f3d: fmul dword ptr [esp + 0xc]
- 0x711fc0 bytes=e83b3f0b00 call 0x7c5f00 形态=[fstp] 前序(12条):
    711f95: call 0x50bdf0
    711f9a: fstp dword ptr [esp + 0x18]
    711f9e: push esi
    711f9f: mov ecx, edi
    711fa1: call 0x50beb0
    711fa6: mov eax, dword ptr [esi + 0x614]
    711fac: fstp dword ptr [esp + 0xc]
    711fb0: test eax, eax
    711fb2: mov dword ptr [esp + 0x14], eax
    711fb6: je 0x711fcd
    711fb8: fild dword ptr [esp + 0x14]
    711fbc: fmul dword ptr [esp + 0x18]
- 0x711fe7 bytes=e8143f0b00 call 0x7c5f00 形态=[none] 前序(12条):
    711fc0: call 0x7c5f00
    711fc5: pop edi
    711fc6: pop esi
    711fc7: add esp, 8
    711fca: ret 8
    711fcd: mov edx, dword ptr [esi]
    711fcf: mov ecx, esi
    711fd1: call dword ptr [edx + 0xac]
    711fd7: mov dword ptr [esp + 0x14], eax
    711fdb: fild dword ptr [esp + 0x14]
    711fdf: fmul dword ptr [esp + 0xc]
    711fe3: fmul dword ptr [esp + 0x18]
- 0x712005 bytes=e8f63e0b00 call 0x7c5f00 形态=[none] 前序(12条):
    711fdb: fild dword ptr [esp + 0x14]
    711fdf: fmul dword ptr [esp + 0xc]
    711fe3: fmul dword ptr [esp + 0x18]
    711fe7: call 0x7c5f00
    711fec: mov esi, eax
    711fee: mov ecx, edi
    711ff0: mov dword ptr [esp + 0x18], esi
    711ff4: call 0x50b730
    711ff9: test al, al
    711ffb: je 0x71200c
    711ffd: fild dword ptr [esp + 0x18]
    712001: fmul dword ptr [esp + 8]
- 0x71202c bytes=e8cf3e0b00 call 0x7c5f00 形态=[none] 前序(12条):
    71200a: mov esi, eax
    71200c: mov eax, esi
    71200e: pop edi
    71200f: pop esi
    712010: add esp, 8
    712013: ret 8
    712016: mov eax, dword ptr [esi]
    712018: mov ecx, esi
    71201a: call dword ptr [eax + 0xac]
    712020: mov dword ptr [esp + 0x18], eax
    712024: fild dword ptr [esp + 0x18]
    712028: fmul dword ptr [esp + 8]
- 0x712107 bytes=e8f43d0b00 call 0x7c5f00 形态=[none] 前序(12条):
    7120dd: mov ecx, dword ptr [0x8871e0]
    7120e3: mov edi, eax
    7120e5: mov eax, dword ptr [esi + 0xa0]
    7120eb: cdq 
    7120ec: idiv dword ptr [ecx + 0x16cc]
    7120f2: mov esi, eax
    7120f4: mov eax, edi
    7120f6: cdq 
    7120f7: idiv esi
    7120f9: mov dword ptr [esp + 8], eax
    7120fd: fild dword ptr [esp + 8]
    712101: fmul qword ptr [ecx + 0x16d0]
- 0x717944 bytes=e8b7e50a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    717921: fild dword ptr [esp + 0x18]
    717925: mov ebx, edx
    717927: mov ebp, ecx
    717929: sub edi, eax
    71792b: fld st(0)
    71792d: fmul st(1)
    71792f: fadd st(0), st(0)
    717931: fstp qword ptr [esp]
    717934: fstp st(0)
    717936: call 0x4cac40
    71793b: fmul qword ptr [0x7f4fc0]
    717941: add esp, 8
- 0x717ee6 bytes=e815e00a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    717ebc: nop 
    717ebd: nop 
    717ebe: nop 
    717ebf: nop 
    717ec0: fld qword ptr [0xb0ebc0]
    717ec6: fsub qword ptr [0xb0ebe8]
    717ecc: sub esp, 8
    717ecf: fstp qword ptr [esp]
    717ed2: call 0x4cad50
    717ed7: fmul qword ptr [0xb0ebe0]
    717edd: add esp, 8
    717ee0: fmul qword ptr [0x7e1738]
- 0x717f7b bytes=e880df0a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    717f58: add esp, 0xc
    717f5b: ret 
    717f5c: nop 
    717f5d: nop 
    717f5e: nop 
    717f5f: nop 
    717f60: push ecx
    717f61: mov eax, dword ptr [0xb0ec38]
    717f66: lea ecx, [eax*4]
    717f6d: mov dword ptr [esp], ecx
    717f71: fild dword ptr [esp]
    717f75: fadd qword ptr [0x7e1738]
- 0x7194a7 bytes=e854ca0a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    71948a: fld st(2)
    71948c: fmul st(3)
    71948e: faddp st(1)
    719490: fld st(3)
    719492: fmul st(4)
    719494: faddp st(1)
    719496: fstp qword ptr [esp]
    719499: fstp st(0)
    71949b: fstp st(0)
    71949d: fstp st(0)
    71949f: call 0x4cac40
    7194a4: add esp, 8
- 0x71a2b6 bytes=e845bc0a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    71a28c: nop 
    71a28d: nop 
    71a28e: nop 
    71a28f: nop 
    71a290: fld qword ptr [0xb0ec40]
    71a296: fsub qword ptr [0xb0ec80]
    71a29c: sub esp, 8
    71a29f: fstp qword ptr [esp]
    71a2a2: call 0x4cad50
    71a2a7: fmul qword ptr [0xb0ec78]
    71a2ad: add esp, 8
    71a2b0: fmul qword ptr [0x7e1738]
- 0x71a34b bytes=e8b0bb0a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    71a328: add esp, 0xc
    71a32b: ret 
    71a32c: nop 
    71a32d: nop 
    71a32e: nop 
    71a32f: nop 
    71a330: push ecx
    71a331: mov eax, dword ptr [0xb0ecd0]
    71a336: lea ecx, [eax*4]
    71a33d: mov dword ptr [esp], ecx
    71a341: fild dword ptr [esp]
    71a345: fadd qword ptr [0x7e1738]
- 0x71a827 bytes=e8d4b60a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    71a80a: fld st(2)
    71a80c: fmul st(3)
    71a80e: faddp st(1)
    71a810: fld st(3)
    71a812: fmul st(4)
    71a814: faddp st(1)
    71a816: fstp qword ptr [esp]
    71a819: fstp st(0)
    71a81b: fstp st(0)
    71a81d: fstp st(0)
    71a81f: call 0x4cac40
    71a824: add esp, 8
- 0x71b696 bytes=e865a80a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    71b66c: nop 
    71b66d: nop 
    71b66e: nop 
    71b66f: nop 
    71b670: fld qword ptr [0xb0ecd8]
    71b676: fsub qword ptr [0xb0ed00]
    71b67c: sub esp, 8
    71b67f: fstp qword ptr [esp]
    71b682: call 0x4cad50
    71b687: fmul qword ptr [0xb0ecf8]
    71b68d: add esp, 8
    71b690: fmul qword ptr [0x7e1738]
- 0x71b72b bytes=e8d0a70a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    71b708: add esp, 0xc
    71b70b: ret 
    71b70c: nop 
    71b70d: nop 
    71b70e: nop 
    71b70f: nop 
    71b710: push ecx
    71b711: mov eax, dword ptr [0xb0ed50]
    71b716: lea ecx, [eax*4]
    71b71d: mov dword ptr [esp], ecx
    71b721: fild dword ptr [esp]
    71b725: fadd qword ptr [0x7e1738]
- 0x71d486 bytes=e8758a0a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    71d45c: nop 
    71d45d: nop 
    71d45e: nop 
    71d45f: nop 
    71d460: fld qword ptr [0xb0ed58]
    71d466: fsub qword ptr [0xb0ed88]
    71d46c: sub esp, 8
    71d46f: fstp qword ptr [esp]
    71d472: call 0x4cad50
    71d477: fmul qword ptr [0xb0ed80]
    71d47d: add esp, 8
    71d480: fmul qword ptr [0x7e1738]
- 0x71d51b bytes=e8e0890a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    71d4f8: add esp, 0xc
    71d4fb: ret 
    71d4fc: nop 
    71d4fd: nop 
    71d4fe: nop 
    71d4ff: nop 
    71d500: push ecx
    71d501: mov eax, dword ptr [0xb0f148]
    71d506: lea ecx, [eax*4]
    71d50d: mov dword ptr [esp], ecx
    71d511: fild dword ptr [esp]
    71d515: fadd qword ptr [0x7e1738]
- 0x71e506 bytes=e8f5790a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    71e4dc: nop 
    71e4dd: nop 
    71e4de: nop 
    71e4df: nop 
    71e4e0: fld qword ptr [0xb0f150]
    71e4e6: fsub qword ptr [0xb0f178]
    71e4ec: sub esp, 8
    71e4ef: fstp qword ptr [esp]
    71e4f2: call 0x4cad50
    71e4f7: fmul qword ptr [0xb0f170]
    71e4fd: add esp, 8
    71e500: fmul qword ptr [0x7e1738]
- 0x71e59b bytes=e860790a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    71e578: add esp, 0xc
    71e57b: ret 
    71e57c: nop 
    71e57d: nop 
    71e57e: nop 
    71e57f: nop 
    71e580: push ecx
    71e581: mov eax, dword ptr [0xb0f1e0]
    71e586: lea ecx, [eax*4]
    71e58d: mov dword ptr [esp], ecx
    71e591: fild dword ptr [esp]
    71e595: fadd qword ptr [0x7e1738]
- 0x71ee40 bytes=e8bb700a00 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    71ee23: fld st(2)
    71ee25: fmul st(3)
    71ee27: faddp st(1)
    71ee29: fld st(3)
    71ee2b: fmul st(4)
    71ee2d: faddp st(1)
    71ee2f: fstp qword ptr [esp]
    71ee32: fstp st(0)
    71ee34: fstp st(0)
    71ee36: fstp st(0)
    71ee38: call 0x4cac40
    71ee3d: add esp, 8
- 0x720326 bytes=e8d55b0a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7202fc: nop 
    7202fd: nop 
    7202fe: nop 
    7202ff: nop 
    720300: fld qword ptr [0xb0f3f8]
    720306: fsub qword ptr [0xb0f420]
    72030c: sub esp, 8
    72030f: fstp qword ptr [esp]
    720312: call 0x4cad50
    720317: fmul qword ptr [0xb0f418]
    72031d: add esp, 8
    720320: fmul qword ptr [0x7e1738]
- 0x7203bb bytes=e8405b0a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    720398: add esp, 0xc
    72039b: ret 
    72039c: nop 
    72039d: nop 
    72039e: nop 
    72039f: nop 
    7203a0: push ecx
    7203a1: mov eax, dword ptr [0xb0f470]
    7203a6: lea ecx, [eax*4]
    7203ad: mov dword ptr [esp], ecx
    7203b1: fild dword ptr [esp]
    7203b5: fadd qword ptr [0x7e1738]
- 0x720e67 bytes=e894500a00 call 0x7c5f00 形态=[fld] 前序(12条):
    720e43: ret 4
    720e46: mov eax, 0x889f64
    720e4b: ret 4
    720e4e: nop 
    720e4f: nop 
    720e50: mov eax, dword ptr [esp + 4]
    720e54: mov edx, dword ptr [ecx + 0x24]
    720e57: cmp eax, edx
    720e59: jae 0x720e6f
    720e5b: mov ecx, dword ptr [ecx + 0x18]
    720e5e: mov edx, dword ptr [ecx + eax*4]
    720e61: fld dword ptr [edx + 0x284]
- 0x721526 bytes=e8d5490a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7214fc: nop 
    7214fd: nop 
    7214fe: nop 
    7214ff: nop 
    721500: fld qword ptr [0xb0f478]
    721506: fsub qword ptr [0xb0f4a0]
    72150c: sub esp, 8
    72150f: fstp qword ptr [esp]
    721512: call 0x4cad50
    721517: fmul qword ptr [0xb0f498]
    72151d: add esp, 8
    721520: fmul qword ptr [0x7e1738]
- 0x7215bb bytes=e840490a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    721598: add esp, 0xc
    72159b: ret 
    72159c: nop 
    72159d: nop 
    72159e: nop 
    72159f: nop 
    7215a0: push ecx
    7215a1: mov eax, dword ptr [0xb0f510]
    7215a6: lea ecx, [eax*4]
    7215ad: mov dword ptr [esp], ecx
    7215b1: fild dword ptr [esp]
    7215b5: fadd qword ptr [0x7e1738]
- 0x72248a bytes=e8713a0a00 call 0x7c5f00 形态=[fld] 前序(12条):
    722455: je 0x72275f
    72245b: mov eax, dword ptr [eax]
    72245d: test eax, eax
    72245f: mov dword ptr [esp + 0x10], eax
    722463: je 0x72275f
    722469: fld qword ptr [ebx + 0xa0]
    72246f: fcomp qword ptr [0x7e3810]
    722475: fnstsw ax
    722477: test ah, 0x41
    72247a: jne 0x72275f
    722480: fild dword ptr [esp + 0x10]
    722484: fmul qword ptr [ebx + 0xa0]
- 0x722cce bytes=e82d320a00 call 0x7c5f00 形态=[fld] 前序(12条):
    722c99: call 0x722f00
    722c9e: mov edx, dword ptr [0xa8b230]
    722ca4: test byte ptr [edx], 0x40
    722ca7: je 0x722cb1
    722ca9: fld qword ptr [0x7e5138]
    722caf: jmp 0x722cb7
    722cb1: fld qword ptr [0x7e1718]
    722cb7: mov ebx, dword ptr [0xb0f4ec]
    722cbd: mov edi, dword ptr [0xa8ed84]
    722cc3: mov eax, dword ptr [ebx + esi*4]
    722cc6: fild dword ptr [eax + 0xa8]
    722ccc: fmul st(1)
- 0x722f46 bytes=e8b52f0a00 call 0x7c5f00 形态=[fld] 前序(12条):
    722f11: je 0x72324e
    722f17: mov eax, dword ptr [eax]
    722f19: test eax, eax
    722f1b: mov dword ptr [esp + 0x18], eax
    722f1f: je 0x72324e
    722f25: fld qword ptr [esi + 0xb0]
    722f2b: fcomp qword ptr [0x7e3810]
    722f31: fnstsw ax
    722f33: test ah, 0x41
    722f36: jne 0x72324e
    722f3c: fild dword ptr [esp + 0x18]
    722f40: fmul qword ptr [esi + 0xb0]
- 0x723b86 bytes=e875230a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    723b5c: nop 
    723b5d: nop 
    723b5e: nop 
    723b5f: nop 
    723b60: fld qword ptr [0xb0f518]
    723b66: fsub qword ptr [0xb0f540]
    723b6c: sub esp, 8
    723b6f: fstp qword ptr [esp]
    723b72: call 0x4cad50
    723b77: fmul qword ptr [0xb0f538]
    723b7d: add esp, 8
    723b80: fmul qword ptr [0x7e1738]
- 0x723c1b bytes=e8e0220a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    723bf8: add esp, 0xc
    723bfb: ret 
    723bfc: nop 
    723bfd: nop 
    723bfe: nop 
    723bff: nop 
    723c00: push ecx
    723c01: mov eax, dword ptr [0xb0f590]
    723c06: lea ecx, [eax*4]
    723c0d: mov dword ptr [esp], ecx
    723c11: fild dword ptr [esp]
    723c15: fadd qword ptr [0x7e1738]
- 0x7251b6 bytes=e8450d0a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    72518c: nop 
    72518d: nop 
    72518e: nop 
    72518f: nop 
    725190: fld qword ptr [0xb0f5d0]
    725196: fsub qword ptr [0xb0f688]
    72519c: sub esp, 8
    72519f: fstp qword ptr [esp]
    7251a2: call 0x4cad50
    7251a7: fmul qword ptr [0xb0f638]
    7251ad: add esp, 8
    7251b0: fmul qword ptr [0x7e1738]
- 0x72524b bytes=e8b00c0a00 call 0x7c5f00 形态=[fadd] 前序(12条):
    725228: add esp, 0xc
    72522b: ret 
    72522c: nop 
    72522d: nop 
    72522e: nop 
    72522f: nop 
    725230: push ecx
    725231: mov eax, dword ptr [0xb0f750]
    725236: lea ecx, [eax*4]
    72523d: mov dword ptr [esp], ecx
    725241: fild dword ptr [esp]
    725245: fadd qword ptr [0x7e1738]
- 0x725e86 bytes=e875000a00 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    725e5c: nop 
    725e5d: nop 
    725e5e: nop 
    725e5f: nop 
    725e60: fld qword ptr [0xb0f758]
    725e66: fsub qword ptr [0xb0f780]
    725e6c: sub esp, 8
    725e6f: fstp qword ptr [esp]
    725e72: call 0x4cad50
    725e77: fmul qword ptr [0xb0f778]
    725e7d: add esp, 8
    725e80: fmul qword ptr [0x7e1738]
- 0x725f1b bytes=e8e0ff0900 call 0x7c5f00 形态=[fadd] 前序(12条):
    725ef8: add esp, 0xc
    725efb: ret 
    725efc: nop 
    725efd: nop 
    725efe: nop 
    725eff: nop 
    725f00: push ecx
    725f01: mov eax, dword ptr [0xb0f7d0]
    725f06: lea ecx, [eax*4]
    725f0d: mov dword ptr [esp], ecx
    725f11: fild dword ptr [esp]
    725f15: fadd qword ptr [0x7e1738]
- 0x726b66 bytes=e895f30900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    726b3c: nop 
    726b3d: nop 
    726b3e: nop 
    726b3f: nop 
    726b40: fld qword ptr [0xb0f7d8]
    726b46: fsub qword ptr [0xb0f800]
    726b4c: sub esp, 8
    726b4f: fstp qword ptr [esp]
    726b52: call 0x4cad50
    726b57: fmul qword ptr [0xb0f7f8]
    726b5d: add esp, 8
    726b60: fmul qword ptr [0x7e1738]
- 0x726bfb bytes=e800f30900 call 0x7c5f00 形态=[fadd] 前序(12条):
    726bd8: add esp, 0xc
    726bdb: ret 
    726bdc: nop 
    726bdd: nop 
    726bde: nop 
    726bdf: nop 
    726be0: push ecx
    726be1: mov eax, dword ptr [0xb0f850]
    726be6: lea ecx, [eax*4]
    726bed: mov dword ptr [esp], ecx
    726bf1: fild dword ptr [esp]
    726bf5: fadd qword ptr [0x7e1738]
- 0x727eb6 bytes=e845e00900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    727e8c: nop 
    727e8d: nop 
    727e8e: nop 
    727e8f: nop 
    727e90: fld qword ptr [0xb0f858]
    727e96: fsub qword ptr [0xb0f880]
    727e9c: sub esp, 8
    727e9f: fstp qword ptr [esp]
    727ea2: call 0x4cad50
    727ea7: fmul qword ptr [0xb0f878]
    727ead: add esp, 8
    727eb0: fmul qword ptr [0x7e1738]
- 0x727f4b bytes=e8b0df0900 call 0x7c5f00 形态=[fadd] 前序(12条):
    727f28: add esp, 0xc
    727f2b: ret 
    727f2c: nop 
    727f2d: nop 
    727f2e: nop 
    727f2f: nop 
    727f30: push ecx
    727f31: mov eax, dword ptr [0xb0f8d0]
    727f36: lea ecx, [eax*4]
    727f3d: mov dword ptr [esp], ecx
    727f41: fild dword ptr [esp]
    727f45: fadd qword ptr [0x7e1738]
- 0x7288e6 bytes=e815d60900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7288bc: nop 
    7288bd: nop 
    7288be: nop 
    7288bf: nop 
    7288c0: fld qword ptr [0xb0f8d8]
    7288c6: fsub qword ptr [0xb0f900]
    7288cc: sub esp, 8
    7288cf: fstp qword ptr [esp]
    7288d2: call 0x4cad50
    7288d7: fmul qword ptr [0xb0f8f8]
    7288dd: add esp, 8
    7288e0: fmul qword ptr [0x7e1738]
- 0x72897b bytes=e880d50900 call 0x7c5f00 形态=[fadd] 前序(12条):
    728958: add esp, 0xc
    72895b: ret 
    72895c: nop 
    72895d: nop 
    72895e: nop 
    72895f: nop 
    728960: push ecx
    728961: mov eax, dword ptr [0xb0f950]
    728966: lea ecx, [eax*4]
    72896d: mov dword ptr [esp], ecx
    728971: fild dword ptr [esp]
    728975: fadd qword ptr [0x7e1738]
- 0x728c6c bytes=e88fd20900 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    728c4b: mov dword ptr [esp + 0x28], eax
    728c4f: fild dword ptr [esp + 0x28]
    728c53: fld st(0)
    728c55: fmul st(1)
    728c57: fld st(2)
    728c59: fmul st(3)
    728c5b: faddp st(1)
    728c5d: fstp qword ptr [esp]
    728c60: fstp st(0)
    728c62: fstp st(0)
    728c64: call 0x4cac40
    728c69: add esp, 8
- 0x728fe3 bytes=e818cf0900 call 0x7c5f00 形态=[none] 前序(12条):
    728fb6: mov eax, dword ptr [edx + 4]
    728fb9: mov dword ptr [esp + 0x10], eax
    728fbd: mov eax, dword ptr [edx + 8]
    728fc0: mov dword ptr [esp + 0x14], eax
    728fc4: mov edx, dword ptr [ecx]
    728fc6: cmp eax, 0xffffff00
    728fcb: jle 0x729021
    728fcd: call dword ptr [edx + 0x538]
    728fd3: mov dword ptr [esp + 0x1c], eax
    728fd7: mov eax, dword ptr [0x8871e0]
    728fdc: fild dword ptr [esp + 0x1c]
    728fe0: fmul qword ptr [eax + 0x20]
- 0x729260 bytes=e89bcc0900 call 0x7c5f00 形态=[fstp] 前序(12条):
    729231: mov dword ptr [esp + 0x20], edx
    729235: sub eax, ecx
    729237: fild dword ptr [esp + 0x20]
    72923b: neg eax
    72923d: mov dword ptr [esp + 0x18], eax
    729241: fstp qword ptr [esp + 8]
    729245: fild dword ptr [esp + 0x18]
    729249: fstp qword ptr [esp]
    72924c: call 0x4cae30
    729251: fsub qword ptr [0x7e2820]
    729257: add esp, 0x10
    72925a: fmul qword ptr [0x7e2818]
- 0x7292ba bytes=e841cc0900 call 0x7c5f00 形态=[none] 前序(12条):
    729291: push eax
    729292: call dword ptr [ecx + 0x4c]
    729295: pop esi
    729296: add esp, 0x18
    729299: ret 
    72929a: mov ecx, dword ptr [esi + 0xc]
    72929d: mov eax, dword ptr [ecx]
    72929f: call dword ptr [eax + 0x84]
    7292a5: fild dword ptr [eax + 0x71c]
    7292ab: mov ecx, dword ptr [0x8871e0]
    7292b1: fdivr qword ptr [0x7f5b18]
    7292b7: fdiv qword ptr [ecx + 0x20]
- 0x729527 bytes=e8d4c90900 call 0x7c5f00 形态=[none] 前序(12条):
    7294f9: mov edx, dword ptr [eax + 4]
    7294fc: mov dword ptr [esp + 0xc], edx
    729500: mov eax, dword ptr [eax + 8]
    729503: cmp eax, 0xffffff00
    729508: mov dword ptr [esp + 0x10], eax
    72950c: jle 0x729565
    72950e: mov eax, dword ptr [ecx]
    729510: call dword ptr [eax + 0x538]
    729516: mov ecx, dword ptr [0x8871e0]
    72951c: mov dword ptr [esp + 4], eax
    729520: fild dword ptr [esp + 4]
    729524: fmul qword ptr [ecx + 0x20]
- 0x729850 bytes=e8abc60900 call 0x7c5f00 形态=[fstp] 前序(12条):
    729823: fild dword ptr [esp + 0x20]
    729827: sub eax, edx
    729829: sub esp, 8
    72982c: neg eax
    72982e: fstp qword ptr [esp]
    729831: mov dword ptr [esp + 0x1c], eax
    729835: sub esp, 8
    729838: fild dword ptr [esp + 0x24]
    72983c: fstp qword ptr [esp]
    72983f: call 0x4cae30
    729844: fsub qword ptr [0x7e2820]
    72984a: fmul qword ptr [0x7e2818]
- 0x72989d bytes=e85ec60900 call 0x7c5f00 形态=[fstp] 前序(12条):
    72986e: mov dword ptr [esp + 0x1c], ecx
    729872: fmul qword ptr [0x7e2810]
    729878: fstp qword ptr [esp + 0x30]
    72987c: fild dword ptr [esp + 0x48]
    729880: mov ebx, dword ptr [esp + 0x34]
    729884: mov eax, dword ptr [esp + 0x30]
    729888: push ebx
    729889: push eax
    72988a: fstp qword ptr [esp + 0x30]
    72988e: call 0x4cacb0
    729893: fmul qword ptr [0x7f5b20]
    729899: fsubr qword ptr [esp + 0x30]
- 0x7298be bytes=e83dc60900 call 0x7c5f00 形态=[none] 前序(12条):
    72988e: call 0x4cacb0
    729893: fmul qword ptr [0x7f5b20]
    729899: fsubr qword ptr [esp + 0x30]
    72989d: call 0x7c5f00
    7298a2: mov ecx, dword ptr [esp + 0x38]
    7298a6: push ebx
    7298a7: push ecx
    7298a8: mov dword ptr [esp + 0x34], eax
    7298ac: call 0x4cad00
    7298b1: fmul qword ptr [0x7f5b20]
    7298b7: add esp, 0x20
    7298ba: fiadd dword ptr [esp + 0xc]
- 0x72995a bytes=e8a1c50900 call 0x7c5f00 形态=[none] 前序(12条):
    729930: mov ecx, dword ptr [esi + 0xc]
    729933: push edi
    729934: mov edx, dword ptr [ecx]
    729936: call dword ptr [edx + 0x1c8]
    72993c: mov ecx, dword ptr [esi + 0xc]
    72993f: mov edi, eax
    729941: mov eax, dword ptr [ecx]
    729943: call dword ptr [eax + 0x538]
    729949: mov ecx, dword ptr [0x8871e0]
    72994f: mov dword ptr [esp + 0xc], eax
    729953: fild dword ptr [esp + 0xc]
    729957: fmul qword ptr [ecx + 0x20]
- 0x729a60 bytes=e89bc40900 call 0x7c5f00 形态=[none] 前序(12条):
    729a36: add esp, 0x20
    729a39: ret 
    729a3a: mov ecx, dword ptr [esi + 0xc]
    729a3d: push 0
    729a3f: push 0
    729a41: mov edx, dword ptr [ecx]
    729a43: call dword ptr [edx + 0x120]
    729a49: mov ecx, dword ptr [esi + 0xc]
    729a4c: mov eax, dword ptr [ecx]
    729a4e: call dword ptr [eax + 0x84]
    729a54: fild dword ptr [eax + 0x71c]
    729a5a: fdivr qword ptr [0x7f5b18]
- 0x729df3 bytes=e808c10900 call 0x7c5f00 形态=[fld] 前序(12条):
    729dcb: push esi
    729dcc: call 0x55a730
    729dd1: push eax
    729dd2: lea ecx, [esp + 0x8c]
    729dd9: call 0x5ae610
    729dde: test ebx, ebx
    729de0: je 0x729e02
    729de2: mov esi, dword ptr [ebx]
    729de4: cmp esi, -1
    729de7: je 0x729e02
    729de9: fld qword ptr [esp + 0x10]
    729ded: fmul qword ptr [0x7f5b28]
- 0x729f66 bytes=e895bf0900 call 0x7c5f00 形态=[fld] 前序(12条):
    729f39: jmp dword ptr [eax*4 + 0x72a000]
    729f40: mov ecx, dword ptr [0x844a9c]
    729f46: lea eax, [ecx + edi]
    729f49: pop edi
    729f4a: pop esi
    729f4b: pop ebx
    729f4c: add esp, 0x28
    729f4f: ret 4
    729f52: fld qword ptr [0x7e1718]
    729f58: fsub qword ptr [esp + 0xc]
    729f5c: fimul dword ptr [0x844a98]
    729f62: fiadd dword ptr [esp + 0x38]
- 0x729fbc bytes=e83fbf0900 call 0x7c5f00 形态=[none] 前序(12条):
    729f95: cmp ecx, 0x8c
    729f9b: jge 0x729fae
    729f9d: add edi, dword ptr [0x844a9c]
    729fa3: mov eax, edi
    729fa5: pop edi
    729fa6: pop esi
    729fa7: pop ebx
    729fa8: add esp, 0x28
    729fab: ret 4
    729fae: fild dword ptr [0x844a9c]
    729fb4: fmul qword ptr [esp + 0xc]
    729fb8: fiadd dword ptr [esp + 0x38]
- 0x72a346 bytes=e8b5bb0900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    72a31c: nop 
    72a31d: nop 
    72a31e: nop 
    72a31f: nop 
    72a320: fld qword ptr [0xb0f958]
    72a326: fsub qword ptr [0xb0f980]
    72a32c: sub esp, 8
    72a32f: fstp qword ptr [esp]
    72a332: call 0x4cad50
    72a337: fmul qword ptr [0xb0f978]
    72a33d: add esp, 8
    72a340: fmul qword ptr [0x7e1738]
- 0x72a3db bytes=e820bb0900 call 0x7c5f00 形态=[fadd] 前序(12条):
    72a3b8: add esp, 0xc
    72a3bb: ret 
    72a3bc: nop 
    72a3bd: nop 
    72a3be: nop 
    72a3bf: nop 
    72a3c0: push ecx
    72a3c1: mov eax, dword ptr [0xb0f9d0]
    72a3c6: lea ecx, [eax*4]
    72a3cd: mov dword ptr [esp], ecx
    72a3d1: fild dword ptr [esp]
    72a3d5: fadd qword ptr [0x7e1738]
- 0x72a7a6 bytes=e855b70900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    72a77c: nop 
    72a77d: nop 
    72a77e: nop 
    72a77f: nop 
    72a780: fld qword ptr [0xb0f9f0]
    72a786: fsub qword ptr [0xb0fa40]
    72a78c: sub esp, 8
    72a78f: fstp qword ptr [esp]
    72a792: call 0x4cad50
    72a797: fmul qword ptr [0xb0fa28]
    72a79d: add esp, 8
    72a7a0: fmul qword ptr [0x7e1738]
- 0x72a83b bytes=e8c0b60900 call 0x7c5f00 形态=[fadd] 前序(12条):
    72a818: add esp, 0xc
    72a81b: ret 
    72a81c: nop 
    72a81d: nop 
    72a81e: nop 
    72a81f: nop 
    72a820: push ecx
    72a821: mov eax, dword ptr [0xb0fb58]
    72a826: lea ecx, [eax*4]
    72a82d: mov dword ptr [esp], ecx
    72a831: fild dword ptr [esp]
    72a835: fadd qword ptr [0x7e1738]
- 0x730876 bytes=e885560900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    73084c: nop 
    73084d: nop 
    73084e: nop 
    73084f: nop 
    730850: fld qword ptr [0xb0fdd8]
    730856: fsub qword ptr [0xb0fe00]
    73085c: sub esp, 8
    73085f: fstp qword ptr [esp]
    730862: call 0x4cad50
    730867: fmul qword ptr [0xb0fdf8]
    73086d: add esp, 8
    730870: fmul qword ptr [0x7e1738]
- 0x73090b bytes=e8f0550900 call 0x7c5f00 形态=[fadd] 前序(12条):
    7308e8: add esp, 0xc
    7308eb: ret 
    7308ec: nop 
    7308ed: nop 
    7308ee: nop 
    7308ef: nop 
    7308f0: push ecx
    7308f1: mov eax, dword ptr [0xb0fe50]
    7308f6: lea ecx, [eax*4]
    7308fd: mov dword ptr [esp], ecx
    730901: fild dword ptr [esp]
    730905: fadd qword ptr [0x7e1738]
- 0x734526 bytes=e8d5190900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7344fc: nop 
    7344fd: nop 
    7344fe: nop 
    7344ff: nop 
    734500: fld qword ptr [0xb0fe78]
    734506: fsub qword ptr [0xb12ea0]
    73450c: sub esp, 8
    73450f: fstp qword ptr [esp]
    734512: call 0x4cad50
    734517: fmul qword ptr [0xb11e98]
    73451d: add esp, 8
    734520: fmul qword ptr [0x7e1738]
- 0x7345bb bytes=e840190900 call 0x7c5f00 形态=[fadd] 前序(12条):
    734598: add esp, 0xc
    73459b: ret 
    73459c: nop 
    73459d: nop 
    73459e: nop 
    73459f: nop 
    7345a0: push ecx
    7345a1: mov eax, dword ptr [0xb1cf5c]
    7345a6: lea ecx, [eax*4]
    7345ad: mov dword ptr [esp], ecx
    7345b1: fild dword ptr [esp]
    7345b5: fadd qword ptr [0x7e1738]
- 0x735276 bytes=e8850c0900 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    73524c: nop 
    73524d: nop 
    73524e: nop 
    73524f: nop 
    735250: fld qword ptr [0xb1cfa0]
    735256: fsub qword ptr [0xb1cfd8]
    73525c: sub esp, 8
    73525f: fstp qword ptr [esp]
    735262: call 0x4cad50
    735267: fmul qword ptr [0xb1cfd0]
    73526d: add esp, 8
    735270: fmul qword ptr [0x7e1738]
- 0x73530b bytes=e8f00b0900 call 0x7c5f00 形态=[fadd] 前序(12条):
    7352e8: add esp, 0xc
    7352eb: ret 
    7352ec: nop 
    7352ed: nop 
    7352ee: nop 
    7352ef: nop 
    7352f0: push ecx
    7352f1: mov eax, dword ptr [0xb1d0b8]
    7352f6: lea ecx, [eax*4]
    7352fd: mov dword ptr [esp], ecx
    735301: fild dword ptr [esp]
    735305: fadd qword ptr [0x7e1738]
- 0x735a8e bytes=e86d040900 call 0x7c5f00 形态=[none] 前序(12条):
    735a62: mov edx, dword ptr [esi]
    735a64: lea eax, [esp + 0x78]
    735a68: push eax
    735a69: call dword ptr [edx + 0x48]
    735a6c: push eax
    735a6d: lea ecx, [esp + 0x38]
    735a71: call 0x4265b0
    735a76: mov edx, dword ptr [esi + 0x6c4]
    735a7c: mov ecx, dword ptr [eax]
    735a7e: mov dword ptr [esp + 0x30], ecx
    735a82: fild dword ptr [edx + 0x678]
    735a88: fmul qword ptr [0x7e48f0]
- 0x735c9c bytes=e85f020900 call 0x7c5f00 形态=[fstp] 前序(12条):
    735c6e: fstp qword ptr [esp + 0x40]
    735c72: fild dword ptr [esp + 0x18]
    735c76: mov ebp, dword ptr [esp + 0x44]
    735c7a: mov ecx, dword ptr [esp + 0x40]
    735c7e: push ebp
    735c7f: push ecx
    735c80: fstp qword ptr [esp + 0x20]
    735c84: fild dword ptr [esp + 0x80]
    735c8b: fstp qword ptr [esp + 0x30]
    735c8f: call 0x4cacb0
    735c94: fmul qword ptr [esp + 0x20]
    735c98: fsubr qword ptr [esp + 0x30]
- 0x735cbb bytes=e840020900 call 0x7c5f00 形态=[none] 前序(12条):
    735c8f: call 0x4cacb0
    735c94: fmul qword ptr [esp + 0x20]
    735c98: fsubr qword ptr [esp + 0x30]
    735c9c: call 0x7c5f00
    735ca1: mov edx, dword ptr [esp + 0x48]
    735ca5: push ebp
    735ca6: push edx
    735ca7: mov dword ptr [esp + 0x38], eax
    735cab: call 0x4cad00
    735cb0: fmul qword ptr [esp + 0x28]
    735cb4: add esp, 0x10
    735cb7: fiadd dword ptr [esp + 0x74]
- 0x735d13 bytes=e8e8010900 call 0x7c5f00 形态=[fld] 前序(12条):
    735cee: jns 0x735cf5
    735cf0: dec ebx
    735cf1: or ebx, 0xfffffffe
    735cf4: inc ebx
    735cf5: je 0x735cff
    735cf7: fld qword ptr [0x7eb5b8]
    735cfd: jmp 0x735d05
    735cff: fld qword ptr [0x7e1710]
    735d05: fild dword ptr [esp + 0x30]
    735d09: fdiv st(1)
    735d0b: fimul dword ptr [esp + 0x24]
    735d0f: fiadd dword ptr [esp + 0x58]
- 0x735d9d bytes=e85e010900 call 0x7c5f00 形态=[fstp] 前序(12条):
    735d6f: fstp qword ptr [esp + 0x40]
    735d73: fild dword ptr [esp + 0x18]
    735d77: mov ebx, dword ptr [esp + 0x44]
    735d7b: mov eax, dword ptr [esp + 0x40]
    735d7f: push ebx
    735d80: push eax
    735d81: fstp qword ptr [esp + 0x30]
    735d85: fild dword ptr [esp + 0x80]
    735d8c: fstp qword ptr [esp + 0x38]
    735d90: call 0x4cacb0
    735d95: fmul qword ptr [esp + 0x30]
    735d99: fsubr qword ptr [esp + 0x38]
- 0x735dbc bytes=e83f010900 call 0x7c5f00 形态=[none] 前序(12条):
    735d90: call 0x4cacb0
    735d95: fmul qword ptr [esp + 0x30]
    735d99: fsubr qword ptr [esp + 0x38]
    735d9d: call 0x7c5f00
    735da2: mov ecx, dword ptr [esp + 0x48]
    735da6: push ebx
    735da7: push ecx
    735da8: mov dword ptr [esp + 0x40], eax
    735dac: call 0x4cad00
    735db1: fmul qword ptr [esp + 0x38]
    735db5: add esp, 0x10
    735db8: fiadd dword ptr [esp + 0x74]
- 0x735e14 bytes=e8e7000900 call 0x7c5f00 形态=[fld] 前序(12条):
    735def: jns 0x735df6
    735df1: dec ebp
    735df2: or ebp, 0xfffffffe
    735df5: inc ebp
    735df6: je 0x735e00
    735df8: fld qword ptr [0x7eb5b8]
    735dfe: jmp 0x735e06
    735e00: fld qword ptr [0x7e1710]
    735e06: fld qword ptr [esp + 0x28]
    735e0a: fdiv st(1)
    735e0c: fimul dword ptr [esp + 0x24]
    735e10: fiadd dword ptr [esp + 0x64]
- 0x7387b0 bytes=e84bd70800 call 0x7c5f00 形态=[none] 前序(12条):
    738786: test eax, eax
    738788: mov dword ptr [esp + 0xc], 0
    738790: jle 0x7387c4
    738792: push ebx
    738793: mov edx, dword ptr [0xb0f4ec]
    738799: push edi
    73879a: mov ecx, ebp
    73879c: lea ebx, [edx + edi*4]
    73879f: call 0x6c9680
    7387a4: mov eax, dword ptr [ebx]
    7387a6: fimul dword ptr [eax + 0xbc]
    7387ac: fiadd dword ptr [esp + 0x10]
- 0x73993e bytes=e8bdc50800 call 0x7c5f00 形态=[none] 前序(12条):
    7398f9: mov eax, dword ptr [ebp + 0x21c]
    7398ff: mov byte ptr [eax + 0x1ee], 1
    739906: mov ecx, dword ptr [ebp + 0x21c]
    73990c: mov byte ptr [ecx + 0x1f2], 1
    739913: mov edx, dword ptr [ebp + 0x21c]
    739919: mov byte ptr [edx + 0x1f3], 1
    739920: mov ecx, dword ptr [ebp + 0x21c]
    739926: call 0x50c920
    73992b: mov ecx, ebp
    73992d: call 0x5f5c60
    739932: mov eax, dword ptr [ebx + 0x520]
    739938: fimul dword ptr [eax + 0xa0]
- 0x73d18e bytes=e86d8d0800 call 0x7c5f00 形态=[fstp] 前序(12条):
    73d161: mov edi, dword ptr [ebx + 8]
    73d164: fmul qword ptr [0x7e2810]
    73d16a: fstp qword ptr [esp + 0x24]
    73d16e: fild dword ptr [ebx + 4]
    73d171: mov eax, dword ptr [esp + 0x28]
    73d175: mov ecx, dword ptr [esp + 0x24]
    73d179: push eax
    73d17a: push ecx
    73d17b: fstp qword ptr [esp + 0x1c]
    73d17f: call 0x4cacb0
    73d184: fmul qword ptr [0x7f61d0]
    73d18a: fsubr qword ptr [esp + 0x1c]
- 0x73d1b1 bytes=e84a8d0800 call 0x7c5f00 形态=[none] 前序(12条):
    73d184: fmul qword ptr [0x7f61d0]
    73d18a: fsubr qword ptr [esp + 0x1c]
    73d18e: call 0x7c5f00
    73d193: mov edx, dword ptr [esp + 0x30]
    73d197: mov dword ptr [esp + 0x1c], eax
    73d19b: mov eax, dword ptr [esp + 0x2c]
    73d19f: push edx
    73d1a0: push eax
    73d1a1: call 0x4cad00
    73d1a6: fmul qword ptr [0x7f61d0]
    73d1ac: add esp, 0x10
    73d1af: fiadd dword ptr [ebx]
- 0x73d599 bytes=e862890800 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    73d569: fcomp dword ptr [0x7e2ac8]
    73d56f: fnstsw ax
    73d571: test ah, 0x41
    73d574: jne 0x73d57e
    73d576: fld dword ptr [0x7e2ac8]
    73d57c: jmp 0x73d599
    73d57e: mov eax, dword ptr [esi + 0x6c4]
    73d584: mov ecx, edi
    73d586: fild dword ptr [eax + 0x800]
    73d58c: fstp dword ptr [esp + 0x10]
    73d590: call 0x6c9650
    73d595: fsubr dword ptr [esp + 0x10]
- 0x73de4a bytes=e8b1800800 call 0x7c5f00 形态=[fld] 前序(12条):
    73de20: mov eax, dword ptr [esi + 0xb4]
    73de26: cmp eax, -1
    73de29: je 0x73de3a
    73de2b: cmp eax, 0x10
    73de2e: je 0x73de3a
    73de30: mov edx, dword ptr [esi]
    73de32: mov ecx, esi
    73de34: call dword ptr [edx + 0x1ec]
    73de3a: mov ecx, esi
    73de3c: call 0x5b3a00
    73de41: fld qword ptr [eax + 0x10]
    73de44: fmul qword ptr [0x7e27f8]
- 0x73e299 bytes=e8627c0800 call 0x7c5f00 形态=[fld] 前序(12条):
    73e271: je 0x73e27f
    73e273: mov edx, dword ptr [esi]
    73e275: push 3
    73e277: mov ecx, esi
    73e279: call dword ptr [edx + 0x274]
    73e27f: mov eax, dword ptr [esi]
    73e281: mov ecx, esi
    73e283: call dword ptr [eax + 0x1ec]
    73e289: mov ecx, esi
    73e28b: call 0x5b3a00
    73e290: fld qword ptr [eax + 0x10]
    73e293: fmul qword ptr [0x7e27f8]
- 0x73e346 bytes=e8b57b0800 call 0x7c5f00 形态=[fld] 前序(12条):
    73e31e: push 3
    73e320: mov ecx, esi
    73e322: call dword ptr [edx + 0x274]
    73e328: mov eax, dword ptr [esi]
    73e32a: push 1
    73e32c: push 0xa
    73e32e: mov ecx, esi
    73e330: call dword ptr [eax + 0x1e8]
    73e336: mov ecx, esi
    73e338: call 0x5b3a00
    73e33d: fld qword ptr [eax + 0x10]
    73e340: fmul qword ptr [0x7e27f8]
- 0x73e482 bytes=e8797a0800 call 0x7c5f00 形态=[fld] 前序(12条):
    73e457: call 0x6c96b0
    73e45c: fst dword ptr [esp + 0x18]
    73e460: fcomp dword ptr [0x7e1748]
    73e466: fnstsw ax
    73e468: test ah, 0x41
    73e46b: jne 0x73e4dc
    73e46d: mov edx, dword ptr [esi + 0x6c4]
    73e473: push ebp
    73e474: mov al, byte ptr [edx + 0xe0f]
    73e47a: test al, al
    73e47c: je 0x73e4a2
    73e47e: fld dword ptr [esp + 0x1c]
- 0x73ec03 bytes=e8f8720800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    73ebe6: fld st(2)
    73ebe8: fmul st(3)
    73ebea: faddp st(1)
    73ebec: fld st(3)
    73ebee: fmul st(4)
    73ebf0: faddp st(1)
    73ebf2: fstp qword ptr [esp]
    73ebf5: fstp st(0)
    73ebf7: fstp st(0)
    73ebf9: fstp st(0)
    73ebfb: call 0x4cac40
    73ec00: add esp, 8
- 0x73eccb bytes=e830720800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    73ecae: fld st(2)
    73ecb0: fmul st(3)
    73ecb2: faddp st(1)
    73ecb4: fld st(3)
    73ecb6: fmul st(4)
    73ecb8: faddp st(1)
    73ecba: fstp qword ptr [esp]
    73ecbd: fstp st(0)
    73ecbf: fstp st(0)
    73ecc1: fstp st(0)
    73ecc3: call 0x4cac40
    73ecc8: add esp, 8
- 0x73ee35 bytes=e8c6700800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    73ee18: fld st(2)
    73ee1a: fmul st(3)
    73ee1c: faddp st(1)
    73ee1e: fld st(3)
    73ee20: fmul st(4)
    73ee22: faddp st(1)
    73ee24: fstp qword ptr [esp]
    73ee27: fstp st(0)
    73ee29: fstp st(0)
    73ee2b: fstp st(0)
    73ee2d: call 0x4cac40
    73ee32: add esp, 8
- 0x73ef87 bytes=e8746f0800 call 0x7c5f00 形态=[fld] 前序(12条):
    73ef5f: push eax
    73ef60: mov ecx, ebp
    73ef62: call dword ptr [esi + 0x480]
    73ef68: mov edx, dword ptr [ebp]
    73ef6b: push 0
    73ef6d: push 5
    73ef6f: mov ecx, ebp
    73ef71: call dword ptr [edx + 0x1e8]
    73ef77: mov ecx, ebp
    73ef79: call 0x5b3a00
    73ef7e: fld qword ptr [eax + 0x10]
    73ef81: fmul qword ptr [0x7e27f8]
- 0x73f069 bytes=e8926e0800 call 0x7c5f00 形态=[fld] 前序(12条):
    73f03b: call 0x738d30
    73f040: test al, al
    73f042: je 0x73f059
    73f044: mov ecx, esi
    73f046: call 0x7393c0
    73f04b: test al, al
    73f04d: je 0x73f059
    73f04f: mov dword ptr [esi + 0xbc], 1
    73f059: mov ecx, esi
    73f05b: call 0x5b3a00
    73f060: fld qword ptr [eax + 0x10]
    73f063: fmul qword ptr [0x7e27f8]
- 0x73f98a bytes=e871650800 call 0x7c5f00 形态=[fstp] 前序(12条):
    73f95d: inc edi
    73f95e: mov dword ptr [esp + 0x6c], eax
    73f962: shr edi, 1
    73f964: fstp qword ptr [esp + 8]
    73f968: fild dword ptr [esp + 0x68]
    73f96c: and edi, 7
    73f96f: fisub dword ptr [esp + 0x74]
    73f973: fstp qword ptr [esp]
    73f976: call 0x4cae30
    73f97b: fsub qword ptr [0x7e2820]
    73f981: add esp, 0x10
    73f984: fmul qword ptr [0x7e2818]
- 0x73fa0b bytes=e8f0640800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    73f9ee: fld st(2)
    73f9f0: fmul st(3)
    73f9f2: faddp st(1)
    73f9f4: fld st(3)
    73f9f6: fmul st(4)
    73f9f8: faddp st(1)
    73f9fa: fstp qword ptr [esp]
    73f9fd: fstp st(0)
    73f9ff: fstp st(0)
    73fa01: fstp st(0)
    73fa03: call 0x4cac40
    73fa08: add esp, 8
- 0x740a2f bytes=e8cc540800 call 0x7c5f00 形态=[fld] 前序(12条):
    740a08: call 0x50b730
    740a0d: test al, al
    740a0f: jne 0x740a50
    740a11: mov edx, dword ptr [esi]
    740a13: push 0
    740a15: push 0x10
    740a17: mov ecx, esi
    740a19: call dword ptr [edx + 0x1e8]
    740a1f: mov ecx, esi
    740a21: call 0x5b3a00
    740a26: fld qword ptr [eax + 0x10]
    740a29: fmul qword ptr [0x7e27f8]
- 0x740f54 bytes=e8a74f0800 call 0x7c5f00 形态=[fld] 前序(12条):
    740f2c: call dword ptr [edx + 0x528]
    740f32: test eax, eax
    740f34: je 0x740f44
    740f36: mov edx, dword ptr [esi]
    740f38: push 1
    740f3a: push 0
    740f3c: mov ecx, esi
    740f3e: call dword ptr [edx + 0x484]
    740f44: mov ecx, esi
    740f46: call 0x5b3a00
    740f4b: fld qword ptr [eax + 0x10]
    740f4e: fmul qword ptr [0x7e27f8]
- 0x74227c bytes=e87f3c0800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    74225b: mov dword ptr [esp + 0x24], edx
    74225f: fild dword ptr [esp + 0x24]
    742263: fld st(0)
    742265: fmul st(1)
    742267: fld st(2)
    742269: fmul st(3)
    74226b: faddp st(1)
    74226d: fstp qword ptr [esp]
    742270: fstp st(0)
    742272: fstp st(0)
    742274: call 0x4cac40
    742279: add esp, 8
- 0x7435f0 bytes=e80b290800 call 0x7c5f00 形态=[none] 前序(12条):
    7435c6: mov edx, dword ptr [esi]
    7435c8: lea eax, [esp + 0x3c]
    7435cc: push ebp
    7435cd: push eax
    7435ce: mov ecx, esi
    7435d0: call dword ptr [edx + 0xd8]
    7435d6: test al, al
    7435d8: je 0x743643
    7435da: fild dword ptr [esp + 0x48]
    7435de: mov edi, dword ptr [esi + 0x6c4]
    7435e4: fimul dword ptr [edi + 0xa0]
    7435ea: fmul qword ptr [0x7e1740]
- 0x743856 bytes=e8a5260800 call 0x7c5f00 形态=[none] 前序(12条):
    743831: movsx edx, word ptr [eax + 2]
    743835: mov eax, dword ptr [esi]
    743837: lea ecx, [esp + 0x48]
    74383b: push edx
    74383c: push ecx
    74383d: mov ecx, esi
    74383f: call dword ptr [eax + 0x1b8]
    743845: movsx edx, word ptr [eax]
    743848: push edx
    743849: mov ecx, esi
    74384b: call 0x5f5c60
    743850: fmul qword ptr [0x7e1710]
- 0x7438da bytes=e821260800 call 0x7c5f00 形态=[fstp] 前序(12条):
    7438af: nop 
    7438b0: push ecx
    7438b1: push esi
    7438b2: mov esi, ecx
    7438b4: lea ecx, [esi + 0x33c]
    7438ba: call 0x6c9600
    7438bf: mov ecx, dword ptr [esi + 0x21c]
    7438c5: mov dword ptr [esp + 4], eax
    7438c9: fild dword ptr [esp + 4]
    7438cd: fstp dword ptr [esp + 4]
    7438d1: call 0x50c160
    7438d6: fmul dword ptr [esp + 4]
- 0x7439a1 bytes=e85a250800 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    743984: fld st(2)
    743986: fmul st(3)
    743988: faddp st(1)
    74398a: fld st(3)
    74398c: fmul st(4)
    74398e: faddp st(1)
    743990: fstp qword ptr [esp]
    743993: fstp st(0)
    743995: fstp st(0)
    743997: fstp st(0)
    743999: call 0x4cac40
    74399e: add esp, 8
- 0x743dac bytes=e84f210800 call 0x7c5f00 形态=[fstp] 前序(12条):
    743d7b: mov dword ptr [esp + 0x44], eax
    743d7f: fisub dword ptr [esp + 0x74]
    743d83: mov ecx, dword ptr [ecx + 8]
    743d86: mov dword ptr [esp + 0x48], ecx
    743d8a: fstp qword ptr [esp + 8]
    743d8e: fild dword ptr [esi + 4]
    743d91: fisub dword ptr [esp + 0x44]
    743d95: fstp qword ptr [esp]
    743d98: call 0x4cae30
    743d9d: fsub qword ptr [0x7e2820]
    743da3: add esp, 0x10
    743da6: fmul qword ptr [0x7e2818]
- 0x74414d bytes=e8ae1d0800 call 0x7c5f00 形态=[fld] 前序(12条):
    744120: mov eax, dword ptr [0xa8ed84]
    744125: cmp edx, eax
    744127: jge 0x74416c
    744129: call 0x6b1020
    74412e: test al, al
    744130: je 0x74416c
    744132: mov ecx, dword ptr [esi + 0x2d8]
    744138: call 0x6b0cc0
    74413d: mov ecx, esi
    74413f: call 0x5b3a00
    744144: fld qword ptr [eax + 0x10]
    744147: fmul qword ptr [0x7e27f8]
- 0x746244 bytes=e8b7fc0700 call 0x7c5f00 形态=[none] 前序(12条):
    746211: je 0x746392
    746217: mov ebx, dword ptr [0x8871e0]
    74621d: mov cl, byte ptr [ebx + 0xf68]
    746223: test cl, cl
    746225: je 0x746230
    746227: mov eax, dword ptr [edi + 0x64]
    74622a: mov dword ptr [esp + 0x28], eax
    74622e: jmp 0x74623a
    746230: mov ecx, dword ptr [eax + 0xa0]
    746236: mov dword ptr [esp + 0x28], ecx
    74623a: fild dword ptr [esp + 0x28]
    74623e: fmul dword ptr [ebx + 0xf64]
- 0x746fd6 bytes=e825ef0700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    746fac: nop 
    746fad: nop 
    746fae: nop 
    746faf: nop 
    746fb0: fld qword ptr [0xb1d0c0]
    746fb6: fsub qword ptr [0xb1d0e8]
    746fbc: sub esp, 8
    746fbf: fstp qword ptr [esp]
    746fc2: call 0x4cad50
    746fc7: fmul qword ptr [0xb1d0e0]
    746fcd: add esp, 8
    746fd0: fmul qword ptr [0x7e1738]
- 0x74706b bytes=e890ee0700 call 0x7c5f00 形态=[fadd] 前序(12条):
    747048: add esp, 0xc
    74704b: ret 
    74704c: nop 
    74704d: nop 
    74704e: nop 
    74704f: nop 
    747050: push ecx
    747051: mov eax, dword ptr [0xb1d138]
    747056: lea ecx, [eax*4]
    74705d: mov dword ptr [esp], ecx
    747061: fild dword ptr [esp]
    747065: fadd qword ptr [0x7e1738]
- 0x749296 bytes=e865cc0700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    74926c: nop 
    74926d: nop 
    74926e: nop 
    74926f: nop 
    749270: fld qword ptr [0xb1d150]
    749276: fsub qword ptr [0xb1d178]
    74927c: sub esp, 8
    74927f: fstp qword ptr [esp]
    749282: call 0x4cad50
    749287: fmul qword ptr [0xb1d170]
    74928d: add esp, 8
    749290: fmul qword ptr [0x7e1738]
- 0x74932b bytes=e8d0cb0700 call 0x7c5f00 形态=[fadd] 前序(12条):
    749308: add esp, 0xc
    74930b: ret 
    74930c: nop 
    74930d: nop 
    74930e: nop 
    74930f: nop 
    749310: push ecx
    749311: mov eax, dword ptr [0xb1d1c8]
    749316: lea ecx, [eax*4]
    74931d: mov dword ptr [esp], ecx
    749321: fild dword ptr [esp]
    749325: fadd qword ptr [0x7e1738]
- 0x749570 bytes=e88bc90700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    749536: mov ecx, dword ptr [0xa8b230]
    74953c: mov ebx, eax
    74953e: add ecx, 0x218
    749544: call 0x65c780
    749549: mov edx, dword ptr [0xa8b230]
    74954f: mov dword ptr [esp + 0xc], eax
    749553: lea ecx, [edx + 0x218]
    749559: call 0x65c780
    74955e: mov edi, dword ptr [esi + 0x104]
    749564: mov dword ptr [esp + 0x10], eax
    749568: fld qword ptr [edi + 0x2c8]
    74956e: fadd st(0), st(0)
- 0x7495b0 bytes=e84bc90700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    749585: idiv ecx
    749587: mov eax, ebx
    749589: mov dword ptr [esp + 0xc], edx
    74958d: fild dword ptr [esp + 0xc]
    749591: cdq 
    749592: fsub qword ptr [edi + 0x2c8]
    749598: fld qword ptr [edi + 0x2c0]
    74959e: fsub qword ptr [edi + 0x2b8]
    7495a4: mov ebx, eax
    7495a6: xor ebx, edx
    7495a8: fadd qword ptr [0x7e1718]
    7495ae: sub ebx, edx
- 0x749617 bytes=e8e4c80700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    7495e8: fild dword ptr [esp + 0x14]
    7495ec: fsub qword ptr [edi + 0x2c8]
    7495f2: mov dword ptr [esp + 0x24], edx
    7495f6: fstp dword ptr [esp + 0x1c]
    7495fa: fstp dword ptr [esp + 0x20]
    7495fe: fld qword ptr [edi + 0x2b0]
    749604: fsub qword ptr [edi + 0x2a8]
    74960a: cdq 
    74960b: fadd qword ptr [0x7e1718]
    749611: mov ebx, eax
    749613: xor ebx, edx
    749615: sub ebx, edx
- 0x7496a5 bytes=e856c80700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    749668: mov eax, dword ptr [0xa8b230]
    74966d: lea ecx, [eax + 0x218]
    749673: call 0x65c780
    749678: mov ecx, dword ptr [0xa8b230]
    74967e: mov dword ptr [esp + 0x18], eax
    749682: add ecx, 0x218
    749688: call 0x65c780
    74968d: mov ebx, dword ptr [esi + 0x104]
    749693: mov dword ptr [esp + 0x14], eax
    749697: fld qword ptr [ebx + 0x2b8]
    74969d: fld qword ptr [ebx + 0x2c8]
    7496a3: fadd st(0), st(0)
- 0x74975a bytes=e8a1c70700 call 0x7c5f00 形态=[fld] 前序(12条):
    749737: xor eax, edx
    749739: sub eax, edx
    74973b: sub ebx, eax
    74973d: mov edx, ebx
    74973f: mov dword ptr [esi + 0x140], ebx
    749745: mov ebx, dword ptr [ebp + 0xc]
    749748: mov dword ptr [esp + 0x18], edx
    74974c: fild dword ptr [esp + 0x18]
    749750: fild dword ptr [ebx]
    749752: fld st(1)
    749754: fmul dword ptr [esp + 0x1c]
    749758: fsubp st(1)
- 0x74976e bytes=e88dc70700 call 0x7c5f00 形态=[fld] 前序(12条):
    749748: mov dword ptr [esp + 0x18], edx
    74974c: fild dword ptr [esp + 0x18]
    749750: fild dword ptr [ebx]
    749752: fld st(1)
    749754: fmul dword ptr [esp + 0x1c]
    749758: fsubp st(1)
    74975a: call 0x7c5f00
    74975f: fild dword ptr [ebx + 4]
    749762: fld st(1)
    749764: fmul dword ptr [esp + 0x20]
    749768: mov dword ptr [esp + 0x28], eax
    74976c: fsubp st(1)
- 0x749782 bytes=e879c70700 call 0x7c5f00 形态=[fld] 前序(12条):
    74975a: call 0x7c5f00
    74975f: fild dword ptr [ebx + 4]
    749762: fld st(1)
    749764: fmul dword ptr [esp + 0x20]
    749768: mov dword ptr [esp + 0x28], eax
    74976c: fsubp st(1)
    74976e: call 0x7c5f00
    749773: fild dword ptr [ebx + 8]
    749776: fxch st(1)
    749778: fmul dword ptr [esp + 0x24]
    74977c: mov dword ptr [esp + 0x2c], eax
    749780: fsubp st(1)
- 0x7497c9 bytes=e832c70700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    749794: call 0x5f4ec0
    749799: mov ecx, dword ptr [0xa8b230]
    74979f: add ecx, 0x218
    7497a5: call 0x65c780
    7497aa: mov ecx, dword ptr [esi + 0x104]
    7497b0: cdq 
    7497b1: fld qword ptr [ecx + 0x2b0]
    7497b7: fsub qword ptr [ecx + 0x2a8]
    7497bd: mov ebx, eax
    7497bf: xor ebx, edx
    7497c1: fadd qword ptr [0x7e1718]
    7497c7: sub ebx, edx
- 0x74a169 bytes=e892bd0700 call 0x7c5f00 形态=[fld] 前序(12条):
    74a134: call 0x421ea0
    74a139: jmp 0x74a22a
    74a13e: mov eax, dword ptr [ebx + 0x104]
    74a144: cmp dword ptr [eax + 0x2e8], ebp
    74a14a: je 0x74a22a
    74a150: push 0x1c8
    74a155: call 0x7c8e17
    74a15a: mov esi, eax
    74a15c: add esp, 4
    74a15f: cmp esi, ebp
    74a161: je 0x74a1b4
    74a163: fld dword ptr [ebx + 0xc8]
- 0x74a178 bytes=e883bd0700 call 0x7c5f00 形态=[fld] 前序(12条):
    74a144: cmp dword ptr [eax + 0x2e8], ebp
    74a14a: je 0x74a22a
    74a150: push 0x1c8
    74a155: call 0x7c8e17
    74a15a: mov esi, eax
    74a15c: add esp, 4
    74a15f: cmp esi, ebp
    74a161: je 0x74a1b4
    74a163: fld dword ptr [ebx + 0xc8]
    74a169: call 0x7c5f00
    74a16e: fld dword ptr [ebx + 0xcc]
    74a174: mov dword ptr [esp + 0x30], eax
- 0x74a187 bytes=e874bd0700 call 0x7c5f00 形态=[fld] 前序(12条):
    74a155: call 0x7c8e17
    74a15a: mov esi, eax
    74a15c: add esp, 4
    74a15f: cmp esi, ebp
    74a161: je 0x74a1b4
    74a163: fld dword ptr [ebx + 0xc8]
    74a169: call 0x7c5f00
    74a16e: fld dword ptr [ebx + 0xcc]
    74a174: mov dword ptr [esp + 0x30], eax
    74a178: call 0x7c5f00
    74a17d: fld dword ptr [ebx + 0xd0]
    74a183: mov dword ptr [esp + 0x34], eax
- 0x74a74e bytes=e8adb70700 call 0x7c5f00 形态=[fld] 前序(12条):
    74a72c: jns 0x74a733
    74a72e: dec ecx
    74a72f: or ecx, 0xfffffffe
    74a732: inc ecx
    74a733: jne 0x74a7ab
    74a735: push 0x1c8
    74a73a: call 0x7c8e17
    74a73f: mov esi, eax
    74a741: add esp, 4
    74a744: cmp esi, ebp
    74a746: je 0x74a7ab
    74a748: fld dword ptr [ebx + 0xc8]
- 0x74a75d bytes=e89eb70700 call 0x7c5f00 形态=[fld] 前序(12条):
    74a732: inc ecx
    74a733: jne 0x74a7ab
    74a735: push 0x1c8
    74a73a: call 0x7c8e17
    74a73f: mov esi, eax
    74a741: add esp, 4
    74a744: cmp esi, ebp
    74a746: je 0x74a7ab
    74a748: fld dword ptr [ebx + 0xc8]
    74a74e: call 0x7c5f00
    74a753: fld dword ptr [ebx + 0xcc]
    74a759: mov dword ptr [esp + 0x30], eax
- 0x74a77e bytes=e87db70700 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    74a744: cmp esi, ebp
    74a746: je 0x74a7ab
    74a748: fld dword ptr [ebx + 0xc8]
    74a74e: call 0x7c5f00
    74a753: fld dword ptr [ebx + 0xcc]
    74a759: mov dword ptr [esp + 0x30], eax
    74a75d: call 0x7c5f00
    74a762: fld dword ptr [ebx + 0xd0]
    74a768: fmul qword ptr [0xb1d170]
    74a76e: mov dword ptr [esp + 0x34], eax
    74a772: fmul qword ptr [0x7f6500]
    74a778: fadd qword ptr [0x7e1738]
- 0x74ac66 bytes=e895b20700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    74ac3c: nop 
    74ac3d: nop 
    74ac3e: nop 
    74ac3f: nop 
    74ac40: fld qword ptr [0xb1d1d0]
    74ac46: fsub qword ptr [0xb1d1f8]
    74ac4c: sub esp, 8
    74ac4f: fstp qword ptr [esp]
    74ac52: call 0x4cad50
    74ac57: fmul qword ptr [0xb1d1f0]
    74ac5d: add esp, 8
    74ac60: fmul qword ptr [0x7e1738]
- 0x74acfb bytes=e800b20700 call 0x7c5f00 形态=[fadd] 前序(12条):
    74acd8: add esp, 0xc
    74acdb: ret 
    74acdc: nop 
    74acdd: nop 
    74acde: nop 
    74acdf: nop 
    74ace0: push ecx
    74ace1: mov eax, dword ptr [0xb1d248]
    74ace6: lea ecx, [eax*4]
    74aced: mov dword ptr [esp], ecx
    74acf1: fild dword ptr [esp]
    74acf5: fadd qword ptr [0x7e1738]
- 0x74c286 bytes=e8759c0700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    74c25c: nop 
    74c25d: nop 
    74c25e: nop 
    74c25f: nop 
    74c260: fld qword ptr [0xb1d258]
    74c266: fsub qword ptr [0xb1d280]
    74c26c: sub esp, 8
    74c26f: fstp qword ptr [esp]
    74c272: call 0x4cad50
    74c277: fmul qword ptr [0xb1d278]
    74c27d: add esp, 8
    74c280: fmul qword ptr [0x7e1738]
- 0x74c31b bytes=e8e09b0700 call 0x7c5f00 形态=[fadd] 前序(12条):
    74c2f8: add esp, 0xc
    74c2fb: ret 
    74c2fc: nop 
    74c2fd: nop 
    74c2fe: nop 
    74c2ff: nop 
    74c300: push ecx
    74c301: mov eax, dword ptr [0xb1d2e8]
    74c306: lea ecx, [eax*4]
    74c30d: mov dword ptr [esp], ecx
    74c311: fild dword ptr [esp]
    74c315: fadd qword ptr [0x7e1738]
- 0x74d14f bytes=e8ac8d0700 call 0x7c5f00 形态=[fstp] 前序(12条):
    74d11d: call 0x65c7e0
    74d122: mov dword ptr [esp + 0x10], eax
    74d126: fild dword ptr [esp + 0x10]
    74d12a: fmul qword ptr [0x7e3570]
    74d130: fmul qword ptr [0x7e3cc0]
    74d136: fstp qword ptr [esp + 0x10]
    74d13a: mov ebp, dword ptr [esp + 0x14]
    74d13e: mov ebx, dword ptr [esp + 0x10]
    74d142: push ebp
    74d143: push ebx
    74d144: call 0x4cad00
    74d149: fmul qword ptr [0x7e48e0]
- 0x74d16a bytes=e8918d0700 call 0x7c5f00 形态=[none] 前序(12条):
    74d13e: mov ebx, dword ptr [esp + 0x10]
    74d142: push ebp
    74d143: push ebx
    74d144: call 0x4cad00
    74d149: fmul qword ptr [0x7e48e0]
    74d14f: call 0x7c5f00
    74d154: push ebp
    74d155: push ebx
    74d156: mov dword ptr [edi + 0xc0], eax
    74d15c: call 0x4cacb0
    74d161: fmul qword ptr [0x7e48e0]
    74d167: add esp, 0x10
- 0x74e7b7 bytes=e844770700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    74e796: fild dword ptr [esp + 0x24]
    74e79a: fild dword ptr [esp + 0x20]
    74e79e: fld st(0)
    74e7a0: fmul st(1)
    74e7a2: fld st(2)
    74e7a4: fmul st(3)
    74e7a6: faddp st(1)
    74e7a8: fstp qword ptr [esp]
    74e7ab: fstp st(0)
    74e7ad: fstp st(0)
    74e7af: call 0x4cac40
    74e7b4: add esp, 8
- 0x750206 bytes=e8f55c0700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7501dc: nop 
    7501dd: nop 
    7501de: nop 
    7501df: nop 
    7501e0: fld qword ptr [0xb1d2f8]
    7501e6: fsub qword ptr [0xb1d330]
    7501ec: sub esp, 8
    7501ef: fstp qword ptr [esp]
    7501f2: call 0x4cad50
    7501f7: fmul qword ptr [0xb1d318]
    7501fd: add esp, 8
    750200: fmul qword ptr [0x7e1738]
- 0x75029b bytes=e8605c0700 call 0x7c5f00 形态=[fadd] 前序(12条):
    750278: add esp, 0xc
    75027b: ret 
    75027c: nop 
    75027d: nop 
    75027e: nop 
    75027f: nop 
    750280: push ecx
    750281: mov eax, dword ptr [0xb1d3a0]
    750286: lea ecx, [eax*4]
    75028d: mov dword ptr [esp], ecx
    750291: fild dword ptr [esp]
    750295: fadd qword ptr [0x7e1738]
- 0x75053f bytes=e8bc590700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    750515: test ah, 0x41
    750518: jne 0x750524
    75051a: fstp st(0)
    75051c: fld dword ptr [0x7e2ac8]
    750522: jmp 0x750539
    750524: fcom dword ptr [0x7e1748]
    75052a: fnstsw ax
    75052c: test ah, 0x41
    75052f: je 0x750539
    750531: fstp st(0)
    750533: fld dword ptr [0x7e1748]
    750539: fmul dword ptr [0x7ef38c]
- 0x750989 bytes=e872550700 call 0x7c5f00 形态=[fld] 前序(12条):
    750966: mov ecx, esi
    750968: call 0x406310
    75096d: cmp eax, ebx
    75096f: je 0x75097a
    750971: mov ecx, esi
    750973: call 0x4052f0
    750978: xor esi, esi
    75097a: test ebx, ebx
    75097c: push edi
    75097d: je 0x7509c2
    75097f: fld dword ptr [esp + 0x18]
    750983: fmul dword ptr [0x7ef38c]
- 0x750a5b bytes=e8a0540700 call 0x7c5f00 形态=[none] 前序(12条):
    750a36: xor esi, esi
    750a38: test edi, edi
    750a3a: je 0x750aa5
    750a3c: push edi
    750a3d: lea edx, [esp + 0x18]
    750a41: mov ecx, ebx
    750a43: call 0x750ac0
    750a48: fcom dword ptr [0x7e1748]
    750a4e: fnstsw ax
    750a50: test ah, 0x41
    750a53: jne 0x750a96
    750a55: fmul dword ptr [0x7ef38c]
- 0x750bca bytes=e831530700 call 0x7c5f00 形态=[none] 前序(12条):
    750ba5: pop ebp
    750ba6: pop ebx
    750ba7: add esp, 0x24
    750baa: ret 4
    750bad: lea ecx, [esp + 0x2c]
    750bb1: push ecx
    750bb2: mov ecx, dword ptr [0x887324]
    750bb8: push esi
    750bb9: call 0x6d2140
    750bbe: fild dword ptr [esp + 0x2c]
    750bc2: fsub dword ptr [esp + 0x20]
    750bc6: fst dword ptr [esp + 0x10]
- 0x750be8 bytes=e813530700 call 0x7c5f00 形态=[fstp] 前序(12条):
    750bbe: fild dword ptr [esp + 0x2c]
    750bc2: fsub dword ptr [esp + 0x20]
    750bc6: fst dword ptr [esp + 0x10]
    750bca: call 0x7c5f00
    750bcf: cdq 
    750bd0: xor eax, edx
    750bd2: sub eax, edx
    750bd4: mov dword ptr [esp + 0x38], eax
    750bd8: fild dword ptr [esp + 0x38]
    750bdc: fstp dword ptr [esp + 0x38]
    750be0: fild dword ptr [esp + 0x30]
    750be4: fsub dword ptr [esp + 0x24]
- 0x750d24 bytes=e8d7510700 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    750cf7: fstp st(0)
    750cf9: fld dword ptr [esp + 0x10]
    750cfd: fcomp dword ptr [esp + 0x1c]
    750d01: fnstsw ax
    750d03: test ah, 0x41
    750d06: jne 0x750d10
    750d08: mov edx, dword ptr [esp + 0x1c]
    750d0c: mov dword ptr [esp + 0x10], edx
    750d10: fld dword ptr [esp + 0x10]
    750d14: fmul dword ptr [0x7f68e8]
    750d1a: fdiv dword ptr [esp + 0x1c]
    750d1e: fadd dword ptr [0x7f68e8]
- 0x750dc6 bytes=e835510700 call 0x7c5f00 形态=[fld] 前序(12条):
    750da2: je 0x750db8
    750da4: mov ecx, edi
    750da6: call 0x405190
    750dab: mov esi, eax
    750dad: test esi, esi
    750daf: je 0x750e0c
    750db1: mov ecx, esi
    750db3: call 0x4052e0
    750db8: test esi, esi
    750dba: je 0x750e0c
    750dbc: fld dword ptr [esp + 0x10]
    750dc0: fmul dword ptr [0x7ef38c]
- 0x752116 bytes=e8e53d0700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7520ec: nop 
    7520ed: nop 
    7520ee: nop 
    7520ef: nop 
    7520f0: fld qword ptr [0xb1d3c0]
    7520f6: fsub qword ptr [0xb1d400]
    7520fc: sub esp, 8
    7520ff: fstp qword ptr [esp]
    752102: call 0x4cad50
    752107: fmul qword ptr [0xb1d3e8]
    75210d: add esp, 8
    752110: fmul qword ptr [0x7e1738]
- 0x7521ab bytes=e8503d0700 call 0x7c5f00 形态=[fadd] 前序(12条):
    752188: add esp, 0xc
    75218b: ret 
    75218c: nop 
    75218d: nop 
    75218e: nop 
    75218f: nop 
    752190: push ecx
    752191: mov eax, dword ptr [0xb1d498]
    752196: lea ecx, [eax*4]
    75219d: mov dword ptr [esp], ecx
    7521a1: fild dword ptr [esp]
    7521a5: fadd qword ptr [0x7e1738]
- 0x754442 bytes=e8b91a0700 call 0x7c5f00 形态=[fld] 前序(12条):
    75441c: lea edx, [esp + 0x18]
    754420: push edx
    754421: push eax
    754422: mov ecx, dword ptr [eax]
    754424: call 0x756590
    754429: mov eax, dword ptr [0xb2d820]
    75442e: inc esi
    75442f: add edi, 4
    754432: cmp esi, eax
    754434: jl 0x75441a
    754436: fld dword ptr [0xb2d948]
    75443c: fsub dword ptr [0xb2d5e0]
- 0x754456 bytes=e8a51a0700 call 0x7c5f00 形态=[fld] 前序(12条):
    754424: call 0x756590
    754429: mov eax, dword ptr [0xb2d820]
    75442e: inc esi
    75442f: add edi, 4
    754432: cmp esi, eax
    754434: jl 0x75441a
    754436: fld dword ptr [0xb2d948]
    75443c: fsub dword ptr [0xb2d5e0]
    754442: call 0x7c5f00
    754447: mov dword ptr [ebx + 8], eax
    75444a: fld dword ptr [0xb2d94c]
    754450: fsub dword ptr [0xb2d5e4]
- 0x7544d1 bytes=e82a1a0700 call 0x7c5f00 形态=[none] 前序(12条):
    7544a6: mov dword ptr [0xb2fb60], ecx
    7544ac: mov edx, dword ptr [eax + 4]
    7544af: mov dword ptr [0xb2fb64], edx
    7544b5: mov ecx, dword ptr [eax + 8]
    7544b8: mov dword ptr [0xb2fb68], ecx
    7544be: mov edx, dword ptr [eax + 0xc]
    7544c1: mov dword ptr [0xb2fb6c], edx
    7544c7: mov eax, dword ptr [ebx + 8]
    7544ca: cdq 
    7544cb: sub eax, edx
    7544cd: mov esi, eax
    7544cf: sar esi, 1
- 0x7544ec bytes=e80f1a0700 call 0x7c5f00 形态=[fld] 前序(12条):
    7544cd: mov esi, eax
    7544cf: sar esi, 1
    7544d1: call 0x7c5f00
    7544d6: mov ecx, dword ptr [esp + 0x14]
    7544da: sub eax, esi
    7544dc: fld dword ptr [esp + 0x1c]
    7544e0: mov dword ptr [ecx], eax
    7544e2: mov eax, dword ptr [ebx + 0xc]
    7544e5: cdq 
    7544e6: sub eax, edx
    7544e8: mov esi, eax
    7544ea: sar esi, 1
- 0x754655 bytes=e8a6180700 call 0x7c5f00 形态=[fld] 前序(12条):
    75462f: lea ecx, [esp + 0x1c]
    754633: push ecx
    754634: push eax
    754635: mov ecx, dword ptr [eax]
    754637: call 0x756590
    75463c: mov eax, dword ptr [0xb2d820]
    754641: inc esi
    754642: add edi, 4
    754645: cmp esi, eax
    754647: jl 0x75462d
    754649: fld dword ptr [0xb2d948]
    75464f: fsub dword ptr [0xb2d5e0]
- 0x754668 bytes=e893180700 call 0x7c5f00 形态=[fld] 前序(12条):
    754637: call 0x756590
    75463c: mov eax, dword ptr [0xb2d820]
    754641: inc esi
    754642: add edi, 4
    754645: cmp esi, eax
    754647: jl 0x75462d
    754649: fld dword ptr [0xb2d948]
    75464f: fsub dword ptr [0xb2d5e0]
    754655: call 0x7c5f00
    75465a: fld dword ptr [0xb2d94c]
    754660: fsub dword ptr [0xb2d5e4]
    754666: mov esi, eax
- 0x7546c1 bytes=e83a180700 call 0x7c5f00 形态=[none] 前序(12条):
    754697: sub eax, 4
    75469a: sub ebx, 4
    75469d: mov dword ptr [esp + 0x38], eax
    7546a1: mov dword ptr [0xb2fb64], eax
    7546a6: mov eax, esi
    7546a8: mov dword ptr [0xb2fb60], ebx
    7546ae: cdq 
    7546af: sub eax, edx
    7546b1: mov dword ptr [0xb2fb68], esi
    7546b7: mov ebp, eax
    7546b9: mov dword ptr [0xb2fb6c], edi
    7546bf: sar ebp, 1
- 0x7546d9 bytes=e822180700 call 0x7c5f00 形态=[fld] 前序(12条):
    7546b7: mov ebp, eax
    7546b9: mov dword ptr [0xb2fb6c], edi
    7546bf: sar ebp, 1
    7546c1: call 0x7c5f00
    7546c6: sub eax, ebp
    7546c8: mov dword ptr [esp + 0x14], eax
    7546cc: mov eax, edi
    7546ce: fld dword ptr [esp + 0x20]
    7546d2: cdq 
    7546d3: sub eax, edx
    7546d5: mov ebp, eax
    7546d7: sar ebp, 1
- 0x754a06 bytes=e8f5140700 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7549dc: nop 
    7549dd: nop 
    7549de: nop 
    7549df: nop 
    7549e0: fld qword ptr [0xb43ed8]
    7549e6: fsub qword ptr [0xb43f00]
    7549ec: sub esp, 8
    7549ef: fstp qword ptr [esp]
    7549f2: call 0x4cad50
    7549f7: fmul qword ptr [0xb43ef8]
    7549fd: add esp, 8
    754a00: fmul qword ptr [0x7e1738]
- 0x754a9b bytes=e860140700 call 0x7c5f00 形态=[fadd] 前序(12条):
    754a78: add esp, 0xc
    754a7b: ret 
    754a7c: nop 
    754a7d: nop 
    754a7e: nop 
    754a7f: nop 
    754a80: push ecx
    754a81: mov eax, dword ptr [0xb45578]
    754a86: lea ecx, [eax*4]
    754a8d: mov dword ptr [esp], ecx
    754a91: fild dword ptr [esp]
    754a95: fadd qword ptr [0x7e1738]
- 0x755b0b bytes=e8f0030700 call 0x7c5f00 形态=[fstp] 前序(12条):
    755adc: mov eax, dword ptr [edx]
    755ade: mov dword ptr [esp + 8], eax
    755ae2: sub esp, 8
    755ae5: fild dword ptr [esp + 0x10]
    755ae9: fisub dword ptr [esp + 0x14]
    755aed: fstp qword ptr [esp + 8]
    755af1: fild dword ptr [ecx + 4]
    755af4: fisub dword ptr [edx + 4]
    755af7: fstp qword ptr [esp]
    755afa: call 0x4cae30
    755aff: fsub qword ptr [0x7e2820]
    755b05: fmul qword ptr [0x7e2818]
- 0x7566a2 bytes=e859f80600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    756678: imul edx, ecx
    75667b: mov ecx, dword ptr [esi + 0x8468d4]
    756681: imul edx, eax
    756684: dec eax
    756685: imul ecx, eax
    756688: add edx, ecx
    75668a: mov dword ptr [esp + 0x2c], edx
    75668e: mov edx, dword ptr [esp + 0x5c]
    756692: fld dword ptr [edi]
    756694: fadd dword ptr [0x7f695c]
    75669a: fsub dword ptr [edx]
    75669c: fmul dword ptr [0x7e2224]
- 0x7566c2 bytes=e839f80600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    75668e: mov edx, dword ptr [esp + 0x5c]
    756692: fld dword ptr [edi]
    756694: fadd dword ptr [0x7f695c]
    75669a: fsub dword ptr [edx]
    75669c: fmul dword ptr [0x7e2224]
    7566a2: call 0x7c5f00
    7566a7: mov word ptr [esp + 0x38], ax
    7566ac: mov eax, dword ptr [esp + 0x5c]
    7566b0: fld dword ptr [edi + 4]
    7566b3: fadd dword ptr [0x7f695c]
    7566b9: fsub dword ptr [eax + 4]
    7566bc: fmul dword ptr [0x7e2224]
- 0x7566e2 bytes=e819f80600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7566ac: mov eax, dword ptr [esp + 0x5c]
    7566b0: fld dword ptr [edi + 4]
    7566b3: fadd dword ptr [0x7f695c]
    7566b9: fsub dword ptr [eax + 4]
    7566bc: fmul dword ptr [0x7e2224]
    7566c2: call 0x7c5f00
    7566c7: mov ecx, dword ptr [esp + 0x5c]
    7566cb: mov word ptr [esp + 0x3a], ax
    7566d0: fld dword ptr [edi + 8]
    7566d3: fadd dword ptr [0x7f695c]
    7566d9: fsub dword ptr [ecx + 8]
    7566dc: fmul dword ptr [0x7e2224]
- 0x7566fd bytes=e8fef70600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7566cb: mov word ptr [esp + 0x3a], ax
    7566d0: fld dword ptr [edi + 8]
    7566d3: fadd dword ptr [0x7f695c]
    7566d9: fsub dword ptr [ecx + 8]
    7566dc: fmul dword ptr [0x7e2224]
    7566e2: call 0x7c5f00
    7566e7: fild dword ptr [esp + 0x18]
    7566eb: mov word ptr [esp + 0x3c], ax
    7566f0: fld dword ptr [ebp]
    7566f3: fsub dword ptr [edi]
    7566f5: fdiv st(1)
    7566f7: fmul dword ptr [0x7e2224]
- 0x756721 bytes=e8daf70600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7566f3: fsub dword ptr [edi]
    7566f5: fdiv st(1)
    7566f7: fmul dword ptr [0x7e2224]
    7566fd: call 0x7c5f00
    756702: fild dword ptr [esp + 0x14]
    756706: mov edx, dword ptr [esp + 0x58]
    75670a: mov word ptr [esp + 0x3e], ax
    75670f: fstp dword ptr [esp + 0x5c]
    756713: fld dword ptr [edx]
    756715: fsub dword ptr [edi]
    756717: fdiv dword ptr [esp + 0x5c]
    75671b: fmul dword ptr [0x7e2224]
- 0x756752 bytes=e8a9f70600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    756721: call 0x7c5f00
    756726: mov word ptr [esp + 0x44], ax
    75672b: mov eax, dword ptr [esp + 0x1c]
    75672f: mov ecx, dword ptr [esp + 0x10]
    756733: and eax, 0xff
    756738: mov dword ptr [esp + 0x1c], eax
    75673c: fild dword ptr [esp + 0x1c]
    756740: fstp dword ptr [esp + 0x14]
    756744: fld dword ptr [ecx]
    756746: fsub dword ptr [edi]
    756748: fdiv dword ptr [esp + 0x14]
    75674c: fmul dword ptr [0x7e2224]
- 0x75676a bytes=e891f70600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75673c: fild dword ptr [esp + 0x1c]
    756740: fstp dword ptr [esp + 0x14]
    756744: fld dword ptr [ecx]
    756746: fsub dword ptr [edi]
    756748: fdiv dword ptr [esp + 0x14]
    75674c: fmul dword ptr [0x7e2224]
    756752: call 0x7c5f00
    756757: mov word ptr [esp + 0x4a], ax
    75675c: fld dword ptr [ebp + 4]
    75675f: fsub dword ptr [edi + 4]
    756762: fdiv st(1)
    756764: fmul dword ptr [0x7e2224]
- 0x756788 bytes=e873f70600 call 0x7c5f00 形态=[fld] 前序(12条):
    756757: mov word ptr [esp + 0x4a], ax
    75675c: fld dword ptr [ebp + 4]
    75675f: fsub dword ptr [edi + 4]
    756762: fdiv st(1)
    756764: fmul dword ptr [0x7e2224]
    75676a: call 0x7c5f00
    75676f: mov edx, dword ptr [esp + 0x58]
    756773: mov word ptr [esp + 0x40], ax
    756778: fld dword ptr [edx + 4]
    75677b: fsub dword ptr [edi + 4]
    75677e: fdiv dword ptr [esp + 0x5c]
    756782: fmul dword ptr [0x7e2224]
- 0x7567a6 bytes=e855f70600 call 0x7c5f00 形态=[fld] 前序(12条):
    756773: mov word ptr [esp + 0x40], ax
    756778: fld dword ptr [edx + 4]
    75677b: fsub dword ptr [edi + 4]
    75677e: fdiv dword ptr [esp + 0x5c]
    756782: fmul dword ptr [0x7e2224]
    756788: call 0x7c5f00
    75678d: mov word ptr [esp + 0x46], ax
    756792: mov eax, dword ptr [esp + 0x10]
    756796: fld dword ptr [eax + 4]
    756799: fsub dword ptr [edi + 4]
    75679c: fdiv dword ptr [esp + 0x14]
    7567a0: fmul dword ptr [0x7e2224]
- 0x7567c7 bytes=e834f70600 call 0x7c5f00 形态=[fld] 前序(12条):
    756799: fsub dword ptr [edi + 4]
    75679c: fdiv dword ptr [esp + 0x14]
    7567a0: fmul dword ptr [0x7e2224]
    7567a6: call 0x7c5f00
    7567ab: mov word ptr [esp + 0x4c], ax
    7567b0: mov eax, dword ptr [0xb43180]
    7567b5: test eax, eax
    7567b7: je 0x756811
    7567b9: fld dword ptr [ebp + 8]
    7567bc: fsub dword ptr [edi + 8]
    7567bf: fdiv st(1)
    7567c1: fmul dword ptr [0x7e2224]
- 0x7567e7 bytes=e814f70600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7567b9: fld dword ptr [ebp + 8]
    7567bc: fsub dword ptr [edi + 8]
    7567bf: fdiv st(1)
    7567c1: fmul dword ptr [0x7e2224]
    7567c7: call 0x7c5f00
    7567cc: mov ecx, dword ptr [esp + 0x58]
    7567d0: mov word ptr [esp + 0x42], ax
    7567d5: fstp st(0)
    7567d7: fld dword ptr [ecx + 8]
    7567da: fsub dword ptr [edi + 8]
    7567dd: fdiv dword ptr [esp + 0x5c]
    7567e1: fmul dword ptr [0x7e2224]
- 0x756805 bytes=e8f6f60600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7567d5: fstp st(0)
    7567d7: fld dword ptr [ecx + 8]
    7567da: fsub dword ptr [edi + 8]
    7567dd: fdiv dword ptr [esp + 0x5c]
    7567e1: fmul dword ptr [0x7e2224]
    7567e7: call 0x7c5f00
    7567ec: mov edx, dword ptr [esp + 0x10]
    7567f0: mov word ptr [esp + 0x48], ax
    7567f5: fld dword ptr [edx + 8]
    7567f8: fsub dword ptr [edi + 8]
    7567fb: fdiv dword ptr [esp + 0x14]
    7567ff: fmul dword ptr [0x7e2224]
- 0x7568cc bytes=e82ff60600 call 0x7c5f00 形态=[none] 前序(12条):
    756897: lea eax, [eax + edx*8]
    75689a: mov dl, byte ptr [ecx + eax*4 + 0xa0]
    7568a1: fmul dword ptr [0x7e2224]
    7568a7: lea eax, [ecx + eax*4]
    7568aa: mov byte ptr [esp + 0x7c], dl
    7568ae: mov cl, byte ptr [eax + 0xa1]
    7568b4: mov edx, dword ptr [eax + 4]
    7568b7: mov eax, dword ptr [esp + 0x7c]
    7568bb: mov byte ptr [esp + 0x24], cl
    7568bf: and eax, 0xff
    7568c4: mov dword ptr [esp + 0x48], edx
    7568c8: mov dword ptr [esp + 0x10], eax
- 0x7568e8 bytes=e813f60600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7568b4: mov edx, dword ptr [eax + 4]
    7568b7: mov eax, dword ptr [esp + 0x7c]
    7568bb: mov byte ptr [esp + 0x24], cl
    7568bf: and eax, 0xff
    7568c4: mov dword ptr [esp + 0x48], edx
    7568c8: mov dword ptr [esp + 0x10], eax
    7568cc: call 0x7c5f00
    7568d1: fld dword ptr [esi + 0x28]
    7568d4: fadd dword ptr [0x7f695c]
    7568da: mov word ptr [esp + 0x5c], ax
    7568df: fsub dword ptr [ebx + 4]
    7568e2: fmul dword ptr [0x7e2224]
- 0x7568f7 bytes=e804f60600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7568c4: mov dword ptr [esp + 0x48], edx
    7568c8: mov dword ptr [esp + 0x10], eax
    7568cc: call 0x7c5f00
    7568d1: fld dword ptr [esi + 0x28]
    7568d4: fadd dword ptr [0x7f695c]
    7568da: mov word ptr [esp + 0x5c], ax
    7568df: fsub dword ptr [ebx + 4]
    7568e2: fmul dword ptr [0x7e2224]
    7568e8: call 0x7c5f00
    7568ed: fild dword ptr [esi + 0x40]
    7568f0: mov word ptr [esp + 0x5e], ax
    7568f5: fadd dword ptr [ebx]
- 0x756905 bytes=e8f6f50600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7568d4: fadd dword ptr [0x7f695c]
    7568da: mov word ptr [esp + 0x5c], ax
    7568df: fsub dword ptr [ebx + 4]
    7568e2: fmul dword ptr [0x7e2224]
    7568e8: call 0x7c5f00
    7568ed: fild dword ptr [esi + 0x40]
    7568f0: mov word ptr [esp + 0x5e], ax
    7568f5: fadd dword ptr [ebx]
    7568f7: call 0x7c5f00
    7568fc: fild dword ptr [esi + 0x44]
    7568ff: mov dword ptr [esi + 0x40], eax
    756902: fadd dword ptr [ebx + 4]
- 0x756925 bytes=e8d6f50600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7568fc: fild dword ptr [esi + 0x44]
    7568ff: mov dword ptr [esi + 0x40], eax
    756902: fadd dword ptr [ebx + 4]
    756905: call 0x7c5f00
    75690a: fild dword ptr [esp + 0x10]
    75690e: mov ebp, eax
    756910: mov dword ptr [esi + 0x44], ebp
    756913: mov dword ptr [esp + 0x30], ebp
    756917: fld dword ptr [esi + 0x18]
    75691a: fsub dword ptr [esi + 0x24]
    75691d: fdiv st(1)
    75691f: fmul dword ptr [0x7e2224]
- 0x75695a bytes=e8a1f50600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75691f: fmul dword ptr [0x7e2224]
    756925: call 0x7c5f00
    75692a: mov word ptr [esp + 0x62], ax
    75692f: mov eax, dword ptr [esp + 0x24]
    756933: and eax, 0xff
    756938: mov dword ptr [esp + 0x80], eax
    75693f: fild dword ptr [esp + 0x80]
    756946: fstp dword ptr [esp + 0x7c]
    75694a: fld dword ptr [esi + 0x30]
    75694d: fsub dword ptr [esi + 0x24]
    756950: fdiv dword ptr [esp + 0x7c]
    756954: fmul dword ptr [0x7e2224]
- 0x756972 bytes=e889f50600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75693f: fild dword ptr [esp + 0x80]
    756946: fstp dword ptr [esp + 0x7c]
    75694a: fld dword ptr [esi + 0x30]
    75694d: fsub dword ptr [esi + 0x24]
    756950: fdiv dword ptr [esp + 0x7c]
    756954: fmul dword ptr [0x7e2224]
    75695a: call 0x7c5f00
    75695f: fld dword ptr [esi + 0x1c]
    756962: fsub dword ptr [esi + 0x28]
    756965: mov word ptr [esp + 0x68], ax
    75696a: fdiv st(1)
    75696c: fmul dword ptr [0x7e2224]
- 0x75698e bytes=e86df50600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75695f: fld dword ptr [esi + 0x1c]
    756962: fsub dword ptr [esi + 0x28]
    756965: mov word ptr [esp + 0x68], ax
    75696a: fdiv st(1)
    75696c: fmul dword ptr [0x7e2224]
    756972: call 0x7c5f00
    756977: fstp st(0)
    756979: fld dword ptr [esi + 0x34]
    75697c: fsub dword ptr [esi + 0x28]
    75697f: mov word ptr [esp + 0x64], ax
    756984: fdiv dword ptr [esp + 0x7c]
    756988: fmul dword ptr [0x7e2224]
- 0x7586bf bytes=e83cd80600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    758698: faddp st(1)
    75869a: fld dword ptr [ebx + 4]
    75869d: fmul dword ptr [edi]
    75869f: faddp st(1)
    7586a1: fcom qword ptr [0x7e2800]
    7586a7: fnstsw ax
    7586a9: test ah, 1
    7586ac: je 0x7586b9
    7586ae: fstp st(0)
    7586b0: mov byte ptr [esi + 0xb45990], 0
    7586b7: jmp 0x7586ca
    7586b9: fmul dword ptr [0x7f6960]
- 0x758845 bytes=e8b6d60600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    758819: je 0x758823
    75881b: fstp st(0)
    75881d: fld dword ptr [0x7e1748]
    758823: fadd dword ptr [esp + 0x3c]
    758827: fcom qword ptr [0x7e2800]
    75882d: fnstsw ax
    75882f: test ah, 1
    758832: je 0x75883f
    758834: fstp st(0)
    758836: mov byte ptr [edi + 0xb45990], 0
    75883d: jmp 0x758850
    75883f: fmul dword ptr [0x7f6960]
- 0x759086 bytes=e875ce0600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75905c: nop 
    75905d: nop 
    75905e: nop 
    75905f: nop 
    759060: fld qword ptr [0xb45b10]
    759066: fsub qword ptr [0xb45b38]
    75906c: sub esp, 8
    75906f: fstp qword ptr [esp]
    759072: call 0x4cad50
    759077: fmul qword ptr [0xb45b30]
    75907d: add esp, 8
    759080: fmul qword ptr [0x7e1738]
- 0x75911b bytes=e8e0cd0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7590f8: add esp, 0xc
    7590fb: ret 
    7590fc: nop 
    7590fd: nop 
    7590fe: nop 
    7590ff: nop 
    759100: push ecx
    759101: mov eax, dword ptr [0xb45ba0]
    759106: lea ecx, [eax*4]
    75910d: mov dword ptr [esp], ecx
    759111: fild dword ptr [esp]
    759115: fadd qword ptr [0x7e1738]
- 0x75a996 bytes=e865b50600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75a96c: nop 
    75a96d: nop 
    75a96e: nop 
    75a96f: nop 
    75a970: fld qword ptr [0xb45bb0]
    75a976: fsub qword ptr [0xb45bd8]
    75a97c: sub esp, 8
    75a97f: fstp qword ptr [esp]
    75a982: call 0x4cad50
    75a987: fmul qword ptr [0xb45bd0]
    75a98d: add esp, 8
    75a990: fmul qword ptr [0x7e1738]
- 0x75aa2b bytes=e8d0b40600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75aa08: add esp, 0xc
    75aa0b: ret 
    75aa0c: nop 
    75aa0d: nop 
    75aa0e: nop 
    75aa0f: nop 
    75aa10: push ecx
    75aa11: mov eax, dword ptr [0xb45c28]
    75aa16: lea ecx, [eax*4]
    75aa1d: mov dword ptr [esp], ecx
    75aa21: fild dword ptr [esp]
    75aa25: fadd qword ptr [0x7e1738]
- 0x75af7b bytes=e880af0600 call 0x7c5f00 形态=[fld] 前序(12条):
    75af55: je 0x75af69
    75af57: mov eax, dword ptr [ecx]
    75af59: call dword ptr [eax + 0x548]
    75af5f: pop edi
    75af60: pop esi
    75af61: pop ebp
    75af62: pop ebx
    75af63: add esp, 0x38
    75af66: ret 4
    75af69: mov ecx, dword ptr [0x8871e0]
    75af6f: fld qword ptr [ecx + 0x1760]
    75af75: fmul qword ptr [0x7e27f8]
- 0x75b998 bytes=e863a50600 call 0x7c5f00 形态=[fld] 前序(12条):
    75b96b: inc edx
    75b96c: mov word ptr [esp + 0x4e], ax
    75b971: mov eax, dword ptr [esp + 0x4c]
    75b975: push edx
    75b976: push 0
    75b978: push eax
    75b979: call 0x4d3920
    75b97e: mov ecx, dword ptr [0x8871e0]
    75b984: mov edi, dword ptr [0xa8ed84]
    75b98a: mov bl, al
    75b98c: fld qword ptr [ecx + 0x1760]
    75b992: fmul qword ptr [0x7e27f8]
- 0x75bc81 bytes=e87aa20600 call 0x7c5f00 形态=[fstp] 前序(12条):
    75bc52: fild dword ptr [esp + 0x4c]
    75bc56: sub esp, 8
    75bc59: sub esp, 8
    75bc5c: fisub dword ptr [esp + 0x34]
    75bc60: fstp qword ptr [esp + 8]
    75bc64: fild dword ptr [eax + 4]
    75bc67: fisub dword ptr [ebx + 4]
    75bc6a: fstp qword ptr [esp]
    75bc6d: call 0x4cae30
    75bc72: fsub qword ptr [0x7e2820]
    75bc78: add esp, 0x10
    75bc7b: fmul qword ptr [0x7e2818]
- 0x75bd68 bytes=e893a10600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    75bd48: fild dword ptr [esp + 0x24]
    75bd4c: sub esp, 8
    75bd4f: fld st(0)
    75bd51: fmul st(1)
    75bd53: fld st(2)
    75bd55: fmul st(3)
    75bd57: faddp st(1)
    75bd59: fstp qword ptr [esp]
    75bd5c: fstp st(0)
    75bd5e: fstp st(0)
    75bd60: call 0x4cac40
    75bd65: add esp, 8
- 0x75c01c bytes=e8df9e0600 call 0x7c5f00 形态=[fstp] 前序(12条):
    75bfed: fild dword ptr [esp + 0x24]
    75bff1: sub esp, 8
    75bff4: sub esp, 8
    75bff7: fisub dword ptr [esp + 0x2c]
    75bffb: fstp qword ptr [esp + 8]
    75bfff: fild dword ptr [eax + 4]
    75c002: fisub dword ptr [ebx + 4]
    75c005: fstp qword ptr [esp]
    75c008: call 0x4cae30
    75c00d: fsub qword ptr [0x7e2820]
    75c013: add esp, 0x10
    75c016: fmul qword ptr [0x7e2818]
- 0x75c0a9 bytes=e8529e0600 call 0x7c5f00 形态=[fstp] 前序(12条):
    75c07e: fstp qword ptr [esp + 0x24]
    75c082: fild dword ptr [esp + 0x14]
    75c086: mov ebx, dword ptr [esp + 0x28]
    75c08a: mov edx, dword ptr [esp + 0x24]
    75c08e: push ebx
    75c08f: push edx
    75c090: fstp qword ptr [esp + 0x24]
    75c094: fild dword ptr [esp + 0x48]
    75c098: fstp qword ptr [esp + 0x1c]
    75c09c: call 0x4cacb0
    75c0a1: fmul qword ptr [esp + 0x24]
    75c0a5: fsubr qword ptr [esp + 0x1c]
- 0x75c0c6 bytes=e8359e0600 call 0x7c5f00 形态=[none] 前序(12条):
    75c09c: call 0x4cacb0
    75c0a1: fmul qword ptr [esp + 0x24]
    75c0a5: fsubr qword ptr [esp + 0x1c]
    75c0a9: call 0x7c5f00
    75c0ae: mov esi, eax
    75c0b0: mov eax, dword ptr [esp + 0x2c]
    75c0b4: push ebx
    75c0b5: push eax
    75c0b6: call 0x4cad00
    75c0bb: fmul qword ptr [esp + 0x2c]
    75c0bf: add esp, 0x10
    75c0c2: fiadd dword ptr [esp + 0x3c]
- 0x75cd86 bytes=e875910600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75cd5c: nop 
    75cd5d: nop 
    75cd5e: nop 
    75cd5f: nop 
    75cd60: fld qword ptr [0xb45c30]
    75cd66: fsub qword ptr [0xb45c48]
    75cd6c: sub esp, 8
    75cd6f: fstp qword ptr [esp]
    75cd72: call 0x4cad50
    75cd77: fmul qword ptr [0xb45c40]
    75cd7d: add esp, 8
    75cd80: fmul qword ptr [0x7e1738]
- 0x75ce1b bytes=e8e0900600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75cdf8: add esp, 0xc
    75cdfb: ret 
    75cdfc: nop 
    75cdfd: nop 
    75cdfe: nop 
    75cdff: nop 
    75ce00: push ecx
    75ce01: mov eax, dword ptr [0xb45c98]
    75ce06: lea ecx, [eax*4]
    75ce0d: mov dword ptr [esp], ecx
    75ce11: fild dword ptr [esp]
    75ce15: fadd qword ptr [0x7e1738]
- 0x75e836 bytes=e8c5760600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    75e80c: nop 
    75e80d: nop 
    75e80e: nop 
    75e80f: nop 
    75e810: fld qword ptr [0xb45d60]
    75e816: fsub qword ptr [0xb45d90]
    75e81c: sub esp, 8
    75e81f: fstp qword ptr [esp]
    75e822: call 0x4cad50
    75e827: fmul qword ptr [0xb45d80]
    75e82d: add esp, 8
    75e830: fmul qword ptr [0x7e1738]
- 0x75e8cb bytes=e830760600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75e8a8: add esp, 0xc
    75e8ab: ret 
    75e8ac: nop 
    75e8ad: nop 
    75e8ae: nop 
    75e8af: nop 
    75e8b0: push ecx
    75e8b1: mov eax, dword ptr [0xb725c8]
    75e8b6: lea ecx, [eax*4]
    75e8bd: mov dword ptr [esp], ecx
    75e8c1: fild dword ptr [esp]
    75e8c5: fadd qword ptr [0x7e1738]
- 0x75f05f bytes=e89c6e0600 call 0x7c5f00 形态=[fstp] 前序(12条):
    75f03b: mov ebx, ebp
    75f03d: xor esi, esi
    75f03f: imul ebx, ebp
    75f042: mov eax, esi
    75f044: sub esp, 8
    75f047: imul eax, esi
    75f04a: add eax, ebx
    75f04c: mov dword ptr [esp + 0x1c], eax
    75f050: fild dword ptr [esp + 0x1c]
    75f054: fstp qword ptr [esp]
    75f057: call 0x4cac40
    75f05c: add esp, 8
- 0x75f0ab bytes=e8506e0600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    75f07a: jl 0x75f03b
    75f07c: xor edi, edi
    75f07e: mov esi, 0xb46254
    75f083: mov dword ptr [esp + 0x14], edi
    75f087: fild dword ptr [esp + 0x14]
    75f08b: sub esp, 8
    75f08e: fmul qword ptr [0x7f6de0]
    75f094: fstp qword ptr [esp]
    75f097: call 0x4cacb0
    75f09c: fmul qword ptr [0x7ed8d8]
    75f0a2: add esp, 8
    75f0a5: fadd qword ptr [0x7edb10]
- 0x75f0f4 bytes=e8076e0600 call 0x7c5f00 形态=[fadd,fstp] 前序(12条):
    75f0c1: mov dword ptr [esp + 0x14], edx
    75f0c5: jl 0x75f087
    75f0c7: mov dword ptr [esp + 0x14], edi
    75f0cb: mov esi, 0xb45e68
    75f0d0: fild dword ptr [esp + 0x14]
    75f0d4: sub esp, 8
    75f0d7: fmul qword ptr [0x7e3860]
    75f0dd: fstp qword ptr [esp]
    75f0e0: call 0x4cacb0
    75f0e5: fmul qword ptr [0x7ed8d8]
    75f0eb: add esp, 8
    75f0ee: fadd qword ptr [0x7edb10]
- 0x75f565 bytes=e896690600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75f54d: push ebx
    75f54e: mov ebx, dword ptr [esp + 0x14]
    75f552: push ebp
    75f553: push esi
    75f554: fild dword ptr [ebx]
    75f556: mov esi, edx
    75f558: push edi
    75f559: mov edi, ecx
    75f55b: fmul dword ptr [esp + 0x24]
    75f55f: fild dword ptr [esi]
    75f561: fmul st(2)
    75f563: faddp st(1)
- 0x75f57a bytes=e881690600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75f559: mov edi, ecx
    75f55b: fmul dword ptr [esp + 0x24]
    75f55f: fild dword ptr [esi]
    75f561: fmul st(2)
    75f563: faddp st(1)
    75f565: call 0x7c5f00
    75f56a: fild dword ptr [ebx + 4]
    75f56d: mov ebp, eax
    75f56f: fmul dword ptr [esp + 0x24]
    75f573: fild dword ptr [esi + 4]
    75f576: fmul st(2)
    75f578: faddp st(1)
- 0x75f591 bytes=e86a690600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75f56d: mov ebp, eax
    75f56f: fmul dword ptr [esp + 0x24]
    75f573: fild dword ptr [esi + 4]
    75f576: fmul st(2)
    75f578: faddp st(1)
    75f57a: call 0x7c5f00
    75f57f: fild dword ptr [ebx + 8]
    75f582: mov dword ptr [esp + 0x14], eax
    75f586: fmul dword ptr [esp + 0x24]
    75f58a: fild dword ptr [esi + 8]
    75f58d: fmul st(2)
    75f58f: faddp st(1)
- 0x75f5e2 bytes=e819690600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75f5ca: push ebx
    75f5cb: mov ebx, dword ptr [esp + 8]
    75f5cf: push ebp
    75f5d0: push esi
    75f5d1: fild dword ptr [ebx]
    75f5d3: push edi
    75f5d4: mov edi, edx
    75f5d6: mov esi, ecx
    75f5d8: fmul dword ptr [esp + 0x18]
    75f5dc: fild dword ptr [edi]
    75f5de: fmul st(2)
    75f5e0: faddp st(1)
- 0x75f5f7 bytes=e804690600 call 0x7c5f00 形态=[fadd] 前序(12条):
    75f5d6: mov esi, ecx
    75f5d8: fmul dword ptr [esp + 0x18]
    75f5dc: fild dword ptr [edi]
    75f5de: fmul st(2)
    75f5e0: faddp st(1)
    75f5e2: call 0x7c5f00
    75f5e7: fild dword ptr [ebx + 4]
    75f5ea: mov ebp, eax
    75f5ec: fmul dword ptr [esp + 0x18]
    75f5f0: fild dword ptr [edi + 4]
    75f5f3: fmul st(2)
    75f5f5: faddp st(1)
- 0x76119d bytes=e85e4d0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761170: fnstsw ax
    761172: mov dword ptr [esp + 0x10], ecx
    761176: test ah, 1
    761179: jne 0x761637
    76117f: fld qword ptr [esp + 0x40]
    761183: fld st(0)
    761185: fsubr qword ptr [0x7e1718]
    76118b: fild dword ptr [esi + 0xc8]
    761191: fmul st(2)
    761193: fild dword ptr [esi + 0xbc]
    761199: fmul st(2)
    76119b: faddp st(1)
- 0x7611b5 bytes=e8464d0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    76118b: fild dword ptr [esi + 0xc8]
    761191: fmul st(2)
    761193: fild dword ptr [esi + 0xbc]
    761199: fmul st(2)
    76119b: faddp st(1)
    76119d: call 0x7c5f00
    7611a2: fild dword ptr [esi + 0xc4]
    7611a8: push eax
    7611a9: fmul st(2)
    7611ab: fild dword ptr [esi + 0xb8]
    7611b1: fmul st(2)
    7611b3: faddp st(1)
- 0x7611cd bytes=e82e4d0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7611a8: push eax
    7611a9: fmul st(2)
    7611ab: fild dword ptr [esi + 0xb8]
    7611b1: fmul st(2)
    7611b3: faddp st(1)
    7611b5: call 0x7c5f00
    7611ba: fild dword ptr [esi + 0xc0]
    7611c0: push eax
    7611c1: fmul st(2)
    7611c3: fild dword ptr [esi + 0xb4]
    7611c9: fmul st(2)
    7611cb: faddp st(1)
- 0x7613ca bytes=e8314b0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76139c: mov dword ptr [esp + 0x48], ecx
    7613a0: cmp eax, ebx
    7613a2: mov dword ptr [esp + 0x4c], edx
    7613a6: jge 0x7614c3
    7613ac: fld qword ptr [esp + 0x40]
    7613b0: fld st(0)
    7613b2: fsubr qword ptr [0x7e1718]
    7613b8: fild dword ptr [esi + 0x104]
    7613be: fmul st(2)
    7613c0: fild dword ptr [esi + 0x11c]
    7613c6: fmul st(2)
    7613c8: faddp st(1)
- 0x7613e2 bytes=e8194b0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7613b8: fild dword ptr [esi + 0x104]
    7613be: fmul st(2)
    7613c0: fild dword ptr [esi + 0x11c]
    7613c6: fmul st(2)
    7613c8: faddp st(1)
    7613ca: call 0x7c5f00
    7613cf: fild dword ptr [esi + 0x100]
    7613d5: push eax
    7613d6: fmul st(2)
    7613d8: fild dword ptr [esi + 0x118]
    7613de: fmul st(2)
    7613e0: faddp st(1)
- 0x7613fa bytes=e8014b0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7613d5: push eax
    7613d6: fmul st(2)
    7613d8: fild dword ptr [esi + 0x118]
    7613de: fmul st(2)
    7613e0: faddp st(1)
    7613e2: call 0x7c5f00
    7613e7: fild dword ptr [esi + 0xfc]
    7613ed: push eax
    7613ee: fmul st(2)
    7613f0: fild dword ptr [esi + 0x114]
    7613f6: fmul st(2)
    7613f8: faddp st(1)
- 0x7614e5 bytes=e8164a0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7614bb: push ecx
    7614bc: mov ecx, ebp
    7614be: call 0x763330
    7614c3: fld qword ptr [esp + 0x40]
    7614c7: fst dword ptr [esp + 0x20]
    7614cb: fld st(0)
    7614cd: fsubr qword ptr [0x7e1718]
    7614d3: fild dword ptr [esi + 0xc8]
    7614d9: fmul st(2)
    7614db: fild dword ptr [esi + 0xbc]
    7614e1: fmul st(2)
    7614e3: faddp st(1)
- 0x7614fd bytes=e8fe490600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7614d3: fild dword ptr [esi + 0xc8]
    7614d9: fmul st(2)
    7614db: fild dword ptr [esi + 0xbc]
    7614e1: fmul st(2)
    7614e3: faddp st(1)
    7614e5: call 0x7c5f00
    7614ea: fild dword ptr [esi + 0xc4]
    7614f0: push eax
    7614f1: fmul st(2)
    7614f3: fild dword ptr [esi + 0xb8]
    7614f9: fmul st(2)
    7614fb: faddp st(1)
- 0x761515 bytes=e8e6490600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7614f0: push eax
    7614f1: fmul st(2)
    7614f3: fild dword ptr [esi + 0xb8]
    7614f9: fmul st(2)
    7614fb: faddp st(1)
    7614fd: call 0x7c5f00
    761502: fild dword ptr [esi + 0xc0]
    761508: push eax
    761509: fmul st(2)
    76150b: fild dword ptr [esi + 0xb4]
    761511: fmul st(2)
    761513: faddp st(1)
- 0x761a0b bytes=e8f0440600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7619e3: fld st(0)
    7619e5: fsubr qword ptr [0x7e1718]
    7619eb: mov dword ptr [esp + 0x24], ecx
    7619ef: mov edx, dword ptr [eax + 4]
    7619f2: fild dword ptr [esp + 0x24]
    7619f6: mov eax, dword ptr [eax + 8]
    7619f9: mov dword ptr [esp + 0x2c], edx
    7619fd: mov dword ptr [esp + 0x30], eax
    761a01: fmul st(2)
    761a03: fild dword ptr [esp + 0x28]
    761a07: fmul st(2)
    761a09: faddp st(1)
- 0x761a29 bytes=e8d2440600 call 0x7c5f00 形态=[fadd] 前序(12条):
    761a03: fild dword ptr [esp + 0x28]
    761a07: fmul st(2)
    761a09: faddp st(1)
    761a0b: call 0x7c5f00
    761a10: mov edx, dword ptr [ebx + 4]
    761a13: mov dword ptr [esp + 0xc], eax
    761a17: mov dword ptr [esp + 0x70], edx
    761a1b: fild dword ptr [esp + 0x70]
    761a1f: fmul st(2)
    761a21: fild dword ptr [esp + 0x2c]
    761a25: fmul st(2)
    761a27: faddp st(1)
- 0x761a47 bytes=e8b4440600 call 0x7c5f00 形态=[fadd] 前序(12条):
    761a21: fild dword ptr [esp + 0x2c]
    761a25: fmul st(2)
    761a27: faddp st(1)
    761a29: call 0x7c5f00
    761a2e: mov dword ptr [esp + 0x10], eax
    761a32: mov eax, dword ptr [ebx + 8]
    761a35: mov dword ptr [esp + 0x18], eax
    761a39: fild dword ptr [esp + 0x18]
    761a3d: fmul st(2)
    761a3f: fild dword ptr [esp + 0x30]
    761a43: fmul st(2)
    761a45: faddp st(1)
- 0x761a96 bytes=e865440600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761a6b: mov dword ptr [esp + 0x3c], eax
    761a6f: cmp esi, 3
    761a72: jne 0x761a79
    761a74: add dword ptr [esp + 0x3c], 0x32
    761a79: fld dword ptr [esi*4 + 0x7f6bb4]
    761a80: fld st(0)
    761a82: fsubr qword ptr [0x7e1718]
    761a88: fild dword ptr [esp + 0x28]
    761a8c: fmul st(2)
    761a8e: fild dword ptr [esp + 0x24]
    761a92: fmul st(2)
    761a94: faddp st(1)
- 0x761aab bytes=e850440600 call 0x7c5f00 形态=[fadd] 前序(12条):
    761a88: fild dword ptr [esp + 0x28]
    761a8c: fmul st(2)
    761a8e: fild dword ptr [esp + 0x24]
    761a92: fmul st(2)
    761a94: faddp st(1)
    761a96: call 0x7c5f00
    761a9b: fild dword ptr [esp + 0x2c]
    761a9f: mov esi, eax
    761aa1: fmul st(2)
    761aa3: fild dword ptr [esp + 0x70]
    761aa7: fmul st(2)
    761aa9: faddp st(1)
- 0x761ac0 bytes=e83b440600 call 0x7c5f00 形态=[fadd] 前序(12条):
    761a9f: mov esi, eax
    761aa1: fmul st(2)
    761aa3: fild dword ptr [esp + 0x70]
    761aa7: fmul st(2)
    761aa9: faddp st(1)
    761aab: call 0x7c5f00
    761ab0: fild dword ptr [esp + 0x30]
    761ab4: mov ebx, eax
    761ab6: fmul st(2)
    761ab8: fild dword ptr [esp + 0x18]
    761abc: fmul st(2)
    761abe: faddp st(1)
- 0x761b11 bytes=e8ea430600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    761af0: fild dword ptr [esp + 0x20]
    761af4: fst dword ptr [esp + 0x18]
    761af8: fld st(0)
    761afa: fmul st(1)
    761afc: fld st(2)
    761afe: fmul st(3)
    761b00: faddp st(1)
    761b02: fstp qword ptr [esp]
    761b05: fstp st(0)
    761b07: fstp st(0)
    761b09: call 0x4cac40
    761b0e: add esp, 8
- 0x761e99 bytes=e862400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761e6e: push eax
    761e6f: lea edx, [esp + 0x9c]
    761e76: call 0x5afb80
    761e7b: fild dword ptr [esp + 0x28]
    761e7f: mov ecx, dword ptr [eax]
    761e81: mov dword ptr [esp + 0x58], ecx
    761e85: mov edx, dword ptr [eax + 4]
    761e88: fld st(0)
    761e8a: fadd dword ptr [esp + 0x64]
    761e8e: mov dword ptr [esp + 0x5c], edx
    761e92: mov eax, dword ptr [eax + 8]
    761e95: mov dword ptr [esp + 0x60], eax
- 0x761eac bytes=e84f400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761e81: mov dword ptr [esp + 0x58], ecx
    761e85: mov edx, dword ptr [eax + 4]
    761e88: fld st(0)
    761e8a: fadd dword ptr [esp + 0x64]
    761e8e: mov dword ptr [esp + 0x5c], edx
    761e92: mov eax, dword ptr [eax + 8]
    761e95: mov dword ptr [esp + 0x60], eax
    761e99: call 0x7c5f00
    761e9e: fild dword ptr [esp + 0x2c]
    761ea2: mov esi, eax
    761ea4: fst dword ptr [esp + 0x24]
    761ea8: fadd dword ptr [esp + 0x68]
- 0x761eb9 bytes=e842400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761e8a: fadd dword ptr [esp + 0x64]
    761e8e: mov dword ptr [esp + 0x5c], edx
    761e92: mov eax, dword ptr [eax + 8]
    761e95: mov dword ptr [esp + 0x60], eax
    761e99: call 0x7c5f00
    761e9e: fild dword ptr [esp + 0x2c]
    761ea2: mov esi, eax
    761ea4: fst dword ptr [esp + 0x24]
    761ea8: fadd dword ptr [esp + 0x68]
    761eac: call 0x7c5f00
    761eb1: fld dword ptr [esp + 0x6c]
    761eb5: mov dword ptr [esp + 0x10], eax
- 0x761ed8 bytes=e823400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761eac: call 0x7c5f00
    761eb1: fld dword ptr [esp + 0x6c]
    761eb5: mov dword ptr [esp + 0x10], eax
    761eb9: call 0x7c5f00
    761ebe: mov edx, dword ptr [esp + 0x10]
    761ec2: lea ebx, [edi + 0xfc]
    761ec8: mov ecx, ebx
    761eca: fld st(0)
    761ecc: fadd dword ptr [esp + 0x40]
    761ed0: mov dword ptr [ecx], esi
    761ed2: mov dword ptr [ecx + 4], edx
    761ed5: mov dword ptr [ecx + 8], eax
- 0x761ee7 bytes=e814400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761ebe: mov edx, dword ptr [esp + 0x10]
    761ec2: lea ebx, [edi + 0xfc]
    761ec8: mov ecx, ebx
    761eca: fld st(0)
    761ecc: fadd dword ptr [esp + 0x40]
    761ed0: mov dword ptr [ecx], esi
    761ed2: mov dword ptr [ecx + 4], edx
    761ed5: mov dword ptr [ecx + 8], eax
    761ed8: call 0x7c5f00
    761edd: fld dword ptr [esp + 0x24]
    761ee1: fadd dword ptr [esp + 0x44]
    761ee5: mov esi, eax
- 0x761ef4 bytes=e807400600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761eca: fld st(0)
    761ecc: fadd dword ptr [esp + 0x40]
    761ed0: mov dword ptr [ecx], esi
    761ed2: mov dword ptr [ecx + 4], edx
    761ed5: mov dword ptr [ecx + 8], eax
    761ed8: call 0x7c5f00
    761edd: fld dword ptr [esp + 0x24]
    761ee1: fadd dword ptr [esp + 0x44]
    761ee5: mov esi, eax
    761ee7: call 0x7c5f00
    761eec: fld dword ptr [esp + 0x48]
    761ef0: mov dword ptr [esp + 0x10], eax
- 0x761f15 bytes=e8e63f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761ee5: mov esi, eax
    761ee7: call 0x7c5f00
    761eec: fld dword ptr [esp + 0x48]
    761ef0: mov dword ptr [esp + 0x10], eax
    761ef4: call 0x7c5f00
    761ef9: lea ecx, [edi + 0x108]
    761eff: mov dword ptr [edi + 0x108], esi
    761f05: mov edx, dword ptr [esp + 0x10]
    761f09: fld st(0)
    761f0b: fadd dword ptr [esp + 0x4c]
    761f0f: mov dword ptr [ecx + 4], edx
    761f12: mov dword ptr [ecx + 8], eax
- 0x761f24 bytes=e8d73f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761ef4: call 0x7c5f00
    761ef9: lea ecx, [edi + 0x108]
    761eff: mov dword ptr [edi + 0x108], esi
    761f05: mov edx, dword ptr [esp + 0x10]
    761f09: fld st(0)
    761f0b: fadd dword ptr [esp + 0x4c]
    761f0f: mov dword ptr [ecx + 4], edx
    761f12: mov dword ptr [ecx + 8], eax
    761f15: call 0x7c5f00
    761f1a: fld dword ptr [esp + 0x24]
    761f1e: fadd dword ptr [esp + 0x50]
    761f22: mov esi, eax
- 0x761f31 bytes=e8ca3f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761f05: mov edx, dword ptr [esp + 0x10]
    761f09: fld st(0)
    761f0b: fadd dword ptr [esp + 0x4c]
    761f0f: mov dword ptr [ecx + 4], edx
    761f12: mov dword ptr [ecx + 8], eax
    761f15: call 0x7c5f00
    761f1a: fld dword ptr [esp + 0x24]
    761f1e: fadd dword ptr [esp + 0x50]
    761f22: mov esi, eax
    761f24: call 0x7c5f00
    761f29: fld dword ptr [esp + 0x54]
    761f2d: mov dword ptr [esp + 0x10], eax
- 0x761f4c bytes=e8af3f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761f1e: fadd dword ptr [esp + 0x50]
    761f22: mov esi, eax
    761f24: call 0x7c5f00
    761f29: fld dword ptr [esp + 0x54]
    761f2d: mov dword ptr [esp + 0x10], eax
    761f31: call 0x7c5f00
    761f36: mov edx, dword ptr [esp + 0x10]
    761f3a: lea ecx, [edi + 0x114]
    761f40: fadd dword ptr [esp + 0x58]
    761f44: mov dword ptr [ecx], esi
    761f46: mov dword ptr [ecx + 4], edx
    761f49: mov dword ptr [ecx + 8], eax
- 0x761f5b bytes=e8a03f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761f2d: mov dword ptr [esp + 0x10], eax
    761f31: call 0x7c5f00
    761f36: mov edx, dword ptr [esp + 0x10]
    761f3a: lea ecx, [edi + 0x114]
    761f40: fadd dword ptr [esp + 0x58]
    761f44: mov dword ptr [ecx], esi
    761f46: mov dword ptr [ecx + 4], edx
    761f49: mov dword ptr [ecx + 8], eax
    761f4c: call 0x7c5f00
    761f51: fld dword ptr [esp + 0x24]
    761f55: fadd dword ptr [esp + 0x5c]
    761f59: mov esi, eax
- 0x761f68 bytes=e8933f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    761f3a: lea ecx, [edi + 0x114]
    761f40: fadd dword ptr [esp + 0x58]
    761f44: mov dword ptr [ecx], esi
    761f46: mov dword ptr [ecx + 4], edx
    761f49: mov dword ptr [ecx + 8], eax
    761f4c: call 0x7c5f00
    761f51: fld dword ptr [esp + 0x24]
    761f55: fadd dword ptr [esp + 0x5c]
    761f59: mov esi, eax
    761f5b: call 0x7c5f00
    761f60: fld dword ptr [esp + 0x60]
    761f64: mov dword ptr [esp + 0x10], eax
- 0x76243b bytes=e8c03a0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762413: fld st(0)
    762415: fsubr qword ptr [0x7e1718]
    76241b: mov dword ptr [esp + 0x24], ecx
    76241f: mov edx, dword ptr [eax + 4]
    762422: fild dword ptr [esp + 0x24]
    762426: mov eax, dword ptr [eax + 8]
    762429: mov dword ptr [esp + 0x2c], edx
    76242d: mov dword ptr [esp + 0x30], eax
    762431: fmul st(2)
    762433: fild dword ptr [esp + 0x28]
    762437: fmul st(2)
    762439: faddp st(1)
- 0x762459 bytes=e8a23a0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762433: fild dword ptr [esp + 0x28]
    762437: fmul st(2)
    762439: faddp st(1)
    76243b: call 0x7c5f00
    762440: mov edx, dword ptr [ebx + 4]
    762443: mov dword ptr [esp + 0xc], eax
    762447: mov dword ptr [esp + 0x40], edx
    76244b: fild dword ptr [esp + 0x40]
    76244f: fmul st(2)
    762451: fild dword ptr [esp + 0x2c]
    762455: fmul st(2)
    762457: faddp st(1)
- 0x762477 bytes=e8843a0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762451: fild dword ptr [esp + 0x2c]
    762455: fmul st(2)
    762457: faddp st(1)
    762459: call 0x7c5f00
    76245e: mov dword ptr [esp + 0x10], eax
    762462: mov eax, dword ptr [ebx + 8]
    762465: mov dword ptr [esp + 0x18], eax
    762469: fild dword ptr [esp + 0x18]
    76246d: fmul st(2)
    76246f: fild dword ptr [esp + 0x30]
    762473: fmul st(2)
    762475: faddp st(1)
- 0x7624c6 bytes=e8353a0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76249b: mov dword ptr [esp + 0x3c], eax
    76249f: cmp esi, 3
    7624a2: jne 0x7624a9
    7624a4: add dword ptr [esp + 0x3c], 0x32
    7624a9: fld dword ptr [esi*4 + 0x7f6bb4]
    7624b0: fld st(0)
    7624b2: fsubr qword ptr [0x7e1718]
    7624b8: fild dword ptr [esp + 0x28]
    7624bc: fmul st(2)
    7624be: fild dword ptr [esp + 0x24]
    7624c2: fmul st(2)
    7624c4: faddp st(1)
- 0x7624db bytes=e8203a0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7624b8: fild dword ptr [esp + 0x28]
    7624bc: fmul st(2)
    7624be: fild dword ptr [esp + 0x24]
    7624c2: fmul st(2)
    7624c4: faddp st(1)
    7624c6: call 0x7c5f00
    7624cb: fild dword ptr [esp + 0x2c]
    7624cf: mov esi, eax
    7624d1: fmul st(2)
    7624d3: fild dword ptr [esp + 0x40]
    7624d7: fmul st(2)
    7624d9: faddp st(1)
- 0x7624f0 bytes=e80b3a0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7624cf: mov esi, eax
    7624d1: fmul st(2)
    7624d3: fild dword ptr [esp + 0x40]
    7624d7: fmul st(2)
    7624d9: faddp st(1)
    7624db: call 0x7c5f00
    7624e0: fild dword ptr [esp + 0x30]
    7624e4: mov ebx, eax
    7624e6: fmul st(2)
    7624e8: fild dword ptr [esp + 0x18]
    7624ec: fmul st(2)
    7624ee: faddp st(1)
- 0x7625a5 bytes=e856390600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    762588: fld st(2)
    76258a: fmul st(3)
    76258c: faddp st(1)
    76258e: fld st(3)
    762590: fmul st(4)
    762592: faddp st(1)
    762594: fstp qword ptr [esp]
    762597: fstp st(0)
    762599: fstp st(0)
    76259b: fstp st(0)
    76259d: call 0x4cac40
    7625a2: add esp, 8
- 0x762637 bytes=e8c4380600 call 0x7c5f00 形态=[fld] 前序(12条):
    76260b: lea ecx, [esp + 0x28]
    76260f: push eax
    762610: push ecx
    762611: mov ecx, dword ptr [0x887324]
    762617: call 0x6d2140
    76261c: mov ecx, dword ptr [0x887324]
    762622: lea edx, [edi + 0xd4]
    762628: lea eax, [esp + 0x34]
    76262c: push edx
    76262d: push eax
    76262e: call 0x6d2140
    762633: fld dword ptr [esp + 0x40]
- 0x76291a bytes=e8e1350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7628ef: lea ecx, [esp + 0x10]
    7628f3: mov dword ptr [esp + 0x74], eax
    7628f7: call 0x5afb80
    7628fc: fild dword ptr [esp + 0x28]
    762900: mov edx, dword ptr [eax]
    762902: mov dword ptr [esp + 0x50], edx
    762906: mov ecx, dword ptr [eax + 4]
    762909: fld st(0)
    76290b: fadd dword ptr [esp + 0x5c]
    76290f: mov dword ptr [esp + 0x54], ecx
    762913: mov edx, dword ptr [eax + 8]
    762916: mov dword ptr [esp + 0x58], edx
- 0x76292d bytes=e8ce350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762902: mov dword ptr [esp + 0x50], edx
    762906: mov ecx, dword ptr [eax + 4]
    762909: fld st(0)
    76290b: fadd dword ptr [esp + 0x5c]
    76290f: mov dword ptr [esp + 0x54], ecx
    762913: mov edx, dword ptr [eax + 8]
    762916: mov dword ptr [esp + 0x58], edx
    76291a: call 0x7c5f00
    76291f: fild dword ptr [esp + 0x2c]
    762923: mov esi, eax
    762925: fst dword ptr [esp + 0x24]
    762929: fadd dword ptr [esp + 0x60]
- 0x76293a bytes=e8c1350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76290b: fadd dword ptr [esp + 0x5c]
    76290f: mov dword ptr [esp + 0x54], ecx
    762913: mov edx, dword ptr [eax + 8]
    762916: mov dword ptr [esp + 0x58], edx
    76291a: call 0x7c5f00
    76291f: fild dword ptr [esp + 0x2c]
    762923: mov esi, eax
    762925: fst dword ptr [esp + 0x24]
    762929: fadd dword ptr [esp + 0x60]
    76292d: call 0x7c5f00
    762932: fld dword ptr [esp + 0x64]
    762936: mov dword ptr [esp + 0x10], eax
- 0x762959 bytes=e8a2350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76292d: call 0x7c5f00
    762932: fld dword ptr [esp + 0x64]
    762936: mov dword ptr [esp + 0x10], eax
    76293a: call 0x7c5f00
    76293f: mov edx, dword ptr [esp + 0x10]
    762943: lea ebx, [edi + 0xfc]
    762949: mov ecx, ebx
    76294b: fld st(0)
    76294d: fadd dword ptr [esp + 0x44]
    762951: mov dword ptr [ecx], esi
    762953: mov dword ptr [ecx + 4], edx
    762956: mov dword ptr [ecx + 8], eax
- 0x762968 bytes=e893350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76293f: mov edx, dword ptr [esp + 0x10]
    762943: lea ebx, [edi + 0xfc]
    762949: mov ecx, ebx
    76294b: fld st(0)
    76294d: fadd dword ptr [esp + 0x44]
    762951: mov dword ptr [ecx], esi
    762953: mov dword ptr [ecx + 4], edx
    762956: mov dword ptr [ecx + 8], eax
    762959: call 0x7c5f00
    76295e: fld dword ptr [esp + 0x24]
    762962: fadd dword ptr [esp + 0x48]
    762966: mov esi, eax
- 0x762975 bytes=e886350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76294b: fld st(0)
    76294d: fadd dword ptr [esp + 0x44]
    762951: mov dword ptr [ecx], esi
    762953: mov dword ptr [ecx + 4], edx
    762956: mov dword ptr [ecx + 8], eax
    762959: call 0x7c5f00
    76295e: fld dword ptr [esp + 0x24]
    762962: fadd dword ptr [esp + 0x48]
    762966: mov esi, eax
    762968: call 0x7c5f00
    76296d: fld dword ptr [esp + 0x4c]
    762971: mov dword ptr [esp + 0x10], eax
- 0x762996 bytes=e865350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762966: mov esi, eax
    762968: call 0x7c5f00
    76296d: fld dword ptr [esp + 0x4c]
    762971: mov dword ptr [esp + 0x10], eax
    762975: call 0x7c5f00
    76297a: lea ecx, [edi + 0x108]
    762980: mov dword ptr [edi + 0x108], esi
    762986: mov edx, dword ptr [esp + 0x10]
    76298a: fld st(0)
    76298c: fadd dword ptr [esp + 0x68]
    762990: mov dword ptr [ecx + 4], edx
    762993: mov dword ptr [ecx + 8], eax
- 0x7629a5 bytes=e856350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762975: call 0x7c5f00
    76297a: lea ecx, [edi + 0x108]
    762980: mov dword ptr [edi + 0x108], esi
    762986: mov edx, dword ptr [esp + 0x10]
    76298a: fld st(0)
    76298c: fadd dword ptr [esp + 0x68]
    762990: mov dword ptr [ecx + 4], edx
    762993: mov dword ptr [ecx + 8], eax
    762996: call 0x7c5f00
    76299b: fld dword ptr [esp + 0x24]
    76299f: fadd dword ptr [esp + 0x6c]
    7629a3: mov esi, eax
- 0x7629b2 bytes=e849350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762986: mov edx, dword ptr [esp + 0x10]
    76298a: fld st(0)
    76298c: fadd dword ptr [esp + 0x68]
    762990: mov dword ptr [ecx + 4], edx
    762993: mov dword ptr [ecx + 8], eax
    762996: call 0x7c5f00
    76299b: fld dword ptr [esp + 0x24]
    76299f: fadd dword ptr [esp + 0x6c]
    7629a3: mov esi, eax
    7629a5: call 0x7c5f00
    7629aa: fld dword ptr [esp + 0x70]
    7629ae: mov dword ptr [esp + 0x10], eax
- 0x7629cd bytes=e82e350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    76299f: fadd dword ptr [esp + 0x6c]
    7629a3: mov esi, eax
    7629a5: call 0x7c5f00
    7629aa: fld dword ptr [esp + 0x70]
    7629ae: mov dword ptr [esp + 0x10], eax
    7629b2: call 0x7c5f00
    7629b7: mov edx, dword ptr [esp + 0x10]
    7629bb: lea ecx, [edi + 0x114]
    7629c1: fadd dword ptr [esp + 0x50]
    7629c5: mov dword ptr [ecx], esi
    7629c7: mov dword ptr [ecx + 4], edx
    7629ca: mov dword ptr [ecx + 8], eax
- 0x7629dc bytes=e81f350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7629ae: mov dword ptr [esp + 0x10], eax
    7629b2: call 0x7c5f00
    7629b7: mov edx, dword ptr [esp + 0x10]
    7629bb: lea ecx, [edi + 0x114]
    7629c1: fadd dword ptr [esp + 0x50]
    7629c5: mov dword ptr [ecx], esi
    7629c7: mov dword ptr [ecx + 4], edx
    7629ca: mov dword ptr [ecx + 8], eax
    7629cd: call 0x7c5f00
    7629d2: fld dword ptr [esp + 0x24]
    7629d6: fadd dword ptr [esp + 0x54]
    7629da: mov esi, eax
- 0x7629e9 bytes=e812350600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7629bb: lea ecx, [edi + 0x114]
    7629c1: fadd dword ptr [esp + 0x50]
    7629c5: mov dword ptr [ecx], esi
    7629c7: mov dword ptr [ecx + 4], edx
    7629ca: mov dword ptr [ecx + 8], eax
    7629cd: call 0x7c5f00
    7629d2: fld dword ptr [esp + 0x24]
    7629d6: fadd dword ptr [esp + 0x54]
    7629da: mov esi, eax
    7629dc: call 0x7c5f00
    7629e1: fld dword ptr [esp + 0x58]
    7629e5: mov dword ptr [esp + 0x10], eax
- 0x762b35 bytes=e8c6330600 call 0x7c5f00 形态=[fld] 前序(12条):
    762aff: fld qword ptr [esi + 0x138]
    762b05: fsub qword ptr [esi + 0x140]
    762b0b: fcomp qword ptr [0x7e3860]
    762b11: fnstsw ax
    762b13: test ah, 0x41
    762b16: jne 0x762b29
    762b18: mov eax, dword ptr [esi + 0xb0]
    762b1e: test eax, eax
    762b20: jne 0x762b29
    762b22: mov byte ptr [esi + 0x12d], 1
    762b29: fld dword ptr [0x7f6bb0]
    762b2f: fdivr qword ptr [0x7e1718]
- 0x762b8a bytes=e871330600 call 0x7c5f00 形态=[fld] 前序(12条):
    762b4b: mov eax, dword ptr [esi + 0x134]
    762b51: mov dword ptr [esi + 0x130], 0x40
    762b5b: inc eax
    762b5c: mov dword ptr [esi + 0x134], eax
    762b62: mov ebx, dword ptr [esi + 0xac]
    762b68: test ebx, ebx
    762b6a: je 0x762c40
    762b70: mov edi, dword ptr [esi + 0x1d4]
    762b76: test edi, edi
    762b78: je 0x762c40
    762b7e: fld dword ptr [0x7f6bb0]
    762b84: fdivr qword ptr [0x7e1718]
- 0x762c1e bytes=e8dd320600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    762c01: fld st(2)
    762c03: fmul st(3)
    762c05: faddp st(1)
    762c07: fld st(3)
    762c09: fmul st(4)
    762c0b: faddp st(1)
    762c0d: fstp qword ptr [esp]
    762c10: fstp st(0)
    762c12: fstp st(0)
    762c14: fstp st(0)
    762c16: call 0x4cac40
    762c1b: add esp, 8
- 0x762ddc bytes=e81f310600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762da3: test ah, 0x41
    762da6: jne 0x762dbc
    762da8: mov dword ptr [esi + 0x138], 0
    762db2: mov dword ptr [esi + 0x13c], 0x3ff00000
    762dbc: fld qword ptr [esi + 0x138]
    762dc2: fld st(0)
    762dc4: fsubr qword ptr [0x7e1718]
    762dca: fild dword ptr [esi + 0xdc]
    762dd0: fmul st(2)
    762dd2: fild dword ptr [esi + 0xec]
    762dd8: fmul st(2)
    762dda: faddp st(1)
- 0x762df5 bytes=e806310600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762dca: fild dword ptr [esi + 0xdc]
    762dd0: fmul st(2)
    762dd2: fild dword ptr [esi + 0xec]
    762dd8: fmul st(2)
    762dda: faddp st(1)
    762ddc: call 0x7c5f00
    762de1: fild dword ptr [esi + 0xe0]
    762de7: mov edi, eax
    762de9: fmul st(2)
    762deb: fild dword ptr [esi + 0xf0]
    762df1: fmul st(2)
    762df3: faddp st(1)
- 0x762e29 bytes=e8d2300600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    762e00: fstp st(0)
    762e02: mov dword ptr [ecx], edi
    762e04: fstp st(0)
    762e06: mov dword ptr [ecx + 4], eax
    762e09: fld qword ptr [esi + 0x138]
    762e0f: fld st(0)
    762e11: fsubr qword ptr [0x7e1718]
    762e17: fild dword ptr [esi + 0xe4]
    762e1d: fmul st(2)
    762e1f: fild dword ptr [esi + 0xf4]
    762e25: fmul st(2)
    762e27: faddp st(1)
- 0x762e42 bytes=e8b9300600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762e17: fild dword ptr [esi + 0xe4]
    762e1d: fmul st(2)
    762e1f: fild dword ptr [esi + 0xf4]
    762e25: fmul st(2)
    762e27: faddp st(1)
    762e29: call 0x7c5f00
    762e2e: fild dword ptr [esi + 0xe8]
    762e34: mov edi, eax
    762e36: fmul st(2)
    762e38: fild dword ptr [esi + 0xf8]
    762e3e: fmul st(2)
    762e40: faddp st(1)
- 0x762ed5 bytes=e826300600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762eb5: pop ebp
    762eb6: pop ebx
    762eb7: mov esp, ebp
    762eb9: pop ebp
    762eba: ret 
    762ebb: fld st(0)
    762ebd: fsubr qword ptr [0x7e1718]
    762ec3: fild dword ptr [esi + 0xe4]
    762ec9: fmul st(2)
    762ecb: fild dword ptr [esi + 0xf4]
    762ed1: fmul st(2)
    762ed3: faddp st(1)
- 0x762eee bytes=e80d300600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762ec3: fild dword ptr [esi + 0xe4]
    762ec9: fmul st(2)
    762ecb: fild dword ptr [esi + 0xf4]
    762ed1: fmul st(2)
    762ed3: faddp st(1)
    762ed5: call 0x7c5f00
    762eda: fild dword ptr [esi + 0xe8]
    762ee0: mov edi, eax
    762ee2: fmul st(2)
    762ee4: fild dword ptr [esi + 0xf8]
    762eea: fmul st(2)
    762eec: faddp st(1)
- 0x762f23 bytes=e8d82f0600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    762ef9: fstp st(0)
    762efb: mov dword ptr [ecx + 0x10], edi
    762efe: fstp st(0)
    762f00: mov dword ptr [ecx + 0x14], eax
    762f03: fld qword ptr [esi + 0x140]
    762f09: fld st(0)
    762f0b: fsubr qword ptr [0x7e1718]
    762f11: fild dword ptr [esi + 0xdc]
    762f17: fmul st(2)
    762f19: fild dword ptr [esi + 0xec]
    762f1f: fmul st(2)
    762f21: faddp st(1)
- 0x762f3c bytes=e8bf2f0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762f11: fild dword ptr [esi + 0xdc]
    762f17: fmul st(2)
    762f19: fild dword ptr [esi + 0xec]
    762f1f: fmul st(2)
    762f21: faddp st(1)
    762f23: call 0x7c5f00
    762f28: fild dword ptr [esi + 0xe0]
    762f2e: mov edi, eax
    762f30: fmul st(2)
    762f32: fild dword ptr [esi + 0xf0]
    762f38: fmul st(2)
    762f3a: faddp st(1)
- 0x762fca bytes=e8312f0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    762f91: test ah, 0x41
    762f94: jne 0x762faa
    762f96: mov dword ptr [esi + 0x138], 0
    762fa0: mov dword ptr [esi + 0x13c], 0x3ff00000
    762faa: fld qword ptr [esi + 0x138]
    762fb0: fld st(0)
    762fb2: fsubr qword ptr [0x7e1718]
    762fb8: fild dword ptr [esi + 0xdc]
    762fbe: fmul st(2)
    762fc0: fild dword ptr [esi + 0xec]
    762fc6: fmul st(2)
    762fc8: faddp st(1)
- 0x762fe3 bytes=e8182f0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    762fb8: fild dword ptr [esi + 0xdc]
    762fbe: fmul st(2)
    762fc0: fild dword ptr [esi + 0xec]
    762fc6: fmul st(2)
    762fc8: faddp st(1)
    762fca: call 0x7c5f00
    762fcf: fild dword ptr [esi + 0xe0]
    762fd5: mov edi, eax
    762fd7: fmul st(2)
    762fd9: fild dword ptr [esi + 0xf0]
    762fdf: fmul st(2)
    762fe1: faddp st(1)
- 0x763017 bytes=e8e42e0600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    762fee: fstp st(0)
    762ff0: mov dword ptr [ecx], edi
    762ff2: fstp st(0)
    762ff4: mov dword ptr [ecx + 4], eax
    762ff7: fld qword ptr [esi + 0x138]
    762ffd: fld st(0)
    762fff: fsubr qword ptr [0x7e1718]
    763005: fild dword ptr [esi + 0xd4]
    76300b: fmul st(2)
    76300d: fild dword ptr [esi + 0xcc]
    763013: fmul st(2)
    763015: faddp st(1)
- 0x763030 bytes=e8cb2e0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    763005: fild dword ptr [esi + 0xd4]
    76300b: fmul st(2)
    76300d: fild dword ptr [esi + 0xcc]
    763013: fmul st(2)
    763015: faddp st(1)
    763017: call 0x7c5f00
    76301c: fild dword ptr [esi + 0xd8]
    763022: mov edi, eax
    763024: fmul st(2)
    763026: fild dword ptr [esi + 0xd0]
    76302c: fmul st(2)
    76302e: faddp st(1)
- 0x763065 bytes=e8962e0600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    76303b: fstp st(0)
    76303d: mov dword ptr [edx + 8], edi
    763040: fstp st(0)
    763042: mov dword ptr [edx + 0xc], eax
    763045: fld qword ptr [esi + 0x138]
    76304b: fld st(0)
    76304d: fsubr qword ptr [0x7e1718]
    763053: fild dword ptr [esi + 0xe4]
    763059: fmul st(2)
    76305b: fild dword ptr [esi + 0xf4]
    763061: fmul st(2)
    763063: faddp st(1)
- 0x76307e bytes=e87d2e0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    763053: fild dword ptr [esi + 0xe4]
    763059: fmul st(2)
    76305b: fild dword ptr [esi + 0xf4]
    763061: fmul st(2)
    763063: faddp st(1)
    763065: call 0x7c5f00
    76306a: fild dword ptr [esi + 0xe8]
    763070: mov edi, eax
    763072: fmul st(2)
    763074: fild dword ptr [esi + 0xf8]
    76307a: fmul st(2)
    76307c: faddp st(1)
- 0x763111 bytes=e8ea2d0600 call 0x7c5f00 形态=[fld,fadd] 前序(12条):
    7630f1: pop ebp
    7630f2: pop ebx
    7630f3: mov esp, ebp
    7630f5: pop ebp
    7630f6: ret 
    7630f7: fld st(0)
    7630f9: fsubr qword ptr [0x7e1718]
    7630ff: fild dword ptr [esi + 0xe4]
    763105: fmul st(2)
    763107: fild dword ptr [esi + 0xf4]
    76310d: fmul st(2)
    76310f: faddp st(1)
- 0x76312a bytes=e8d12d0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7630ff: fild dword ptr [esi + 0xe4]
    763105: fmul st(2)
    763107: fild dword ptr [esi + 0xf4]
    76310d: fmul st(2)
    76310f: faddp st(1)
    763111: call 0x7c5f00
    763116: fild dword ptr [esi + 0xe8]
    76311c: mov edi, eax
    76311e: fmul st(2)
    763120: fild dword ptr [esi + 0xf8]
    763126: fmul st(2)
    763128: faddp st(1)
- 0x76315f bytes=e89c2d0600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    763135: fstp st(0)
    763137: mov dword ptr [ecx + 0x18], edi
    76313a: fstp st(0)
    76313c: mov dword ptr [ecx + 0x1c], eax
    76313f: fld qword ptr [esi + 0x140]
    763145: fld st(0)
    763147: fsubr qword ptr [0x7e1718]
    76314d: fild dword ptr [esi + 0xd4]
    763153: fmul st(2)
    763155: fild dword ptr [esi + 0xcc]
    76315b: fmul st(2)
    76315d: faddp st(1)
- 0x763178 bytes=e8832d0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    76314d: fild dword ptr [esi + 0xd4]
    763153: fmul st(2)
    763155: fild dword ptr [esi + 0xcc]
    76315b: fmul st(2)
    76315d: faddp st(1)
    76315f: call 0x7c5f00
    763164: fild dword ptr [esi + 0xd8]
    76316a: mov edi, eax
    76316c: fmul st(2)
    76316e: fild dword ptr [esi + 0xd0]
    763174: fmul st(2)
    763176: faddp st(1)
- 0x7631ad bytes=e84e2d0600 call 0x7c5f00 形态=[fld,fadd,fstp] 前序(12条):
    763183: fstp st(0)
    763185: mov dword ptr [edx + 0x20], edi
    763188: fstp st(0)
    76318a: mov dword ptr [edx + 0x24], eax
    76318d: fld qword ptr [esi + 0x140]
    763193: fld st(0)
    763195: fsubr qword ptr [0x7e1718]
    76319b: fild dword ptr [esi + 0xdc]
    7631a1: fmul st(2)
    7631a3: fild dword ptr [esi + 0xec]
    7631a9: fmul st(2)
    7631ab: faddp st(1)
- 0x7631c6 bytes=e8352d0600 call 0x7c5f00 形态=[fadd] 前序(12条):
    76319b: fild dword ptr [esi + 0xdc]
    7631a1: fmul st(2)
    7631a3: fild dword ptr [esi + 0xec]
    7631a9: fmul st(2)
    7631ab: faddp st(1)
    7631ad: call 0x7c5f00
    7631b2: fild dword ptr [esi + 0xe0]
    7631b8: mov edi, eax
    7631ba: fmul st(2)
    7631bc: fild dword ptr [esi + 0xf0]
    7631c2: fmul st(2)
    7631c4: faddp st(1)
- 0x763476 bytes=e8852a0600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76344c: nop 
    76344d: nop 
    76344e: nop 
    76344f: nop 
    763450: fld qword ptr [0xb725d0]
    763456: fsub qword ptr [0xb725f8]
    76345c: sub esp, 8
    76345f: fstp qword ptr [esp]
    763462: call 0x4cad50
    763467: fmul qword ptr [0xb725f0]
    76346d: add esp, 8
    763470: fmul qword ptr [0x7e1738]
- 0x76350b bytes=e8f0290600 call 0x7c5f00 形态=[fadd] 前序(12条):
    7634e8: add esp, 0xc
    7634eb: ret 
    7634ec: nop 
    7634ed: nop 
    7634ee: nop 
    7634ef: nop 
    7634f0: push ecx
    7634f1: mov eax, dword ptr [0xb72668]
    7634f6: lea ecx, [eax*4]
    7634fd: mov dword ptr [esp], ecx
    763501: fild dword ptr [esp]
    763505: fadd qword ptr [0x7e1738]
- 0x764926 bytes=e8d5150600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7648fc: nop 
    7648fd: nop 
    7648fe: nop 
    7648ff: nop 
    764900: fld qword ptr [0xb72670]
    764906: fsub qword ptr [0xb72698]
    76490c: sub esp, 8
    76490f: fstp qword ptr [esp]
    764912: call 0x4cad50
    764917: fmul qword ptr [0xb72690]
    76491d: add esp, 8
    764920: fmul qword ptr [0x7e1738]
- 0x7649bb bytes=e840150600 call 0x7c5f00 形态=[fadd] 前序(12条):
    764998: add esp, 0xc
    76499b: ret 
    76499c: nop 
    76499d: nop 
    76499e: nop 
    76499f: nop 
    7649a0: push ecx
    7649a1: mov eax, dword ptr [0xb726e8]
    7649a6: lea ecx, [eax*4]
    7649ad: mov dword ptr [esp], ecx
    7649b1: fild dword ptr [esp]
    7649b5: fadd qword ptr [0x7e1738]
- 0x765e66 bytes=e895000600 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    765e3c: nop 
    765e3d: nop 
    765e3e: nop 
    765e3f: nop 
    765e40: fld qword ptr [0xb726f0]
    765e46: fsub qword ptr [0xb72718]
    765e4c: sub esp, 8
    765e4f: fstp qword ptr [esp]
    765e52: call 0x4cad50
    765e57: fmul qword ptr [0xb72710]
    765e5d: add esp, 8
    765e60: fmul qword ptr [0x7e1738]
- 0x765efb bytes=e800000600 call 0x7c5f00 形态=[fadd] 前序(12条):
    765ed8: add esp, 0xc
    765edb: ret 
    765edc: nop 
    765edd: nop 
    765ede: nop 
    765edf: nop 
    765ee0: push ecx
    765ee1: mov eax, dword ptr [0xb72788]
    765ee6: lea ecx, [eax*4]
    765eed: mov dword ptr [esp], ecx
    765ef1: fild dword ptr [esp]
    765ef5: fadd qword ptr [0x7e1738]
- 0x767206 bytes=e8f5ec0500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7671dc: nop 
    7671dd: nop 
    7671de: nop 
    7671df: nop 
    7671e0: fld qword ptr [0xb72790]
    7671e6: fsub qword ptr [0xb727b8]
    7671ec: sub esp, 8
    7671ef: fstp qword ptr [esp]
    7671f2: call 0x4cad50
    7671f7: fmul qword ptr [0xb727b0]
    7671fd: add esp, 8
    767200: fmul qword ptr [0x7e1738]
- 0x76729b bytes=e860ec0500 call 0x7c5f00 形态=[fadd] 前序(12条):
    767278: add esp, 0xc
    76727b: ret 
    76727c: nop 
    76727d: nop 
    76727e: nop 
    76727f: nop 
    767280: push ecx
    767281: mov eax, dword ptr [0xb72808]
    767286: lea ecx, [eax*4]
    76728d: mov dword ptr [esp], ecx
    767291: fild dword ptr [esp]
    767295: fadd qword ptr [0x7e1738]
- 0x767a06 bytes=e8f5e40500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7679dc: nop 
    7679dd: nop 
    7679de: nop 
    7679df: nop 
    7679e0: fld qword ptr [0xb72810]
    7679e6: fsub qword ptr [0xb72838]
    7679ec: sub esp, 8
    7679ef: fstp qword ptr [esp]
    7679f2: call 0x4cad50
    7679f7: fmul qword ptr [0xb72830]
    7679fd: add esp, 8
    767a00: fmul qword ptr [0x7e1738]
- 0x767a9b bytes=e860e40500 call 0x7c5f00 形态=[fadd] 前序(12条):
    767a78: add esp, 0xc
    767a7b: ret 
    767a7c: nop 
    767a7d: nop 
    767a7e: nop 
    767a7f: nop 
    767a80: push ecx
    767a81: mov eax, dword ptr [0xb72888]
    767a86: lea ecx, [eax*4]
    767a8d: mov dword ptr [esp], ecx
    767a91: fild dword ptr [esp]
    767a95: fadd qword ptr [0x7e1738]
- 0x767d96 bytes=e865e10500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    767d6c: nop 
    767d6d: nop 
    767d6e: nop 
    767d6f: nop 
    767d70: fld qword ptr [0xb72890]
    767d76: fsub qword ptr [0xb728b8]
    767d7c: sub esp, 8
    767d7f: fstp qword ptr [esp]
    767d82: call 0x4cad50
    767d87: fmul qword ptr [0xb728b0]
    767d8d: add esp, 8
    767d90: fmul qword ptr [0x7e1738]
- 0x767e2b bytes=e8d0e00500 call 0x7c5f00 形态=[fadd] 前序(12条):
    767e08: add esp, 0xc
    767e0b: ret 
    767e0c: nop 
    767e0d: nop 
    767e0e: nop 
    767e0f: nop 
    767e10: push ecx
    767e11: mov eax, dword ptr [0xb72908]
    767e16: lea ecx, [eax*4]
    767e1d: mov dword ptr [esp], ecx
    767e21: fild dword ptr [esp]
    767e25: fadd qword ptr [0x7e1738]
- 0x76a996 bytes=e865b50500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76a96c: nop 
    76a96d: nop 
    76a96e: nop 
    76a96f: nop 
    76a970: fld qword ptr [0xb72910]
    76a976: fsub qword ptr [0xb72938]
    76a97c: sub esp, 8
    76a97f: fstp qword ptr [esp]
    76a982: call 0x4cad50
    76a987: fmul qword ptr [0xb72930]
    76a98d: add esp, 8
    76a990: fmul qword ptr [0x7e1738]
- 0x76aa2b bytes=e8d0b40500 call 0x7c5f00 形态=[fadd] 前序(12条):
    76aa08: add esp, 0xc
    76aa0b: ret 
    76aa0c: nop 
    76aa0d: nop 
    76aa0e: nop 
    76aa0f: nop 
    76aa10: push ecx
    76aa11: mov eax, dword ptr [0xb72988]
    76aa16: lea ecx, [eax*4]
    76aa1d: mov dword ptr [esp], ecx
    76aa21: fild dword ptr [esp]
    76aa25: fadd qword ptr [0x7e1738]
- 0x76bd96 bytes=e865a10500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76bd6c: nop 
    76bd6d: nop 
    76bd6e: nop 
    76bd6f: nop 
    76bd70: fld qword ptr [0xb72990]
    76bd76: fsub qword ptr [0xb729b8]
    76bd7c: sub esp, 8
    76bd7f: fstp qword ptr [esp]
    76bd82: call 0x4cad50
    76bd87: fmul qword ptr [0xb729b0]
    76bd8d: add esp, 8
    76bd90: fmul qword ptr [0x7e1738]
- 0x76be2b bytes=e8d0a00500 call 0x7c5f00 形态=[fadd] 前序(12条):
    76be08: add esp, 0xc
    76be0b: ret 
    76be0c: nop 
    76be0d: nop 
    76be0e: nop 
    76be0f: nop 
    76be10: push ecx
    76be11: mov eax, dword ptr [0xb72a08]
    76be16: lea ecx, [eax*4]
    76be1d: mov dword ptr [esp], ecx
    76be21: fild dword ptr [esp]
    76be25: fadd qword ptr [0x7e1738]
- 0x76c196 bytes=e8659d0500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76c16c: nop 
    76c16d: nop 
    76c16e: nop 
    76c16f: nop 
    76c170: fld qword ptr [0xb72a10]
    76c176: fsub qword ptr [0xb72a38]
    76c17c: sub esp, 8
    76c17f: fstp qword ptr [esp]
    76c182: call 0x4cad50
    76c187: fmul qword ptr [0xb72a30]
    76c18d: add esp, 8
    76c190: fmul qword ptr [0x7e1738]
- 0x76c22b bytes=e8d09c0500 call 0x7c5f00 形态=[fadd] 前序(12条):
    76c208: add esp, 0xc
    76c20b: ret 
    76c20c: nop 
    76c20d: nop 
    76c20e: nop 
    76c20f: nop 
    76c210: push ecx
    76c211: mov eax, dword ptr [0xb72a88]
    76c216: lea ecx, [eax*4]
    76c21d: mov dword ptr [esp], ecx
    76c221: fild dword ptr [esp]
    76c225: fadd qword ptr [0x7e1738]
- 0x76f376 bytes=e8856b0500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76f34c: nop 
    76f34d: nop 
    76f34e: nop 
    76f34f: nop 
    76f350: fld qword ptr [0xb72a90]
    76f356: fsub qword ptr [0xb72ab8]
    76f35c: sub esp, 8
    76f35f: fstp qword ptr [esp]
    76f362: call 0x4cad50
    76f367: fmul qword ptr [0xb72ab0]
    76f36d: add esp, 8
    76f370: fmul qword ptr [0x7e1738]
- 0x76f40b bytes=e8f06a0500 call 0x7c5f00 形态=[fadd] 前序(12条):
    76f3e8: add esp, 0xc
    76f3eb: ret 
    76f3ec: nop 
    76f3ed: nop 
    76f3ee: nop 
    76f3ef: nop 
    76f3f0: push ecx
    76f3f1: mov eax, dword ptr [0xb72b08]
    76f3f6: lea ecx, [eax*4]
    76f3fd: mov dword ptr [esp], ecx
    76f401: fild dword ptr [esp]
    76f405: fadd qword ptr [0x7e1738]
- 0x76f816 bytes=e8e5660500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    76f7ec: nop 
    76f7ed: nop 
    76f7ee: nop 
    76f7ef: nop 
    76f7f0: fld qword ptr [0xb72b10]
    76f7f6: fsub qword ptr [0xb72b38]
    76f7fc: sub esp, 8
    76f7ff: fstp qword ptr [esp]
    76f802: call 0x4cad50
    76f807: fmul qword ptr [0xb72b30]
    76f80d: add esp, 8
    76f810: fmul qword ptr [0x7e1738]
- 0x76f8ab bytes=e850660500 call 0x7c5f00 形态=[fadd] 前序(12条):
    76f888: add esp, 0xc
    76f88b: ret 
    76f88c: nop 
    76f88d: nop 
    76f88e: nop 
    76f88f: nop 
    76f890: push ecx
    76f891: mov eax, dword ptr [0xb72b88]
    76f896: lea ecx, [eax*4]
    76f89d: mov dword ptr [esp], ecx
    76f8a1: fild dword ptr [esp]
    76f8a5: fadd qword ptr [0x7e1738]
- 0x770176 bytes=e8855d0500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    77014c: nop 
    77014d: nop 
    77014e: nop 
    77014f: nop 
    770150: fld qword ptr [0xb72b90]
    770156: fsub qword ptr [0xb72bb8]
    77015c: sub esp, 8
    77015f: fstp qword ptr [esp]
    770162: call 0x4cad50
    770167: fmul qword ptr [0xb72bb0]
    77016d: add esp, 8
    770170: fmul qword ptr [0x7e1738]
- 0x77020b bytes=e8f05c0500 call 0x7c5f00 形态=[fadd] 前序(12条):
    7701e8: add esp, 0xc
    7701eb: ret 
    7701ec: nop 
    7701ed: nop 
    7701ee: nop 
    7701ef: nop 
    7701f0: push ecx
    7701f1: mov eax, dword ptr [0xb72c08]
    7701f6: lea ecx, [eax*4]
    7701fd: mov dword ptr [esp], ecx
    770201: fild dword ptr [esp]
    770205: fadd qword ptr [0x7e1738]
- 0x771b56 bytes=e8a5430500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    771b2c: nop 
    771b2d: nop 
    771b2e: nop 
    771b2f: nop 
    771b30: fld qword ptr [0xb72c10]
    771b36: fsub qword ptr [0xb72c38]
    771b3c: sub esp, 8
    771b3f: fstp qword ptr [esp]
    771b42: call 0x4cad50
    771b47: fmul qword ptr [0xb72c30]
    771b4d: add esp, 8
    771b50: fmul qword ptr [0x7e1738]
- 0x771beb bytes=e810430500 call 0x7c5f00 形态=[fadd] 前序(12条):
    771bc8: add esp, 0xc
    771bcb: ret 
    771bcc: nop 
    771bcd: nop 
    771bce: nop 
    771bcf: nop 
    771bd0: push ecx
    771bd1: mov eax, dword ptr [0xb72c88]
    771bd6: lea ecx, [eax*4]
    771bdd: mov dword ptr [esp], ecx
    771be1: fild dword ptr [esp]
    771be5: fadd qword ptr [0x7e1738]
- 0x773356 bytes=e8a52b0500 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    77332c: nop 
    77332d: nop 
    77332e: nop 
    77332f: nop 
    773330: fld qword ptr [0xb72c90]
    773336: fsub qword ptr [0xb72cb8]
    77333c: sub esp, 8
    77333f: fstp qword ptr [esp]
    773342: call 0x4cad50
    773347: fmul qword ptr [0xb72cb0]
    77334d: add esp, 8
    773350: fmul qword ptr [0x7e1738]
- 0x7733eb bytes=e8102b0500 call 0x7c5f00 形态=[fadd] 前序(12条):
    7733c8: add esp, 0xc
    7733cb: ret 
    7733cc: nop 
    7733cd: nop 
    7733ce: nop 
    7733cf: nop 
    7733d0: push ecx
    7733d1: mov eax, dword ptr [0xb72d08]
    7733d6: lea ecx, [eax*4]
    7733dd: mov dword ptr [esp], ecx
    7733e1: fild dword ptr [esp]
    7733e5: fadd qword ptr [0x7e1738]
- 0x7761e7 bytes=e814fd0400 call 0x7c5f00 形态=[fadd] 前序(12条):
    7761c4: push ebx
    7761c5: push ebp
    7761c6: call esi
    7761c8: push eax
    7761c9: call dword ptr [0x7e10ac]
    7761cf: fild dword ptr [esp + 0x10]
    7761d3: fabs 
    7761d5: fimul dword ptr [esp + 0x2c]
    7761d9: fild dword ptr [esp + 0x14]
    7761dd: fabs 
    7761df: fdivp st(1)
    7761e1: fadd qword ptr [0x7e1738]
- 0x7772c6 bytes=e835ec0400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    77729c: nop 
    77729d: nop 
    77729e: nop 
    77729f: nop 
    7772a0: fld qword ptr [0xb730b0]
    7772a6: fsub qword ptr [0xb730d8]
    7772ac: sub esp, 8
    7772af: fstp qword ptr [esp]
    7772b2: call 0x4cad50
    7772b7: fmul qword ptr [0xb730d0]
    7772bd: add esp, 8
    7772c0: fmul qword ptr [0x7e1738]
- 0x77735b bytes=e8a0eb0400 call 0x7c5f00 形态=[fadd] 前序(12条):
    777338: add esp, 0xc
    77733b: ret 
    77733c: nop 
    77733d: nop 
    77733e: nop 
    77733f: nop 
    777340: push ecx
    777341: mov eax, dword ptr [0xb73540]
    777346: lea ecx, [eax*4]
    77734d: mov dword ptr [esp], ecx
    777351: fild dword ptr [esp]
    777355: fadd qword ptr [0x7e1738]
- 0x7785e6 bytes=e815d90400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7785bc: nop 
    7785bd: nop 
    7785be: nop 
    7785bf: nop 
    7785c0: fld qword ptr [0xb73578]
    7785c6: fsub qword ptr [0xb735a0]
    7785cc: sub esp, 8
    7785cf: fstp qword ptr [esp]
    7785d2: call 0x4cad50
    7785d7: fmul qword ptr [0xb73598]
    7785dd: add esp, 8
    7785e0: fmul qword ptr [0x7e1738]
- 0x77867b bytes=e880d80400 call 0x7c5f00 形态=[fadd] 前序(12条):
    778658: add esp, 0xc
    77865b: ret 
    77865c: nop 
    77865d: nop 
    77865e: nop 
    77865f: nop 
    778660: push ecx
    778661: mov eax, dword ptr [0xb735f0]
    778666: lea ecx, [eax*4]
    77866d: mov dword ptr [esp], ecx
    778671: fild dword ptr [esp]
    778675: fadd qword ptr [0x7e1738]
- 0x77b186 bytes=e875ad0400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    77b15c: nop 
    77b15d: nop 
    77b15e: nop 
    77b15f: nop 
    77b160: fld qword ptr [0xb735f8]
    77b166: fsub qword ptr [0xb73620]
    77b16c: sub esp, 8
    77b16f: fstp qword ptr [esp]
    77b172: call 0x4cad50
    77b177: fmul qword ptr [0xb73618]
    77b17d: add esp, 8
    77b180: fmul qword ptr [0x7e1738]
- 0x77b21b bytes=e8e0ac0400 call 0x7c5f00 形态=[fadd] 前序(12条):
    77b1f8: add esp, 0xc
    77b1fb: ret 
    77b1fc: nop 
    77b1fd: nop 
    77b1fe: nop 
    77b1ff: nop 
    77b200: push ecx
    77b201: mov eax, dword ptr [0xb73670]
    77b206: lea ecx, [eax*4]
    77b20d: mov dword ptr [esp], ecx
    77b211: fild dword ptr [esp]
    77b215: fadd qword ptr [0x7e1738]
- 0x77b786 bytes=e875a70400 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    77b75c: nop 
    77b75d: nop 
    77b75e: nop 
    77b75f: nop 
    77b760: fld qword ptr [0xb73ac0]
    77b766: fsub qword ptr [0xb761a0]
    77b76c: sub esp, 8
    77b76f: fstp qword ptr [esp]
    77b772: call 0x4cad50
    77b777: fmul qword ptr [0xb75f60]
    77b77d: add esp, 8
    77b780: fmul qword ptr [0x7e1738]
- 0x77b81b bytes=e8e0a60400 call 0x7c5f00 形态=[fadd] 前序(12条):
    77b7f8: add esp, 0xc
    77b7fb: ret 
    77b7fc: nop 
    77b7fd: nop 
    77b7fe: nop 
    77b7ff: nop 
    77b800: push ecx
    77b801: mov eax, dword ptr [0xb77d74]
    77b806: lea ecx, [eax*4]
    77b80d: mov dword ptr [esp], ecx
    77b811: fild dword ptr [esp]
    77b815: fadd qword ptr [0x7e1738]
- 0x78a66a bytes=e891b80300 call 0x7c5f00 形态=[fld] 前序(12条):
    78a639: call 0x5e2790
    78a63e: add esp, 8
    78a641: mov ecx, 0xa8b238
    78a646: call 0x69bbe0
    78a64b: test al, al
    78a64d: je 0x78a689
    78a64f: call 0x4e12d0
    78a654: mov edx, dword ptr [0x8871e0]
    78a65a: mov esi, eax
    78a65c: push 0
    78a65e: fld qword ptr [edx + 0x14c0]
    78a664: fmul qword ptr [0x7e27f8]
- 0x78a8a5 bytes=e856b60300 call 0x7c5f00 形态=[fld] 前序(12条):
    78a877: mov ecx, dword ptr [eax]
    78a879: push eax
    78a87a: call dword ptr [ecx + 0xf8]
    78a880: mov edi, dword ptr [esp + 0x10]
    78a884: mov esi, 1
    78a889: jmp 0x78a8d8
    78a88b: call 0x4e12d0
    78a890: mov esi, eax
    78a892: mov eax, dword ptr [0x8871e0]
    78a897: push 0
    78a899: fld qword ptr [eax + 0x14c0]
    78a89f: fmul qword ptr [0x7e27f8]
- 0x78ab76 bytes=e885b30300 call 0x7c5f00 形态=[fld] 前序(12条):
    78ab45: call 0x5e2790
    78ab4a: add esp, 8
    78ab4d: mov ecx, 0xa8b238
    78ab52: call 0x69bbe0
    78ab57: test al, al
    78ab59: je 0x78abd1
    78ab5b: call 0x4e12d0
    78ab60: mov edx, dword ptr [0x8871e0]
    78ab66: mov esi, eax
    78ab68: push 0
    78ab6a: fld qword ptr [edx + 0x14c0]
    78ab70: fmul qword ptr [0x7e27f8]
- 0x78aba3 bytes=e858b30300 call 0x7c5f00 形态=[fld] 前序(12条):
    78ab76: call 0x7c5f00
    78ab7b: push eax
    78ab7c: push 0x16
    78ab7e: push esi
    78ab7f: lea eax, [esp + 0x28c]
    78ab86: jmp 0x78abc2
    78ab88: call 0x4e12d0
    78ab8d: mov ecx, dword ptr [0x8871e0]
    78ab93: mov esi, eax
    78ab95: push 0
    78ab97: fld qword ptr [ecx + 0x14c0]
    78ab9d: fmul qword ptr [0x7e27f8]
- 0x7a9331 bytes=e8cacb0100 call 0x7c5f00 形态=[fld] 前序(12条):
    7a9303: push ebx
    7a9304: lea eax, [esp + 0x2c]
    7a9308: push 0x84b020
    7a930d: push eax
    7a930e: call 0x7ca564
    7a9313: add esp, 0x10
    7a9316: call 0x4e12d0
    7a931b: mov ecx, dword ptr [0x8871e0]
    7a9321: mov esi, eax
    7a9323: push 0
    7a9325: fld qword ptr [ecx + 0x14c0]
    7a932b: fmul qword ptr [0x7e27f8]
- 0x7a9360 bytes=e89bcb0100 call 0x7c5f00 形态=[fld] 前序(12条):
    7a9337: push 0x16
    7a9339: lea edx, [esp + 0x30]
    7a933d: push esi
    7a933e: push edx
    7a933f: push 0
    7a9341: push 0
    7a9343: mov ecx, 0xa8bc60
    7a9348: call 0x5d3ba0
    7a934d: mov eax, dword ptr [0x8871e0]
    7a9352: push 0
    7a9354: fld qword ptr [eax + 0x14c0]
    7a935a: fmul qword ptr [0x7e27f8]
- 0x7a9648 bytes=e8b3c80100 call 0x7c5f00 形态=[fld] 前序(12条):
    7a961a: push esi
    7a961b: lea eax, [esp + 0x1c]
    7a961f: push 0x84b020
    7a9624: push eax
    7a9625: call 0x7ca564
    7a962a: add esp, 0x10
    7a962d: call 0x4e12d0
    7a9632: mov ecx, dword ptr [0x8871e0]
    7a9638: mov ebx, eax
    7a963a: push 0
    7a963c: fld qword ptr [ecx + 0x14c0]
    7a9642: fmul qword ptr [0x7e27f8]
- 0x7a9944 bytes=e8b7c50100 call 0x7c5f00 形态=[fld] 前序(12条):
    7a9912: add esp, 0x100
    7a9918: ret 8
    7a991b: mov ecx, 0xa8b238
    7a9920: call 0x69bbe0
    7a9925: test al, al
    7a9927: je 0x7a9960
    7a9929: call 0x4e12d0
    7a992e: mov edx, dword ptr [0x8871e0]
    7a9934: mov esi, eax
    7a9936: push 0
    7a9938: fld qword ptr [edx + 0x14c0]
    7a993e: fmul qword ptr [0x7e27f8]
- 0x7aa66b bytes=e890b80100 call 0x7c5f00 形态=[fld] 前序(12条):
    7aa63a: add esp, 0x1cc
    7aa640: ret 0xc
    7aa643: mov ecx, 0xa8b238
    7aa648: call 0x69bbe0
    7aa64d: test al, al
    7aa64f: je 0x7aa685
    7aa651: call 0x4e12d0
    7aa656: mov ecx, dword ptr [0x8871e0]
    7aa65c: mov esi, eax
    7aa65e: push ebx
    7aa65f: fld qword ptr [ecx + 0x14c0]
    7aa665: fmul qword ptr [0x7e27f8]
- 0x7aa776 bytes=e885b70100 call 0x7c5f00 形态=[fld] 前序(12条):
    7aa749: call 0x734e60
    7aa74e: lea edx, [esp + 8]
    7aa752: push eax
    7aa753: push edx
    7aa754: call 0x7ca564
    7aa759: add esp, 8
    7aa75c: call 0x4e12d0
    7aa761: mov esi, eax
    7aa763: mov eax, dword ptr [0x8871e0]
    7aa768: push 0
    7aa76a: fld qword ptr [eax + 0x14c0]
    7aa770: fmul qword ptr [0x7e27f8]
- 0x7af1a6 bytes=e8556d0100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7af17c: nop 
    7af17d: nop 
    7af17e: nop 
    7af17f: nop 
    7af180: fld qword ptr [0xb77eb8]
    7af186: fsub qword ptr [0xb77ef8]
    7af18c: sub esp, 8
    7af18f: fstp qword ptr [esp]
    7af192: call 0x4cad50
    7af197: fmul qword ptr [0xb77ee8]
    7af19d: add esp, 8
    7af1a0: fmul qword ptr [0x7e1738]
- 0x7af23b bytes=e8c06c0100 call 0x7c5f00 形态=[fadd] 前序(12条):
    7af218: add esp, 0xc
    7af21b: ret 
    7af21c: nop 
    7af21d: nop 
    7af21e: nop 
    7af21f: nop 
    7af220: push ecx
    7af221: mov eax, dword ptr [0xb77f90]
    7af226: lea ecx, [eax*4]
    7af22d: mov dword ptr [esp], ecx
    7af231: fild dword ptr [esp]
    7af235: fadd qword ptr [0x7e1738]
- 0x7b0c96 bytes=e865520100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7b0c6c: nop 
    7b0c6d: nop 
    7b0c6e: nop 
    7b0c6f: nop 
    7b0c70: fld qword ptr [0xb77fb0]
    7b0c76: fsub qword ptr [0xb77fc8]
    7b0c7c: sub esp, 8
    7b0c7f: fstp qword ptr [esp]
    7b0c82: call 0x4cad50
    7b0c87: fmul qword ptr [0xb77fc0]
    7b0c8d: add esp, 8
    7b0c90: fmul qword ptr [0x7e1738]
- 0x7b0d2b bytes=e8d0510100 call 0x7c5f00 形态=[fadd] 前序(12条):
    7b0d08: add esp, 0xc
    7b0d0b: ret 
    7b0d0c: nop 
    7b0d0d: nop 
    7b0d0e: nop 
    7b0d0f: nop 
    7b0d10: push ecx
    7b0d11: mov eax, dword ptr [0xb78018]
    7b0d16: lea ecx, [eax*4]
    7b0d1d: mov dword ptr [esp], ecx
    7b0d21: fild dword ptr [esp]
    7b0d25: fadd qword ptr [0x7e1738]
- 0x7b18c6 bytes=e835460100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7b189c: nop 
    7b189d: nop 
    7b189e: nop 
    7b189f: nop 
    7b18a0: fld qword ptr [0xb78020]
    7b18a6: fsub qword ptr [0xb78048]
    7b18ac: sub esp, 8
    7b18af: fstp qword ptr [esp]
    7b18b2: call 0x4cad50
    7b18b7: fmul qword ptr [0xb78040]
    7b18bd: add esp, 8
    7b18c0: fmul qword ptr [0x7e1738]
- 0x7b195b bytes=e8a0450100 call 0x7c5f00 形态=[fadd] 前序(12条):
    7b1938: add esp, 0xc
    7b193b: ret 
    7b193c: nop 
    7b193d: nop 
    7b193e: nop 
    7b193f: nop 
    7b1940: push ecx
    7b1941: mov eax, dword ptr [0xb78098]
    7b1946: lea ecx, [eax*4]
    7b194d: mov dword ptr [esp], ecx
    7b1951: fild dword ptr [esp]
    7b1955: fadd qword ptr [0x7e1738]
- 0x7b2c96 bytes=e865320100 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7b2c6c: nop 
    7b2c6d: nop 
    7b2c6e: nop 
    7b2c6f: nop 
    7b2c70: fld qword ptr [0xb780a8]
    7b2c76: fsub qword ptr [0xb780d0]
    7b2c7c: sub esp, 8
    7b2c7f: fstp qword ptr [esp]
    7b2c82: call 0x4cad50
    7b2c87: fmul qword ptr [0xb780c8]
    7b2c8d: add esp, 8
    7b2c90: fmul qword ptr [0x7e1738]
- 0x7b2d2b bytes=e8d0310100 call 0x7c5f00 形态=[fadd] 前序(12条):
    7b2d08: add esp, 0xc
    7b2d0b: ret 
    7b2d0c: nop 
    7b2d0d: nop 
    7b2d0e: nop 
    7b2d0f: nop 
    7b2d10: push ecx
    7b2d11: mov eax, dword ptr [0xb78120]
    7b2d16: lea ecx, [eax*4]
    7b2d1d: mov dword ptr [esp], ecx
    7b2d21: fild dword ptr [esp]
    7b2d25: fadd qword ptr [0x7e1738]
- 0x7bc533 bytes=e8c8990000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7bc50d: jne 0x7bc517
    7bc50f: or ecx, 4
    7bc512: jmp 0x7bc3ce
    7bc517: fcom st(1)
    7bc519: fnstsw ax
    7bc51b: test ah, 1
    7bc51e: je 0x7bc3ce
    7bc524: jmp 0x7bc3cb
    7bc529: fstp st(0)
    7bc52b: fstp st(0)
    7bc52d: fstp st(0)
    7bc52f: fld qword ptr [esp + 0x38]
- 0x7bc542 bytes=e8b9990000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7bc519: fnstsw ax
    7bc51b: test ah, 1
    7bc51e: je 0x7bc3ce
    7bc524: jmp 0x7bc3cb
    7bc529: fstp st(0)
    7bc52b: fstp st(0)
    7bc52d: fstp st(0)
    7bc52f: fld qword ptr [esp + 0x38]
    7bc533: call 0x7c5f00
    7bc538: mov esi, dword ptr [esp + 0x24]
    7bc53c: fld qword ptr [esp + 0x28]
    7bc540: mov dword ptr [esi], eax
- 0x7bc54e bytes=e8ad990000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7bc524: jmp 0x7bc3cb
    7bc529: fstp st(0)
    7bc52b: fstp st(0)
    7bc52d: fstp st(0)
    7bc52f: fld qword ptr [esp + 0x38]
    7bc533: call 0x7c5f00
    7bc538: mov esi, dword ptr [esp + 0x24]
    7bc53c: fld qword ptr [esp + 0x28]
    7bc540: mov dword ptr [esi], eax
    7bc542: call 0x7c5f00
    7bc547: fld qword ptr [esp + 0x68]
    7bc54b: mov dword ptr [esi + 4], eax
- 0x7bc559 bytes=e8a2990000 call 0x7c5f00 形态=[fld,fstp] 前序(12条):
    7bc52d: fstp st(0)
    7bc52f: fld qword ptr [esp + 0x38]
    7bc533: call 0x7c5f00
    7bc538: mov esi, dword ptr [esp + 0x24]
    7bc53c: fld qword ptr [esp + 0x28]
    7bc540: mov dword ptr [esi], eax
    7bc542: call 0x7c5f00
    7bc547: fld qword ptr [esp + 0x68]
    7bc54b: mov dword ptr [esi + 4], eax
    7bc54e: call 0x7c5f00
    7bc553: fld qword ptr [esp + 0x40]
    7bc557: mov dword ptr [edi], eax
- 形态计数: {'fld,fstp': 437, 'fadd': 370, 'fld': 328, 'fstp': 219, 'none': 289, 'fld,fadd,fstp': 234, 'fld,fadd': 103, 'fadd,fstp': 49}

## 4. 0x720e61..0x720e67 窗口
- 字节(0x720e61..0x720e67, 6 bytes): d9 82 84 02 00 00
- 扩展字节(含完整 call): d9 82 84 02 00 00 e8 94 50 0a 00 c2 04 00 33 c0
    720e61: d98284020000 fld dword ptr [edx + 0x284]
    720e67: e894500a00 call 0x7c5f00
    720e6c: c20400 ret 4
    720e6f: 33c0 xor eax, eax
- 解释: fld dword [edx+0x284] 将 [edx+0x284] 秒浮点压栈，紧随 e8(call 0x7c5f00) 直接消费栈顶；字段来源 edx 对象 +0x284。

## 5. 0x7c9380 内 div ecx 定位
- div ecx 命中地址: ['0x7c9394', '0x7c939c'] (count=2)

## 6. 正反控
- 正控1 0x7208dc call 0x7c9380: PASS
- 正控2 0x720e67 call 0x7c5f00: PASS (fld@0x720e61 见第4节)
- 正控3 0x7c9380 内 div ecx 两次: PASS (count=2)
- 反控1 0x7c5f01 直接 call 数: 0 (期望0)
- 反控2 0x7c5f00 非E8间接引用数: 5
- 反控3 随机化假目标 0x7cfaa5 匹配数: 0 (期望0)
- 对齐策略: lite 自 .text 起点连续流式解码(skipdata)建立全局指令边界集合；命中点重开 detail，前序链只在真实边界起解码并校验恰好终止于命中地址，不依赖窗口起点对齐。

## 7. 裁定
- 裁定: H1
- 理由: 直接调用点 2029 个且形态 8 类，参数形态多样，不能由 0x720e61 单点推出 0xa83d10 对象身份。
- 排除理由: 依第2节计数(2029 个直接调用)与第3节形态分布({'fld,fstp': 437, 'fadd': 370, 'fld': 328, 'fstp': 219, 'none': 289, 'fld,fadd,fstp': 234, 'fld,fadd': 103, 'fadd,fstp': 49})排除其余假设；正反控均成立排除 H3。

## 8. 仍缺证据
- 0xa83d10 对象运行期身份/类型语义(静态仅见立即数)。
- 0x7c5f00 完整调用约定与返回值语义(静态不可得)。
- 0x720e61 所在函数边界与 edx 完整数据流(需更大范围控制流分析)。
