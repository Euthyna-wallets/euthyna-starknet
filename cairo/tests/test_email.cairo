// Email guardians: a DKIM-signed email approves a digest (cairo/src/email.cairo). The vector is a
// recovery email signed with a fixed test key by mailauth (client/scripts/email_vector.mjs).
use euthyna_starknet::email::{EmailSignature, approval_line, sender_address, verify_email_approval};
use euthyna_starknet::vault::{Owner, SIGNER_EMAIL, is_valid_signer_signature};

const ID: felt252 = 0x560913d0d593bb06f06dd937a0a69df4a72b59bf45b5dbb3ca1d1f0cd03dd5d;
const DIGEST: felt252 = 0x4a3b2c1d0e0f00112233445566778899aabbccddeeff00112233445566778;

fn felts() -> Array<felt252> {
    array![
        0xd, 0x6d6573736167652d69643a3c7265636f766572792d31406578616d706c652e,
        0x636f6d3e0d0a646174653a4672692c2031382044656320323032362031303a,
        0x30303a3030202b303030300d0a7375626a6563743a65757468796e61206170,
        0x70726f76652030783030303461336232633164306530663030313132323333,
        0x34343535363637373838393961616262636364646565666630303131323233,
        0x333434353536363737380d0a746f3a7265636f766572794065757468796e61,
        0x2e696f0d0a66726f6d3a416c696365203c616c696365406578616d706c652e,
        0x636f6d3e0d0a646b696d2d7369676e61747572653a763d313b20613d727361,
        0x2d7368613235363b20633d72656c617865642f72656c617865643b20643d65,
        0x78616d706c652e636f6d3b20683d4d6573736167652d49443a20446174653a,
        0x205375626a6563743a20546f3a2046726f6d3b20713d646e732f7478743b20,
        0x733d746573743b20743d313739373538383030303b2062683d4e5647537655,
        0x695a613170555a2b57787169647a6231367678664664346f6d376f62447364, 0x6957615a50413d3b20623d,
        0xb, 0xbf, 0x4b, 0x10, 0x13d9549ab5590c7c6348d41b3c55e88f,
        0xe468c316943f0aabfcc9aec71ac0cca3, 0x1fe91b3f149993a905dd498386920505,
        0x58345e66a932b39aad0488f7e3680dcc, 0x6e13deb959129d2aa73dab78779e7f35,
        0x3a8791679b73b5756efdaf70adb20b8f, 0x34d48c67acb3a536a1c4b324a2d4b3d8,
        0xcfeb2772ebcabed890f89351494fc83b, 0xba3740b67b1ebe51e339cb74f7d5cdaf,
        0xc1e14116f6f7f13705b8eaef93e4e8cd, 0x41da046736f98af175910bd42e71cbf8,
        0xd7be66a9db36ce8606898bb5f84b955b, 0xe8bc3580dc4089de29d1534e5a376abb,
        0x8cd7190df38071eeca0d4ce9fce6651f, 0x779055615e44073b15120a2beef24e0,
        0xec6531c13ce4c1d895cc75e740164c43, 0x10, 0xa1573e65b5d016d13d2728ad92c862b3,
        0xc7b93414991a91b4f3bb3d1f27af8df5, 0x7006261a8546595f155f1b3273027779,
        0x6619c4c13d3ec740658335dac558bda9, 0x163502cc6070c203d62aa797c6ea5a08,
        0xf018c1274956578f0454a14f97e635fc, 0x25bb097c61624c7e8d2c555f933fde5f,
        0xaf2addf264c1c8d70a1b67c59c035d5d, 0xad8249d36d1d0cb281f2eedfb69dca32,
        0xd82a624feeea34b675137bc3d65686c0, 0xf75d6555f6c83bdce5d6342f804e9a1d,
        0x9abfd21fd9a90a9d47e26d5cc5dc7852, 0xda9b7930642e885fa4d8b067206329de,
        0x3e6471cfbe05de49135694a8c64a5337, 0x1822c255b3ec12fccb2d0837996af14,
        0x2b5657f2497168f6e261f8df3650a454, 0x110, 0x948ea280b3a88954ea3f21952a6dfe91,
        0x5cddfd302c999061a61302f6b5492071, 0x4c1f527d2c4ffc8db1645eacef17c2df,
        0x4e270bb82a21636a0dae04b13d41d9c7, 0x9603c2ce2bdb7d8da859c08942a5a86a,
        0x4b261332f16990d07912e611075efc14, 0xbfc70cf8fb0e5d16e7e17e7241db153a,
        0xc65ca90f790fe5d6af911926a7d0ca21, 0x736113e638a70ab0611b28526de7d1b7,
        0x6d9ea8d1b1432266c56e59f7fe795709, 0xf9aabf29cbe9b8e67f5a8f5b2092c935,
        0xa3f9b291cc689f27000da4b655b76538, 0x2c7f4ba28ad5730572ce9dc26c1de7d8,
        0xc683c07c955f1a1d42188f118aa51ddf, 0x75b8f44ea5796edf3c8a2ff00fdc9d7d,
        0x7f1e03612a33edf651e8b8b258b9689, 0x3ef53e5d5683dc2ed7a8f86d11a01c3,
        0x1ef2c02a87916ec5920588dc8faf1b52, 0x2027e7ed010f3a6891773f2c919dc9ff,
        0x9d85197746ad199c4886e218e53ad3a, 0x84c4bdffdc9a2957c6e3a5ca080bb38e,
        0x304024e0b84d32d4ba90457f500a6db4, 0xf9c3e55743cc180953d0ce99ba0542dc,
        0x66c18da25c901260ad6202c3d0823e45, 0xeb5cfddedd7b6cc4a416c2beee52d3b4,
        0x7dc185d83c382b6789cebf9cef1c55d4, 0x6032c03c4c4e6f8797ab8ace81aafdbc,
        0x13c36da964629590d5f033d4036ac147, 0x189aaea69dbfc71ff6e33ff6b6208e98,
        0x99223dcf3d5d39985d3e0a73b862da51, 0x5966e39d1f2e4f2876cec068cde497fe,
        0x80deedf2863c0e84f9ad56198ed28767, 0x3ed4085f2cee3b8cc24fce66058e201d,
        0x474aeefe33742e345742d470cf1b5ee1, 0xae980868b1984ac44a7013591de74e15,
        0x329c675cc1e277009c1c34332543bb86, 0xbf5373519df20f9b15d8b60b0d0b78d5,
        0x423b4203642517d56e3b3c48ff02a79e, 0x64bcc91c98d51260a70844b80dabcc74,
        0xdedc16c440a6835cad87efe7db96be2b, 0x5b25a7768c3a653c930063256898d621,
        0x72aa2bdc276d4da3b56ddd2548f29d78, 0x520ea20242cea30e8576391c31c4b0aa,
        0x6fa92109d097e7ba1eded35cba3a68fb, 0x4da7e13a62694e6e413a67725b70c1aa,
        0xab94fac96e6485a6ddf1f4c0d1818437, 0xd011b12f082d074e3c8d7bcbdcfa0eb6,
        0xd83e80d7d7be1d86de459dbbb4e1ccd3, 0x75926a5fa2e9e127d9df36a45380af04,
        0xa5e920572d67f14194d3838d4deaffb3, 0xfd81613951fa3c49f8d8ef4099d754c4,
        0xa6795b422b32a5d5210023fe110f234d, 0x2d9fbca20853b0a0dce1daa29e2fa7b6,
        0x253cd297c7b999c3a9b315663ee3ed7d, 0xa8a01d4d8cb889dc83b33fd7259eb671,
        0xf7f5094d48ef0fea6952edc8e22728cf, 0x8a76d333d26478f1c558311533b4bc07,
        0x576d3a89f0e5d617320eb7d118654b3d, 0x6eb3a6188c5b6bdaec6e86261193c4be,
        0xc73200411b2ccea194bb9c795ba2f515, 0x9e702b264ebd848cb7ec4e30baa1f0a8,
        0x749984e4566fb3f331422bd63397fff0, 0xb05b8342b2f3e0a36b0b32f7e84d544a,
        0x682d3e9bfe4e8fa116980164cfecbfe9, 0xea10c6c4b1de5f9e56c0bef4ef3968d1,
        0x257c228598ac00944c5341891c11acdf, 0xedb5be2fbdbfff4d5a924d40a10448d3,
        0x5daf1233b20caf1b1834ca03c53fa62c, 0xe8eb0823e22c059d64e39cca606abb70,
        0xcf5acede29c062e28d6e2fb7ba251c77, 0x3e165a9129ae1ca25b3f71b1cc38af3e,
        0x6198e8597846a26bb6c9ff20703b04dd, 0x4a295fdbb265aec7c0ed495c1dc6610d,
        0xf8c47728147d213bebb88822f6f93afe, 0x957a54136d91abbf90162c64f458d685,
        0x387cf84f6c7ffc65de875f47fe49d964, 0x1a1feb6875d8c869b7d82c23a2c5e2f4,
        0x3a8f987683b10c645cfda3e74d17ca3c, 0x5f1bf469214beb5cc9187febaab461b7,
        0xbd8cd0d48c96c88447f34922492f3e9a, 0xfa6937da677f0763ee8685065669b14b,
        0x419ba3cbd4d59c1426f9635f9ecbcc35, 0x8839e3bc24116968e2d206dad6e6d784,
        0x6a2c5e36db2f7013bd3fddedcc38720b, 0x4d0ad77d3bfcf8bcb3d53f790387d28b,
        0x344d87018ce5c2ded71f3d52cf2ef63c, 0x5e7238f75c96e9ff0073aaa4e663d83c,
        0x3217dcd4b5a71bffff395722175b5a08, 0x9f72d69e6c97adf2bf3775178916ce57,
        0x7df835550096a4e2eeefbcc77842878, 0x6a41c28d1054eec8a5935cb83336c105,
        0x4fec4f15a74e6490296a9d54d18a482d, 0xc55b36e142d1deb48abfbe7ff820295a,
        0x54cacb1d5e4897c543728fa46b95622b, 0x8f3dd295236abb6c4100df1f498e63c2,
        0x9a1384e25bb547449359ccd30b2c800c, 0xf345253f3317e3097e396df144bbc114,
        0x6a6073e23c7097461d203490775d0515, 0x95ff35293df51fa0acbe7bc3464e5dca,
        0xef57082be8d5a603f1caef967c4967e2, 0xe36a7c95cacd4cc70f8653e0427fba62,
        0x110c2ffd0ade5827ac5fb03e3f352609, 0x34c4f11188604f9dcfdfe6e79bc64620,
        0x7519ff24757fdc66d9cfff07147b0080, 0x235a70890874e8b4c6701b3f1742df7e,
        0x43652c3d660d497d82a9c347ed53152d, 0x72698718e10db8979712cd676b062eba,
        0xd964989808aa5c84c82ee617dc6b838, 0x619f7d1b806f27002c3e21633d39acc4,
        0xb2b6c3fbd307c28ac79d56c4c4ad69d0, 0x7d79de9853443bdbe1e4de9421aaea06,
        0x809bda44c2182c898663e51a50134dc2, 0xfe38a4260416852c02c8f37a4e963eac,
        0xe1750fb7961233f2af84522326291d01, 0xe0cc01801fbdfac619ace699ddcd09ff,
        0x73d2978b4e9c31a294e07c39ae262ff8, 0xc62164ce5775ddf71569204d3c653ff7,
        0x4c0491793ddf722201fc45be5ecc73fa, 0x995b9143c784d50baaf7adac6b3f1f7a,
        0x7be98bf8320648fbc4b53740ae5bf986, 0x993fd5106b0798372c9682b0e50dbaa4,
        0x72403f40eebe2ac7e5d79d7d6456dbe8, 0x91f867b414794786d6be0cb2ac693856,
        0x7d52433a2b988b67a50a4ceb39f34cf7, 0xc946248d4f84085fd2c34533da8f4fba,
        0xc1657d4061401b6c8fc45b818f2e3f85, 0xa4ea25906caf0770f5fbde3e1993d558,
        0x725d7177c98a90ca87fe7f9598430525, 0x68beb85b510b80b37dea249bffbaa833,
        0x113b03caac5338097081a4e2baafa4f3, 0x5f61ef18533cdb48d370737178672f0c,
        0xe2d45c1efe82f4e5d6374016b3c887dd, 0x3ef79da54ef5a1e5c7956f1d91828f05,
        0xb1f0c5fb5dd06b6f6d57d0bad56be358, 0x91df00903c41fa374fe3ffd086d67403,
        0x52344cb14b1f8d5e535f5eab63cfbd07, 0x58a1a719b77403e14a4049da6050ff6,
        0x2bdd7d655f645804cc697118ca84463c, 0x956f5f273038f9be18fe46055d06940d,
        0x5bb52d620a11328b4651f905b1524e4e, 0xb1e3bd5fb4d4d7ae6d957e586cca8ba0,
        0x11b1fff8d834a3bc0c8ae6a3218bf28a, 0x7e7b9bca531feb12c501bfb38ed28e20,
        0x13b02e2542142955ee93b2168cccc69, 0x609be427cb00fc2a8fc0b1ae0879f4d5,
        0xf791a1e743b52520b89d9957e6f47ec4, 0xcf8b0755eb70f8be9338384f7f500960,
        0x68cbbef0bbf5c37058fdf6a39b7517a0, 0x40bb7beb0a309cc610db37a100adbc79,
        0xd00f10606e09f2aa71119b5c51e87ba9, 0x91bc9254fa4bec685f263611fde6255a,
        0x32edfc99e535a37f0e50d0e0a77de474, 0x56dbb41fefa40aca864551f43b71525a,
        0xdf850d4baf4be77bbe238298d2e48786, 0xed0293ce78aae0bdfc9566a4f2999512,
        0x3c123dbe80863816ab384a32e2255feb, 0xe52467d25ae7c565e02be315ac08dda9,
        0x9536b6bc15bd8abde44ca9ab693fa275, 0xe48ce0aafa484673bad88f337e38839e,
        0x2babae9e10470304c7f48f62e39777bb, 0x4cd17496811692732341b5f1b02a6b38,
        0x26fa24a7007f594d7620b3c08b755300, 0x8432c1b624ce7e61c9af7fb004ea0e66,
        0xbc69bd8b4e3eecfbe6cc192ea6edc559, 0xe2724280857b7cebd59864b67fcfd3d3,
        0x4217eb238dbad77e874835655736064d, 0x60a292750586b6f685860662c6c19da4,
        0x5d0ed89c255602bc0f41f94d512cae56, 0xb05008b532fd7228bfe4b5ac359b6524,
        0xb2abac8d13c22ee20fd2cbe9b4990313, 0xcbc2b31d35ccde0f558d2d4adcdbe683,
        0x350e446a0ca0f952cbd18e9fb7d1cb42, 0xecf7548c311821f3006e9d98dae5e190,
        0x3cab4e79f3fcdbbb26e25e249c2b11da, 0xa4469d380a7005c2c30baaa4e5c67e14,
        0xce9449b719d51551a14d3b99b7517352, 0xa44b3b25dc780dfa9143a0400168abe2,
        0x1e194f9d7f13b8f08b3fcae52eb5d21c, 0x73dac814e9a4c037e6e5ebba59d09e96,
        0x6abd2caba50db7ef9e70f113e2a653c, 0xaa2c5434b840f5ffca6fcf8e15acc75f,
        0xa70b1da1a2208e2c89fdf67eebea7a03, 0xd42dc8f6f532414af10f4d95146905f0,
        0xe3ae5362658ef7e0e79c04ed5fe679c5, 0x5bca5529566b5d122535c1bf461bb104,
        0x636a6900b2782bc733789e597078aad8, 0x2eeddfa80cc98b4774154262ab905296,
        0xfeb2e01995ce82aa4cfdfa20587c00ab, 0xc565b5b746d9ff3db21b7bc4b5bded89,
        0xf1ab28048bfbf546d7e96bd92187c75a, 0xd09ff2883d638122b640debb879c75fb,
        0x85afa8cba67c530462d21aa926e5aaf, 0x5922a8547038a032a360557375a75519,
        0x4f62d8f59e8365761828f42bbe37ca60, 0x6e438536f62e31ba519b372b769343ea,
        0xf755fdf4fee3c9232e6db09739e02927, 0x2bcf45e6df7df7cf027186c7b67064d4,
        0x2585552241d66762d26edcaf25a4f479, 0xe41154fada8826b1e725cc6d54dc1c88,
        0x41b9ff42ec88bbc99a44bdfce0481a0f, 0xb73a441f97cafe75a7cb76ea38d5ba37,
        0x8be3d60595a0fabb0142f643d3c1c49e, 0xf9a723caf75271be8565f87210752d71,
        0x84fd537a4ec235a86f7e7a633bdeb1f6, 0x42d04ac7cbb1119ee79714066037cbf1,
        0x5135a6281978d95198738dc4c280df4c, 0xc02622f3a9e3868a8fb69b8c103ef525,
        0xdcb6edbe1e98dd8e572a349e2784d39e, 0x5dd5b431ed7a9245a938994b7e5bfe70,
        0x91c4c3396c0aa07440960c4bb912bd92, 0xda0d8f9f3e320af908ad5df1478354,
        0xc1b2c8bc5acf0908b6314880de2f89de, 0x55234599fbc550075f8c9e70f01dc13d,
        0xb341556a5997c4f0641cd461a50b7a93, 0xd6ded34fecde11cf18acd9c91fcf1a88,
        0x265f8b10e7dea32689b209ac2b36cdb3, 0xb3e1f4a91011ae1f58069e2c371eb6da,
        0xfebad5c7c770d2bdfd200cb770278e04, 0x8d68c851351604c67934d14b8562d7b5,
        0xc896c80154219d1edd29aad38a1e12e7, 0x35ef1bc6b312ae231407f2c96c9c55c4,
        0x8538ad08eb742a75253ba2b6120f64f, 0xdf61d2bd438649c498e4477231376e26,
        0x5a4a6329fddf86faf9c119220c1210bc, 0xd46f4ccee6d0859b77765a71e2ebbc46,
        0x9eaf3822a05e92894949c41463edf664, 0x87a7ef09421a01b8c6e9bc3ecb22f4e1,
        0x6a324f831d9dcd1ea7ce1e3aeaec86c4, 0x15b1378ef650576a817d45ee8ec9957,
        0x2e3a463b497f22c296df8456164f36a7, 0x87e9ef830ffea816d41f91e00a01fbc0,
        0xb0bae40a383825be4b5eb8066d3deaff, 0xedd8819ea3bda03395d277f9ee3d4e53,
        0x3e03217263605393adb2b00c697e5f78, 0xf7472b9d8807bf246a85e23511e0f486,
        0x4abfc7f73632fd68478c8c67ecb62989, 0x127aad460e813e3d3212b94f436efe82,
        0xc338c5bcded59cf5922797342dbfdc23, 0xd200b69ce5b3e77d4a6c7fd9c0067da4,
        0x9a937fd1b503235a8200c6129f1d172f, 0x83c9cd882554c6bfe433498acbe21445,
        0x8ad9e78ba80eadf995400610b409e47e, 0x4012a3efb3d67084edd81cf1eff0f726,
        0xfc110c05d430fdaccbaa5dfc7867c69a, 0x7a4b95c104baec06d285832ca25029d2,
        0x76e5e6964937c777c4c1e1bd1b784abb, 0x54982c031fd41f6b2c11e0520b8640d3,
        0xefe395c7254fc8b3a490fbf4e503876, 0xefb728aaef544b47afe1959251a2be28,
        0x195494a56177a83a9bfbeef10d158fb6, 0x272ec0036f8ff1052ebf9df32117a00a,
        0x818d590b23ed0179d3e25505ec19ac51, 0xb56b75c8ec9c916b24827734098a9e56,
        0x9834eacdb45460341caa57eb33b2a8d0, 0x13a3e0dfd21b495661c5bd04a5279924,
        0x10cac4e69b1ba9ef16a027608cd045a6, 0x883e894b7eb57f77912514c109782f99,
        0x74a11e49127108be4359f3cc982a1cdf, 0x86b675352a14c6f7188ff07a8de3d89e,
        0xe5f10e96dcb4811b2e53b7d00f29844e, 0xbc784449f7f9c67d2a099d195aa18989,
        0x4ab2a9b15300840eba1e89ce3fe3233d, 0x15d5c5e899dd32ef8b9d95e8e26a1ef5,
        0x10b9697cdd055cd23d7aa033fbade67a, 0x91326f13d37f61f26c15af5becb2e233,
        0xf44804ae0e0e8658691201e8a3efbf8d, 0xe52011fbc38d85f189731fb3fd65b056,
        0xf1020a638b064199e71d75fcfabf8234, 0x5d47bbf5408a01dc2d2f603b0842811a,
        0xe4601fc7f2a2720fa6867f114360bf4e, 0x217cce44a9d017a635e080437d9f16a7,
        0x17ae1e2796902222ed2ab37b9a3e360a, 0x110, 0x3a5e3e38502ef5e24e02c71ba573ee2a,
        0x139e6cb5162c80f04be35505f135bd68, 0x8036d9fe5c952dd3932d2807a881cb46,
        0x4a62b4b15dac2ffe494034b691736995, 0x461d216c16e54d080cf20a97b650f1c0,
        0xcb3254ec7fd11206675d55c54175367e, 0x227e79fc340e2f9a427eac48656fe1a6,
        0xbafaabf919c1502bf6ab3c5c5a938188, 0x57e773d548777fa6e9a6fd24968c152,
        0x9c97a459c937b8265376546025a16d65, 0x5c35b13a611176237abaf98843f205e8,
        0xbbf52c682259d363d7596ec5774c7748, 0xe9f580ca5286a1102c08dd5684f28cfc,
        0x77419bdf65aa293838f2156211ed0e63, 0x9a9d55090099aadb48284f93facb16fc,
        0xae8a6b0ba2dcdb04f15115db50f59175, 0xc6e114fd8723c00c64f6a2f2526f6af7,
        0x31818ed71f85e98d343824d9a4ecbddd, 0x597c9d300acfb14b4d1453af72d31bdc,
        0x7fa30f42fc12453aeb08ae7431d32828, 0xeadcb2c87c56e258ad19382d5b249c1a,
        0xe984af3b09914e502f13471c2afcd43c, 0x73109509f9f91d3853373f9926d0dcde,
        0xc25878caa3357892b47ba9462a4752ae, 0xe69b00852605b0a718bf4d207637ca08,
        0x64f98500a6faf6fbf705b71cc49f074c, 0x1ee437def27f301abf626fc09754a9a1,
        0x21411d67c7f5002818f466eadc1d6928, 0xf187b48776bce50bb9a238415ff2213,
        0xd2000989388b9651e60fe7235e38384, 0x726008c1f4929f4c82fe8b77c52bd128,
        0xe21867b96d0291c0bc75bf7800a1c84e, 0x83016393a054d82aacbb1933cdc4421e,
        0x84629a5f8ac414fece671bb4ce5e314, 0x8e6a75b49e2df02ed855ae551552743e,
        0xbb98f1c38f2d102abefcc08322d31d75, 0x4f132e3ecb012247c318bacb59661a56,
        0x6b426088616f3ec105960ed24d838203, 0x7e34491c42f2124b989e39d6059e5164,
        0xa7a7c0a43f1b308997eefb807184cc5c, 0x5c6cae53a6749a4d60d70577538cb3f1,
        0x38b03e491b139bd5f97529713c861066, 0xb726cb89fc67aee9cd268e5e645721ff,
        0xd08ce658a9a0b767995b773abef7f32c, 0x38c3041d489669bcefa680db06fcd131,
        0xc15402ddc554c1ab068b169a7b347e54, 0x23a1ae22c9ef57159b9590ca6b1c0c03,
        0x9cedf84ac70b7c8902f3e599a033c60c, 0x7fa5014f151b3729145c02ab0b321848,
        0x249ad00b819d57396b871088fafe899a, 0x50f1911f72f8e63a5b65ec34a4b66bb7,
        0x220f937dba8e104497d3e28788ffc172, 0x3050b546ed6e7e2b5a882cc16e3778ca,
        0x6757a92e951b34e08b8d639fb31bd9b7, 0x54054ef8ce50054e6286e3bbc70c787,
        0x6e86cb51cbd6142c315f2617199f1a8f, 0xd5ed8d6db3bf60dd1a1674cf36d4858b,
        0x80aa4f71082bfa7c46617bfd2f4ab3e4, 0xed99b84a298a10c3df7a96d722b76453,
        0xe21302be71ff7d1426bedbbc24387742, 0xa440435dc0078d620bb633ca6eaf4e14,
        0xeb4b403dbc5e742c0a042640fffa7b8c, 0x5702adf21b498a4b8a6394525fb0ad00,
        0xd3ae45edf0e9c4e6498e583149ff1df0, 0xea290283fa5bcba46bca3fca3cf99f81,
        0x52605a987cd6435d9264c7cf77cfb512, 0xaa48111ef9344d6b4474f46d764f2e01,
        0x88195c9f8729a661d217b08784eb35a9, 0xb1686191093eb6bff838c51405eae6cf,
        0x4726adc34404459f9ccfd9160856edce, 0x1e7869d3abfd50c893f3ba58fbe3845d,
        0x6b3e41107dc6117820f0914d812695f0, 0x7f7ad1e440eee3dc98d36e005a9bf52b,
        0x589a2e0c7861912dca738463547cedef, 0x77e8d2ecd0bdda9e140efaff8d310ddd,
        0x6f1725f11e090ff47c228e2ae589848f, 0xd47cc0a6830d51c61aadce7291acc59c,
        0x1e94d5799a48e1a5febb9af100eff92e, 0x4b85cd6352eab6b27c57e93d7288bc21,
        0xbed90c362ff7a84955eaeeea26964480, 0xb9c9a49172a8bea8636dd957a4b67e1c,
        0x839bc100085106a6fce533610b270f08, 0x27b5b5ff494fc655d3399fae5d96b007,
        0xec7678416d112bd585cbc840da9d53c4, 0x4d5f08c948af8f70faf55406ec63e76e,
        0xa4b0cb71c1851f47dd5582487b0242bf, 0x4ad10fc197b4e5982838de0eed18ce16,
        0x67b8afe6be9fed19150e7c98ad4aecdd, 0x3675826796fca18385450162cf44ad57,
        0x6f63d36423f5e03dd0bb9a3f787c976c, 0x49b3ce2fe29cfdfdee384fa747b8114e,
        0xc279aa1d486ca6455da72cde0af5d015, 0x9be69d0dd63dd1221d096626e3315298,
        0x680d1919adca0d24dd8f60dfe49d2804, 0x8c9c16d73c07eeb52835a9500b9feb3c,
        0xae5cf898daf688fdfa0f35bbb6a3164a, 0xc45ce077ddb299e16b66b1f0167098e4,
        0xb4efd9cb108bac7d024c09815eecedfa, 0x2fac4d05e921e463b47fae2a9715afe8,
        0x18d98a4d0b48fbb881db37bd51542088, 0x347871fd8da24411f8fa0b24cbd60626,
        0xdb18613acd6bf5460b52039c9b574714, 0xa1e128fa6429b7ad9e883b95fc52870d,
        0x2024208b257e3c94de14b134810303d0, 0xc6bf4dd690cad0edee4c22f255021981,
        0xc60a8b9469467827b0fd28e4e861edc0, 0xc6f0dd82c44b04780e7f357d5809cf7c,
        0x1c10041682eea3b438e0662b9e46cbb3, 0x87f036c2b12a4a9c156042792302f940,
        0x5bb86fe7cbe6553cd991ee71747face7, 0x2d2c2cf02c6e1244d355cbe905f40dda,
        0xa46c9eea192d18642e26f4c122e6340f, 0xf454662010d747d42f244c0c24faa8fc,
        0x917e581528dfa33f7d4729c442957c61, 0x4d85d40074d85b9cc178979ee45a2312,
        0xe83f15ce518fdbdd3e1afb28f03fc587, 0x61c983e077d14a528813645ceeb4e8bb,
        0xc27c5476de7f46ca0d4920e2b1deb75a, 0x8e9337bc2adec7c9f860e4ae76fd2526,
        0x195d1c05f2fffa4b24ad43c59cfba08d, 0x757d3ec3b5692f93e1f142470e4812c9,
        0x76c81f30a61ea953fb5f3ea2c032e98f, 0xff2b2f2ab49d893ca0664dd32166f4a7,
        0xcbeae62dad2c586838105c2c5d56a058, 0xf1eb176636693a4d1d1f1fd657a6ca41,
        0x6bdd8197e89c7dc1264b14e9f0dbb762, 0x7d01483baad2ad0da441f47b7f16f48d,
        0x110e302372dd636c70fa333ce8db60ad, 0xadee2f271bc70e488e0777e98d1a8b93,
        0x6f4e66f8b00291f6a603eebb8e90e758, 0x74302441e661419b0575a1ef5c9938eb,
        0xfd46ac60a3537156cd4c39532ca86129, 0xb422960b8940c518a56104ddbf00b3f7,
        0x2e46278bfe506396ba421cf2950b32e5, 0x72a0096adecb69d7840f6bfdbfe0ce99,
        0x254731a49e4d9aec65b3459144e62fb5, 0xb4488f67361f261e40976aeb3cffa958,
        0x1e5f032f48f7a6f50a602da8d4668b13, 0x1a55b0cdd89182ccf2fb7ebef6a3f9b5,
        0xefed923cc2c27023f838569a6d225577, 0x6dcee52e50bf8ffc447a5254e1916676,
        0xf27e7266c9232ffc97202a6b0e745c9, 0x3fa6c679d76b53b1bdfd8f243a1cd6cc,
        0x659ad3168ab02f666bfa7f2f427aa996, 0xc71a41269c066907b6f167da1b3b2b6e,
        0x13d132924d72083683e73f666a5c17d6, 0x48ebb2d1ad066c8cf888f5ffb0815f38,
        0x47dd23e2577640df4a8a66dfaeb206fe, 0x3203ff0d8e71c1b913e4d72ac6cc1f3f,
        0xfe735c66f726b4c5dd63b81909c39192, 0x1626bf69f41871a77b3fe2c23f99c112,
        0xfe887212e525272fda58504463fe2d98, 0xfaa5f18500ed03afc4c84dfaae3df628,
        0x142e9f660b97780d006be057fbd7de6a, 0xa4eb8c14b9b3c55f737c73eaae15c8c1,
        0xbdb923f4b85e8de839553a975bc62fe8, 0x19aee2491a3aa4c07f2514afcac75b6b,
        0xac503d0e844d8d9a519cc0c43a3bdf5d, 0xd6bdcfa18f32e8bfe8152a7491226381,
        0xdcfc27b45d94e482f489c97104b545e1, 0x3bd6834ecef424485b953c67ad9d7efc,
        0xbc9db390be985fa42d16ebaaba1f3a20, 0x10d18506bd3922fe7d30cd8c9aeee9ad,
        0x11e5b68d2e066c2f315a7492c48ebe8d, 0x64bc827d640d7087c73fa2a0b06a4c7,
        0x9430ccc7a2c73493d6bf36328ed990, 0x2a94d8d9d3397860d0b7f834af79caf9,
        0xa1eaa69daba7e82839ad387875ac912c, 0x855303e1be45ee961c4272d0dca8f9b,
        0xf543edc7b4fa81823ab022fc4b336b98, 0x2cf5a7ad39318a0bbeb717fdf10e2bff,
        0xebbb7bdcf04feddb070f591393aabfb6, 0x89c1d1cd5cfc3773ae557bb3615ad9fe,
        0xa3e79a9c27255e055a2100cb3572bd97, 0x792e4c03fadd4ec347e78d4dd86aa50,
        0x2c7163b1dd3e6afd49ead4957bf4f070, 0xeec8f0810f5d89d0c1d1bf65e8ce34d2,
        0x27094b15a0a41a259eff2bd6a55aa1cd, 0xcd4d17004a92799c3796f36ba9275b08,
        0x88ce6f8ef2444fa6f5494b4788cd22e3, 0x82fd388ae3c818968959a1ad54e8251d,
        0xbcdf1760f425c461fdbed0ff77266880, 0xdfef91bac68a5198c1351bb0fc2e7db5,
        0xcfddc9dd58f17238275b8c1e703a1b2c, 0x60d3f09f7df83fa2ef798972d7a9d691,
        0x81ef518681573926d508e7d992fe2fb5, 0x204fb7b5bbacfa7ffcc0406becf53d48,
        0x7127e753c5292a4bfe945c45359cba, 0x4a7ceca378d84330bb1638dd34c69696,
        0x21d564d9d4d44e5eb5a644ee01d7aab0, 0xb454c7cf6507a8dfd7d73ccbe91ff72d,
        0xe46b9ffe9f0a6242bd453bd92cdbc969, 0x61abcc0fe42dda7f87d11b4731f9cb4d,
        0x11f2b05b08206cc63b8e7f5365e3bdf4, 0x4498d40ec97d3577726f6c85e0e7627f,
        0xe6e2a867ae5fa93760b4f08b7ce49316, 0x3dd58c8467e1d677a769dfbc1c6a045c,
        0x923d2b376eaa62b30733ab2108c07ce3, 0x27d5bc20dc3d7ec2e19ee674d6eec8a0,
        0x34d3435ff1cbdb6b2895648c0bff4da3, 0x4086d1e9dd1bdccb47c32705700f6991,
        0xf50a13185b8e3bef2de88cc93db80bd9, 0xace2a91a1e5960c802c0f4c8bd9fa0eb,
        0x2984f8428585943f5eff27466ad5b2d, 0xfb462856bde3fbca0ae2664dc0d986bb,
        0x5b479805e513df92f634dcc39b66a60b, 0x70db02ed5611f20b0e495b02c99814d7,
        0x9218c610363d458a561b0b55f423baeb, 0xc53aefc977c46be9d1cb7099e8149499,
        0xba5514ef746b962ce37bdb4a747c29c0, 0x762c151cd775ec71306a51d5b62a4d4e,
        0x6398ae104a2a9d59dcb5569c36badc59, 0x867e895df067605d658ba338fe3c576f,
        0xa6283cfbd1893d04fc7d657382e2c08f, 0x2d842bd121e580d70add5db9c23d101f,
        0xf98e238c52bae6b17cb4d5482a2e882b, 0x9dcaac0f53a7f6b101d4773b3ce9117d,
        0x454758e92f2f1e78930479a82d0ec441, 0xd89b42fe49623a736a0f7069eb444096,
        0xa454b8bde28c8e630c1ce46d8933e882, 0x311dad34a2c3a2bb17cdbf6f9b5313a3,
        0x42a745bb0f38902796798a43d1f5f224, 0x8186b5152fbb1534977d905d97edb83d,
        0xbf283ed26920e10bbde528d7f4794b96, 0x8942e7bdcfd3d9d4d720a6d38e9da857,
        0xaabe89797ef79edbe03d1ef6ccf37b45, 0x46d0fd2f38ef41d4add9c797fb686cca,
        0xf93c7ed28382ce769a21a9803674b097, 0xa9e1853ec46b15864ff3ee846434ed97,
        0x2d22bc3ca49f0ba82344c4f7ba417fb, 0x1dc8efe3f2964f0c20b7b17101b1f222,
        0x89bd5ec7ec3d7938842bd0aaf0e6aa1a, 0xc43001f661bf62ed64de85953fd74de9,
        0xc54cfa616f42e488af08aa893774fa39, 0x569069be7700bf6c4d206aa1220c09f3,
        0x29f2d5d7281fc790ce0a608434d290, 0x135cd78ab937b102e92030342ef99fad,
        0xbac99cd503a4177d60fba25f4e56715, 0x48e75dcd57e4fb29aef55e3cc037935b,
        0x3f01262576f346db04b8705d205b9b44, 0xd7fb6b386dc496771333c7ddc0d77306,
        0xa016728d9ef47b119ee7e44b5f448333, 0x470d58ef7de910b657aabaad7bef3828,
        0x5fc15285bb368ab4f37e3b2501fc4d6a, 0x618d38526ca3e39180ca34c56726c980,
        0x8f8ebed5965db4afd92ca12eba24e1f4, 0x71d05914cca0dce035ff9a136d315570,
        0xcdb8e1cf28d0fa280894ed2497a684f5, 0x169017d1961ccec4041d94f6241bd561,
        0xc0e637b6d240a4e7ffa2742618192a2a, 0x844c4d04e30b54acb1da9420a439226e,
        0xb8fd00b1e286d1fa3240fda363891c9a, 0xc637f17a3f64032db1b363cb6d0919c6,
        0x7d66a48d1b71958cdaea54e145ab9e36, 0xe81a481aebfd95de9b8909aae9d24bca,
        0x812b8396eb0d9085ce30bc6ba7d8595c, 0x718b86636b565124e677453dba4b7abb,
        0xe071cdc481deaf0d1b2bb05ddfe5d79, 0xd060960864801650304020105000420,
        0xffffffffffffffffffffffff00303130, 0xffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
        0xffffffffffffffffffffffffffffffff, 0xffffffffffffffffffffffffffffffff,
        0x1ffffffffffffffffffffffffffff, 0x7,
    ]
}

fn signature() -> EmailSignature {
    let f = felts();
    let mut data = f.span();
    Serde::<EmailSignature>::deserialize(ref data).unwrap()
}

#[test]
fn test_a_dkim_signed_email_approves_its_digest() {
    assert!(verify_email_approval(ID, DIGEST, @signature()));
    // Through the signer check the vaults use.
    assert!(
        is_valid_signer_signature(Owner { kind: SIGNER_EMAIL, id: ID }, DIGEST, felts().span())
    );
}

#[test]
fn test_another_digest_or_guardian_is_refused() {
    assert!(!verify_email_approval(ID, DIGEST + 1, @signature()));
    assert!(!verify_email_approval(ID + 1, DIGEST, @signature()));
    let mut sig = signature();
    sig.salt = 8;
    assert!(!verify_email_approval(ID, DIGEST, @sig));
}

#[test]
fn test_offsets_must_point_at_the_signed_lines() {
    let mut sig = signature();
    sig.from_at += 1;
    assert!(!verify_email_approval(ID, DIGEST, @sig));
    let mut sig = signature();
    sig.subject_at = sig.from_at;
    assert!(!verify_email_approval(ID, DIGEST, @sig));
}

#[test]
fn test_a_changed_header_breaks_the_signature() {
    let mut sig = signature();
    // Replace the header with the same bytes but one changed (in the Date line).
    let mut header: ByteArray = Default::default();
    let mut i = 0;
    while i != sig.header.len() {
        let c = sig.header.at(i).unwrap();
        header.append_byte(if i == 45 {
            c + 1
        } else {
            c
        });
        i += 1;
    }
    sig.header = header;
    assert!(!verify_email_approval(ID, DIGEST, @sig));
}

#[test]
#[should_panic(expected: 'RSA_STEP')]
fn test_a_forged_rsa_step_is_caught() {
    let mut f = felts();
    // Change one limb of the first quotient: find it by rebuilding the span.
    let sig = signature();
    let mut q = array![];
    for limb in sig.quotients {
        q.append(*limb);
    }
    let mut forged = array![*q[0] + 1];
    let mut k = 1;
    while k != q.len() {
        forged.append(*q[k]);
        k += 1;
    }
    let bad = EmailSignature {
        header: sig.header.clone(),
        from_at: sig.from_at,
        subject_at: sig.subject_at,
        modulus: sig.modulus,
        signature: sig.signature,
        quotients: forged.span(),
        remainders: sig.remainders,
        salt: sig.salt,
    };
    let _ = f.pop_front();
    verify_email_approval(ID, DIGEST, @bad);
}

fn sender(line: ByteArray) -> Option<ByteArray> {
    sender_address(@line, 0)
}

#[test]
fn test_senders_in_the_two_plain_forms() {
    let alice: ByteArray = "alice@example.com";
    assert!(sender("from:alice@example.com") == Some(alice.clone()));
    assert!(sender("from: Alice Dupont <alice@example.com>") == Some(alice.clone()));
    assert!(sender("from:<alice@example.com>") == Some(alice.clone()));
    assert!(sender("from:=?UTF-8?Q?Andr=C3=A9?= <alice@example.com>") == Some(alice.clone()));
    assert!(sender("from:\"Dupont, Alice (work)\" <alice@example.com>") == Some(alice.clone()));
    // Only the first line counts.
    assert!(sender("from:alice@example.com\r\nto:bob@example.com") == Some(alice));
}

#[test]
fn test_senders_that_two_programs_could_read_differently_are_refused() {
    for line in array![
        "from:Mallory <mallory@example.com> (<alice@example.com>)",
        "from:Mallory (<alice@example.com>", "from:Mallory (hi) <alice@example.com>",
        "from:mallory@example.com <alice@example.com>",
        "from:mallory@example.com, alice@example.com",
        "from:M <mallory@example.com>, A <alice@example.com>",
        "from:\"<alice@example.com>\" <mallory@example.com>",
        "from:\"a\\\" <mallory@example.com>, \\\"\" <alice@example.com>",
        "from:Alice \"x\" <alice@example.com>", "from:Alice <alice@example.com> x",
        "from:alice@example.com@mallory.com", "from:alice", "from:", "from:Alice <>",
    ] {
        assert!(sender(line).is_none());
    }
}

#[test]
fn test_the_subject_is_the_whole_line() {
    let line = approval_line(DIGEST);
    assert!(
        line == "subject:euthyna approve 0x0004a3b2c1d0e0f00112233445566778899aabbccddeeff00112233445566778",
    );
}
