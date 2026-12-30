package clientcomponent

import (
	"errors"
	"maps"
	"slices"
)

// ReviewedSourceVersion identifies original source provenance bytes. It does
// not certify an executable or infer that a component has been loaded.
func ReviewedSourceVersion(body []byte) (string, error) {
	return reviewedSourceDigest(sha256Hex(body))
}

func reviewedSourceDigest(digest string) (string, error) {
	var matched string
	for _, version := range slices.Sorted(maps.Keys(reviewedArtifacts)) {
		artifact := reviewedArtifacts[version]
		if artifact.sources["source-provenance.json"] != digest &&
			(version == AndroidDataPlaneVersion || !slices.Contains(artifact.historicalAndroid, digest)) {
			continue
		}
		if matched != "" {
			return "", errors.New("ambiguous data-plane source provenance")
		}
		matched = version
	}
	if matched != "" {
		return matched, nil
	}
	return "", errors.New("data-plane source provenance is not a reviewed artifact")
}

// Artifact coordinates identify exact reproducible source and executable bytes.
// Every entry uses the same schema and verifier. Current artifact coordinates
// are selected per platform; historical authenticated bytes remain verifiable.
// Earlier signed artifacts retain their original meaning and never act as a runtime fallback.
type reviewedArtifact struct {
	sources map[string]string
	windows map[string]string
	linux   map[string]string
	// Distinct, signed Android patch sets were delivered under the same
	// version. Never substitute one for another in a desktop source bundle.
	historicalAndroid []string
}

var reviewedArtifacts = map[string]reviewedArtifact{
	"1.11.4-loom.122": {
		sources: map[string]string{
			"source-provenance.json": "696e1c6a8a7b61508a419a9c55cb5f8085051d277a509f6c3bb2aaf5e1219e79",
		},
	},
	"1.11.4-loom.121": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "42c37774d60b26813c2ed95b33b69add6daab00abd40b258c853b2f0e5218715",
			"domain-cache.patch":     "8f816598c6c93766be279b85cd1b37756dba191e833c4dbe0d63b6fcedf7001d",
			"prepare-sing-box.py":    "16e73228681e2b571340862421a1295e542b9e84506fac04ae0542265ea0f037",
			"source-provenance.json": "a739a0329d28c374146b4340708ec1a2e41be93d0e6b1e27b67060a635280a12",
		},
		linux: map[string]string{
			"amd64": "fa7e9f081a3362d0355b01b35818a7e0322b8ac562e423973bb2778a77c9009f",
			"arm64": "7089cc51278425d0158c155781a0451186b2903c3d88373d85ba1a284d4574b9",
		},
		windows: map[string]string{
			"amd64": "a99654b197220656e0b67bfb9b3a0c367c1fc56d2a7ca21b700a4ca891ad860a",
			"arm64": "71e2197d9cad67112368426591e49fc027c3ca7ac297a3787527905cead8059c",
		},
	},
	"1.11.4-loom.120": {
		sources: map[string]string{
			"source-provenance.json": "ad80fa01432e84d726191ef0b17ecd2cf84128e8cd692b38e2ec9f06d5845fb9",
		},
	},
	"1.11.4-loom.119": {
		sources: map[string]string{
			"source-provenance.json": "80f7cdbc1e895186306cb8928454e9ce0a9668a662c1799a4f62eb43de0fa383",
		},
	},
	"1.11.4-loom.118": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "5f59bdf5b2b418dd26357e28538bd21395a9400bd8ce12bea1708476a322cd83",
			"domain-cache.patch":     "71dc5d79dacd731a65dab6898d138f2febb4ea5480558bc975983ccf91bff9d7",
			"prepare-sing-box.py":    "4a4b9d5f687cd2f9f4ba03dcbadcd306ab22faf22e8a241f0794dd1a6f646fbf",
			"source-provenance.json": "1c59d343075cad239cbd97c30508c5d921de86999ec15443bc8a7dd394553a15",
		},
		linux: map[string]string{
			"amd64": "d19fe3a64be3d91c3d1184203bc0920137724ccae6b19e526aad56542ec5d53f",
			"arm64": "50f97fa9af6ff61329137ba8901b9d6285149f83af6d51993fc168e6258c9bcb",
		},
		windows: map[string]string{
			"amd64": "e346e69837cd2b5e5be1eb3fca5fc3bbadcbc5b7667ae58ecbf3121174696e01",
			"arm64": "fed79b4ffa60e95a6213998ac300b48bac41cda35f70e4c5a123dd710791ed7e",
		},
	},
	"1.11.4-loom.117": {
		sources: map[string]string{
			"source-provenance.json": "41ef7375d04087bf623a5b5e95bed6b7f8a2c7fd314b25ea1fdbc1a532442acb",
		},
	},
	"1.11.4-loom.116": {
		sources: map[string]string{
			"source-provenance.json": "dd3ffed2b36555cb1bf7ac18bf2be679de364088d2a60aef4f0d2316fe35ad8e",
		},
	},
	"1.11.4-loom.115": {
		sources: map[string]string{
			"source-provenance.json": "fe7d1ba7b875fd738b192e079a03c5818805c2a5cc7fae3a5d9b507cf6796277",
		},
	},
	"1.11.4-loom.114": {
		sources: map[string]string{
			"source-provenance.json": "3df5a5c882762943ece93f6fabbabbf82bc1290feb654d2a38dcb0091d026186",
		},
	},
	"1.11.4-loom.113": {
		sources: map[string]string{
			"source-provenance.json": "b2e41f351e71684d0e322d05ce35f4fd176093f56e680893647fb88d7e3fb1d3",
		},
	},
	"1.11.4-loom.112": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "0c18d49e689cbe3dba92e1a7558a47ff3193ac2da392b687729c7c78c1aff470",
			"domain-cache.patch":     "77a48d8ee7cd2febb8e517d3e167964ea61cdd90e51f47c8480fceea66f1d224",
			"prepare-sing-box.py":    "edb667601d42f6bdf79a391dcc7ee7ba7b3f95dddd827aab305b4bbf5a1f09b7",
			"source-provenance.json": "437d1b980d9fb36fe2d50e9b95137d17905d94a9e336ecc977937dddd731fbae",
		},
		linux: map[string]string{
			"amd64": "4878883f51c5ba6b8795843c2a7a0287d11f1bcf13a7512294c70d89c8f721bc",
			"arm64": "5dca0ac4291f5da36d4466f542aad84cf631f5d6698ac1ec033ee66fd576d267",
		},
		windows: map[string]string{
			"amd64": "6563602c3575d2e32a40f8249af9f698b6a14a7fe92dbbffd9efb9d350d2ee49",
			"arm64": "bc82d876ccbab54dddddb249fb2196e97b027f264e6fd280c054485439fc9845",
		},
	},
	"1.11.4-loom.111": {
		sources: map[string]string{
			"source-provenance.json": "c1290e673c339f52353475794f13a59067cfbfada760ffad5ff6bf0ce7f212f2",
		},
	},
	"1.11.4-loom.110": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "cffe3d409bad1f09af2686a6cc383a2c325b01ddb1a0845331e3816eb9079b8f",
			"domain-cache.patch":     "1738c15f9ab9f5555317f4bab87e952f79f685f5e964515d5039057e9fa15796",
			"prepare-sing-box.py":    "122707ca7b3e6e46518f1b5de76ec3d7e403499759a863a455e561dff535ed51",
			"source-provenance.json": "79086a2fa2fb33903e190926207c8e6844dc09f4eb42ec50552b343f24a5f214",
		},
		linux: map[string]string{
			"amd64": "8c9b3d9be6492e9639cf699bb58b8914c27ad6e296a3489fe2917a0bae412a37",
			"arm64": "96e10e11ec7500f651548da8096ac7b845d45b0eef6f2e32cd84d75b4d4e5ea4",
		},
		windows: map[string]string{
			"amd64": "9cbd70f21922aa66d387fb595d8bbeb5a522dfc7f49e99a22e453d884ad9431a",
			"arm64": "85a4886e76eaa838686e2ba622be943e9782b25f8b6e9d6121b271a0b424385d",
		},
	},
	"1.11.4-loom.109": {
		sources: map[string]string{
			"source-provenance.json": "bd70eb6d8aeb917af11930465f910a5727aede4e71044bd3988a776ebbd7e459",
		},
	},
	"1.11.4-loom.108": {
		sources: map[string]string{
			"source-provenance.json": "591116c8b84050370e9908a865a300db68d544ffb72c310b162f7d2c01fd6447",
		},
	},
	"1.11.4-loom.107": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "f7c15d559c734615072b5b5cb55e541cdf2df1f572ffe57b1fd1a03f7b7531d5",
			"domain-cache.patch":     "ebb8aca3c8f8a8a168243f6a9e4214486d8da462f1cb5ebba6dd4bff626a8f48",
			"prepare-sing-box.py":    "45bf8eadd9dd265e5ad2a713671ff03ab45a8d85cb37b3a5f674e5740ba43a7c",
			"source-provenance.json": "b00421bca937d713ae66a64ff578246b6b7c1ecf83659baba1db9376324a6317",
		},
		linux: map[string]string{
			"amd64": "9f73f345f0c2620dc4fbdb8eb1ae7164d1dd6411df56d1679c51de2863b4463e",
			"arm64": "b72f738fa2b2fccd1d2f3ae90ceb13b49e7427b752f477da937cf5b3f2c820fe",
		},
		windows: map[string]string{
			"amd64": "e8f06032f69f1f9acc0144fb6eeb4af09bc13f7c83b0ab34afcf55f2727cd961",
			"arm64": "2ecee07d7dd462baf0df63e6bd2099d093d9fee609c4378e5023b45d914afb41",
		},
	},
	"1.11.4-loom.106": {
		sources: map[string]string{
			"source-provenance.json": "d5b4932048827479ca619cc9d61342b022788fad5a5ebe6095e1f9985cbf7c25",
		},
	},
	"1.11.4-loom.105": {
		sources: map[string]string{
			"source-provenance.json": "29b9e7dcb92d4b01e421e4aecb97664d8a8ff93b10a992f61a8596add870e566",
		},
	},
	"1.11.4-loom.104": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "1315f557eac0e4b432f93325f03317c17a2d19a8249ad318e896e3bba8181c84",
			"domain-cache.patch":     "534e788e516eee4f05e03e3dbcfc70cc37a2de8aad0d866fa4b186ace08e6918",
			"prepare-sing-box.py":    "818757b4e04443b55f89c1d74bf063f8d7938d01279776b2664ae8ef27a269ca",
			"source-provenance.json": "464f18e87d161ba8e30e3ddc0ac4a5b148983a6a88794bf264e523c6ac5b7ea8",
		},
		linux: map[string]string{
			"amd64": "7158e4b489483ed60b3ae805848d8a1f45f621583f1e61143588fd46e02fe4f2",
			"arm64": "4970f2bd7e063cf5fa49427fe97bd1f51fce07aa99a02d2dc2f4c696f6d467f8",
		},
		windows: map[string]string{
			"amd64": "045502094a9bb5c5cb5d9e880464f020d77992569b012e059b48e44db27193b0",
			"arm64": "ca50eb7e7aad1094b0f88f5fd7d38bfc860af74c632a4fa5bd820336632c59bc",
		},
	},
	"1.11.4-loom.103": {
		sources: map[string]string{
			"source-provenance.json": "7a68592a7c7ff4c2765e5ebcbd959e4a452e59bcad854ac61ef4f4bced2558dc",
		},
	},
	"1.11.4-loom.102": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "06e23eb8ebf9b513dde07638cc1cf48788567e3130829c4504c97355ccdf0970",
			"domain-cache.patch":     "ef7917e55e6817d029f767517f7f4abee7bf5f0994f392dc68ad637d2f80e71e",
			"prepare-sing-box.py":    "026deeac8f0e580e9574a45dd7590b10ae50389a89079896d5270ea3f3e38426",
			"source-provenance.json": "f7e9095ac4b0c5a01ed94686edd9eac0e927353006e115aeb279de81fe19aaca",
		},
		linux: map[string]string{
			"amd64": "63d33664f998db000edea9031db1811a0f5220644f349e0dd37196159739cba9",
			"arm64": "3e85edfc4d28d626e90841b840eff31f05002e4d476ff83a6c9f4853a93845ce",
		},
		windows: map[string]string{
			"amd64": "9934206ae8046542e4cbb361f6ef74d8d43567294c810e9e8b1882c40086e5f0",
			"arm64": "d9e313be8e59aeae85b54c131ed6747e9d74f9a2fd8253edf8bbfddbf627893d",
		},
	},
	"1.11.4-loom.101": {
		sources: map[string]string{
			"source-provenance.json": "1b1a4b410a17093dcb300a488f477a3b48cfac4b48e56f212c2f5cbf60aa0ddb",
		},
	},
	"1.11.4-loom.100": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "1759cf95bd936ceac72ffa9bf39bc954caa8d8239bd0a641d2dad7c2d3823bf2",
			"domain-cache.patch":     "085ff52e88c0fd1c5be31610d99b5162b3d1ae9943e02cce591602f5549d70cc",
			"prepare-sing-box.py":    "18a40f591b5aa267fec63fa3bcd86ddb7cceb23d49fd8dec4160ca4a9ad7d197",
			"source-provenance.json": "b9f073a9df0d310549c71ff869c5465181fa693daa41c5833157d6a5ef353148",
		},
		linux: map[string]string{
			"amd64": "4cf7a4f2a876123da29de23ee665e4a6d67241bb058360936097d4fcd96729d1",
			"arm64": "34d4498270fc375e126c2a16fd08dc69b53e0046d9d253af9fc8d086f53ecf15",
		},
		windows: map[string]string{
			"amd64": "07d684c978d8af5467fefc0a931f98a047d6035fda59b9ae3a9ad31b8aa50bbe",
			"arm64": "117fe1e6bcb1d8a574f16b98d4eea79ded3610d993f779b762e366a418e53473",
		},
	},
	"1.11.4-loom.99": {
		sources: map[string]string{
			"source-provenance.json": "1b4c89935669182835756de4b6240eb07eaf83aa32f3d264cf1a2928b3e9fe0a",
		},
	},
	"1.11.4-loom.98": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "fabf20b0e0cc3f1dbc3fd5f1c2c4fb25ed1bb42169d4ae62b09a48dec023e02c",
			"domain-cache.patch":     "b7c0e800bbd743f8a8cfb7e6c79d44bd27e3d81dfda6de69351b1b2e1122427e",
			"prepare-sing-box.py":    "2422f64bcf71d63b8c41467c91f196e896181f36977c01fbc5f43272baff2741",
			"source-provenance.json": "811b3801db0dd956b11f94c3af0b96ca326f5f76ebadc12a51f0f6b93c3a4aa9",
		},
		linux: map[string]string{
			"amd64": "1e6fed5a440861c90cb113b8547452fac5cefb9725b17e951deb3fe182e06e20",
			"arm64": "a61c628d1a8be1d89f7db67ecf20c1454cc92a483708236a463f13db9656e1b1",
		},
		windows: map[string]string{
			"amd64": "395fd103f2adb0af2c59e842fc8f23540633e49507d07987c803b9138ec869c0",
			"arm64": "5a41742d4ae204b42cc1df489120fab1340c29cb167694b2148e8985d4ccd1cf",
		},
	},
	"1.11.4-loom.97": {
		sources: map[string]string{
			"source-provenance.json": "da3e3e742cbf968299f9ed4eaee47acd89829c1a21122f94128f28c7768dba0e",
		},
	},
	"1.11.4-loom.94": {
		sources: map[string]string{
			"source-provenance.json": "1ea8c9354f9f8433833574117bea357ffc2394fa858dafbbd92c7b2c603f9782",
		},
	},
	"1.11.4-loom.91": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "665a91b8b6baa09772df596d60baa3483fa7a62f1967695df9984e2713a4ecac",
			"domain-cache.patch":     "eca2354c8f3a824de78f4478f1c165c837f1d1d7ec29290dc4bf20f0c870b813",
			"prepare-sing-box.py":    "b8dbe918c2a0e3ff05038d6190080d58af66fa4066521fde8ec519dab8ded77c",
			"source-provenance.json": "0c21ce46a35a6042452df61e24e77387c50fda1650e85a5e503a5ad495d6cb76",
		},
		linux: map[string]string{
			"amd64": "24de582e4733acb33bd3bad38b927cf195bd774f36487fd6865ca3a9ce6b7018",
			"arm64": "94bdcdde99279d8be76c73bd5fcbbdf5d201b5137976bd06f05244c09ed106ec",
		},
		windows: map[string]string{
			"amd64": "9bc3e8da2464f5bf012b4c039d5f12e44b1e9f4420d652802b860789e5e41cb6",
			"arm64": "c5bb525c3894cb6baabdac6e342209c0995feb6bf0308fd30dfbed760c4705c1",
		},
	},
	"1.11.4-loom.88": {sources: map[string]string{
		"source-provenance.json": "5327ceb373cdf448ab5293224dfe726e2b3c17048cce6e979c2b97e305b915d0",
	}},
	"1.11.4-loom.87": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "fb2d71eec8898fdc11cc84828797d08a19a375d9db8aea52ef2bfb56ae4baa32",
			"domain-cache.patch":     "26274f626d33073610a8d552246a5c9fb171c88e9b25647598e9e479ad1b2ee9",
			"prepare-sing-box.py":    "e78a3c66bf5c9fcc2d444721e67e1946db3f609a0fb77261cc02a0310b6b48d6",
			"source-provenance.json": "4f3bfad7f8caf4c78b053acb177e21e3b144bf98df6de8d735fa35252fad1a7b",
		},
		linux: map[string]string{
			"amd64": "8da13de76c03dd8b54168037dbf3fb57ae3c6572b48cf6b41d038ea3f36655e3",
			"arm64": "02d134e5c613affaafdfb35b35cd2274d262c5a302cdd9a64bbcbee7d191f6d8",
		},
		windows: map[string]string{
			"amd64": "7d89b787ca05b92041ae0f361d6b8220877fde644f04958e131e28b66af5ea93",
			"arm64": "788282a3be9abce5aab514548263b3559876a4fae2bd2fc800736fe5f3214d75",
		},
	},
	"1.11.4-loom.84": {sources: map[string]string{
		"source-provenance.json": "ea19188354456c668fd23ccbc47662f46c178055a2acbd8b94c6a9dfaf33cda5",
	}},
	"1.11.4-loom.83": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "c85bd3b819265190d1e03f1c5f01bdfefc69c1659d4fb69a36080d3412b7cd1f",
			"domain-cache.patch":     "5dfae87e1fd9f4edf81560dcae6782886a2eb4f5dbb81d5e9eeea36088b0febe",
			"prepare-sing-box.py":    "310cfc37e3235da51f4a273f57c57aede7f0c36f3bad13773de13e3c5201c1d4",
			"source-provenance.json": "7d6495b464607994310bdb7ae9db92d2f2fe2e1f8abe1368e97903c3d3f2697f",
		},
		linux: map[string]string{
			"amd64": "ed450a1dbe710eab54cdedaa2e72cb9ec50f50bd056d519d0f21d8377f44edb4",
			"arm64": "0cf8dfa3935a6ec2ca739155579d944e0a7cda87ac793f16cef23b021528ea02",
		},
		windows: map[string]string{
			"amd64": "f8801373058b6358ebe43204d942899b5e69a49bacab696e081242017fb67f00",
			"arm64": "3c49c4b87d98699cf84bbbc998276e9ccdbb0677665b1c7f7bbf16ca0f46c54e",
		},
	},
	"1.11.4-loom.80": {sources: map[string]string{
		"source-provenance.json": "edd865cbf0a7e1c0651018e14c2fd273a069015ef35ec6d4fe4fca7e703da624",
	}},
	"1.11.4-loom.79": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "203b522d70db043b6b5fa4157326f5ef031c6c54d6f69992037bfc1edd6b8916",
			"domain-cache.patch":     "a1fc504f8714131fea48407ca880520867d27e9cebe8f8a62e75b9ca22d6da9e",
			"prepare-sing-box.py":    "9f4673c78f3ce604661e478f5444a1fe01096440f122e0eb88a338de67aced65",
			"source-provenance.json": "a96b3df6155591a056257a3d9de68a34f995088b556ed98ef796ffbd7cece635",
		},
		linux: map[string]string{
			"amd64": "a493e620557c3c1674bc3538ca238e356c55e8a9453520ed1ca416a0e57033f8",
			"arm64": "c80217e90ef403d043d0f68a6314d53c6b62667f3eb6543b212155eac46a7cb7",
		},
		windows: map[string]string{
			"amd64": "0eb45135e270d81dee29054b54f49f4941ef2ab2d9d8c5640123986401de3cbe",
			"arm64": "cad5b08297004f12425d69bf1760653ddc6eae2796e48e0f8b761575098e9033",
		},
	},
	"1.11.4-loom.78": {sources: map[string]string{"source-provenance.json": "5ee5b51e7fb9d2756d45c42b796c1d4011d5e023d44f5dbfb7e6b8029ae2a113"}},
	"1.11.4-loom.76": {sources: map[string]string{
		"source-provenance.json": "b7114729735d55be1a3d578841656fda6c2adb7ee6e69258c450d2d204424c4a",
	}},
	"1.11.4-loom.75": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "c1b5d6de1078f19f65e9814f16c619f25b6aab8f3bab6aad644355fb87e517ee",
			"domain-cache.patch":     "bfb150dc2a7f02cd501acfb6865e8e94e2f862319033c751207f936fefaa90b9",
			"prepare-sing-box.py":    "7dc523df814069d2f7f48a81d136862b885016c7fc476da5a7d90e44421c769d",
			"source-provenance.json": "96963a9519fb64d6aabe11e3caa9928f9521e52e210e4292962f8407c6792c7c",
		},
		linux: map[string]string{
			"amd64": "b034d9e61f87048083183d62a3e3342860ce6a4c7b59581a00597e268e107466",
			"arm64": "1d9784fbfffcfc1d5fd0cae07a18fc83f0ee1d32260aa39746ee4bbbeed90d49",
		},
		windows: map[string]string{
			"amd64": "11d90eb676ac3f1595cd57499d7ec6fcddb450212e40ba229c8fc7707296857c",
			"arm64": "6f1c33619f8d748f91bdbd470cad616c753164b7b3b0dd182eea859a0186fd6e",
		},
	},
	"1.11.4-loom.74": {sources: map[string]string{"source-provenance.json": "8da599bee39b67a399f152998b05b00249892332522846c7d790042751d4c21a"}},
	"1.11.4-loom.72": {sources: map[string]string{"source-provenance.json": "806c97fb18320e3d664697718776f7797a3c2f2ae370d791719e58847368fe3b"}},
	"1.11.4-loom.56": {
		sources: map[string]string{"source-provenance.json": "d276b35b71f58a6fad71663c78cee527170275a99961c16f0788244cc0485ac9"},
	},
	"1.11.4-loom.55": {
		sources: map[string]string{"source-provenance.json": "a614a3cdbf6a13be49e48ad9fccd7cfa62b9aff179ea344999c8f664960bc109"},
	},
	"1.11.4-loom.54": {
		sources: map[string]string{"source-provenance.json": "e3f5af832a3518ebe692ffa19a34bb77b545818a4bb3864485ecce8ce9e52269"},
	},
	"1.11.4-loom.53": {
		sources: map[string]string{"source-provenance.json": "af11889215614ab82278212e13ad8ee9d3dfec9dbb338674c156860b385ad563"},
	},
	"1.11.4-loom.52": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "c32651a4b26f8f2be2a785136f65aa4180c2b714a96eba98e7997a4723b95a7a",
			"domain-cache.patch":     "2ae2c9636c4b1fc0e820058703e8e7f5ba45df9be45c336d8e0ee32a20c77c29",
			"prepare-sing-box.py":    "7a8fe105640cc4e9ba2a230ff641ef04343ee3a6bd4b5085b1c64191cf2984df",
			"source-provenance.json": "76d73b0aa0edcef6270d5556ccd3ea437fc84f257447dcf5b60a1bcbbdd7224a",
		},
		linux: map[string]string{
			"amd64": "6f650420335945edd388989d385fca709ffe7be4c5ee0b5261824bf6fbb852ba",
			"arm64": "c8a8f17a973a81ab1748e3e09a4074c4ddc794b755d255ac93f35f2294750374",
		},
		windows: map[string]string{
			"amd64": "a4936f9ff18a25832e89ac320778a3a24c9762aec3f488bf96e2a6f03818b5a9",
			"arm64": "cccb8c6c4177d020f1eb153c914a665f7421af3c62e461cb92457a2f5b17d67a",
		},
	},
	"1.11.4-loom.51": {
		sources: map[string]string{"source-provenance.json": "336016455d40c0ebf6d4e0d7d963f6c41f759e96b43560fec9f4e3464a191805"},
	},
	"1.11.4-loom.50": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "147cbedcee8faf90d0fcadbb25ba995384b531e25f0e29140842ce0c2e2da756",
			"domain-cache.patch":     "428385ad745d5d76a2de0c951e00d7607eb74da79cd8bd0840d53960d60f2823",
			"prepare-sing-box.py":    "faa79583734b258f603bb2cee7432b75e413f599ddcc3e0e3e757c346381a7ef",
			"source-provenance.json": "dce9821c26c0abbc48ee989d560980fb4026962240e869d207f0108be41f41e1",
		},
		linux: map[string]string{
			"amd64": "0cd62ccffaf5e837721de07829aba15501b91fdcc7f292f4a305b02a7ae45e13",
			"arm64": "ffba4b78cebcc0303722a6ee8cc401edb38148cf4fde681c868f651510bd6a3a",
		},
		windows: map[string]string{
			"amd64": "b0f37e7415287ea49a00765dc4f7d8aac11c27b563bfe6dbffda644611b99599",
			"arm64": "f62aa79056ae11bb1e186938bc8e65b5fdc6e549ec8d5168832594511a1d8ef5",
		},
	},
	"1.11.4-loom.49": {
		sources: map[string]string{"source-provenance.json": "d496aca75e8d9ce26c0dffa430ac1b65de3b955ba6750e8c801564cdcd30084b"},
	},
	"1.11.4-loom.48": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "cac5debfc615cf060b8cda39617c7788930fa4c523ebc9496c9866e94d5798c1",
			"domain-cache.patch":     "81708813ff75dcd73643579ffc5015e4ed412f721f16561cf6c048499b816c69",
			"prepare-sing-box.py":    "78295be4f6796ad70f91c94fea4a796871fa69a84101d287821da661044c849e",
			"source-provenance.json": "228bc82b24514f111fb02bb205ae26f8b17568b0bab97bcf1da0c17fa2f8692d",
		},
		linux: map[string]string{
			"amd64": "14c27d669518d5ba102d11a06aa5888a0a4b23f38c133116c8af6bae6e7e2e92",
			"arm64": "e61e7ed5c6576ae7d88202075f4f3f0537d2ab1330b099ee573ff5d572994ff9",
		},
		windows: map[string]string{
			"amd64": "c7a00834e151c12bb1909d9a163e0d3ae2c585800331934726a49bf02ae71669",
			"arm64": "a739ab8466247583693f597e32702fba6973b45aac63e60cdcd3402573ee4b83",
		},
	},
	"1.11.4-loom.47": {
		sources: map[string]string{"source-provenance.json": "c200306c350187d3b042bcdd8e1921b928ca28ae0410f6da12081447c3c60f23"},
	},
	"1.11.4-loom.46": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "992139609ab5c0cac874843f596c2f8a3c7fd8ce64da56c27459d1fd515077f5",
			"domain-cache.patch":     "7f3b64471344359cf0ca14f3b5965b6ed77589c7da51f95827a521904920054c",
			"prepare-sing-box.py":    "51aa6f1c5928c406f882f931b76b41525bb405d05fbb4ef853328e566a4d0624",
			"source-provenance.json": "5cb59dc259260e95ad55be6fcc1045c67ce22b069cf361f17a5ca9b7ad038245",
		},
		linux: map[string]string{
			"amd64": "3a7a28320303ccf120704fac51007ce95f7f395bee10bd4fd7776ab6123e791a",
			"arm64": "40c41423769cc59bd020d586ce6bbbcd5c2e49cb84241290aae78d58f00f086c",
		},
		windows: map[string]string{
			"amd64": "6ce88a393a53deed394f616ae4b51de16894f600ce8eb0d797cb4a7775e5b61f",
			"arm64": "3c84609d1d27bb71cfcfed684fe593835512b8b96fee71db7753e11e862a21d4",
		},
	},
	"1.11.4-loom.45": {
		sources: map[string]string{"source-provenance.json": "0faf3bdfc45bfe344eb03b79953f1124c4b580d235c62710b9e4f3cf99e5bd6e"},
	},
	"1.11.4-loom.44": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "2e2aefb5ebf23cf3f92fd7c026143eedd67d5d6986454da0f516419a3ebe8f49",
			"domain-cache.patch":     "719cf415057d7b61e7ac4bd43d034579c153d2a30b7e05e6216a78e706cc9ef0",
			"prepare-sing-box.py":    "15845c7b703527108d387500989ce431f9162bd3176cef17bad65a6fb5862291",
			"source-provenance.json": "88e06ae17efef1313a0c83b787e8cf07f7f5120d08c419e2c94c6b58836cf58f",
		},
		linux: map[string]string{
			"amd64": "73305efc1b70550e752aed9003b062e853edbc0c1009dcb94f6d95315a28743f",
			"arm64": "cdb3f0c7a5e2865d57016ead49fbbdd2f271022e9f9317e7da0fa88bf0c94d72",
		},
		windows: map[string]string{
			"amd64": "d3dfe4cee998e6cea32979f3be76c055959e43ab8cc0db7cb35d7bbbf412bb3b",
			"arm64": "8ab99905ceb881629064c5ad526637264546cbb9363e18f894988674b8d82075",
		},
	},
	"1.11.4-loom.43": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "645a8e99ba3125478aab988529b92dbe2f3f9906bca37a7ff95fe98b6343936b",
			"domain-cache.patch":     "919986c8fb689cae40161c8e8e8d45ec61af27d898a60677d6f7b18f1a871d93",
			"prepare-sing-box.py":    "75180d7eb046f9f10bd8e5d1d2ac8adf048d39d883f088f00d087388168014a4",
			"source-provenance.json": "0dedabbd1ceb368854d78868ff9df770ceca86c7ba289b42b7c9ff3b8e269043",
		},
		linux: map[string]string{
			"amd64": "c48e0490edcee25e00f21dc724734edef9cf788422143d848924c5c63e8669a4",
			"arm64": "94e84e653829bb462a4e7ed02aa4cffcfd5d53f5f1c39cf7e079b02491125945",
		},
	},
	"1.11.4-loom.42": {
		sources: map[string]string{
			"source-provenance.json": "0a13cb63240bb232ad14dda264f507d9602f91ddb764f777badc05e20b6c57a0",
		},
	},
	"1.11.4-loom.41": {
		historicalAndroid: []string{"371b4d4bd447e8d1bb2b939621a35dd71b4c6986d7f270040affa19bafec5c62"},
		sources: map[string]string{
			"source-provenance.json": "ba078f2fae2a7fdf619cb5a7fa479814a6b8c4b3401fdb55a1f1d37c91a67934",
		},
	},
	"1.11.4-loom.40": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "59183940d3e1c1c57a10e014d03678d02064c6b1221573bf2607c523c47b7462",
			"domain-cache.patch":     "acc4a214d8872ab4aeedc12bd2df5354ac0c71718456c8ecd8047d1c3702ee62",
			"prepare-sing-box.py":    "b5ed5ff2a388345697a4f005c0dd23c5ecef2d2f8b1d3d887b31b0c2726f22c4",
			"source-provenance.json": "5b7cf18856b00f5cf027b4f90ad25dfd4c6c8ac7c7ffcbe01d3aed50fee73931",
		},
		linux: map[string]string{
			"amd64": "652888621025c8cfc307be38f16d325316cca0e0fcfe85db1cd33abfcdb52de0",
			"arm64": "eb1db26fae972032c3235da902b1e82b921d4cf5d78ecf2383c549ec3e1e8a57",
		},
		windows: map[string]string{
			"amd64": "ec5f14a343564d295e5867053fac8d8bdc4097ea3d232b3ca814f0bb0e0ec51f",
			"arm64": "6f2c7be8914a54dd1cbadbaddce5af60b22c900e5419b61379ac1a69bcbd3cf8",
		},
	},
	"1.11.4-loom.39": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "7b8088ac59d5b901e71f3cdf064da196c049c111cc4fdcd57f4745b40d4ce431",
			"domain-cache.patch":     "34561101dbaafeed6b87e0b8bc23ef84fe3664d2d0ebe95ab6eba7b75d723e48",
			"prepare-sing-box.py":    "df2628d2cf1dbc267ca0c8e7f1aa31f630032bd384150f85e86bebe8b336cd26",
			"source-provenance.json": "33b6c36523858e02a8a7473a8761b2b4facfc0df434c02439f58c0b24222fab0",
		},
		linux: map[string]string{
			"amd64": "816bc03c662a6d0dfd8d6f87fdd87fa4334d7a2a5f41ab29b30eaf794ff747be",
			"arm64": "b8786656666d30ecbc21151dc96d994a746269c2decad81e8d62270236163d29",
		},
		windows: map[string]string{
			"amd64": "9cf0581d74020d30f9dea46bcd5f672fe8b7bb0d78ef23522a8e07d1a128f982",
			"arm64": "46b1247fa62013b26e4ea981f8dbbeb963072d2aa66167929ca58fe83f05d2f4",
		},
	},
	"1.11.4-loom.38": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "e7d17f09e8f2ecb429ef3300cb1152f5302698202e65db225f8f395ce5fc849b",
			"domain-cache.patch":     "9c438fc4e66f6aeeba598617de5443dee0c97edf73c824041bbe52079ee4ccb7",
			"prepare-sing-box.py":    "6ebf519751d8bd6ea77f1b31b001c765e7cf8463aec3b5e007f59e8ab39830e3",
			"source-provenance.json": "c61d29c6e9f24f2eac6f6d783e055f70be4c89385ce866a6734685a1a7ba334d",
		},
		linux: map[string]string{
			"amd64": "a48f460b8246f03b6576fb5c1b5ad67cad552b2c226047718d8134bcf0d94df5",
			"arm64": "67481b2d1111c0cad929bc3d645d6813988655a3e008e05d416cd0cc8a327d47",
		},
		windows: map[string]string{
			"amd64": "0380087c62dda634d76c262ee6e11a3ad9e70c14d8faf7394dd5bbaab1612212",
			"arm64": "b9c66397638f9b4b144a9b89cc3f8035990e9900492b8caae96aa1ac41b8271e",
		},
	},
	"1.11.4-loom.37": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "5190f2c046cba6d36fb5cdfd1e194c221f6732857141ea471b8868986788b66f",
			"domain-cache.patch":     "d647dd7175ef4a61bcd3cfa21227a8df9601f8040f1e86c9ef413dd6caa1a95e",
			"prepare-sing-box.py":    "bbfd8cba3401aa9d5b015519ea1536b1db45551f5a98db507b0619514d8c4782",
			"source-provenance.json": "a797ae60a1f4173aa2ba6ebd91ec174bed2754ef2ff52e6a79b16765406336a4",
		},
		linux: map[string]string{
			"amd64": "56bc922433c460a6f2e7eed190ee5d815b38e9eaef194bcdbbfef1a6ca0f7015",
			"arm64": "3b6ddff15a4c0b79db891adcd6f1c0d97e3d925b658100ce9fc214d59d2762a1",
		},
		windows: map[string]string{
			"amd64": "9271bc25d8d4126c1157740aac92d84f830aeb8481dd22b4d19cbe0a580db64a",
			"arm64": "2c49f8d7342039ba6ea8a08a1378ceaf7c6daad0fc75fa7fd72155568276b53b",
		},
	},
	"1.11.4-loom.36": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "ea2eddd344ae3bdadf08c4db7fb5134a66199d3f826a2e1b7237e62f805e6dfb",
			"domain-cache.patch":     "393096d9e030f114ab1ee00c19a6bf5af52f8d0c940e9a3172ba290b56e6f1ec",
			"prepare-sing-box.py":    "dde2dbf4a3fc4c248ba7f5e84b28931a57e8bf0cbe798ac79d56a6139d6e6697",
			"source-provenance.json": "4f0bfa776a60537d5fd98da527d1608068c8e4ad935dfc2bcde5fae1b98a5eb0",
		},
		linux: map[string]string{
			"amd64": "3417572927a1b2273315774a9961d7509137ab54e533018387a01b4940446927",
			"arm64": "dcf3534f6ad3f508e0022da7fbb9de0f156801a8b32c5e0247ddda6c8d3a22cf",
		},
		windows: map[string]string{
			"amd64": "6b5827a583f960af445180833b5baca6b4797f5dd7282373468f480a0c9016ea",
			"arm64": "3ba1582385c759bc15d6c05805f17cbbdc6587853578f8bd6c5a5c35d4c13024",
		},
	},
	"1.11.4-loom.35": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "dd356b689ae83bf3cd49232fccb04f92074e756b75b40a90b0880ba838ff70db",
			"domain-cache.patch":     "3ea9ab2812118a3177492881f5c781395a4835eb1a07c79811c2f8ee9a8d7865",
			"prepare-sing-box.py":    "58922a7774c6dab823b15410c7d9cf8731c47dd904109f3343373abb992be486",
			"source-provenance.json": "fb73d9ac213d905064607de00fe76bea1fff64c6e2c22fc89725fc4eeac75290",
		},
		linux: map[string]string{
			"amd64": "df32dc004a8a7b951249915246315beae243b8e2371887e8f257e08b5ab0cbdd",
			"arm64": "5957922cc98042dc3b27e395d8d392df2bd05418bdf44973b1b96dce63246046",
		},
	},
	"1.11.4-loom.34": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "7678bad4fa4b4a0f566fc2dc05f001739af1798f372a379c533f02f63be98ddb",
			"domain-cache.patch":     "8c5806a1175373507e832d6049935aa2273d73634f673278c58348625ba5476e",
			"prepare-sing-box.py":    "c4627c2a5cd1b5db4159f20222a479a13a0d8314c698f8e3e625fb1d2559f641",
			"source-provenance.json": "ecfc04316d3b338b49ab0ebdf9687be5c249d3eaf9c04cd8c048304b845884f7",
		},
		linux: map[string]string{
			"amd64": "c760c18399ea3b7bb45cb21c4b346c070ccc424fd604f85e9ee34f9036d5f742",
			"arm64": "7bd903544bda1b4a1e223693f550acc35f6226243039c49f5a87e67b50512875",
		},
	},
	"1.11.4-loom.33": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "542534da9fddeee0498d1703920b273d45f6e6e6a9389153719e66529dd909a1",
			"domain-cache.patch":     "71426b5cd3ba3d3477e6ff7739e8e157054921f567dd213da5967821c895f5b4",
			"prepare-sing-box.py":    "c8537261c0370a184be2ad0611b674caf69126425e58d4ad5d173bd6b9240638",
			"source-provenance.json": "54b7b04200bde17f38b1e018950e3bbdf4fb5f88c4766c80c653c454d9d258c3",
		},
		linux: map[string]string{
			"amd64": "37a1bd129d586cbbb04b905defef1370fa2784e737a5fb0dead3c2b67f080542",
			"arm64": "47164e71ae928e88fa34c4b94e2610d9f464f81c9dc7921adc1bf946020b2a51",
		},
	},
	"1.11.4-loom.32": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "96bba5d5b5f40b1ac7fde1647e662dfb7d9a3ad7cccf47fa4f19ce5496dd855c",
			"domain-cache.patch":     "3a37fb4cf3fc4ecc574825527f18e03157240082fccde79e03df6ce767401850",
			"prepare-sing-box.py":    "1414ab179592ef048f76f9e0b546f943a675174aa68287c77afbbd955e7f49f3",
			"source-provenance.json": "397b28037006011c0402f6a0ea47302b766eddd022bea2ba285451ddc4bbd306",
		},
		linux: map[string]string{
			"amd64": "5c413881d4c5d881fc1730404e9a712a30f50923b0afbe334ebbf523206924d6",
			"arm64": "3a8fd24d5e8f80ed87a28feae1ae6c70d5bf1e300c7b517ba3fcc552dafab905",
		},
	},
	"1.11.4-loom.31": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "bce53199a89fb3953e0512406e110243b5bf5e89103b838e5eb97983dd738f10",
			"domain-cache.patch":     "b62e7f79fb395b49e6bdd7f4df6880e802e85d3ac6ed78eb5257f6eafb4907a8",
			"prepare-sing-box.py":    "30533f33d2675e4c460bb185a03dd3fdfc2b1a7ff6efed57eed0d070a4377000",
			"source-provenance.json": "a6b62e5ae05b07d082a94b23edfcfcbdaaa8ebe530bfc9251b9dbed71b02b7f9",
		},
		linux: map[string]string{
			"amd64": "4ca314dec5749c5c7039ba8a8c55533257f923157250ddd18a1b20d76a74a472",
			"arm64": "4fc6d82233b00346e5599c31ff63781e9fe18e12893d1b2b10aa2008ecc1518f",
		},
	},
	"1.11.4-loom.30": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "23e9f78ead2d1760293b7d710ebd301d19e58c969d1abbadfd2b5c0580fd65f1",
			"domain-cache.patch":     "edfd1c197d7b01ca9eddec2b7635f15ca72662847eb3397ed14eb82c6bb43375",
			"prepare-sing-box.py":    "fbf69f0cc79b3de9b108bf74ed5e2fe0fc3aee742195e772b5ff4ad5c6ad1e2a",
			"source-provenance.json": "79988869406feca2deaac4b9479717f3a7b464463b7c6d75a9ce862172a2653d",
		},
		linux: map[string]string{
			"amd64": "2f4a5acd4425aee3f69e943f81e6da0c57390b28a7be7efe23ee74e619c6d9a9",
			"arm64": "0d819cc46a1675c390fcedb0890b6776922108892f80bd5002fb77ed90067997",
		},
	},
	"1.11.4-loom.29": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "cd6522b52e8549e43e92c8ff3899c16385da198a905100daba61001f4487aafd",
			"domain-cache.patch":     "4104c37d186922c5a13757455cc74448979e34e9a8b569aa48bab30546d10e0d",
			"prepare-sing-box.py":    "1e144196ad440a2f177fb6c79b62482971c07e31990c1969e2246920fdd1bda8",
			"source-provenance.json": "6159fb6d6da41b78f4250a6b3d8695b45fedf3c7576ad440c101126f3bee5b76",
		},
		linux: map[string]string{
			"amd64": "7ce35de2fcd114b31fe0e3733101a86e2987d0a13b22d3181b69d300c2a9c590",
			"arm64": "a6d6e55887182efcf08179141d18d722ea985c08bfa494b1e5ae5c9c3d1a736a",
		},
	},
	"1.11.4-loom.28": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "4d344406d3663cc4e11846074a8631fb6661c8b3115632070bb4e3ed3378fb40",
			"domain-cache.patch":     "8b0a8c3324ad479668a8063c44b44e9ac43b7ce0e131b5f6e58d4c8cd037d0a7",
			"prepare-sing-box.py":    "1e605be77b24467a008938fdcb6144d9eacf3df21ff59b2f062a6a0bba18aef1",
			"source-provenance.json": "c7dfe8fd8372afe92bd877d9e0d84cb46ed2371d55d455d3c23b80d6c15cea43",
		},
		linux: map[string]string{
			"amd64": "0ca72e165b2638c7d617b5eb2967001127ccd35187f2713652bace321571274f",
		},
	},
	"1.11.4-loom.27": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "f5997022827512f2038959cfed55a840379f9239e4ac791d48fe8ae529b99c94",
			"domain-cache.patch":     "c34c799bee295f8089844a93f12169488de578bc21dc3bb62bb2700419b5d5ab",
			"prepare-sing-box.py":    "d080220b397186c8c725ab50d2b11a9be0cacfc5a5cc431a3ef0dfb1c9c5905f",
			"source-provenance.json": "e79394c57a7fd5651577a3e3939d6e72c989ce1218cddffe5517b70b630a4bbd",
		},
		linux: map[string]string{
			"amd64": "51d4396dadb91d10dcaabc3db93b3343c1fdb5a415bab4364cf7e35692c902bf",
			"arm64": "587ded948d5efe2f5caddec3ad1cf87c4a6939b5cf147482c67ee48fe5accb92",
		},
		windows: map[string]string{
			"amd64": "b18327abf967525913ca95faad5c229eff2c653e30ed8d1c7ce4c786e3d86df2",
			"arm64": "a821faf70949e1c83c627d32ddbe629908341416947c9c1adf72cc720b992744",
		},
	},
	"1.11.4-loom.26": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "31fb2fc1ca3e89222273f820ff69e74775e4aa9b9edad4a1f4fdbed368c81872",
			"domain-cache.patch":     "c877a591af3ab5a10c68921bc4edccb181efff213c22b29cec2f9a0f53e9f736",
			"prepare-sing-box.py":    "55f1b60df1f5748c6962c50846e7a74b9896a53f95fc45761fb32431e533c96c",
			"source-provenance.json": "ca71fa9136f5189de74d13151aa4d5a787a37c46b38f1561479c4c573f969301",
		},
		linux: map[string]string{
			"amd64": "7ce314f2e61e6d2ac7d65143c069730010dbdf18d64e92cf64c40b15270a0606",
			"arm64": "d95a635b8ff1bb4e0391306bebf4b9c80d1f85f4af55ae4b962c4a49fe7d46f4",
		},
		windows: map[string]string{
			"amd64": "d5c9846cadda28aea902a53d4dc3634ed92d9d8ab978d1af6d9bcefc6f7df562",
			"arm64": "e7a4c592db91fff114151b2d17908fd7206238d8a697e1820cafca114311b905",
		},
	},
	"1.11.4-loom.25": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "2c3c144528c10a54c6708d42155313028619f122710887a88305042c71bf91ca",
			"domain-cache.patch":     "d6406d2368115dea670d2623f8fc096d283f579ec976156cf4fab828568e0144",
			"prepare-sing-box.py":    "0c0599004081a3d0fbc048f678833f0fc5ab95783b9e319af959112a36ba034d",
			"source-provenance.json": "841b97c2a1c0ae4a0ab581f8e3feb47575ac748bb01b2c45cb2455a3128fdb5e",
		},
		linux: map[string]string{
			"amd64": "8d73d53b77643984673dfb656e8feea8bcc5219a0f52c4424aeefe43bed8f571",
			"arm64": "e659aa6eb11881b3965a3ec8d90a0d125a64399e15fdbdb97a745917f6f4c755",
		},
		windows: map[string]string{
			"amd64": "8b9feb004f566d200d660d134a734bb15bce2c2297f7e9d9c6d0fb4e7d86bb95",
			"arm64": "6bfdf144e941974966d385df678ee9b82fbf272cfbb8308c4fa89eff6f40f37e",
		},
	},
	"1.11.4-loom.24": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "24b333e64c0b5276e986a83cdbb31113a27e30194a2f84407d0fd393c55983a5",
			"domain-cache.patch":     "2586ab075faa7f44c846ed92e3fe8ea73dec011903af29eaa35d4600b218c21f",
			"prepare-sing-box.py":    "13adeed8605a8a78b7ca2dfbb786bb9ef8ec2d7a4848c66ce4a4370e744de802",
			"source-provenance.json": "481cbeac84873994eae80048f5e88c59b13970c96f3cf23822b97fa3b54362c5",
		},
		linux: map[string]string{
			"amd64": "077848fa7f785724d9b5c1269efe47d32e320175898d856d197f3e7a5e721687",
			"arm64": "1d79ca4a2342eedd6e3310c0d49e922bf7bd816c5b6fc50b51ed99a6af84dbb1",
		},
		windows: map[string]string{
			"amd64": "a7bfd733cc4467cbf526aec37c1b912ff0b91943b5fe2a125b57cb5c93acc81d",
			"arm64": "0d44a2c7b692b3cde82a6523bc154f582ea3a42c4f270c6d656318a6e333b254",
		},
	},
	"1.11.4-loom.23": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "e4ffc0ea4fe71d2dcaaaff9e669c7d8d1971b1fbbfa8b0f05f27bb161c95b0e0",
			"domain-cache.patch":     "54d90a5ce63ee6b38e12585c5eae59ccdb8d7d40a7f808d26f1296f38e5562e0",
			"prepare-sing-box.py":    "9fec8d7d7836cb38f7fb729704fb07df1969862c99295ae1bec2960232fb3de1",
			"source-provenance.json": "1144ba196b4a3ce95e59bf0c73345a4eb5b159ee35cbbe0559d62890bdb44b6c",
		},
		linux: map[string]string{
			"amd64": "953ddc154bf7289dd8217851b22afbc4dbdf50d3e905e7f9756deacaec53e61e",
			"arm64": "48458d8b362b4bbc1098494177371102a445c0c472cfd5ff31d4f2ea5fe8360f",
		},
		windows: map[string]string{
			"amd64": "e0579999b04640f08f2a75c9836ea3ee3b92cc43f0e9fd40294c5807a126b2ac",
			"arm64": "4fb2fff9547e048af406074d4e5b0c6e02fd8e19fe2b7232426a642c2370b801",
		},
	},
	"1.11.4-loom.22": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "a2976c2c38dabdc08c4440c5b47b16c9a697e57c2703ab162ad18c3269878eea",
			"domain-cache.patch":     "97788a579eac907ecd35d30dae98759f3810c0669b88d576177ff89b79fc3969",
			"prepare-sing-box.py":    "afbaa6202765f841392f877052dde5c3ecd4c765697910208945e80e64861deb",
			"source-provenance.json": "686d69e4184aa97999aa48801a3280583ddc8ed61ebabb3b231ccd8749d8c773",
		},
		linux: map[string]string{
			"amd64": "43687efb9917ef3cb134806edfe5f08adac158d9d3b9955c56eccf1733cb996b",
			"arm64": "3d0444d8bfc15655f2c94bdcb09b7cdf8c5bd9268e065d9a6e52f0270ece2803",
		},
		windows: map[string]string{
			"amd64": "edc9bf552788f48c9c0c2172a6743c07d5d464fc2b83865123ac96de3714b4f5",
			"arm64": "cf1e9945f9f3869ee7899eb1e216f4ad9bdf92412207d8a41a7753fa7c68c4b4",
		},
	},
	"1.11.4-loom.21": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "857bcf8bbe0d61153d4f4c9ee77813d8fe385d0a9ce4e4547e578d51cdd6214d",
			"domain-cache.patch":     "90efc3c6154641b47c0771f8a93ac7c386e865b0a0082aee89ef021cd9cd1ecf",
			"prepare-sing-box.py":    "fa02885744327f508fa41d66a0f44e9c594581d74e379a6e7ecafb9b808aa982",
			"source-provenance.json": "6c17acaca8e205f5af9e59e803d9085fff2ffc378f4c9eab197ada07dfec7b76",
		},
		linux: map[string]string{
			"amd64": "63b08e57176df999e32fb74f54d0abaef8e18d94549bd34fab2226a5c9266bb7",
			"arm64": "2eb60c2fd8f6d5971147b7e95b15ee1044f40d1fef128a86af43830310c35760",
		},
		windows: map[string]string{
			"amd64": "5df067432ac4bbc67987d630c0a760033488ec77085b8c74ad34a602afa91709",
			"arm64": "8232657c4c65bf7a0bff93992b66927ec6d7b3411f5e25f44d104a7e338f23ef",
		},
	},
	"1.11.4-loom.20": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "3e2e734f255dec972f1fa12ccfa22c2e56856794543fe0d5c9d778e518db8c83",
			"domain-cache.patch":     "360a672ac5eb12f072bb45e3775bc0c2256e4e13665ebd91e1def401b7c779bd",
			"prepare-sing-box.py":    "4be954909ff3d9ec23a491fb302b2ff91651b9ba510f90dedf5fb3fe678d9e3d",
			"source-provenance.json": "a0f75e6879817e9b08b46d0aca5001469325fd02727cfd1ab74ba0fe13d55b6b",
		},
		linux: map[string]string{
			"amd64": "3a78a8274954ed29a22b0fc32970260da91bc2102fb9d0d613b3fdc3f48a7ff9",
			"arm64": "b7f41443c6715c9261067e5e8a921cd7d627622921f3b20e85f7159ddd06d868",
		},
		windows: map[string]string{
			"amd64": "a478057c4e1dd0a60731e1c7492912af61a2e60f9c63e63367112e73f039ec66",
			"arm64": "1028167ee3a2076530c55b3e66c65004ca97f6dfa5b54aa8a7c1d7783007babe",
		},
	},
	"1.11.4-loom.19": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"build-dataplane.sh":     "acea82d3ad68f860adedcc25d4785fab445394749cc66e1b62fc67bfc795f950",
			"domain-cache.patch":     "02c063c4b0561e57accf4caf60be71386e2fcaf02bd34f306dd554b8f9bbeb78",
			"prepare-sing-box.py":    "5c86ff1bbe0d517b9e5e7982fd7b6ccc6be9ffb31680f79443cf70669bc5e348",
			"source-provenance.json": "7c312aa44e72d650e1d9e81b1183b7180ca2aed419ce100daaa6cf04cc6cc6e7",
		},
		linux: map[string]string{
			"amd64": "a7b3d716fb4d1dc34b55a01fa6136352afbba2c7aa617a491cef083d475bb926",
			"arm64": "452723bdf82ac7361c19ab1101785d5f7faf1947434f6c767383ff352f71ffb0",
		},
		windows: map[string]string{
			"amd64": "957b6cc503ca4cedce10a4cc58f26bea210a0a7bea87a001a8dbe0cc0a7d7385",
			"arm64": "d8b9b2422089c94e16d00dac62caf578ce8b3a1a273f2b0bec277c62eeb46bfb",
		},
	},
	"1.11.4-loom.18": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "c7519323bce75897e1ebe717aba474190742b2b27a9fe10eb4834c72599b5cfc",
			"domain-cache.patch":     "76419cb88554a2bddc2b6a7014769450dd61e09c32a228ae03a67662032a68b1",
			"prepare-sing-box.py":    "20f8b4f0235613291cc8432d94a938d6bea6ce6805076d78f1b9b311a02d7e40",
			"build-dataplane.sh":     "bdded4d80b3f8eb5de99e25db2042aaa7ef30cb3d2555f0bb04268db75375934",
		},
		linux: map[string]string{
			"amd64": "b09b0143c9714785fdf3040fb594d06ddf1aada1e8a883cb1fa8f1f4100c4424",
			"arm64": "2bdda6a69a00fb7c65753776450db09093508cb36a2e287d870f59e64016c22e",
		},
	},
	"1.11.4-loom.17": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "e1e0d46b8f5b1ed72f196f671c49e4097702ca892a5cc7f3cc9e20dca7ef8957",
			"domain-cache.patch":     "22e49b791274a9ea43c7c28e44854d600b6b68ee41caf99f133148358300ba08",
			"prepare-sing-box.py":    "12577123ec7eb0d0809a38a4075001f4aafca5bf84a585688b320c17557384ef",
			"build-dataplane.sh":     "e0d0821a457748ba1438f0cc77279594dd867c35506c5548080c186931877751",
		},
		linux: map[string]string{
			"amd64": "2d69ffcee12257afbf4b3be60c7abf9d1e226ebaf1a2cc31490b650500551720",
			"arm64": "4d5264ed4e4e1427d0882cf3b5999c7ab15804e7136e8db6093048f1fbb4bced",
		},
		windows: map[string]string{
			"amd64": "a5441897c14b324e300cdcf6566d474486b4e218602fff114b80f39e90cef6f4",
			"arm64": "207e6f61eee273ae1a4c850ef0f3212944599f6a3e12b44089f39ff37a315fec",
		},
	},
	"1.11.4-loom.16": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "ac5ce934595438bed4a457fe08d592f5d743326068990be0b099b5fccd839e94",
			"domain-cache.patch":     "d544efcaffac523270c05e7f39add00323fac1a0b7620a9e528942923e61fcb6",
			"prepare-sing-box.py":    "3f74d433e4d2ed7a618d08eef5ab93f02e7d6908d9066f55cbc907666a7e8a43",
			"build-dataplane.sh":     "876a0c3ebef31c75d5e22cbc757808bec1dd0541ab9d1bbe8702d39ab02106c7",
		},
		linux: map[string]string{
			"amd64": "12deae970bc4763e29011f60d36a0b109dc0d9d04162e207d7722534c0408a2d",
			"arm64": "faa9afd845c58fbebb1d060e477121a70349f8ac73560728a560c32ae5af597a",
		},
		windows: map[string]string{
			"amd64": "f65897119b2cfa5acb4bf1d68bd2569cc4a0bdfa9f6f58decec45ac0ec2d2fa9",
			"arm64": "25aa9b438d40fceb857051f80c15c85825e687a2bc5ab7df39b839eea7882ec3",
		},
	},
	"1.11.4-loom.15": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "b395e22c8a84fe32bd7f93331024a11ee0ebd66fdebff1f71ecb4c3c97a4b8f7",
			"domain-cache.patch":     "fb29adf7098de0a3a3cfba62de3fe82e6daf830664adc193e9c605c49fff1c4f",
			"prepare-sing-box.py":    "da863de30c14d1348e3f9be92cc915cd95a041dbfc19920c0f3d3b7ec97e554c",
			"build-dataplane.sh":     "2725ea07eb3b31ae998a8da264257cab02dd9c39f22d7fe190b986d43fec0a5c",
		},
		linux: map[string]string{
			"amd64": "9d5171f193c7d7447c0074346f40d9cab4bc0365aa86377973df87a38caf3e9a",
			"arm64": "9033246122fff69697d1b5f883fcf4d3e950653b7962b532bd6bb6ae192b97fd",
		},
	},
	"1.11.4-loom.14": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "a43c2d45f590becd13e2133579885bba02d78fdd2c31190356248e00aa74b7e8",
			"domain-cache.patch":     "c9b450f627a53d5dcafd7f5ba09a36964b2aba2f9fc0e2cf04627eb19050990e",
			"prepare-sing-box.py":    "2e52356738db7b4f3a2c326d5b662438d8f4f0f0001c137bcca97da8321272ab",
			"build-dataplane.sh":     "404802e038ff27ed00fbae01f84802e49b47887081d86b79446776d2afc5b947",
		},
		linux: map[string]string{
			"amd64": "dff74c981b5b43b1190bf7b5d09810d6ddd65007a7c85733a74badc99ff318eb",
			"arm64": "15d2b410514635d40d6c72ac67309522cadec9811e78facbab3288995e58d0df",
		},
	},
	"1.11.4-loom.13": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "2318f19e2244efd6d7af3dea8635961363de55106d2375837edf5b13a7d75c90",
			"domain-cache.patch":     "e22f4def13acc7be3cef3535d8f33cee358f7204956c8a72cccf40ce2d805352",
			"prepare-sing-box.py":    "766469db5a51dae8ee035440d6d8b6f26fcad82a76ada2df8276db73e812fe0b",
			"build-dataplane.sh":     "814920e14f40c39ce149d6f400f731b8905c6ea3e4f287f16d2aadcb69e3371c",
		},
		linux: map[string]string{
			"amd64": "2ef1e73df24ee3049a471938d0c44d38e278a67fe4ec85d8c44972f798c429ff",
			"arm64": "efc4f3b037a130b3f9f17e5be7b12c7daa1eddff65ccb3f7803794e43e357748",
		},
	},
	"1.11.4-loom.12": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "2074a8683800d35847ccc9c098f2e21063781112e1ea6763a4b510411f82b1da",
			"domain-cache.patch":     "c45351c7c23d25e68962b2f27e116e3377391f7987e5f5f567ec2c8bda4b00ce",
			"prepare-sing-box.py":    "e4fa7d31d311df2b523ceb7272ba251237acdbdad30c92ec54ee91ba415611dc",
			"build-dataplane.sh":     "30c500b92d36eb30fbbe68d34b615de118134d87320c50a9e65135f8d3a486c6",
		},
		windows: map[string]string{
			"amd64": "07a75eeb3a32854e8d4af836ea652d90068c6877b83099dc1d2b22d333751d07",
			"arm64": "d14403e96d8e643628b2abd2b99466cde99265dcbcbfa82a5cd51857f5da0e7c",
		},
		linux: map[string]string{
			"amd64": "cecaa491b7288bbd1d4572444750654e7f44899252396d648cb7060a0e4b1186",
			"arm64": "57a41e91c923c3b7e1214e3c24449ba118c0ada0481d3eeed5076b58aae41449",
		},
	},
	"1.11.4-loom.11": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "076a9aff638e80f0c74400c94ec3c3e82d215ea0eebe3d6268bcfa870c6b95e5",
			"domain-cache.patch":     "f87c69e1e0aa1085a1d64fc85cb5e570e970b37c010c802dcde22d4b0934c85c",
			"prepare-sing-box.py":    "7b4f8d6715db847fce7143b8d5b01162e511d2b51f7664d50d7341ea8e2786f1",
			"build-dataplane.sh":     "1a2bd233b827bb95bf4d05ede41ef59ec88ab3eb23daeab2bb7fa9023476f1d0",
		},
		windows: map[string]string{
			"amd64": "79b1c9836f92cc29dc0062a923b5bdafaeef2de494cdf5df602504c2dd49f51a",
			"arm64": "9fc9864e0eeda181028b2c7c6fcc1ed2831a64f3af565b11090f98134cff46a1",
		},
		linux: map[string]string{
			"amd64": "e518ca79dc78726142892ac617a320044c7ea849f77954ba332b793d784d76cf",
			"arm64": "6715ab4f896d90fb03fa86321aee4896e5831389c1b407fce402c60b9562b484",
		},
	},
	"1.11.4-loom.10": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "d74919957875137c1ed840ce1f83aeee63c4dcdf770ca3c1ff089a1f50482d56",
			"domain-cache.patch":     "af5cc2a4bb5cb41dad8e1bd7a118d6e40021424c5465e817753aa6c037a7a6d5",
			"prepare-sing-box.py":    "e12b21106b70217783c279a33b728f358408b6e7e43827fa573a099eba320a12",
			"build-dataplane.sh":     "1c4486186a803b921ff1c587facb17c5b3c3c5a103089dab3e9b89799bcdefd8",
		},
		windows: map[string]string{
			"amd64": "7bcea4ab94a12caed496b7a201c853069fa171e0b25e707b92e66ecccd6df229",
			"arm64": "d540c4c3428912b2a8d6e2411a7f1f8db334fb96763a2e7798407cdf68456b90",
		},
		linux: map[string]string{
			"amd64": "46d8b115b500a13490688d517017d31a8b7371582ccf51a211706591f0f15941",
			"arm64": "9bc2b2064dcb114c373abaaf68abc1aa3ff19a543cbea396a5660a296b3db517",
		},
	},
	"1.11.4-loom.9": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "b004299f798a63cb8a416a9bd8c9fb4375caefc89f91084066663486d49bd5d8",
			"domain-cache.patch":     "59f00d8985636a576b43cb6a26b1e0ccd43f9030ec4a43f96f06c030f360f5a5",
			"prepare-sing-box.py":    "7124750a60e5911951fa9228668012be98b8eb1a8177682a8f388aac6152b1d2",
			"build-dataplane.sh":     "5017606a9a0be1455178c2552ed4e73b2bd4c50652d4f1dba288dc65aafce085",
		},
		windows: map[string]string{
			"amd64": "10255ced8e82ee022df7f7e3b80720f632b09d6f86f9d0f549fcd02bcd7472b5",
			"arm64": "9a0a4a75fe8a1d69c37688d1944817707d38b6ac219dfcaca9cb3a775f81fa51",
		},
		linux: map[string]string{
			"amd64": "ab7b4636e764bb76b6d7ee932dcfca45ca2c650950d20ec83d4c53ee2cf4c06a",
			"arm64": "8e813c02fe441c9a3a260712dd4fedb431ce5a262e26b2dd5b759219d9c39cbb",
		},
	},
	"1.11.4-loom.8": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "d3aa4365b48258b7caebd6def4d5343bb5de567630d328ea7a354e5e39ea74bc",
			"domain-cache.patch":     "2eebb7ec685423e8f08b24150f288a534e4aefbe753ea866b723ff80f3aea96c",
			"prepare-sing-box.py":    "f853d6e74f01275801eeac2b6d57c71b773d26e041089a25bf0c4b2b745a7229",
			"build-dataplane.sh":     "8c833a56a48d3135bda025da991ff1d8abde18dd85063e1a3588801af8b6e4e3",
		},
		windows: map[string]string{
			"amd64": "e2f277e0434efd95bc331d3cf03188a4f3dfd2a6744c15549da06e704fcb1997",
			"arm64": "420f3c29dfbc9ed6c20f8f1c81a596a4c7410e484d54fb4ca825d362b4e6be1c",
		},
		linux: map[string]string{
			"amd64": "c601c155b24ca66de3f550ccdb0c66c151c92ed9e85521383e24b5d75b55d03f",
			"arm64": "a24f69fdfd91a97fbafdabcfed022062a4c449f35188e1d21aa159866d99d19a",
		},
	},
	"1.11.4-loom.7": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "4e71ebd7351e6d4d6121bd5498972b6f3b1d488e98167b57cba5eab8784da803",
			"domain-cache.patch":     "468d703a98dc0a28129ec1b98445de64a71eabb3116ae011c23e53ed7759bf05",
			"prepare-sing-box.py":    "5c2cdc244e5d2d8bafd39b2240dea9cf1d874d9d441490271b264e62c81a92b8",
			"build-dataplane.sh":     "75ca909d74c1361eee03adbca074be8c819f7ebd517e7740f09edbc46e9d8dd5",
		},
		windows: map[string]string{
			"amd64": "c821de3fdb81ac3e0a2f0a4959195951d30b7f314afc968b346ac3ff3136322c",
			"arm64": "7817010875e6d5f54e99cab796254f34043e05475c0d38df1fb91b31c5cbf9e3",
		},
		linux: map[string]string{
			"amd64": "2eb46cdce373860ff5dbfef420fe5048b94c0970d92b180418cdebb52921bb72",
			"arm64": "b0608282e35fc4b2b8f2801d5ee12612bd0a13cf57aad6916b06d5da40bc86c1",
		},
	},
	"1.11.4-loom.6": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "acba7fb5db383ea11eb60257f1a5572b4bada60ddba75f7aa899a2e8c7cdbf2e",
			"domain-cache.patch":     "1e73651e3789e4f0d4c4e94272eef923cfd1e6e3fd0e04f85f703d0ffaedd0b4",
			"prepare-sing-box.py":    "c03bf393650a680e596fdbaaf6ff71a685024597103d647a0cb9d81f113157b7",
			"build-dataplane.sh":     "cdfa1cea1d75bfbc11207ffc0c66c6d8c3f472d97f0cd4090af1b3328217d2cb",
		},
		windows: map[string]string{
			"amd64": "893be7b0d922f66824e3d2a78010b18f63c3043914d50eef9cf4839b157ce4a3",
			"arm64": "55f61b87b395a661ca91e2b3c016aab7b0defd7337be579831208f2a4662114a",
		},
		linux: map[string]string{
			"amd64": "56fe5bb3446f19767205e41de9aa6214e1d355aefd9a952027b439e23ea359f9",
			"arm64": "595be5091f8f38cca0fb5ed6f52ff45f8e1ab16542becfaf85c701bb72de533e",
		},
	},
	"1.11.4-loom.5": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "331d7157225886dfee2892c376646bb580dce1277b88870ec711a585f1abe2c5",
			"domain-cache.patch":     "58eb3951e1432b0ed253ccc0f44bda19d316233e0adc33f1cf4addb3192dfd4e",
			"prepare-sing-box.py":    "330dc7cf04dee17be6b5117be62f8a29e89c2a1fbce3cc123f97e51a17163173",
			"build-dataplane.sh":     "61de506418b2dfc28a1c7e7ebfe7c7aa8e600a6701f55cbc49f4200e1b4be0a7",
		},
		windows: map[string]string{
			"amd64": "1eb4de1cf50c55aa8654617284bac4aabc7fb4c1fa91a8db529f5a28f8cc0171",
			"arm64": "4a3cbefaf0037f285d7fe392fd9ec85f5310d0db797698fc3eba24b8b81c861c",
		},
		linux: map[string]string{
			"amd64": "f9fb6e56bae4907cdc8eb95ca3e1bd0be80b6ab56cb83069d7b78fcda1f3a038",
			"arm64": "b044f260353fa0ffa5bc075d4ca2c8fa9bcf6af3bcf41a1c7ba00767216b57fd",
		},
	},

	"1.11.4-loom.4": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "ede01419eaa0f1c8fd2dbebb0c1a912f7da621243d50c33f2c55fedbdba0634a",
			"domain-cache.patch":     "e3828a17d8bb10b252f5964f5e1d59d885bdeb405be80acb302b22ad45413106",
			"prepare-sing-box.py":    "f2f18065f4ccf9a295e339971f3e1ddac373c3d70352a45326cef478f58acb5e",
			"build-dataplane.sh":     "1459c75a54b781bc9279dce0df66c311b08c246dcc3b627eb10580faabcb86cc",
		},
		windows: map[string]string{
			"amd64": "5b34972edf8f75c04cbfb376f0ee04d47e16ceab8c92d1d3cedff842200b1650",
			"arm64": "81a494f9c6d2c577095f2dd4e30d7a90493e03ba0d967af9890c90454c349631",
		},
		linux: map[string]string{
			"amd64": "93bfb328bbaebdab8c21cee19e5899f862f091ebd1ef2bbaa6f67df7a0fc3c36",
			"arm64": "a7b96c199feb7461992bbaec84c85e04528b6ecd6a166a8eafed8e18c84042f6",
		},
	},
	"1.11.4-loom.3": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "026ebb21a0bd54a179d02e74806757cecf4d262d9d93a469bdac14072ca93f0c",
			"domain-cache.patch":     "8c9abc289002ce8711ebb015a4d15d7d34d8811e45204c22037dc22d4f27ce4f",
			"prepare-sing-box.py":    "3928519376c53f24ee0c0060fb9e8fb275517fff49f493f67a03c74736b357b5",
			"build-dataplane.sh":     "9c463444e09e23fc9ef2056c9115c78c84240889de0312516acbffb18238c708",
		},
		windows: map[string]string{
			"amd64": "6a73614bcace2c56b3043e85719acfccff4e447cebc82596269ed39bf87494c1",
			"arm64": "b5ae201ee130d4c86086dd7e30cacceda39bf2c023ca9f7c58fdc7aa925c506a",
		},
		linux: map[string]string{
			"amd64": "b11af45fd03243884d57c6fc5fb0b33d6d516eb669aceba960362fcaf5d03fc3",
			"arm64": "bb3aaee7dd85c268fbf61b850e3cde8052827385daf1914ad4939f5fb443a203",
		},
	},
	"1.11.4-loom.1": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "3272bb452fd24129d8d78ab8744b6d377990b236a79c576e9615728f1ade0dfe",
			"domain-cache.patch":     "5c8a8b8403834dedfe35345aa914fda2c909cca5c89ffb06868d19f7c5c65b08",
			"prepare-sing-box.py":    "2cfcd7b16889f0ab7553b51253be4680f331d0c08ba6a7081653c8cb0a73daed",
			"build-dataplane.sh":     "d2704928f0b9ceb3f5b01a458b0ad534e754d75039f234445705a3bfd323f337",
		},
		windows: map[string]string{
			"amd64": "59aa4de23625dfc309292a27363507687dfa5ed12e9095b190b4f3d9e6916218",
			"arm64": "9c66eb2d9a828769f84e54be975cb51c41324c7f03aef0b0e91d2d97d27ba3a6",
		},
		linux: map[string]string{
			"amd64": "06e809d876216481bb88b761c2a0feaee417fc5381af5a2121600450a95f61c9",
			"arm64": "a8ca6c98d3a30708048b8760ff24f76c988ae0d2750fb015dd537bf11330a93f",
		},
	},
	"1.11.4-loom.2": {
		sources: map[string]string{
			"LICENSE":                "650d5e3b99a446fb38e820fa87a49562e0c79eab868fff58618ac487a58e554c",
			"source-provenance.json": "e1a9e5b67426e4f2069e1e201865673ade43573d87feccc6a4015dc9619dca87",
			"domain-cache.patch":     "467cc2c1fafa4768d441f3975ecece47cde794c9a2268e37fad5370955bca77c",
			"prepare-sing-box.py":    "4573c81985d359077cad2c955055a0a9f70cf50e1183798320c5db448b78025b",
			"build-dataplane.sh":     "cfe41ef214cb478182e0f9ac3b6e7565a98930fbb82503c02f166c29f1a5819c",
		},
		windows: map[string]string{
			"amd64": "e21c1f2dfbe28c2c7424b1e7d8ba1416d6d7457b4a0d7f0a264b57770bd43d95",
			"arm64": "d26a9fcd0c7fe3e1a7154d3f897a2e5c8aba0afba41f31d2d39cc16687efc4af",
		},
		linux: map[string]string{
			"amd64": "6d53b10bd76fdc49e5439e13d1a7e88c64674a5f3e1e8b75ddaa3e863ee27dc3",
			"arm64": "7147e44a474249903884b206ba4ccb091ffe02ac6f4adccdb9543b8b1b833444",
		},
	},
}

func reviewedBinaryVersion(body []byte, platform, arch string) string {
	digest := sha256Hex(body)
	found := ""
	for _, version := range slices.Sorted(maps.Keys(reviewedArtifacts)) {
		review := reviewedArtifacts[version]
		builds := review.linux
		if platform == "windows" {
			builds = review.windows
		}
		if builds[arch] == digest {
			if found != "" {
				return ""
			}
			found = version
		}
	}
	return found
}
