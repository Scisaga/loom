package control

import "loom/protocol"

const initialMetaCubeXRevision = "ebdf916c315bb0411a7ce323a7a6c002e15146a7"

func initialInternetRangeDefinitions() (domestic, international, fallback InternetRangeDefinition) {
	googleCN := InternetRangeSource{
		Path: "geosite/google@cn.list", Mode: "include",
		Digest: "sha256:b10770de425e329282f3a065c7ad3285a1361bd1239f86019eede7575ffbad15",
	}
	youtubeCN := InternetRangeSource{
		Path: "geosite/youtube@cn.list", Mode: "include",
		Digest: "sha256:21729a8e3a0ad716d4e529c62d87a382136932abde5b68883b610ca9e0d722fa",
	}
	fallback = InternetRangeDefinition{Additions: []protocol.InternetRule{}, Removals: []protocol.InternetRule{}}
	domestic = fallback
	domestic.Preset = &InternetRangePreset{Revision: initialMetaCubeXRevision, Sources: []InternetRangeSource{
		{Path: "geoip/cn.list", Mode: "include", Digest: "sha256:f6b39dc8dcf094cdc06c7dc1ce07270f0987093a9d1323c7cb4e33951bf0fccc"},
		{Path: "geosite/cn.list", Mode: "include", Digest: "sha256:703c706f925afa756a404136ce2cbea856763969d241280ce55345519dc9332f"},
		googleCN,
		youtubeCN,
	}}
	googleCN.Mode, youtubeCN.Mode = "exclude", "exclude"
	international = fallback
	international.Preset = &InternetRangePreset{Revision: initialMetaCubeXRevision, Sources: []InternetRangeSource{
		{Path: "geosite/google.list", Mode: "include", Digest: "sha256:c5d9fd823b8814ed45b66788b750ee17f1596f47b2945cd797723b6c930247b8"},
		googleCN,
		{Path: "geosite/openai.list", Mode: "include", Digest: "sha256:8a4f1b16302f882117d3c106d2ac21f108acbd4714dd7373d403745c0f338aa8"},
		{Path: "geosite/youtube.list", Mode: "include", Digest: "sha256:e95f241fa4357918fc1066390c352aad750b571ddea15e3421d30c84e947ac10"},
		youtubeCN,
	}}
	return domestic, international, fallback
}
