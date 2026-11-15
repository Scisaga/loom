package control

import (
	"encoding/base64"
	"errors"
	"net/http"
	"sort"
	"strconv"
	"time"
)

// PublicReleaseMaterials only transfers existing independent platform-signed
// originals. No derived ReleaseSet becomes a wire or persistence authority.
type PublicReleaseMaterials struct {
	CurrentCatalog string                 `json:"current_catalog"`
	Catalogs       []PublicReleaseCatalog `json:"catalogs"`
}
type PublicReleaseCatalog struct {
	CatalogBody      string                  `json:"catalog_body"`
	CatalogSignature string                  `json:"catalog_signature"`
	Manifests        []PublicReleaseManifest `json:"manifests"`
}
type PublicReleaseManifest struct {
	Body      string `json:"body"`
	Signature string `json:"signature"`
}

func (v PublicReleaseMaterials) Validate() error {
	if ValidateDigest(v.CurrentCatalog) != nil || len(v.Catalogs) == 0 || len(v.Catalogs) > 256 {
		return errors.New("invalid public release originals")
	}
	found := false
	for i, catalog := range v.Catalogs {
		id := ReleaseDigest([]byte(catalog.CatalogBody))
		if i > 0 && ReleaseDigest([]byte(v.Catalogs[i-1].CatalogBody)) >= id || len(catalog.CatalogBody) > 1<<20 || !canonicalReleaseSignature(catalog.CatalogSignature) {
			return errors.New("public catalogs must be bounded and uniquely sorted")
		}
		var parsed ReleaseCatalog
		if DecodeCanonical([]byte(catalog.CatalogBody), &parsed, ContractDecodeLimits{MaxBytes: 1 << 20, MaxDepth: 16, MaxItems: 1 << 16}) != nil || len(parsed.Entries) != len(catalog.Manifests) {
			return errors.New("public catalog originals differ from their manifests")
		}
		for j, manifest := range catalog.Manifests {
			if len(manifest.Body) > 64<<10 || !canonicalReleaseSignature(manifest.Signature) || ReleaseDigest([]byte(manifest.Body)) != parsed.Entries[j].ManifestDigest {
				return errors.New("public manifest original differs from its content address")
			}
		}
		found = found || id == v.CurrentCatalog
	}
	if !found {
		return errors.New("current public catalog is absent")
	}
	return nil
}

func (server *Server) setupReleaseMaterials(known []string) (*PublicReleaseMaterials, error) {
	if server.Releases == nil {
		return nil, nil
	}
	current, err := server.Releases.Read()
	if err != nil {
		return nil, err
	}
	sets := server.expectedReleaseSets(server.Runtime.Authority.Snapshot(), current)
	sets = append(sets, current)
	unique := map[string]ReleaseSet{}
	for _, set := range sets {
		unique[set.ID] = set
	}
	missing := false
	for id := range unique {
		missing = missing || !containsString(known, id)
	}
	if !missing {
		return nil, nil
	}
	result := PublicReleaseMaterials{CurrentCatalog: current.ID, Catalogs: []PublicReleaseCatalog{}}
	ids := []string{}
	for id := range unique {
		ids = append(ids, id)
	}
	sort.Strings(ids)
	for _, id := range ids {
		set := unique[id]
		value := PublicReleaseCatalog{CatalogBody: string(set.CatalogBody), CatalogSignature: base64.RawURLEncoding.EncodeToString(set.CatalogSignature), Manifests: []PublicReleaseManifest{}}
		for _, pkg := range set.Packages {
			value.Manifests = append(value.Manifests, PublicReleaseManifest{Body: string(pkg.ManifestBody), Signature: base64.RawURLEncoding.EncodeToString(pkg.Signature)})
		}
		result.Catalogs = append(result.Catalogs, value)
	}
	return &result, result.Validate()
}

type NodeSetupReleaseDownload struct {
	Schema         int    `json:"schema"`
	CatalogDigest  string `json:"catalog_digest"`
	ArtifactDigest string `json:"artifact_digest"`
}

func (v NodeSetupReleaseDownload) Validate() error {
	if v.Schema != 3 || ValidateDigest(v.CatalogDigest) != nil || ValidateDigest(v.ArtifactDigest) != nil {
		return errors.New("invalid public release download")
	}
	return nil
}
func (server *Server) nodeSetupReleaseDownload(w http.ResponseWriter, r *http.Request) {
	identity, ok := tunnelAuth(r)
	if !ok || identity.Mode != "device" {
		http.Error(w, "authenticated node required", http.StatusForbidden)
		return
	}
	_, owner, roles, err := server.setupOwner(identity.DeviceID)
	member, qualified := proofMember(server.Runtime.Authority.Snapshot().Config, identity.DeviceID)
	if err != nil || !containsString(roles, "control") || !qualified || member.PublicKey != owner.DevicePublicKey || server.Releases == nil {
		http.Error(w, "qualified control required", http.StatusForbidden)
		return
	}
	var input NodeSetupReleaseDownload
	if !readDeviceJSON(w, r, &input) {
		return
	}
	set, err := server.Releases.ReadCatalog(input.CatalogDigest)
	if err != nil {
		http.Error(w, "public catalog unavailable", http.StatusNotFound)
		return
	}
	for _, pkg := range set.Packages {
		artifact := pkg.Entry.Artifact
		if artifact.Digest != input.ArtifactDigest || artifact.Audience != "public" {
			continue
		}
		reader, err := server.Releases.Open(r.Context(), set.ID, artifact)
		if err != nil {
			http.Error(w, "verified public artifact unavailable", http.StatusServiceUnavailable)
			return
		}
		defer reader.Close()
		w.Header().Set("Content-Type", artifact.MediaType)
		w.Header().Set("Content-Length", strconv.FormatUint(uint64(artifact.Size), 10))
		_, _ = copyRelease(w, reader, 2*time.Minute)
		return
	}
	http.NotFound(w, r)
}
