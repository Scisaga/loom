package main

import (
	"bytes"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/base64"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	"os"
	"path/filepath"
	"sort"
	"time"

	"loom/internal/control"
)

type offlineIssuerReference struct {
	Purpose         string `json:"purpose"`
	CertificateFile string `json:"certificate_file"`
	KeyFile         string `json:"key_file"`
}
type offlineCertificateInputs struct {
	Schema        int                      `json:"schema"`
	NetworkID     string                   `json:"network_id"`
	GenesisDigest string                   `json:"genesis_digest"`
	Issuers       []offlineIssuerReference `json:"issuers"`
}

func (v offlineCertificateInputs) Validate() error {
	if v.Schema != 3 || control.ValidateID(v.NetworkID) != nil || control.ValidateDigest(v.GenesisDigest) != nil || len(v.Issuers) == 0 {
		return errors.New("offline signing requires independently selected network and issuer references")
	}
	for i, r := range v.Issuers {
		if r.Purpose != "hysteria2" && r.Purpose != "member" && r.Purpose != "website" || i > 0 && v.Issuers[i-1].Purpose >= r.Purpose || !filepath.IsAbs(r.CertificateFile) || filepath.Clean(r.CertificateFile) != r.CertificateFile || !filepath.IsAbs(r.KeyFile) || filepath.Clean(r.KeyFile) != r.KeyFile {
			return errors.New("offline issuer references must be canonical and uniquely sorted")
		}
	}
	return nil
}

func readOfflineIssuer(ref offlineIssuerReference) (control.CertificateIssuer, error) {
	der, err := readWebsiteCertificate(ref.CertificateFile)
	if err != nil {
		return control.CertificateIssuer{}, err
	}
	certificate, err := x509.ParseCertificate(der)
	if err != nil {
		return control.CertificateIssuer{}, err
	}
	body, err := readBoundedRegular(ref.KeyFile, 64<<10, true)
	if err != nil {
		return control.CertificateIssuer{}, err
	}
	defer clear(body)
	block, rest := pem.Decode(body)
	if block == nil || block.Type != "PRIVATE KEY" || len(block.Headers) != 0 || len(bytes.TrimSpace(rest)) != 0 {
		return control.CertificateIssuer{}, errors.New("offline issuer requires one protected PKCS8 private key")
	}
	defer clear(block.Bytes)
	key, err := x509.ParsePKCS8PrivateKey(block.Bytes)
	if err != nil {
		return control.CertificateIssuer{}, errors.New("offline CA key is invalid")
	}
	signer, ok := key.(crypto.Signer)
	if !ok {
		return control.CertificateIssuer{}, errors.New("unsupported offline CA signing key")
	}
	return control.CertificateIssuer{Certificate: certificate, Key: signer}, nil
}

func cmdCertificates(args []string) error {
	if len(args) == 0 {
		return errors.New("用法: loom certificates <init-root|prepare-inputs|merge-requests|sign-batch|verify-batch>；仅离线消费者读取 CA 私钥")
	}
	if args[0] == "init-root" {
		return cmdCertificatesInitRoot(args[1:])
	}
	if args[0] == "prepare-inputs" {
		return cmdCertificatesPrepareInputs(args[1:])
	}
	if args[0] == "merge-requests" {
		return cmdCertificatesMergeRequests(args[1:])
	}
	if args[0] != "sign-batch" && args[0] != "verify-batch" {
		return errors.New("unknown offline certificate command")
	}
	fs := flag.NewFlagSet("certificates "+args[0], flag.ContinueOnError)
	requests := fs.String("requests", "", "公开请求包")
	inputs := fs.String("issuers", "", "独立可信网络锚及受保护签发文件引用")
	output := fs.String("o", "", "公开签回结果包")
	validFor := fs.Duration("valid-for", 90*24*time.Hour, "签回证书有效期，必须在 CA 有效期内")
	if err := fs.Parse(args[1:]); err != nil {
		return err
	}
	if fs.NArg() != 0 || *requests == "" || *inputs == "" || *output == "" || *validFor <= 0 {
		return errors.New("certificate batch requires requests, independent issuer inputs, output and validity")
	}
	var batch control.NodeCertificateBatch
	var refs offlineCertificateInputs
	if err := readCanonicalControlInput(*requests, &batch); err != nil {
		return err
	}
	if err := readCanonicalControlInput(*inputs, &refs); err != nil {
		return err
	}
	if batch.NetworkID != refs.NetworkID || batch.GenesisDigest != refs.GenesisDigest {
		return errors.New("request bundle differs from the independent network anchor")
	}
	publicIssuers := map[string]string{}
	for _, ref := range refs.Issuers {
		der, err := readWebsiteCertificate(ref.CertificateFile)
		if err != nil {
			return err
		}
		publicIssuers[ref.Purpose] = base64.RawURLEncoding.EncodeToString(der)
	}
	at := time.Now().UTC()
	if _, err := os.Lstat(*output); err == nil {
		var existing control.NodeCertificateResult
		if err = readCanonicalControlInput(*output, &existing); err != nil {
			return err
		}
		if err = verifyCertificateBatchResult(batch, existing, at, publicIssuers); err != nil {
			return err
		}
		return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 3, "verified": true, "reused": true, "certificates": len(existing.Certificates)})
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	if args[0] == "verify-batch" {
		return errors.New("signed certificate result file is missing")
	}
	issuers := map[string]control.CertificateIssuer{}
	for _, ref := range refs.Issuers {
		issuer, err := readOfflineIssuer(ref)
		if err != nil {
			return err
		}
		issuers[ref.Purpose] = issuer
	}
	result, err := control.SignNodeCertificateBatch(batch, refs.NetworkID, refs.GenesisDigest, issuers, at.Add(-time.Minute), at.Add(*validFor), rand.Reader)
	if err != nil {
		return err
	}
	body, err := control.CanonicalEncode(result)
	if err != nil {
		return err
	}
	if err = putWebsitePublicFile(*output, body); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 3, "signed": true, "certificates": len(result.Certificates), "private_keys_exported": false})
}

func cmdCertificatesMergeRequests(args []string) error {
	fs := flag.NewFlagSet("certificates merge-requests", flag.ContinueOnError)
	output := fs.String("o", "", "合并后的公开请求包")
	paths, err := parseInterspersed(fs, args)
	if err != nil {
		return err
	}
	if *output == "" || len(paths) == 0 || len(paths) > 256 {
		return errors.New("merge requires public request files and an output")
	}
	var result control.NodeCertificateBatch
	requests := map[string]control.ApprovedNodeCertificateRequest{}
	for _, path := range paths {
		var batch control.NodeCertificateBatch
		if err = readCanonicalControlInput(path, &batch); err != nil {
			return err
		}
		if result.Schema == 0 {
			result.Schema, result.NetworkID, result.GenesisDigest = batch.Schema, batch.NetworkID, batch.GenesisDigest
		}
		if result.NetworkID != batch.NetworkID || result.GenesisDigest != batch.GenesisDigest {
			return errors.New("request bundles belong to different networks")
		}
		for _, approved := range batch.Requests {
			id := approved.Request.NodeID
			if old, ok := requests[id]; ok {
				a, _ := control.CanonicalEncode(old)
				b, _ := control.CanonicalEncode(approved)
				if !bytes.Equal(a, b) {
					return errors.New("different public approvals exist for the same node")
				}
			}
			requests[id] = approved
		}
	}
	for _, request := range requests {
		result.Requests = append(result.Requests, request)
	}
	sort.Slice(result.Requests, func(i, j int) bool { return result.Requests[i].Request.NodeID < result.Requests[j].Request.NodeID })
	body, err := control.CanonicalEncode(result)
	if err != nil {
		return err
	}
	if len(body) > 8<<20 {
		return errors.New("combined public request bundle exceeds its boundary")
	}
	if err = putWebsitePublicFile(*output, body); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 3, "nodes": len(result.Requests), "private_keys_exported": false})
}

func verifyCertificateBatchResult(batch control.NodeCertificateBatch, result control.NodeCertificateResult, at time.Time, publicIssuers map[string]string) error {
	if batch.Validate() != nil || result.Validate() != nil || batch.NetworkID != result.NetworkID || batch.GenesisDigest != result.GenesisDigest {
		return errors.New("result differs from the independent request bundle")
	}
	index := 0
	for _, approved := range batch.Requests {
		for _, request := range approved.Request.Requests {
			if index >= len(result.Certificates) {
				return errors.New("certificate result is incomplete")
			}
			value := result.Certificates[index]
			index++
			if expected, ok := publicIssuers[request.Purpose]; !ok || value.IssuerDER != expected {
				return errors.New("result differs from the independently selected offline issuer")
			}
			if err := control.VerifyNodeCertificate(value, approved.Request, request, at); err != nil {
				return err
			}
			expected := approved.Hysteria2CA
			if request.Purpose == "member" {
				expected = approved.MemberCA
			}
			if request.Purpose == "website" {
				expected = approved.WebsiteCA
			}
			if expected != "" && value.IssuerDER != expected {
				return errors.New("returned certificate uses another approved issuer")
			}
		}
	}
	if index != len(result.Certificates) {
		return errors.New("certificate result contains unexpected objects")
	}
	return nil
}

func cmdCertificatesInitRoot(args []string) error {
	fs := flag.NewFlagSet("certificates init-root", flag.ContinueOnError)
	purpose := fs.String("purpose", "website", "website 或 transport")
	directory := fs.String("directory", "", "独立离线介质中的新私有目录")
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || !filepath.IsAbs(*directory) || filepath.Clean(*directory) != *directory || *purpose != "website" && *purpose != "transport" {
		return errors.New("offline root requires an explicit new absolute directory")
	}
	if _, err := os.Lstat(*directory); err == nil {
		return errors.New("offline root directory already exists; existing keys are never regenerated")
	}
	if err := os.Mkdir(*directory, 0o700); err != nil {
		return err
	}
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return err
	}
	at := time.Now().UTC()
	der, err := control.NewOfflineCertificateRoot(*purpose, key, at.Add(-time.Hour), at.AddDate(10, 0, 0), rand.Reader)
	if err != nil {
		return err
	}
	private, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return err
	}
	defer clear(private)
	encoded := pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: private})
	defer clear(encoded)
	if err = putWebsitePublicFile(filepath.Join(*directory, "root.key"), encoded); err != nil {
		return err
	}
	if err = putWebsitePublicFile(filepath.Join(*directory, "root.crt"), pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})); err != nil {
		return err
	}
	fmt.Println("Offline root prepared; retain the private key on the offline medium and return only the public certificate.")
	return nil
}

func cmdCertificatesPrepareInputs(args []string) error {
	fs := flag.NewFlagSet("certificates prepare-inputs", flag.ContinueOnError)
	network := fs.String("network-id", "", "独立可信的网络 ID")
	anchor := fs.String("genesis-digest", "", "独立可信的网络锚")
	output := fs.String("o", "", "受保护的离线签发引用文件")
	certificates := map[string]*string{}
	keys := map[string]*string{}
	for _, purpose := range []string{"hysteria2", "member", "website"} {
		certificates[purpose] = fs.String(purpose+"-ca", "", "该用途的公开 CA 文件")
		keys[purpose] = fs.String(purpose+"-key", "", "离线 CA 私钥文件引用")
	}
	if err := fs.Parse(args); err != nil {
		return err
	}
	if fs.NArg() != 0 || *output == "" {
		return errors.New("offline input preparation requires independent anchors and an output file")
	}
	value := offlineCertificateInputs{Schema: 3, NetworkID: *network, GenesisDigest: *anchor, Issuers: []offlineIssuerReference{}}
	for _, purpose := range []string{"hysteria2", "member", "website"} {
		certificate, key := *certificates[purpose], *keys[purpose]
		if certificate == "" && key == "" {
			continue
		}
		value.Issuers = append(value.Issuers, offlineIssuerReference{Purpose: purpose, CertificateFile: certificate, KeyFile: key})
	}
	body, err := control.CanonicalEncode(value)
	if err != nil {
		return err
	}
	if err = putWebsitePublicFile(*output, body); err != nil {
		return err
	}
	return json.NewEncoder(os.Stdout).Encode(map[string]any{"schema": 3, "prepared": true, "issuer_references": len(value.Issuers)})
}
