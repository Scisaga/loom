package control

import (
	"bytes"
	"crypto/ecdsa"
	"crypto/ed25519"
	"crypto/elliptic"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"errors"
	"net/netip"
)

func exactNodeSAN(extensions []pkix.Extension, name string) bool {
	value := asn1.RawValue{Class: 2, Tag: 2, Bytes: []byte(name)}
	if address, err := netip.ParseAddr(name); err == nil {
		value.Tag, value.Bytes = 7, address.AsSlice()
	}
	expected, err := asn1.Marshal([]asn1.RawValue{value})
	if err != nil {
		return false
	}
	count := 0
	for _, extension := range extensions {
		if extension.Id.Equal(asn1.ObjectIdentifier{2, 5, 29, 17}) {
			count++
			if !bytes.Equal(extension.Value, expected) {
				return false
			}
		}
	}
	return count == 1
}

// These are public TLS handoffs, not authorization objects or installation
// jobs. The owning node retains the original CSR and its private key.
type NodeCertificateCSR struct {
	Purpose    string `json:"purpose"`
	ObjectID   string `json:"object_id"`
	Generation U64    `json:"generation"`
	ServerName string `json:"server_name"`
	CSRDER     string `json:"csr_der"`
}

func (v NodeCertificateCSR) CSR() (*x509.CertificateRequest, error) {
	der, err := base64.RawURLEncoding.DecodeString(v.CSRDER)
	if err != nil || len(der) > 32<<10 || base64.RawURLEncoding.EncodeToString(der) != v.CSRDER {
		return nil, errors.New("invalid canonical node CSR")
	}
	csr, err := x509.ParseCertificateRequest(der)
	if err != nil || !bytes.Equal(csr.Raw, der) || csr.CheckSignature() != nil {
		return nil, errors.New("invalid node CSR signature")
	}
	return csr, nil
}

func (v NodeCertificateCSR) Validate() error {
	if ValidateID(v.ObjectID) != nil || !canonicalHost(v.ServerName) {
		return errors.New("invalid node certificate coordinates")
	}
	if v.Purpose != "member" && v.Purpose != "hysteria2" && v.Purpose != "website" {
		return errors.New("unknown node certificate purpose")
	}
	if v.Purpose == "website" && (v.ServerName != "control.loom" || v.Generation == 0) || v.Purpose != "website" && v.Generation != 0 {
		return errors.New("node CSR generation does not match its purpose")
	}
	csr, err := v.CSR()
	if err != nil {
		return err
	}
	if v.Purpose == "website" {
		key, ok := csr.PublicKey.(*ecdsa.PublicKey)
		if !ok || key.Curve != elliptic.P256() || !exactWebsiteSAN(csr.Extensions) {
			return errors.New("website CSR requires its independent P-256 key and exact control.loom SAN")
		}
	}
	if len(csr.EmailAddresses) != 0 || len(csr.URIs) != 0 || len(csr.DNSNames)+len(csr.IPAddresses) != 1 || len(csr.Extensions) != 1 || !exactNodeSAN(csr.Extensions, v.ServerName) {
		return errors.New("node CSR must contain only its exact SAN")
	}
	if len(csr.DNSNames) == 1 && csr.DNSNames[0] != v.ServerName || len(csr.IPAddresses) == 1 && csr.IPAddresses[0].String() != v.ServerName {
		return errors.New("node CSR SAN differs from its approved name")
	}
	return nil
}

type NodeCertificateRequest struct {
	Schema        int                  `json:"schema"`
	NetworkID     string               `json:"network_id"`
	GenesisDigest string               `json:"genesis_digest"`
	NodeID        string               `json:"node_id"`
	PublicKey     string               `json:"public_key"`
	Requests      []NodeCertificateCSR `json:"requests"`
	Signature     string               `json:"signature"`
}

func (v NodeCertificateRequest) message() ([]byte, error) {
	body, err := CanonicalEncode(map[string]any{"schema": v.Schema, "network_id": v.NetworkID, "genesis_digest": v.GenesisDigest, "node_id": v.NodeID, "public_key": v.PublicKey, "requests": v.Requests})
	return append([]byte("loom-node-certificate-request-v3\x00"), body...), err
}

func (v NodeCertificateRequest) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || ValidateDigest(v.GenesisDigest) != nil || ValidateID(v.NodeID) != nil || ValidatePublicKey(v.PublicKey) != nil || len(v.Requests) == 0 || len(v.Requests) > 3 {
		return errors.New("invalid public node certificate request")
	}
	for i, request := range v.Requests {
		if request.Validate() != nil || i > 0 && v.Requests[i-1].Purpose >= request.Purpose || request.ObjectID != SetupObjectID(v.NodeID, request.Purpose) {
			return errors.New("node CSR identities must match the node and be uniquely sorted")
		}
		csr, _ := request.CSR()
		if request.Purpose == "member" {
			key, ok := csr.PublicKey.(ed25519.PublicKey)
			if !ok || base64.RawURLEncoding.EncodeToString(key) != v.PublicKey || csr.Subject.CommonName != v.NodeID {
				return errors.New("member CSR must retain the admitted device identity")
			}
		}
	}
	body, err := v.message()
	if err != nil {
		return err
	}
	key, _ := base64.RawURLEncoding.DecodeString(v.PublicKey)
	signature, err := base64.RawURLEncoding.DecodeString(v.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(signature) != v.Signature || !ed25519.Verify(key, body, signature) {
		return errors.New("node CSR handoff signature rejected")
	}
	return nil
}

func SignNodeCertificateRequest(v NodeCertificateRequest, key ed25519.PrivateKey) (NodeCertificateRequest, error) {
	if len(key) != ed25519.PrivateKeySize {
		return v, errors.New("invalid node request signing key")
	}
	v.PublicKey = base64.RawURLEncoding.EncodeToString(key.Public().(ed25519.PublicKey))
	body, err := v.message()
	if err != nil {
		return v, err
	}
	v.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body))
	return v, v.Validate()
}

// The current control attests only its authorized node's public requests.
// No Invite bearer bytes or DeviceAuthorization runtime secrets leave it.
type ApprovedNodeCertificateRequest struct {
	Schema           int                    `json:"schema"`
	IssuerControlID  string                 `json:"issuer_control_id"`
	ControlProof     ControlProof           `json:"control_proof"`
	Responsibilities []string               `json:"responsibilities"`
	MemberCA         string                 `json:"member_ca,omitempty"`
	Hysteria2CA      string                 `json:"hysteria2_ca,omitempty"`
	WebsiteCA        string                 `json:"website_ca,omitempty"`
	Request          NodeCertificateRequest `json:"request"`
	Signature        string                 `json:"signature"`
}

func (v ApprovedNodeCertificateRequest) message() ([]byte, error) {
	body, err := CanonicalEncode(map[string]any{"schema": v.Schema, "issuer_control_id": v.IssuerControlID, "control_proof": v.ControlProof, "responsibilities": v.Responsibilities, "member_ca": v.MemberCA, "hysteria2_ca": v.Hysteria2CA, "website_ca": v.WebsiteCA, "request": v.Request})
	return append([]byte("loom-approved-node-certificate-request-v3\x00"), body...), err
}

func (v ApprovedNodeCertificateRequest) Validate() error {
	if v.Schema != 3 || v.Request.Validate() != nil || validateResponsibilities(v.Responsibilities, true) != nil || len(v.Responsibilities) == 0 {
		return errors.New("invalid approved certificate request")
	}
	config, err := VerifyControlProof(v.ControlProof, v.Request.NetworkID, v.Request.GenesisDigest)
	if err != nil {
		return err
	}
	issuer, ok := proofMember(config, v.IssuerControlID)
	if !ok {
		return errors.New("certificate request approver is not a member")
	}
	for _, request := range v.Request.Requests {
		ca := v.Hysteria2CA
		if request.Purpose == "member" || request.Purpose == "website" {
			member, found := proofMember(config, v.Request.NodeID)
			if !found || member.NodeID != v.Request.NodeID || member.PublicKey != v.Request.PublicKey || !containsString(v.Responsibilities, "control") {
				return errors.New("control CSR is not owned by a current member")
			}
			ca = v.MemberCA
			if request.Purpose == "website" {
				ca = v.WebsiteCA
			}
		} else if !containsString(v.Responsibilities, "forward") && !containsString(v.Responsibilities, "internet_egress") {
			return errors.New("Hy2 request has no receiving responsibility")
		}
		if ca != "" {
			der, e := base64.RawURLEncoding.DecodeString(ca)
			if e != nil || base64.RawURLEncoding.EncodeToString(der) != ca {
				return errors.New("invalid approved CA")
			}
			cert, e := x509.ParseCertificate(der)
			if e != nil || !cert.IsCA || cert.KeyUsage&x509.KeyUsageCertSign == 0 {
				return errors.New("approved issuer is not a CA")
			}
			if request.Purpose == "website" {
				if _, e = ValidateWebsiteRoot(der); e != nil {
					return e
				}
			}
		}
	}
	body, err := v.message()
	if err != nil {
		return err
	}
	key, _ := base64.RawURLEncoding.DecodeString(issuer.PublicKey)
	signature, err := base64.RawURLEncoding.DecodeString(v.Signature)
	if err != nil || base64.RawURLEncoding.EncodeToString(signature) != v.Signature || !ed25519.Verify(key, body, signature) {
		return errors.New("certificate approval signature rejected")
	}
	return nil
}

func SignApprovedNodeCertificateRequest(v ApprovedNodeCertificateRequest, key ed25519.PrivateKey) (ApprovedNodeCertificateRequest, error) {
	if len(key) != ed25519.PrivateKeySize {
		return v, errors.New("invalid certificate approval key")
	}
	body, err := v.message()
	if err != nil {
		return v, err
	}
	v.Signature = base64.RawURLEncoding.EncodeToString(ed25519.Sign(key, body))
	return v, v.Validate()
}

type NodeCertificateBatch struct {
	Schema        int                              `json:"schema"`
	NetworkID     string                           `json:"network_id"`
	GenesisDigest string                           `json:"genesis_digest"`
	Requests      []ApprovedNodeCertificateRequest `json:"requests"`
}

func (v NodeCertificateBatch) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || ValidateDigest(v.GenesisDigest) != nil || len(v.Requests) == 0 {
		return errors.New("invalid node certificate batch")
	}
	for i, request := range v.Requests {
		if request.Validate() != nil || request.Request.NetworkID != v.NetworkID || request.Request.GenesisDigest != v.GenesisDigest || i > 0 && v.Requests[i-1].Request.NodeID >= request.Request.NodeID {
			return errors.New("certificate batch has ambiguous node approvals")
		}
	}
	return nil
}

type NodeCertificate struct {
	NodeID         string `json:"node_id"`
	Purpose        string `json:"purpose"`
	RequestDigest  string `json:"request_digest"`
	CertificateDER string `json:"certificate_der"`
	IssuerDER      string `json:"issuer_der"`
}

func (v NodeCertificate) Validate() error {
	if ValidateID(v.NodeID) != nil || ValidateDigest(v.RequestDigest) != nil || v.Purpose != "member" && v.Purpose != "hysteria2" && v.Purpose != "website" {
		return errors.New("invalid returned node certificate")
	}
	for _, value := range []string{v.CertificateDER, v.IssuerDER} {
		der, err := base64.RawURLEncoding.DecodeString(value)
		if err != nil || len(der) > 32<<10 || base64.RawURLEncoding.EncodeToString(der) != value {
			return errors.New("invalid canonical certificate DER")
		}
		if _, err = x509.ParseCertificate(der); err != nil {
			return err
		}
	}
	return nil
}

func NodeCSRHash(request NodeCertificateCSR) string {
	body, err := CanonicalEncode(request)
	if err != nil {
		return ""
	}
	return ReleaseDigest(body)
}

type NodeCertificateResult struct {
	Schema        int               `json:"schema"`
	NetworkID     string            `json:"network_id"`
	GenesisDigest string            `json:"genesis_digest"`
	Certificates  []NodeCertificate `json:"certificates"`
}

func (v NodeCertificateResult) Validate() error {
	if v.Schema != 3 || ValidateID(v.NetworkID) != nil || ValidateDigest(v.GenesisDigest) != nil || len(v.Certificates) == 0 {
		return errors.New("invalid certificate result bundle")
	}
	previous := ""
	for _, value := range v.Certificates {
		key := value.NodeID + "\x00" + value.Purpose
		if value.Validate() != nil || key <= previous {
			return errors.New("returned certificates must have uniquely sorted node purposes")
		}
		previous = key
	}
	return nil
}
