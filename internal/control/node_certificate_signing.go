package control

import (
	"bytes"
	"crypto"
	"crypto/ed25519"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/base64"
	"errors"
	"io"
	"math/big"
	"net"
	"net/netip"
	"time"
)

// CertificateIssuer exists only in the explicit offline consumer. Runtime
// controls receive public DER, never an issuer's signing input.
type CertificateIssuer struct {
	Certificate *x509.Certificate
	Key         crypto.Signer
}

func certificateTemplate(request NodeCertificateCSR, node string, serial *big.Int, at, until time.Time) *x509.Certificate {
	name := request.ServerName
	if request.Purpose == "member" {
		name = node
	}
	leaf := &x509.Certificate{SerialNumber: serial, Subject: pkix.Name{CommonName: name}, NotBefore: at, NotAfter: until,
		BasicConstraintsValid: true, KeyUsage: x509.KeyUsageDigitalSignature, ExtKeyUsage: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}}
	if request.Purpose == "member" {
		leaf.ExtKeyUsage = append(leaf.ExtKeyUsage, x509.ExtKeyUsageClientAuth)
	}
	if ip, err := netip.ParseAddr(request.ServerName); err == nil {
		leaf.IPAddresses = []net.IP{net.IP(ip.AsSlice())}
	} else {
		leaf.DNSNames = []string{request.ServerName}
	}
	return leaf
}

func SignNodeCertificateBatch(batch NodeCertificateBatch, network, anchor string, issuers map[string]CertificateIssuer, at, until time.Time, random io.Reader) (NodeCertificateResult, error) {
	result := NodeCertificateResult{Schema: 3, NetworkID: network, GenesisDigest: anchor, Certificates: []NodeCertificate{}}
	if batch.Validate() != nil || batch.NetworkID != network || batch.GenesisDigest != anchor || random == nil || !until.After(at) {
		return result, errors.New("certificate signing requires an independently selected network, time and issuer inputs")
	}
	for _, approved := range batch.Requests {
		for _, request := range approved.Request.Requests {
			issuer, ok := issuers[request.Purpose]
			if !ok || issuer.Certificate == nil || issuer.Key == nil || !issuer.Certificate.IsCA || issuer.Certificate.KeyUsage&x509.KeyUsageCertSign == 0 || at.Before(issuer.Certificate.NotBefore) || !until.Before(issuer.Certificate.NotAfter) {
				return result, errors.New("offline issuer is missing, invalid or does not cover the requested validity")
			}
			pub, err := x509.MarshalPKIXPublicKey(issuer.Key.Public())
			if err != nil || !bytes.Equal(pub, issuer.Certificate.RawSubjectPublicKeyInfo) {
				return result, errors.New("offline CA key does not match its public certificate")
			}
			expected := approved.Hysteria2CA
			if request.Purpose == "member" {
				expected = approved.MemberCA
			}
			if request.Purpose == "website" {
				expected = approved.WebsiteCA
				if _, err := ValidateWebsiteRoot(issuer.Certificate.Raw); err != nil {
					return result, err
				}
			}
			if expected != "" && expected != base64.RawURLEncoding.EncodeToString(issuer.Certificate.Raw) {
				return result, errors.New("offline signer differs from the independently approved issuer")
			}
			csr, err := request.CSR()
			if err != nil {
				return result, err
			}
			serialBytes := make([]byte, 20)
			if _, err = io.ReadFull(random, serialBytes); err != nil {
				return result, err
			}
			serialBytes[0] &= 0x7f
			serialBytes[0] |= 1
			leaf := certificateTemplate(request, approved.Request.NodeID, new(big.Int).SetBytes(serialBytes), at, until)
			der, err := x509.CreateCertificate(random, leaf, issuer.Certificate, csr.PublicKey, issuer.Key)
			if err != nil {
				return result, errors.New("offline certificate signing failed")
			}
			value := NodeCertificate{NodeID: approved.Request.NodeID, Purpose: request.Purpose, RequestDigest: NodeCSRHash(request), CertificateDER: base64.RawURLEncoding.EncodeToString(der), IssuerDER: base64.RawURLEncoding.EncodeToString(issuer.Certificate.Raw)}
			if err = VerifyNodeCertificate(value, approved.Request, request, at); err != nil {
				return result, err
			}
			result.Certificates = append(result.Certificates, value)
		}
	}
	return result, result.Validate()
}

func VerifyNodeCertificate(value NodeCertificate, owner NodeCertificateRequest, request NodeCertificateCSR, at time.Time) error {
	if value.Validate() != nil || owner.Validate() != nil || request.Validate() != nil || value.NodeID != owner.NodeID || value.Purpose != request.Purpose || value.RequestDigest != NodeCSRHash(request) {
		return errors.New("returned certificate does not match its original node CSR")
	}
	leafDER, _ := base64.RawURLEncoding.DecodeString(value.CertificateDER)
	rootDER, _ := base64.RawURLEncoding.DecodeString(value.IssuerDER)
	leaf, err := x509.ParseCertificate(leafDER)
	if err != nil {
		return err
	}
	root, err := x509.ParseCertificate(rootDER)
	if err != nil {
		return err
	}
	csr, err := request.CSR()
	if err != nil {
		return err
	}
	if !bytes.Equal(leaf.RawSubjectPublicKeyInfo, csr.RawSubjectPublicKeyInfo) || leaf.IsCA || !leaf.BasicConstraintsValid || leaf.KeyUsage != x509.KeyUsageDigitalSignature || len(leaf.UnknownExtKeyUsage) != 0 || !root.IsCA || root.KeyUsage&x509.KeyUsageCertSign == 0 || leaf.CheckSignatureFrom(root) != nil {
		return errors.New("returned TLS identity, key, usage or issuer is invalid")
	}
	if at.Before(leaf.NotBefore) || !at.Before(leaf.NotAfter) || at.Before(root.NotBefore) || !at.Before(root.NotAfter) {
		return errors.New("returned TLS certificate is outside its validity")
	}
	if len(leaf.EmailAddresses) != 0 || len(leaf.URIs) != 0 || len(leaf.DNSNames)+len(leaf.IPAddresses) != 1 || len(leaf.DNSNames) == 1 && leaf.DNSNames[0] != request.ServerName || len(leaf.IPAddresses) == 1 && leaf.IPAddresses[0].String() != request.ServerName || !exactNodeSAN(leaf.Extensions, request.ServerName) {
		return errors.New("returned TLS SAN differs from the approved exact name")
	}
	if request.Purpose == "website" {
		_, err = verifyWebsiteLeaf(leafDER, rootDER, at)
		return err
	}
	if len(leaf.ExtKeyUsage) != 1 && request.Purpose == "hysteria2" || len(leaf.ExtKeyUsage) != 2 && request.Purpose == "member" {
		return errors.New("returned TLS certificate has the wrong purpose")
	}
	server, client := false, false
	for _, usage := range leaf.ExtKeyUsage {
		server = server || usage == x509.ExtKeyUsageServerAuth
		client = client || usage == x509.ExtKeyUsageClientAuth
	}
	if !server || request.Purpose == "member" && !client {
		return errors.New("returned TLS certificate lacks its exact endpoint usages")
	}
	if request.Purpose == "member" {
		public, ok := leaf.PublicKey.(ed25519.PublicKey)
		if !ok || base64.RawURLEncoding.EncodeToString(public) != owner.PublicKey || leaf.Subject.CommonName != owner.NodeID {
			return errors.New("member TLS certificate changed the admitted signing identity")
		}
	}
	pool := x509.NewCertPool()
	pool.AddCert(root)
	_, err = leaf.Verify(x509.VerifyOptions{Roots: pool, DNSName: request.ServerName, CurrentTime: at, KeyUsages: []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}})
	return err
}

// NewOfflineCertificateRoot is explicit key preparation, not a renderer or a
// runtime operation. Callers supply clock, randomness and the original key.
func NewOfflineCertificateRoot(purpose string, key crypto.Signer, at, until time.Time, random io.Reader) ([]byte, error) {
	if key == nil || random == nil || !until.After(at) || purpose != "website" && purpose != "transport" {
		return nil, errors.New("explicit offline CA purpose and inputs are required")
	}
	serialBytes := make([]byte, 20)
	if _, err := io.ReadFull(random, serialBytes); err != nil {
		return nil, err
	}
	serialBytes[0] &= 0x7f
	serialBytes[0] |= 1
	template := &x509.Certificate{SerialNumber: new(big.Int).SetBytes(serialBytes), Subject: pkix.Name{CommonName: "Loom " + purpose + " root"}, NotBefore: at, NotAfter: until, IsCA: true, BasicConstraintsValid: true, MaxPathLenZero: true, KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign}
	if purpose == "website" {
		template.PermittedDNSDomainsCritical = true
		template.PermittedDNSDomains = []string{".loom"}
		for _, text := range []string{"0.0.0.0/0", "::/0"} {
			_, prefix, _ := net.ParseCIDR(text)
			template.ExcludedIPRanges = append(template.ExcludedIPRanges, prefix)
		}
	}
	der, err := x509.CreateCertificate(random, template, template, key.Public(), key)
	if err != nil {
		return nil, err
	}
	if purpose == "website" {
		_, err = ValidateWebsiteRoot(der)
	}
	return der, err
}
