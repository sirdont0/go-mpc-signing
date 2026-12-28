package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"net/url"
	"os"
	"path/filepath"
	"time"
)

type DemoPKI struct {
	CAFile          string
	Party1Cert      string
	Party1Key       string
	Party2Cert      string
	Party2Key       string
	CoordinatorCert string
	CoordinatorKey  string
}

// GenerateDemoPKI creates short-lived local test identities. It is for the
// demo only; production deployments must use the organization's PKI.
func GenerateDemoPKI(dir string) (DemoPKI, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return DemoPKI{}, err
	}
	now := time.Now()
	caKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return DemoPKI{}, err
	}
	caTemplate := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: "standalone-mpc-demo-ca"},
		NotBefore:    now.Add(-time.Minute), NotAfter: now.Add(24 * time.Hour),
		IsCA: true, BasicConstraintsValid: true,
		KeyUsage: x509.KeyUsageCertSign | x509.KeyUsageCRLSign | x509.KeyUsageDigitalSignature,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTemplate, caTemplate, &caKey.PublicKey, caKey)
	if err != nil {
		return DemoPKI{}, err
	}
	caFile := filepath.Join(dir, "ca.crt")
	if err = writePEM(caFile, "CERTIFICATE", caDER, 0o644); err != nil {
		return DemoPKI{}, err
	}
	caCert, err := x509.ParseCertificate(caDER)
	if err != nil {
		return DemoPKI{}, err
	}

	party1Cert, party1Key, err := issueIdentity(dir, caCert, caKey, "participant-1", true)
	if err != nil {
		return DemoPKI{}, err
	}
	party2Cert, party2Key, err := issueIdentity(dir, caCert, caKey, "participant-2", true)
	if err != nil {
		return DemoPKI{}, err
	}
	coordinatorCert, coordinatorKey, err := issueIdentity(dir, caCert, caKey, "coordinator", false)
	if err != nil {
		return DemoPKI{}, err
	}
	return DemoPKI{
		CAFile:     caFile,
		Party1Cert: party1Cert, Party1Key: party1Key,
		Party2Cert: party2Cert, Party2Key: party2Key,
		CoordinatorCert: coordinatorCert, CoordinatorKey: coordinatorKey,
	}, nil
}

func issueIdentity(dir string, ca *x509.Certificate, caKey *ecdsa.PrivateKey, commonName string, server bool) (string, string, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return "", "", err
	}
	usage := []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}
	dnsNames := []string{}
	ips := []net.IP{}
	if server {
		usage = append(usage, x509.ExtKeyUsageServerAuth)
		dnsNames = []string{"localhost", commonName}
		ips = []net.IP{net.ParseIP("127.0.0.1")}
	}
	template := &x509.Certificate{
		SerialNumber: randomSerial(),
		Subject:      pkix.Name{CommonName: commonName},
		NotBefore:    time.Now().Add(-time.Minute), NotAfter: time.Now().Add(24 * time.Hour),
		KeyUsage:    x509.KeyUsageDigitalSignature,
		ExtKeyUsage: usage,
		DNSNames:    dnsNames, IPAddresses: ips,
	}
	identity := "spiffe://standalone-mpc/"
	if commonName == "coordinator" {
		identity += "coordinator"
	} else {
		identity += "participant/" + commonName[len("participant-"):]
	}
	uri, err := url.Parse(identity)
	if err != nil {
		return "", "", err
	}
	template.URIs = []*url.URL{uri}
	der, err := x509.CreateCertificate(rand.Reader, template, ca, &key.PublicKey, caKey)
	if err != nil {
		return "", "", err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return "", "", err
	}
	certFile := filepath.Join(dir, commonName+".crt")
	keyFile := filepath.Join(dir, commonName+".key")
	if err = writePEM(certFile, "CERTIFICATE", der, 0o644); err != nil {
		return "", "", err
	}
	if err = writePEM(keyFile, "PRIVATE KEY", keyDER, 0o600); err != nil {
		return "", "", err
	}
	return certFile, keyFile, nil
}

func writePEM(path, kind string, data []byte, mode os.FileMode) error {
	// #nosec G304 -- paths are fixed filenames joined beneath the caller-selected PKI directory.
	f, err := os.OpenFile(path, os.O_CREATE|os.O_EXCL|os.O_WRONLY, mode)
	if err != nil {
		return fmt.Errorf("create %s: %w", path, err)
	}
	if _, err = f.Write(pem.EncodeToMemory(&pem.Block{Type: kind, Bytes: data})); err != nil {
		_ = f.Close()
		return err
	}
	if err = f.Sync(); err != nil {
		_ = f.Close()
		return err
	}
	return f.Close()
}

func randomSerial() *big.Int {
	limit := new(big.Int).Lsh(big.NewInt(1), 128)
	serial, err := rand.Int(rand.Reader, limit)
	if err != nil {
		panic("crypto/rand unavailable: " + err.Error())
	}
	return serial
}
