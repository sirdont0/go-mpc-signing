package transport

import (
	"crypto/tls"
	"os"
	"path/filepath"
	"testing"
)

func TestTLSLoadersRejectOverlyPermissivePrivateKeys(t *testing.T) {
	pki, err := GenerateDemoPKI(filepath.Join(t.TempDir(), "pki"))
	if err != nil {
		t.Fatal(err)
	}
	if _, err = LoadServerTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile); err != nil {
		t.Fatalf("valid private key was rejected: %v", err)
	}
	if err = os.Chmod(pki.Party1Key, 0o644); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadServerTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile); err == nil {
		t.Fatal("server accepted a private key readable by group/other users")
	}
	if _, err = LoadClientTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile, "participant-1"); err == nil {
		t.Fatal("client accepted a private key readable by group/other users")
	}
	if err = os.Chmod(pki.Party1Key, 0o700); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadServerTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile); err == nil {
		t.Fatal("server accepted a private key with owner execute permission")
	}
	if _, err = LoadClientTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile, "participant-1"); err == nil {
		t.Fatal("client accepted a private key with owner execute permission")
	}
}

func TestTLSLoadersRejectSymlinkPrivateKeysAndRequireTLS13(t *testing.T) {
	dir := t.TempDir()
	pki, err := GenerateDemoPKI(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	server, err := LoadServerTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile)
	if err != nil {
		t.Fatal(err)
	}
	client, err := LoadClientTLS(pki.Party1Cert, pki.Party1Key, pki.CAFile, "participant-1")
	if err != nil {
		t.Fatal(err)
	}
	if server.MinVersion != tls.VersionTLS13 || client.MinVersion != tls.VersionTLS13 {
		t.Fatalf("TLS minimum versions = server %d, client %d; want TLS 1.3 for both", server.MinVersion, client.MinVersion)
	}
	if server.ClientAuth != tls.RequireAndVerifyClientCert {
		t.Fatalf("server client-auth policy = %d; want RequireAndVerifyClientCert", server.ClientAuth)
	}

	keyLink := filepath.Join(dir, "participant-key-link.pem")
	if err = os.Symlink(pki.Party1Key, keyLink); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadServerTLS(pki.Party1Cert, keyLink, pki.CAFile); err == nil {
		t.Fatal("server accepted a symlinked private key")
	}
	if _, err = LoadClientTLS(pki.Party1Cert, keyLink, pki.CAFile, "participant-1"); err == nil {
		t.Fatal("client accepted a symlinked private key")
	}
}

func TestTLSLoadersBoundPrivateKeyFileSize(t *testing.T) {
	dir := t.TempDir()
	pki, err := GenerateDemoPKI(filepath.Join(dir, "pki"))
	if err != nil {
		t.Fatal(err)
	}
	largeKey := filepath.Join(dir, "large-key.pem")
	if err = os.WriteFile(largeKey, make([]byte, maxPEMFileBytes+1), 0o600); err != nil {
		t.Fatal(err)
	}
	if _, err = LoadServerTLS(pki.Party1Cert, largeKey, pki.CAFile); err == nil {
		t.Fatal("server accepted an oversized private key file")
	}
}
