package transport

import (
	"crypto/tls"
	"crypto/x509"
	"errors"
	"fmt"
	"io"
	"os"

	"golang.org/x/sys/unix"
)

const maxPEMFileBytes = 1 << 20

func LoadServerTLS(certFile, keyFile, caFile string) (*tls.Config, error) {
	identity, err := loadIdentity(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load server identity: %w", err)
	}
	caPEM, err := readPEMFile(caFile, false)
	if err != nil {
		return nil, fmt.Errorf("read client CA: %w", err)
	}
	clientCAs := x509.NewCertPool()
	if !clientCAs.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates found in client CA file")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{identity},
		ClientCAs:    clientCAs,
		ClientAuth:   tls.RequireAndVerifyClientCert,
	}, nil
}

func LoadClientTLS(certFile, keyFile, caFile, serverName string) (*tls.Config, error) {
	identity, err := loadIdentity(certFile, keyFile)
	if err != nil {
		return nil, fmt.Errorf("load client identity: %w", err)
	}
	caPEM, err := readPEMFile(caFile, false)
	if err != nil {
		return nil, fmt.Errorf("read server CA: %w", err)
	}
	roots := x509.NewCertPool()
	if !roots.AppendCertsFromPEM(caPEM) {
		return nil, fmt.Errorf("no certificates found in server CA file")
	}
	return &tls.Config{
		MinVersion:   tls.VersionTLS13,
		Certificates: []tls.Certificate{identity},
		RootCAs:      roots,
		ServerName:   serverName,
	}, nil
}

func loadIdentity(certFile, keyFile string) (tls.Certificate, error) {
	certPEM, err := readPEMFile(certFile, false)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("read certificate file: %w", err)
	}
	keyPEM, err := readPEMFile(keyFile, true)
	if err != nil {
		return tls.Certificate{}, err
	}
	defer wipePrivateKeyPEM(keyPEM)
	identity, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return tls.Certificate{}, fmt.Errorf("parse certificate identity: %w", err)
	}
	return identity, nil
}

// readPEMFile validates and reads the same opened inode. Private keys reject
// final-component symlinks and group/other permissions; public cert/CA files
// may use deployment symlinks. O_NONBLOCK ensures a substituted FIFO cannot
// hang participant startup.
func readPEMFile(path string, private bool) ([]byte, error) {
	flags := unix.O_RDONLY | unix.O_CLOEXEC | unix.O_NONBLOCK
	if private {
		flags |= unix.O_NOFOLLOW
	}
	fd, err := unix.Open(path, flags, 0)
	if err != nil {
		return nil, &os.PathError{Op: "open PEM file", Path: path, Err: err}
	}
	f := os.NewFile(uintptr(fd), path)
	defer f.Close()
	info, err := f.Stat()
	if err != nil {
		return nil, err
	}
	if !info.Mode().IsRegular() {
		return nil, errors.New("PEM file must be regular")
	}
	if private && (info.Mode().Perm()&^0o600 != 0 || info.Mode()&(os.ModeSetuid|os.ModeSetgid|os.ModeSticky) != 0) {
		return nil, errors.New("private key file permissions must be no broader than 0600")
	}
	if info.Size() > maxPEMFileBytes {
		return nil, errors.New("PEM file exceeds 1 MiB")
	}
	data, err := io.ReadAll(io.LimitReader(f, maxPEMFileBytes+1))
	if err != nil {
		if private {
			wipePrivateKeyPEM(data)
		}
		return nil, fmt.Errorf("read PEM file: %w", err)
	}
	if len(data) > maxPEMFileBytes {
		if private {
			wipePrivateKeyPEM(data)
		}
		return nil, errors.New("PEM file exceeds 1 MiB")
	}
	return data, nil
}

func wipePrivateKeyPEM(keyPEM []byte) {
	for i := range keyPEM {
		keyPEM[i] = 0
	}
}
