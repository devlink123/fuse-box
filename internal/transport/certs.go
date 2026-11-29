package transport

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"errors"
	"fmt"
	"math/big"
	"net"
	"os"
	"path/filepath"
	"time"
)

const (
	listenCertFile = "listen-cert.pem"
	listenKeyFile  = "listen-key.pem"
)

// DefaultListenCertDir returns ~/.config/fusebox (os.UserConfigDir()/fusebox).
func DefaultListenCertDir() (string, error) {
	base, err := os.UserConfigDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(base, "fusebox"), nil
}

// LoadOrCreateListenCert loads dir/listen-{cert,key}.pem, or creates a persistent self-signed
// ECDSA P-256 certificate there (key 0600, dir 0700) so the pinned fingerprint survives restarts.
func LoadOrCreateListenCert(dir string) (tls.Certificate, string, error) {
	certPath := filepath.Join(dir, listenCertFile)
	keyPath := filepath.Join(dir, listenKeyFile)
	if _, err := os.Stat(certPath); err == nil {
		return LoadListenCert(certPath, keyPath)
	} else if !errors.Is(err, os.ErrNotExist) {
		return tls.Certificate{}, "", err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return tls.Certificate{}, "", err
	}
	certPEM, keyPEM, err := GenerateSelfSignedCert(nil)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if err := writeFileExclusive(keyPath, keyPEM, 0o600); err != nil {
		if errors.Is(err, os.ErrExist) {
			// Either a concurrent startup just created both files, or a previous crash left an
			// orphaned key without a cert. Prefer reloading if the pair is valid; otherwise replace.
			if cert, fp, lErr := LoadListenCert(certPath, keyPath); lErr == nil {
				return cert, fp, nil
			}
			_ = os.Remove(keyPath)
			if err = writeFileExclusive(keyPath, keyPEM, 0o600); err != nil {
				return tls.Certificate{}, "", fmt.Errorf("write %s: %w", keyPath, err)
			}
		} else {
			return tls.Certificate{}, "", fmt.Errorf("write %s: %w", keyPath, err)
		}
	}
	if err := writeFileExclusive(certPath, certPEM, 0o644); err != nil {
		if errors.Is(err, os.ErrExist) {
			if cert, fp, lErr := LoadListenCert(certPath, keyPath); lErr == nil {
				return cert, fp, nil
			}
		}
		_ = os.Remove(keyPath)
		return tls.Certificate{}, "", fmt.Errorf("write %s: %w", certPath, err)
	}
	return LoadListenCert(certPath, keyPath)
}

// LoadListenCert loads a PEM certificate/key pair and returns it with the leaf fingerprint.
func LoadListenCert(certPath, keyPath string) (tls.Certificate, string, error) {
	cert, err := tls.LoadX509KeyPair(certPath, keyPath)
	if err != nil {
		return tls.Certificate{}, "", err
	}
	if len(cert.Certificate) == 0 {
		return tls.Certificate{}, "", fmt.Errorf("%s contains no certificate", certPath)
	}
	return cert, CertFingerprint(cert.Certificate[0]), nil
}

// GenerateSelfSignedCert returns PEM cert/key for a 10-year ECDSA P-256 server certificate.
// Extra SAN IPs are optional; pinning does not depend on SANs.
func GenerateSelfSignedCert(ips []net.IP) (certPEM, keyPEM []byte, err error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, err
	}
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 127))
	if err != nil {
		return nil, nil, err
	}
	hostname, _ := os.Hostname()
	dns := []string{"localhost"}
	if hostname != "" {
		dns = append(dns, hostname)
	}
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: "fusebox-sandbox", Organization: []string{"fuse-box"}},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(10, 0, 0),
		KeyUsage:              x509.KeyUsageDigitalSignature,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		DNSNames:              dns,
		IPAddresses:           append([]net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")}, ips...),
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		return nil, nil, err
	}
	keyDER, err := x509.MarshalPKCS8PrivateKey(key)
	if err != nil {
		return nil, nil, err
	}
	certPEM = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})
	keyPEM = pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: keyDER})
	return certPEM, keyPEM, nil
}

func writeFileExclusive(path string, data []byte, perm os.FileMode) error {
	f, err := os.OpenFile(path, os.O_WRONLY|os.O_CREATE|os.O_EXCL, perm)
	if err != nil {
		return err
	}
	if _, err := f.Write(data); err != nil {
		_ = f.Close()
		_ = os.Remove(path)
		return err
	}
	return f.Close()
}
