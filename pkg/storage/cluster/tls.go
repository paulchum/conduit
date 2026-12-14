package cluster

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"math/big"
	"net"
	"time"

	"github.com/hashicorp/raft"

	"github.com/paulchum/conduit/pkg/model"
)

// HybridPQClusterCurves restricts inter-node Raft and cluster RPC mTLS handshakes
// to TLS 1.3 hybrid post-quantum key-exchange groups only.
var HybridPQClusterCurves = []tls.CurveID{
	tls.SecP384r1MLKEM1024,
	tls.X25519MLKEM768,
}

// ClusterPKI holds an ECDSA P-384 cluster root CA and per-node mTLS leaf credentials.
type ClusterPKI struct {
	CACertPEM []byte
	NodeCerts map[string][]byte
	NodeKeys  map[string][]byte
}

// GenerateClusterPKI generates a CNSA 2.0-aligned ECDSA P-384 cluster root CA and
// per-node mTLS certificates for bootstrapping a Conduit HA Raft cluster.
func GenerateClusterPKI(nodeIDs []string) (*ClusterPKI, error) {
	caPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
	if err != nil {
		return nil, err
	}
	now := time.Now().UTC()
	caSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
	if err != nil {
		return nil, err
	}
	caTmpl := &x509.Certificate{
		SerialNumber:          caSerial,
		Subject:               pkix.Name{CommonName: "conduit-cluster-ca"},
		NotBefore:             now.Add(-5 * time.Minute),
		NotAfter:              now.Add(365 * 24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	caDER, err := x509.CreateCertificate(rand.Reader, caTmpl, caTmpl, &caPriv.PublicKey, caPriv)
	if err != nil {
		return nil, err
	}
	caPEM := pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: caDER})

	pki := &ClusterPKI{
		CACertPEM: caPEM,
		NodeCerts: make(map[string][]byte, len(nodeIDs)),
		NodeKeys:  make(map[string][]byte, len(nodeIDs)),
	}
	for _, nid := range nodeIDs {
		leafPriv, err := ecdsa.GenerateKey(elliptic.P384(), rand.Reader)
		if err != nil {
			return nil, err
		}
		leafSerial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 128))
		if err != nil {
			return nil, err
		}
		leafTmpl := &x509.Certificate{
			SerialNumber: leafSerial,
			Subject:      pkix.Name{CommonName: "conduit-node-" + nid},
			NotBefore:    now.Add(-5 * time.Minute),
			NotAfter:     now.Add(365 * 24 * time.Hour),
			KeyUsage:     x509.KeyUsageDigitalSignature,
			ExtKeyUsage:  []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth},
			DNSNames:     []string{"localhost", nid},
			IPAddresses:  []net.IP{net.ParseIP("127.0.0.1"), net.ParseIP("::1")},
		}
		leafDER, err := x509.CreateCertificate(rand.Reader, leafTmpl, caTmpl, &leafPriv.PublicKey, caPriv)
		if err != nil {
			return nil, err
		}
		keyDER, err := x509.MarshalECPrivateKey(leafPriv)
		if err != nil {
			return nil, err
		}
		pki.NodeCerts[nid] = pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: leafDER})
		pki.NodeKeys[nid] = pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: keyDER})
	}
	return pki, nil
}

func buildClusterMTLS(caPEM, certPEM, keyPEM []byte) (serverTLS, clientTLS *tls.Config, err error) {
	if len(caPEM) == 0 || len(certPEM) == 0 || len(keyPEM) == 0 {
		return nil, nil, fmt.Errorf("%w: ClusterConfig requires ClusterCAPEM, NodeCertPEM, and NodeKeyPEM", model.ErrInvalidArgument)
	}
	caPool := x509.NewCertPool()
	if !caPool.AppendCertsFromPEM(caPEM) {
		return nil, nil, fmt.Errorf("%w: failed parsing ClusterCAPEM", model.ErrInvalidArgument)
	}
	leaf, err := tls.X509KeyPair(certPEM, keyPEM)
	if err != nil {
		return nil, nil, fmt.Errorf("%w: failed parsing cluster node keypair: %v", model.ErrInvalidArgument, err)
	}
	serverTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: HybridPQClusterCurves,
		Certificates:     []tls.Certificate{leaf},
		ClientAuth:       tls.RequireAndVerifyClientCert,
		ClientCAs:        caPool,
	}
	clientTLS = &tls.Config{
		MinVersion:       tls.VersionTLS13,
		CurvePreferences: []tls.CurveID{tls.SecP384r1MLKEM1024},
		Certificates:     []tls.Certificate{leaf},
		RootCAs:          caPool,
	}
	return serverTLS, clientTLS, nil
}

// mtlsStreamLayer implements raft.StreamLayer with mutual TLS 1.3 hybrid post-quantum transport.
type mtlsStreamLayer struct {
	ln        net.Listener
	clientTLS *tls.Config
	advertise net.Addr
}

func newMTLSStreamLayer(bindAddr string, serverTLS, clientTLS *tls.Config) (*mtlsStreamLayer, error) {
	rawLn, err := net.Listen("tcp", bindAddr)
	if err != nil {
		return nil, err
	}
	tlsLn := tls.NewListener(rawLn, serverTLS)
	return &mtlsStreamLayer{
		ln:        tlsLn,
		clientTLS: clientTLS,
		advertise: rawLn.Addr(),
	}, nil
}

func (s *mtlsStreamLayer) Dial(address raft.ServerAddress, timeout time.Duration) (net.Conn, error) {
	dialer := &net.Dialer{Timeout: timeout}
	cfg := s.clientTLS.Clone()
	host, _, err := net.SplitHostPort(string(address))
	if err == nil && host != "" {
		cfg.ServerName = host
	}
	return tls.DialWithDialer(dialer, "tcp", string(address), cfg)
}

func (s *mtlsStreamLayer) Accept() (net.Conn, error) {
	return s.ln.Accept()
}

func (s *mtlsStreamLayer) Close() error {
	return s.ln.Close()
}

func (s *mtlsStreamLayer) Addr() net.Addr {
	return s.advertise
}
