// Package conn opens a Fabric Gateway connection with the identity of the
// test network's User1 of Org1 (paths under the test-network directory).
package conn

import (
	"crypto/x509"
	"fmt"
	"os"
	"path/filepath"
	"time"

	"github.com/hyperledger/fabric-gateway/pkg/client"
	"github.com/hyperledger/fabric-gateway/pkg/identity"
	"google.golang.org/grpc"
	"google.golang.org/grpc/credentials"
)

// Open connects to peer0.org1 of the test network rooted at tn.
func Open(tn, endpoint string) (*client.Gateway, *grpc.ClientConn, error) {
	org := filepath.Join(tn, "organizations/peerOrganizations/org1.example.com")
	tlsCA, err := os.ReadFile(filepath.Join(org, "peers/peer0.org1.example.com/tls/ca.crt"))
	if err != nil {
		return nil, nil, err
	}
	cp := x509.NewCertPool()
	cp.AppendCertsFromPEM(tlsCA)
	cc, err := grpc.NewClient(endpoint, grpc.WithTransportCredentials(credentials.NewClientTLSFromCert(cp, "peer0.org1.example.com")))
	if err != nil {
		return nil, nil, err
	}
	msp := filepath.Join(org, "users/User1@org1.example.com/msp")
	certs, _ := filepath.Glob(filepath.Join(msp, "signcerts/*.pem"))
	keys, _ := filepath.Glob(filepath.Join(msp, "keystore/*"))
	if len(certs) == 0 || len(keys) == 0 {
		return nil, nil, fmt.Errorf("conn: no User1 credentials under %s", msp)
	}
	certPEM, _ := os.ReadFile(certs[0])
	cert, err := identity.CertificateFromPEM(certPEM)
	if err != nil {
		return nil, nil, err
	}
	id, err := identity.NewX509Identity("Org1MSP", cert)
	if err != nil {
		return nil, nil, err
	}
	keyPEM, _ := os.ReadFile(keys[0])
	pk, err := identity.PrivateKeyFromPEM(keyPEM)
	if err != nil {
		return nil, nil, err
	}
	sign, err := identity.NewPrivateKeySign(pk)
	if err != nil {
		return nil, nil, err
	}
	gw, err := client.Connect(id, client.WithSign(sign), client.WithClientConnection(cc),
		client.WithEvaluateTimeout(30*time.Second), client.WithEndorseTimeout(60*time.Second),
		client.WithSubmitTimeout(30*time.Second), client.WithCommitStatusTimeout(5*time.Minute))
	return gw, cc, err
}
