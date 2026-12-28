// Package mpc exposes the supported Go integration surface. It deliberately
// returns public key material and signatures only; secret shares and FROST
// nonces remain inside participant processes.
package mpc

import (
	"example.com/standalone-mpc/internal/coordinator"
	"example.com/standalone-mpc/internal/protocol"
)

type ParticipantClient = coordinator.ParticipantClient
type Coordinator = coordinator.Coordinator
type KeyInfo = coordinator.KeyInfo
type SignResult = coordinator.SignResult
type SigningRequest = protocol.SigningRequest
type Authorization = protocol.Authorization

const MaxApprovalTTL = protocol.MaxApprovalTTL

func ApprovalBytes(request SigningRequest, keyID string, expiresUnix int64) ([]byte, error) {
	return protocol.ApprovalBytes(request, keyID, expiresUnix)
}

func NewParticipantClient(id uint16, baseURL, certFile, keyFile, caFile string) (*ParticipantClient, error) {
	return coordinator.NewParticipantClient(id, baseURL, certFile, keyFile, caFile)
}
