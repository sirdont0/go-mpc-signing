package store

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/rand"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"os"

	"github.com/bytemare/secret-sharing/keys"
	"golang.org/x/crypto/argon2"
)

const (
	keystoreVersion = 1
	argonTime       = 3
	argonMemoryKiB  = 64 * 1024
	argonThreads    = 2
	argonKeyBytes   = 32
)

var ErrKeystoreExists = errors.New("keystore already exists; key replacement is not implicit")

type encryptedKeyShare struct {
	Version    int    `json:"version"`
	PartyID    uint16 `json:"party_id"`
	Salt       string `json:"salt"`
	Nonce      string `json:"nonce"`
	Ciphertext string `json:"ciphertext"`
}

func SaveKeyShare(path, passphrase string, partyID uint16, share *keys.KeyShare) error {
	if partyID == 0 || share == nil || share.Identifier() != partyID {
		return errors.New("key share does not belong to this participant")
	}
	if len(passphrase) < 12 {
		return errors.New("MPC_PASSPHRASE must contain at least 12 characters")
	}
	if _, err := os.Lstat(path); err == nil {
		return ErrKeystoreExists
	} else if !errors.Is(err, os.ErrNotExist) {
		return err
	}
	plain := share.Encode()
	if len(plain) == 0 {
		return errors.New("key share could not be encoded")
	}
	defer wipe(plain)

	salt := make([]byte, 16)
	if _, err := rand.Read(salt); err != nil {
		return fmt.Errorf("generate keystore salt: %w", err)
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyBytes)
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return err
	}
	nonce := make([]byte, gcm.NonceSize())
	if _, err = rand.Read(nonce); err != nil {
		return fmt.Errorf("generate keystore nonce: %w", err)
	}
	aad := []byte(fmt.Sprintf("standalone-mpc-keystore-v%d-party-%d", keystoreVersion, partyID))
	ciphertext := gcm.Seal(nil, nonce, plain, aad)
	file := encryptedKeyShare{
		Version: keystoreVersion, PartyID: partyID,
		Salt:       base64.StdEncoding.EncodeToString(salt),
		Nonce:      base64.StdEncoding.EncodeToString(nonce),
		Ciphertext: base64.StdEncoding.EncodeToString(ciphertext),
	}
	encoded, err := json.MarshalIndent(file, "", "  ")
	if err != nil {
		return err
	}
	if err = writeAtomicMode(path, encoded, 0o600, true); err != nil {
		if errors.Is(err, os.ErrExist) {
			return ErrKeystoreExists
		}
		return err
	}
	return nil
}

func LoadKeyShare(path, passphrase string, partyID uint16) (*keys.KeyShare, error) {
	if len(passphrase) < 12 {
		return nil, errors.New("MPC_PASSPHRASE must contain at least 12 characters")
	}
	b, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	var file encryptedKeyShare
	if err = json.Unmarshal(b, &file); err != nil {
		return nil, fmt.Errorf("decode keystore metadata: %w", err)
	}
	if file.Version != keystoreVersion || file.PartyID != partyID {
		return nil, errors.New("keystore version or participant identity mismatch")
	}
	salt, err := base64.StdEncoding.DecodeString(file.Salt)
	if err != nil || len(salt) != 16 {
		return nil, errors.New("invalid keystore salt")
	}
	nonce, err := base64.StdEncoding.DecodeString(file.Nonce)
	if err != nil {
		return nil, errors.New("invalid keystore nonce")
	}
	ciphertext, err := base64.StdEncoding.DecodeString(file.Ciphertext)
	if err != nil {
		return nil, errors.New("invalid keystore ciphertext")
	}
	key := argon2.IDKey([]byte(passphrase), salt, argonTime, argonMemoryKiB, argonThreads, argonKeyBytes)
	defer wipe(key)
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCM(block)
	if err != nil {
		return nil, err
	}
	if len(nonce) != gcm.NonceSize() {
		return nil, errors.New("invalid keystore nonce size")
	}
	aad := []byte(fmt.Sprintf("standalone-mpc-keystore-v%d-party-%d", keystoreVersion, partyID))
	plain, err := gcm.Open(nil, nonce, ciphertext, aad)
	if err != nil {
		return nil, errors.New("keystore authentication failed (wrong passphrase or modified file)")
	}
	defer wipe(plain)
	share := new(keys.KeyShare)
	if err = share.Decode(plain); err != nil {
		return nil, fmt.Errorf("decode key share: %w", err)
	}
	if err = share.Validate(); err != nil || share.Identifier() != partyID {
		return nil, errors.New("decoded key share failed participant validation")
	}
	return share, nil
}

// SavePublicShare stores only public metadata needed to reconstruct a FROST
// configuration after restart. It never stores a secret share or nonce.
func SavePublicShare(path, keyID string, partyID uint16, encoded []byte) error {
	if keyID == "" || partyID == 0 || len(encoded) == 0 {
		return errors.New("invalid public key share metadata")
	}
	return writeJSONAtomic(path, struct {
		KeyID   string `json:"key_id"`
		PartyID uint16 `json:"party_id"`
		Encoded string `json:"encoded"`
	}{keyID, partyID, base64.StdEncoding.EncodeToString(encoded)}, 0o600)
}

func LoadPublicShare(path, keyID string, partyID uint16) ([]byte, error) {
	b, err := readPrivateFile(path)
	if err != nil {
		return nil, err
	}
	var file struct {
		KeyID   string `json:"key_id"`
		PartyID uint16 `json:"party_id"`
		Encoded string `json:"encoded"`
	}
	if err = json.Unmarshal(b, &file); err != nil {
		return nil, err
	}
	if file.KeyID != keyID || file.PartyID != partyID {
		return nil, errors.New("stored public share metadata mismatch")
	}
	return base64.StdEncoding.DecodeString(file.Encoded)
}
