package e2etestvectors

import (
	"crypto/aes"
	"crypto/cipher"
	"crypto/ecdh"
	"crypto/ed25519"
	"crypto/hmac"
	"crypto/sha256"
	"encoding/binary"
	"errors"
	"fmt"
)

const (
	LaneControl = uint32(0)
	LaneVideo   = uint32(1)

	KindControl       = byte(1)
	KindCompleteVideo = byte(2)
	KindVideoFragment = byte(3)
	KindEndOfLane     = byte(4)

	ControlClientToAgentInfo = "distance-e2e-v1/control/client-to-agent"
	ControlAgentToClientInfo = "distance-e2e-v1/control/agent-to-client"
	VideoAgentToClientInfo   = "distance-e2e-v1/video/agent-to-client"

	clientAuthPrefix = "distance-e2e-client-auth-v1"
	serverAuthPrefix = "distance-e2e-server-auth-v1"
)

type LaneKeys struct {
	ControlClientToAgent []byte
	ControlAgentToClient []byte
	VideoAgentToClient   []byte
}

func hkdfExtract(salt, ikm []byte) []byte {
	h := hmac.New(sha256.New, salt)
	_, _ = h.Write(ikm)
	return h.Sum(nil)
}

func hkdfExpand(prk, info []byte, length int) ([]byte, error) {
	if length > 255*sha256.Size {
		return nil, errors.New("hkdf length too large")
	}
	out := make([]byte, 0, length)
	var previous []byte
	for counter := byte(1); len(out) < length; counter++ {
		h := hmac.New(sha256.New, prk)
		_, _ = h.Write(previous)
		_, _ = h.Write(info)
		_, _ = h.Write([]byte{counter})
		previous = h.Sum(nil)
		out = append(out, previous...)
	}
	return out[:length], nil
}

func transcriptInput(clientHello, serverHello []byte) []byte {
	out := make([]byte, 0, len(clientHello)+len(serverHello)+8)
	var length [4]byte
	binary.BigEndian.PutUint32(length[:], uint32(len(clientHello)))
	out = append(out, length[:]...)
	out = append(out, clientHello...)
	binary.BigEndian.PutUint32(length[:], uint32(len(serverHello)))
	out = append(out, length[:]...)
	out = append(out, serverHello...)
	return out
}

func deriveLaneKeys(transcriptHash, x25519Shared, pairingSessionKey []byte) ([]byte, LaneKeys, error) {
	if len(transcriptHash) != sha256.Size {
		return nil, LaneKeys{}, fmt.Errorf("transcript hash length %d", len(transcriptHash))
	}
	if len(x25519Shared) != 32 {
		return nil, LaneKeys{}, fmt.Errorf("x25519 shared secret length %d", len(x25519Shared))
	}
	if allZero(x25519Shared) {
		return nil, LaneKeys{}, errors.New("all-zero x25519 shared secret")
	}
	if len(pairingSessionKey) != 32 {
		return nil, LaneKeys{}, fmt.Errorf("pairing session key length %d", len(pairingSessionKey))
	}
	ikm := append(append([]byte{}, x25519Shared...), pairingSessionKey...)
	prk := hkdfExtract(transcriptHash, ikm)
	expand := func(info string) ([]byte, error) {
		return hkdfExpand(prk, []byte(info), 32)
	}
	var err error
	var keys LaneKeys
	if keys.ControlClientToAgent, err = expand(ControlClientToAgentInfo); err != nil {
		return nil, LaneKeys{}, err
	}
	if keys.ControlAgentToClient, err = expand(ControlAgentToClientInfo); err != nil {
		return nil, LaneKeys{}, err
	}
	if keys.VideoAgentToClient, err = expand(VideoAgentToClientInfo); err != nil {
		return nil, LaneKeys{}, err
	}
	return prk, keys, nil
}

func recordNonce(lane uint32, counter uint64) []byte {
	nonce := make([]byte, 12)
	binary.BigEndian.PutUint32(nonce[0:4], lane)
	binary.BigEndian.PutUint64(nonce[4:12], counter)
	return nonce
}

func recordAssociatedData(lane uint32, counter uint64) []byte {
	ad := []byte("distance-e2e-record-v1")
	var suffix [12]byte
	binary.BigEndian.PutUint32(suffix[0:4], lane)
	binary.BigEndian.PutUint64(suffix[4:12], counter)
	return append(ad, suffix[:]...)
}

func sealRecord(key, nonce, associatedData, plaintext []byte) ([]byte, []byte, error) {
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, nil, err
	}
	gcm, err := cipher.NewGCMWithTagSize(block, 16)
	if err != nil {
		return nil, nil, err
	}
	ciphertext := gcm.Seal(nil, nonce, plaintext, associatedData)
	envelope := append(append([]byte{}, nonce...), ciphertext...)
	return ciphertext, envelope, nil
}

func openRecord(key, envelope, associatedData []byte) ([]byte, error) {
	if len(envelope) < 12+16 {
		return nil, errors.New("envelope too short")
	}
	block, err := aes.NewCipher(key)
	if err != nil {
		return nil, err
	}
	gcm, err := cipher.NewGCMWithTagSize(block, 16)
	if err != nil {
		return nil, err
	}
	return gcm.Open(nil, envelope[:12], envelope[12:], associatedData)
}

func x25519Keypair(privateKey []byte) (*ecdh.PrivateKey, *ecdh.PublicKey, error) {
	priv, err := ecdh.X25519().NewPrivateKey(privateKey)
	if err != nil {
		return nil, nil, err
	}
	return priv, priv.PublicKey(), nil
}

func ed25519Keypair(seed []byte) (ed25519.PrivateKey, ed25519.PublicKey, error) {
	if len(seed) != ed25519.SeedSize {
		return nil, nil, fmt.Errorf("ed25519 seed length %d", len(seed))
	}
	priv := ed25519.NewKeyFromSeed(seed)
	pub, ok := priv.Public().(ed25519.PublicKey)
	if !ok {
		return nil, nil, errors.New("unexpected ed25519 public key type")
	}
	return priv, pub, nil
}

func signClientAuth(privateKey ed25519.PrivateKey, transcriptHash []byte) []byte {
	return ed25519.Sign(privateKey, append([]byte(clientAuthPrefix), transcriptHash...))
}

func signServerAuth(privateKey ed25519.PrivateKey, transcriptHash []byte) []byte {
	return ed25519.Sign(privateKey, append([]byte(serverAuthPrefix), transcriptHash...))
}

func verifyClientAuth(publicKey ed25519.PublicKey, transcriptHash, signature []byte) bool {
	return ed25519.Verify(publicKey, append([]byte(clientAuthPrefix), transcriptHash...), signature)
}

func verifyServerAuth(publicKey ed25519.PublicKey, transcriptHash, signature []byte) bool {
	return ed25519.Verify(publicKey, append([]byte(serverAuthPrefix), transcriptHash...), signature)
}

func allZero(value []byte) bool {
	var acc byte
	for _, b := range value {
		acc |= b
	}
	return acc == 0
}
