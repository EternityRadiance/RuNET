package stun

import "runet/internal/crypto"

func ed25519Sign(seed, msg []byte) ([]byte, error) { return crypto.SignEd25519(seed, msg) }

func ed25519Verify(pub, msg, sig []byte) bool { return crypto.VerifyEd25519(pub, msg, sig) }
