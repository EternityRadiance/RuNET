package stun

import (
	"crypto/rand"
	"fmt"
	"io"
)

func randomTxID() ([12]byte, error) {
	var id [12]byte
	if _, err := io.ReadFull(rand.Reader, id[:]); err != nil {
		return id, fmt.Errorf("stun: txid: %w", err)
	}
	return id, nil
}
