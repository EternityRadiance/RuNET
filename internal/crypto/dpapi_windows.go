//go:build windows

package crypto

import (
	"errors"
	"fmt"
	"runtime"
	"unsafe"

	"golang.org/x/sys/windows"
)

// dpapiEntropy is mixed into DPAPI protection in addition to the per-user
// master key. It binds config.dat to this application as well as this
// Windows account and machine.
var dpapiEntropy = []byte("mc-p2p/config.dat/v1")

func dataBlob(b []byte) windows.DataBlob {
	if len(b) == 0 {
		return windows.DataBlob{}
	}
	return windows.DataBlob{Size: uint32(len(b)), Data: &b[0]}
}

// ProtectDPAPI encrypts plaintext with Windows DPAPI (current user scope).
// The blob can only be decrypted by the same Windows user on the same machine.
func ProtectDPAPI(plaintext []byte) ([]byte, error) {
	return protectDPAPIWithEntropy(plaintext, dpapiEntropy)
}

func protectDPAPIWithEntropy(plaintext, entropy []byte) ([]byte, error) {
	if len(plaintext) == 0 {
		return nil, errors.New("dpapi: empty plaintext")
	}
	in := dataBlob(plaintext)
	ent := dataBlob(entropy)
	var out windows.DataBlob
	err := windows.CryptProtectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	runtime.KeepAlive(plaintext)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("dpapi: CryptProtectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:errcheck
	if out.Data == nil || out.Size == 0 {
		return nil, errors.New("dpapi: empty protected blob")
	}
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}

// UnprotectDPAPI decrypts a blob produced by ProtectDPAPI.
func UnprotectDPAPI(blob []byte) ([]byte, error) {
	return unprotectDPAPIWithEntropy(blob, dpapiEntropy)
}

func unprotectDPAPIWithEntropy(blob, entropy []byte) ([]byte, error) {
	if len(blob) == 0 {
		return nil, errors.New("dpapi: empty blob")
	}
	in := dataBlob(blob)
	ent := dataBlob(entropy)
	var out windows.DataBlob
	err := windows.CryptUnprotectData(&in, nil, &ent, 0, nil, windows.CRYPTPROTECT_UI_FORBIDDEN, &out)
	runtime.KeepAlive(blob)
	runtime.KeepAlive(entropy)
	if err != nil {
		return nil, fmt.Errorf("dpapi: CryptUnprotectData: %w", err)
	}
	defer windows.LocalFree(windows.Handle(unsafe.Pointer(out.Data))) //nolint:errcheck
	if out.Data == nil || out.Size == 0 {
		return nil, errors.New("dpapi: empty decrypted data")
	}
	res := make([]byte, out.Size)
	copy(res, unsafe.Slice(out.Data, out.Size))
	return res, nil
}

// ZeroBytes overwrites b with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
