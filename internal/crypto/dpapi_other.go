//go:build !windows

package crypto

import "errors"

var errDPAPIUnsupported = errors.New("dpapi: only supported on Windows")

// ProtectDPAPI is a stub on non-Windows platforms.
func ProtectDPAPI([]byte) ([]byte, error) { return nil, errDPAPIUnsupported }

// UnprotectDPAPI is a stub on non-Windows platforms.
func UnprotectDPAPI([]byte) ([]byte, error) { return nil, errDPAPIUnsupported }

// ZeroBytes overwrites b with zeros.
func ZeroBytes(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
