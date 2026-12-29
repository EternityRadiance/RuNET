// Command app is the RuNET Windows desktop application: a direct P2P UDP
// tunnel that gives games and apps a shared "local network" without a VPN
// driver, with a native Win32 GUI, challenge-response authentication and
// end-to-end ChaCha20-Poly1305 encryption.
package main

import (
	"os"

	"runet/internal/ui"
)

func main() {
	os.Exit(ui.Run())
}
