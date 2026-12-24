// A WireGuard server for the interoperability tests. It runs the official implementation on a network
// stack in memory, which answers pings, so it needs no privileges and does not touch the system's network.
package main

import (
	"crypto/ecdh"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"flag"
	"fmt"
	"io"
	"log"
	"net/netip"
	"os"
	"strings"

	"golang.zx2c4.com/wireguard/conn"
	"golang.zx2c4.com/wireguard/device"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

func main() {
	usePresharedKey := flag.Bool("psk", false, "require a preshared key")
	flag.Parse()

	serverKey, clientKey := newKey(), newKey()
	presharedKey := make([]byte, 32)
	if *usePresharedKey {
		rand.Read(presharedKey)
	}

	tun, _, err := netstack.CreateNetTUN(
		[]netip.Addr{netip.MustParseAddr("10.9.0.1"), netip.MustParseAddr("fd09::1")}, nil, 1420)
	check(err)
	server := device.NewDevice(tun, conn.NewDefaultBind(), device.NewLogger(device.LogLevelError, "server: "))
	check(server.IpcSet(fmt.Sprintf(
		"private_key=%x\nlisten_port=0\npublic_key=%x\npreshared_key=%x\nallowed_ip=10.9.0.2/32\nallowed_ip=fd09::2/128\n",
		serverKey.Bytes(), clientKey.PublicKey().Bytes(), presharedKey)))
	check(server.Up())

	state, err := server.IpcGet()
	check(err)
	var port int
	for _, line := range strings.Split(state, "\n") {
		fmt.Sscanf(line, "listen_port=%d", &port)
	}
	json.NewEncoder(os.Stdout).Encode(map[string]any{
		"port":            port,
		"clientKey":       hex.EncodeToString(clientKey.Bytes()),
		"serverPublicKey": hex.EncodeToString(serverKey.PublicKey().Bytes()),
		"presharedKey":    hex.EncodeToString(presharedKey),
	})

	// The test closes the input when it is done.
	io.Copy(io.Discard, os.Stdin)
	server.Close()
}

func newKey() *ecdh.PrivateKey {
	key, err := ecdh.X25519().GenerateKey(rand.Reader)
	check(err)
	return key
}

func check(err error) {
	if err != nil {
		log.Fatal(err)
	}
}
