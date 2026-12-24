# Culvert

An unofficial client for the WireGuard protocol, written in Swift. It uses only Apple's frameworks and is meant for packet tunnel providers on macOS and iOS.

> [!WARNING]
> Culvert is experimental and has not been audited. The handshake, BLAKE2s and HChaCha20 are implemented here. Curve25519 and ChaCha20-Poly1305 come from CryptoKit.

## What it does

- Handshakes, key rotation, replay protection, cookies and keepalives, as described in the [WireGuard paper](https://www.wireguard.com/papers/wireguard.pdf)
- IPv4 and IPv6, inside the tunnel and towards the server
- Preshared keys
- Reconnects when the network changes

## What it does not do

- Several peers: a tunnel has one server. It passes on every packet the server sends, without a list of allowed IPs.
- Act as a server
- Configure addresses, routes or DNS, look up hostnames, or read `wg-quick` files

Its speed has not been compared with other implementations.

## Installation

```swift
.package(url: "https://github.com/ptaru/Culvert.git", .upToNextMinor(from: "0.1.0"))
```

It needs macOS 13 or iOS 16. So far it has only been used on macOS.

## Usage

```swift
import Culvert
import NetworkExtension

final class PacketTunnelProvider: NEPacketTunnelProvider, @unchecked Sendable {
    private var tunnel: Tunnel?

    override func startTunnel(options: [String: NSObject]? = nil) async throws {
        var configuration = Tunnel.Configuration(
            privateKey: try .init(rawRepresentation: privateKey),
            peerPublicKey: try .init(rawRepresentation: serverPublicKey),
            host: "192.0.2.1", // An IP address, not a hostname
            port: 51820
        )
        configuration.maxPacketSize = 1420 // The same as the MTU in the network settings

        let tunnel = try Tunnel(configuration: configuration) { [weak self] packets, protocols in
            self?.packetFlow.writePackets(packets, withProtocols: protocols)
        }
        try await setTunnelNetworkSettings(networkSettings)
        self.tunnel = tunnel
        tunnel.start()
        readPackets(for: tunnel)
    }

    override func stopTunnel(with reason: NEProviderStopReason) async {
        await tunnel?.stop()
        tunnel = nil
    }

    override func wake() {
        tunnel?.resume()
    }

    private func readPackets(for tunnel: Tunnel) {
        packetFlow.readPackets { [weak self, weak tunnel] packets, _ in
            tunnel?.send(packets) { [weak self, weak tunnel] in
                if let self, let tunnel {
                    self.readPackets(for: tunnel)
                }
            }
        }
    }
}
```

`start` returns before the server answered. `statistics()` tells whether anything was received.

## Design

`Peer` is the protocol without any I/O: it takes packets, datagrams and the time, and returns what to send. Its tests therefore need no network and no waiting. `Tunnel` runs it on a UDP socket.

## Tests

```bash
swift test
```

This skips the tests against the official implementation, [wireguard-go](https://git.zx2c4.com/wireguard-go/about/), as they need Go to build a server. It runs locally and needs no privileges:

```bash
go build -C Interoperability -o culvert-test-server .
CULVERT_TEST_SERVER="$PWD/Interoperability/culvert-test-server" swift test
```

Set `CULVERT_LONG_TESTS=1` as well for a test of more than 3 minutes that covers the renewal of keys.

## Licence

MIT, see [LICENSE](LICENSE).

WireGuard is a registered trademark of Jason A. Donenfeld. This project is not affiliated with or endorsed by the WireGuard project.
