<div align="center">
  <img src=".github/docs/logo.svg" width="112" height="112" alt="NATFwd logo">
  <h1>NATFwd</h1>
  <p><strong>Direct peer-to-peer NAT traversal, hole punching, and multi-WAN port forwarding in a single binary.</strong></p>
  <p>
    <a href="#highlights">Highlights</a> ·
    <a href="#how-it-works">How It Works</a> ·
    <a href="#quick-start">Quick Start</a> ·
    <a href="#multi-wan--recipes">Multi-WAN &amp; Recipes</a> ·
    <a href="#cli-commands">CLI</a> ·
    <a href="examples/">Examples</a>
  </p>
</div>

---

**NATFwd** builds direct, low-latency peer-to-peer tunnels between machines behind NATs and firewalls. Exchange public keys between two peers, and NATFwd handles address discovery, UDP and simultaneous-open TCP hole punching, multi-WAN link scheduling, and peer relay routing behind the scenes.

Forward TCP and UDP services directly—**SSH**, **HTTP/HTTPS**, databases, **WireGuard**, **QUIC**, game servers, or real-time media—so your traffic travels peer-to-peer at native link speed without detouring through a central proxy.

<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset=".github/docs/overview-dark.png">
    <source media="(prefers-color-scheme: light)" srcset=".github/docs/overview-light.png">
    <img alt="NATFwd peer-to-peer connection overview" src=".github/docs/overview-light.png" width="760">
  </picture>
</div>

---

## Highlights

- **Direct Peer-to-Peer** — Establishes direct UDP and simultaneous-open TCP paths across NATs and CGNAT, with automatic peer-transit routing behind strict symmetric NATs and seamless promotion back to direct links when conditions clear.
- **Multi-WAN Bonding** — Combine fiber, 5G, and backup connections on the same session with per-peer outbound scheduling: failover, lowest-latency selection, weighted splitting, per-flow balancing, or packet duplication.
- **Blends Into Everyday Traffic** — Optional `stun`, `http`, and `tls` profiles disguise handshakes and streams so connections pass cleanly through restrictive campus, corporate, or carrier networks.
- **Zero-Trust Rendezvous** — Every node is identified solely by its public key. Rendezvous Hubs only introduce endpoints—they cannot impersonate peers and never see or carry your payload traffic.
- **Hub-less Static & Peer Transit** — Peers with a static public IP connect directly with no Hub at all, and can serve as private single- or multi-hop relays for devices behind tough NATs.
- **One Static Binary** — Hub, peer node, NAT diagnostics, link benchmark, and key management all ship in one dependency-free executable across Linux, Windows, and macOS.

---

## How It Works

There is no separate "server" or "client" program in NATFwd. Direction belongs to each forwarding rule rather than the host:

1. **NAT-to-NAT Hole Punching** — Peers register with a lightweight Hub to learn each other's external addresses, punch directly across cone NATs or CGNAT over UDP and simultaneous-open TCP, and forward configured ports peer-to-peer.
2. **Static Public IP & Peer Transit** — Any peer with a public `endpoints` address accepts connections in 1 RTT without a Hub. Peers that cannot punch directly (such as dual random symmetric NATs) can route through a permitted mutual peer via `via = ["peer-name"]` or `via = ["*"]`.
3. **Hitless Tiered Routing** — When multiple path tiers are configured (for example, direct links in Tier 1 and peer transit in Tier 2), NATFwd connects immediately over whichever tier is reachable and promotes hitlessly to direct paths in the background.

---

## Quick Start

### 1. Install

Download a prebuilt archive for Linux, Windows, or macOS from [Releases](https://github.com/hyunel/natfwd/releases), pull the multi-arch container image, or build from source:

```sh
# Container (linux/amd64, linux/arm64)
docker pull ghcr.io/hyunel/natfwd:latest
alias natfwd='docker run --rm -v "$PWD:/etc/natfwd" -w /etc/natfwd --network host ghcr.io/hyunel/natfwd:latest'

# Or build from source
go build -o natfwd ./cmd/natfwd
```

<details>
<summary>Cross-compile for Linux, Windows, or macOS</summary>

```sh
GOOS=linux   GOARCH=amd64 go build -o natfwd-linux-amd64  ./cmd/natfwd
GOOS=linux   GOARCH=arm64 go build -o natfwd-linux-arm64  ./cmd/natfwd
GOOS=windows GOARCH=amd64 go build -o natfwd.exe          ./cmd/natfwd
GOOS=darwin  GOARCH=arm64 go build -o natfwd-darwin-arm64 ./cmd/natfwd
```

</details>

### 2. Generate Keys

Generate a keypair on your Hub (if using one) and on each peer. Private keys stay on the host that generated them; only the printed `public` key is shared.

```sh
natfwd keygen --out hub.key
natfwd keygen --out node-a.key
natfwd keygen --out node-b.key
```

### 3. Start a Rendezvous Hub

Run `hub` on a small host with a public IP, and open **both UDP and TCP** on its bound ports:

```toml
# hub.toml
[hub]
bind = ["[::]:10000", "[::]:10001"]
key_file = "hub.key"
```

```sh
natfwd hub -c hub.toml
```

> **Have a static IP on one of your peers?** You can skip running a Hub altogether—see [Multi-WAN & Recipes](#multi-wan--recipes) below.

### 4. Connect Two Peers

Forward local ports on **Node A** to services on **Node B**:

```toml
# node-a.toml
[node]
name = "laptop"
key_file = "node-a.key"

[[hub]]
addrs = ["203.0.113.10:10000", "203.0.113.10:10001"]
pubkey = "<HUB_PUBLIC_KEY>"

[[peer]]
name = "homelab"
pubkey = "<NODE_B_PUBLIC_KEY>"

  [[peer.forward]]
  name = "wireguard"
  proto = "udp"
  listen = "127.0.0.1:51820"
  target = "127.0.0.1:51820"

  [[peer.forward]]
  name = "ssh"
  proto = "tcp"
  listen = "127.0.0.1:2222"
  target = "127.0.0.1:22"
```

```toml
# node-b.toml
[node]
name = "homelab"
key_file = "node-b.key"

[[hub]]
addrs = ["203.0.113.10:10000", "203.0.113.10:10001"]
pubkey = "<HUB_PUBLIC_KEY>"

[[peer]]
name = "laptop"
pubkey = "<NODE_A_PUBLIC_KEY>"
allow = ["127.0.0.1:51820/udp", "127.0.0.1:22/tcp"]
```

Start both peers:

```sh
natfwd node -c node-b.toml
natfwd node -c node-a.toml --status-every 5s
```

<details>
<summary>Deploy with Docker Compose</summary>

On Linux, `network_mode: host` lets NATFwd punch directly from host interfaces and reach `127.0.0.1` targets without container NAT:

```yaml
# compose.yaml (use ["hub", "-c", "hub.toml"] on a rendezvous hub host)
services:
  natfwd:
    image: ghcr.io/hyunel/natfwd:latest
    command: ["node", "-c", "node-a.toml"]
    network_mode: host
    working_dir: /etc/natfwd
    volumes:
      - ./:/etc/natfwd
    restart: unless-stopped
```

```sh
docker compose run --rm natfwd keygen --out node-a.key  # generate keypair
docker compose up -d                                    # start after editing node-a.toml
```

</details>

### 5. Diagnose & Benchmark

Inspect local NAT mapping and firewall filtering before deployment, or benchmark live RTT, jitter, and throughput to any peer:

```sh
natfwd diag -c node-a.toml
natfwd bench -c node-a.toml --peer homelab --duration 5s
```

---

## Multi-WAN & Recipes

Each peer schedules its own outbound traffic independently—both ends do not need to use the same mode:

- **`failover`** *(default)* — Uses the highest-priority healthy path while keeping standby links warm for instant switchover.
- **`lowest-latency`** — Continuously measures RTT and jitter across links, migrating automatically to the fastest path.
- **`weighted`** — Distributes traffic across active paths in proportion to configured `weight` values.
- **`per-flow`** — Pins each local client session or stream to a consistent WAN link.
- **`redundant`** — Duplicates datagrams across 2–4 active paths and deduplicates automatically on arrival to absorb packet loss and link cuts.

### Disguised Profiles for Restrictive Networks

Apply protocol disguise profiles (`stun`, `http`, `tls`) so connections blend cleanly into standard network traffic:

```toml
[[peer]]
name = "office"
pubkey = "<OFFICE_PUBLIC_KEY>"
paths = [
  { transport = "udp", obfuscate = "stun" },
  { transport = "tcp", obfuscate = "tls", host = "cdn.example.com:443" },
]
```

### Bond Fiber + 5G Links

Bind multiple local interfaces and select any scheduling mode:

```toml
[wan]
binds = ["192.168.1.10:0", "192.168.2.10:0"]

[[peer]]
name = "studio"
pubkey = "<STUDIO_PUBLIC_KEY>"
multipath = "redundant"
redundant_paths = 2
paths = [
  { transport = "udp", bind = "192.168.1.10:0", obfuscate = "stun", priority = 1 },
  { transport = "udp", bind = "192.168.2.10:0", obfuscate = "stun", priority = 1 },
]
```

### Hub-less Static Cloud Peer & Peer Transit

Connect directly to a cloud node via `endpoints` without any `[[hub]]`, and use it as a Tier-2 transit hop when two NATted peers cannot punch directly:

```toml
[[peer]]
name = "cloud-edge"
pubkey = "<CLOUD_PUBLIC_KEY>"
endpoints = ["198.51.100.20:4433"]
allow = ["none"]
paths = [{ transport = "udp", obfuscate = "stun" }]

[[peer]]
name = "roaming-peer"
pubkey = "<ROAMING_PUBLIC_KEY>"
paths = [
  { transport = "udp", obfuscate = "stun", priority = 1 },
  { transport = "tcp", obfuscate = "tls", host = "edge.example.com:443", priority = 1 },
  { via = ["cloud-edge"], priority = 2 }, # or via = ["*"]
]
```

On `cloud-edge`, permit the peers it may relay between (`allow = ["roaming-peer", "laptop"]` or `allow = ["peer:*"]`).

---

## CLI Commands

- **`natfwd node -c <file>`** — Connect to configured peers and forward configured ports (`server` and `client` aliases supported).
- **`natfwd hub -c <file>`** — Run a lightweight public rendezvous and address-reflection server.
- **`natfwd diag -c <file>`** — Classify local NAT mapping and filtering behavior before deployment.
- **`natfwd bench -c <file> --peer <name>`** — Measure end-to-end RTT, jitter, packet loss, and upload/download throughput.
- **`natfwd keygen [--out <file>]`** — Generate a new identity keypair.
- **`natfwd pubkey -c <file>`** — Print the public key for an existing key file or node configuration.

Complete annotated sample configurations are available in [`examples/`](examples/).
