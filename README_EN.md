<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-light.png" />
    <img src="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-light.png" width="110" height="110" alt="Portal High Bitrate Icon" />
  </picture>
  <h1>Portal High Bitrate</h1>
  <p><strong>Unlock PS Portal LAN streaming bitrate limit (Docker Edition)</strong></p>

  <p><a href="https://hub.docker.com/r/rabbitspec/portal-high-bitrate"><img src="https://img.shields.io/docker/v/rabbitspec/portal-high-bitrate?sort=semver&label=Version&color=00B4D8&style=flat-square" alt="Version" /></a> <a href="https://hub.docker.com/r/rabbitspec/portal-high-bitrate"><img src="https://img.shields.io/badge/Docker%20Hub-rabbitspec%2Fportal--high--bitrate-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Hub" /></a> <img src="https://img.shields.io/badge/Platform-linux%2Famd64%20%7C%20linux%2Farm64-7209B7?style=flat-square" alt="Platform" /> <img src="https://img.shields.io/badge/License-GPL--3.0-2EC4B6?style=flat-square" alt="License: GPL-3.0" /> <a href="https://space.bilibili.com/7135720"><img src="https://img.shields.io/badge/Bilibili-汤圆__Lyric-FB7299?style=flat-square" alt="Bilibili" /></a></p>

  <p><a href="https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker/blob/main/README.md">简体中文</a> · <strong>English</strong></p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-light.jpg" />
    <img src="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-light.jpg" width="860" alt="Portal High Bitrate Banner" />
  </picture>
</p>

---

## Features

- **Unlock Streaming Bitrate**: Removes PS Portal's default ~15 Mbps LAN streaming cap and supports switching between `65 Mbps`, `100 Mbps`, and `200 Mbps` to reduce motion blur and block artifacts. No console jailbreak or hardware modification required.
- **Direct & Compatibility Modes**: Uses **Direct Mode** by default so video streams directly between PS5 and Portal after negotiation with zero relay overhead; also provides **Compatibility Mode** to relay sessions through the container NIC on routers where direct LAN redirection cannot complete handshake.
- **Automatic Session Tracking**: Waits in the background and applies the target bitrate on each connection; returns to standby automatically within seconds after disconnecting, even when PS5 stays awake.
- **Web Configuration**: Built-in web UI that automatically resolves and remembers `PS5` and `PS Portal` MAC addresses once their IPs are entered, with one-click bitrate and mode switching.
- **State Persistence**: Automatically saves device IPs, bitrate selection, and running state across NAS or router reboots.
- **Native C Engine & Auto Interface Selection**: Powered by a native C forwarding engine that automatically resolves the outbound interface from the routing table (supporting `ovs_eth0`, `br0`, `bond0`, and virtual bridges on Synology, ZSpace, and Unraid) and handles Linux 6.x NIC GRO/LRO coalescing issues automatically.
- **Built-in Connection Diagnostics & Debug Logging**: Includes a Connection Diagnostics panel with 6 read-only Environment Checks (routing, capabilities/guard, PS5 DDP/9295 probe, Portal MAC check, NIC GRO/MTU, IPv6 dual-stack) and a 6-step Connection Trace, plus one-click Copy Diagnostic Info (automatically hiding tokens and public IPs), automatic DHCP IP drift recovery, and optional Debug logging.
- **Scoped Interception & Auto Restore**: Only intercepts handshake traffic between PS5 and Portal while running, temporarily disables target NIC GRO/LRO offload only when needed, and automatically cleans up rules and restores NIC settings on stop or container exit without affecting other containers or LAN devices.

---

## Deployment

### 1. Docker Compose

```yaml
services:
  portal-high-bitrate:
    image: rabbitspec/portal-high-bitrate:latest
    container_name: Portal-High-Bitrate
    restart: unless-stopped
    network_mode: host
    privileged: true
    environment:
      TZ: Asia/Shanghai
      WEB_PORT: "23333"
    volumes:
      - ./data:/data
```

Start the container:

```bash
docker compose up -d
```

### 2. NAS Web UI

1. Pull `rabbitspec/portal-high-bitrate:latest` from the registry (if Docker Hub is unreachable, download and import the `.tar.gz` offline image artifact from [GitHub Actions](https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker/actions)).
2. Create a container named `Portal-High-Bitrate` and select **`host`** network mode.
3. Enable **Privileged Mode**, or grant **`NET_ADMIN`** and **`NET_RAW`** capabilities.
4. Mount a host folder to **`/data`** (read/write). The default port is `WEB_PORT=23333` (change via environment variables if the port is already in use).

---

## Usage

1. Ensure the Docker host, PS5 (or PS5 Pro), and PS Portal are on the same Layer-2 LAN (same VLAN), and disable **AP Isolation / Client Isolation** on your router. Wired Ethernet is recommended for PS5 and the Docker host.
2. Open `http://<host-ip>:23333` in a browser.
3. Enter **PS5 IP** and **PS Portal IP** and click **Save** (MAC addresses are resolved automatically, or filled in upon wake if PS Portal is asleep).
4. Choose a target bitrate (`65 Mbps` / `100 Mbps` / `200 Mbps`) and click **Start**. The status badge changes to **Auto Standby**, and this state is restored automatically after reboot.
5. If PS Portal is already streaming, disconnect and reconnect to PS5 once for the new bitrate to take effect.
6. If connection or bitrate enhancement fails, click **Diagnose** in the top bar to run Environment Checks; to trace the handshake, disconnect any active stream first, click **Start**, reconnect from PS Portal once, and use **Copy Diagnostic Info** if further troubleshooting is needed.

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WEB_PORT` | `23333` | Web UI port; set to `0` to disable the web server |
| `RELAY_MODE` | `direct` | Relay mode: `direct` (Direct Mode) or `compat` (Compatibility Mode) |
| `WEB_TOKEN` | Empty | Optional access token for the Web UI |
| `TZ` | `Asia/Shanghai` | Container timezone |
| `PORTAL_INTERFACE` | Empty | Auto-selected from the routing table by default; set to force a specific NIC on multi-homed hosts |
| `PORTAL_DISABLE_GRO` | `auto` | Linux 6.x NIC GRO/LRO offload policy: `auto` (disable only when needed and restore on exit), `always`, or `never` |

---

## Build from Source

```bash
git clone https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker.git
cd Portal-High-Bitrate-Docker

# Build image for current host architecture
./scripts/build-multiarch.sh local

# Build and export amd64 + arm64 offline tarballs to dist/
./scripts/build-multiarch.sh export
```

---

## Author & License

- **Author**: [Rabbit-Spec](https://github.com/Rabbit-Spec)
- **Bilibili**: [汤圆_Lyric](https://space.bilibili.com/7135720)
- **Other Platforms**: [ASUSWRT Router](https://github.com/Rabbit-Spec/Portal-High-Bitrate-ASUSGO) · [iStoreOS / OpenWrt](https://github.com/Rabbit-Spec/Portal-High-Bitrate-iStoreOS) · [macOS Standalone](https://github.com/Rabbit-Spec/Portal-High-Bitrate-macOS)
- **License**: Released under the GPL-3.0 License.
- **Protocol Acknowledgement**: The PS Portal handshake bitrate field concept was inspired by [atameric/ps5-portal-high-bitrate](https://github.com/atameric/ps5-portal-high-bitrate). The C forwarding engine, Docker packaging, and Web UI in this project are independent implementations with no code reused from upstream.
