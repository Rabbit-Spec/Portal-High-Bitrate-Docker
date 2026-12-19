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
- **Non-Intrusive Networking**: Running in `host` network mode does not modify global host forwarding settings and does not affect other containers or internet access on your NAS or router.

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

---

## Environment Variables

| Variable | Default | Description |
| :--- | :--- | :--- |
| `WEB_PORT` | `23333` | Web UI port; set to `0` to disable the web server |
| `RELAY_MODE` | `direct` | Relay mode: `direct` (Direct Mode) or `compat` (Compatibility Mode) |
| `WEB_TOKEN` | Empty | Optional access token for the Web UI |
| `TZ` | `Asia/Shanghai` | Container timezone |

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
- **Main Project**: [Rabbit-Spec/SysPulse-macOS](https://github.com/Rabbit-Spec/SysPulse-macOS)
- **License**: Released under the GPL-3.0 License.
- **Protocol Reference**: [atameric/ps5-portal-high-bitrate](https://github.com/atameric/ps5-portal-high-bitrate)
