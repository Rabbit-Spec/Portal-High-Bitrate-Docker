<div align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-dark.png" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-light.png" />
    <img src="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/readme-icon-light.png" width="110" height="110" alt="Portal High Bitrate Icon" />
  </picture>
  <h1>Portal High Bitrate</h1>
  <p><strong>解锁 PS Portal 局域网串流码率上限（Docker 容器版）</strong></p>

  <p><a href="https://hub.docker.com/r/rabbitspec/portal-high-bitrate"><img src="https://img.shields.io/docker/v/rabbitspec/portal-high-bitrate?sort=semver&label=Version&color=00B4D8&style=flat-square" alt="Version" /></a> <a href="https://hub.docker.com/r/rabbitspec/portal-high-bitrate"><img src="https://img.shields.io/badge/Docker%20Hub-rabbitspec%2Fportal--high--bitrate-2496ED?style=flat-square&logo=docker&logoColor=white" alt="Docker Hub" /></a> <img src="https://img.shields.io/badge/Platform-linux%2Famd64%20%7C%20linux%2Farm64-7209B7?style=flat-square" alt="Platform" /> <img src="https://img.shields.io/badge/License-GPL--3.0-2EC4B6?style=flat-square" alt="License: GPL-3.0" /> <a href="https://space.bilibili.com/7135720"><img src="https://img.shields.io/badge/Bilibili-汤圆__Lyric-FB7299?style=flat-square" alt="Bilibili" /></a></p>

  <p><strong>简体中文</strong> · <a href="https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker/blob/main/README_EN.md">English</a></p>
</div>

<p align="center">
  <picture>
    <source media="(prefers-color-scheme: dark)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-dark.jpg" />
    <source media="(prefers-color-scheme: light)" srcset="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-light.jpg" />
    <img src="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/docs/banner-light.jpg" width="860" alt="Portal High Bitrate Banner" />
  </picture>
</p>

---

## 功能说明

- **解锁串流码率上限**：突破 PS Portal 默认约 15 Mbps 的局域网串流码率限制，支持 `65 Mbps`、`100 Mbps`、`200 Mbps` 三档码率切换，改善画面模糊与运动色块，无需破解设备或改动硬件。
- **双运行模式切换**：默认采用 **直连模式**，高码率协商完成后画面直接在 PS5 与 Portal 之间传输，零中转开销；同时提供 **兼容模式**，通过容器单网卡代转串流会话，适配开启局域网隔离防护或直连模式无法握手的路由器。
- **连接与断流自动感知**：开启后在后台待命，PS Portal 连接 PS5 时自动生效；即使 PS5 保持开机不休眠，断开串流后也会在数秒内自动回落至待命状态，下次重连继续自动生效。
- **网页可视化配置**：内置网页管理界面，填写 `PS5` 与 `PS Portal` IP 后自动解析并记忆设备 MAC 地址，支持一键切换码率与运行模式。
- **状态自动记忆**：自动保存设备 IP、码率档位与运行状态，NAS 或软路由重启后自动恢复，无需重复开启。
- **不影响原有网络**：以 `host` 网络模式运行时不修改宿主机全局网络设置，不影响 NAS 或软路由上的其他容器与正常上网。

---

## 部署与安装

### 1. Docker Compose 部署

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

启动容器：

```bash
docker compose up -d
```

### 2. NAS 图形界面部署

1. 在镜像仓库拉取 `rabbitspec/portal-high-bitrate:latest`（无法直连 Docker Hub 时，可在 [GitHub Actions](https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker/actions) 下载对应架构的 `.tar.gz` 离线镜像包导入）。
2. 创建容器，名称填 `Portal-High-Bitrate`，网络模式选择 **`host`**。
3. 开启 **「特权模式（Privileged）」**，或在能力配置中勾选 **`NET_ADMIN`** 与 **`NET_RAW`**。
4. 将宿主机新建目录映射至容器路径 **`/data`**（读写），默认端口 `WEB_PORT=23333`（端口占用时可在环境变量中修改）。

---

## 使用说明

1. 确保运行容器的宿主机、PS5（或 PS5 Pro）与 PS Portal 处于同一二层局域网（同一 VLAN），并在路由器中关闭 **AP 隔离 / 客户端隔离**（建议 PS5 与宿主机使用有线网络连接）。
2. 浏览器访问 `http://宿主机IP:23333` 打开管理页面。
3. 填入 **PS5 IP** 与 **PS Portal IP** 并点击 **「保存配置」**（自动识别并记录设备 MAC；若 PS Portal 处于休眠，唤醒连接时自动补全）。
4. 选择目标码率（`65 Mbps` / `100 Mbps` / `200 Mbps`），首次配置完成后点击顶部 **「启动」**，状态变为 **`自动待命中`**；后续容器或宿主机重启会自动恢复运行状态。
5. 若 PS Portal 当前已在串流中，断开并重新连接 PS5 后新码率生效。

---

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `WEB_PORT` | `23333` | Web 控制台监听端口；设为 `0` 关闭网页端 |
| `RELAY_MODE` | `direct` | 运行模式：`direct`（直连模式）或 `compat`（兼容模式） |
| `WEB_TOKEN` | 空 | 可选控制台访问令牌 |
| `TZ` | `Asia/Shanghai` | 容器日志时区 |

---

## 从源码编译

```bash
git clone https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker.git
cd Portal-High-Bitrate-Docker

# 构建当前主机架构镜像
./scripts/build-multiarch.sh local

# 编译并导出 amd64 + arm64 离线镜像包（输出至 dist/ 目录）
./scripts/build-multiarch.sh export
```

---

## 作者与开源协议

- **作者**：[Rabbit-Spec](https://github.com/Rabbit-Spec)
- **Bilibili 频道**：[汤圆_Lyric](https://space.bilibili.com/7135720)
- **关联主项目**：[Rabbit-Spec/SysPulse-macOS](https://github.com/Rabbit-Spec/SysPulse-macOS)
- **开源协议**：本项目基于 GPL-3.0 协议开源。
- **协议参考**：[atameric/ps5-portal-high-bitrate](https://github.com/atameric/ps5-portal-high-bitrate)
