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
- **纯 C 原生引擎与多网口自适应**：底层采用纯 C 转发引擎，启动时按路由表自动识别实际出接口（适配群晖、极空间、Unraid 开启虚拟机后的 `ovs_eth0`、`br0`、`bond0` 等多网口与虚拟网桥），并在 Linux 6.x 宿主机自动处理网卡 GRO/LRO 合包兼容问题。
- **内置连接诊断与 Debug 日志**：内置「连接诊断」面板，提供 6 项基础环境检查（路由拓扑、权限与护栏、PS5 远程游玩验活、Portal MAC 校验、网卡 GRO/MTU、IPv6 双栈预警）与 6 步连接过程诊断，可一键复制已隐藏令牌与公网 IP 的诊断信息；同时支持 DHCP 导致 IP 变动时的自动纠偏，并可开启 Debug 日志辅助排错。
- **局部引导，自动还原**：仅在运行期间对 PS5 与 Portal 之间的握手流量做局部引导，必要时临时关闭目标网卡 GRO/LRO 合包特性；停止服务或容器退出时自动清理规则并还原，不影响其他容器与设备正常上网。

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
6. 如遇无法连接或高码率未生效，可点击页面顶部 **「连接诊断」** 进行基础环境检查；如需跟踪握手卡点，请先断开当前串流，点击 **「开始诊断」** 后在 PS Portal 重新连接一次 PS5，并可通过 **「复制诊断信息」** 导出排错报告。

---

## 环境变量

| 变量名 | 默认值 | 说明 |
| :--- | :--- | :--- |
| `WEB_PORT` | `23333` | Web 控制台监听端口；设为 `0` 关闭网页端 |
| `RELAY_MODE` | `direct` | 运行模式：`direct`（直连模式）或 `compat`（兼容模式） |
| `WEB_TOKEN` | 空 | 可选控制台访问令牌 |
| `TZ` | `Asia/Shanghai` | 容器日志时区 |
| `PORTAL_INTERFACE` | 空 | 默认按路由表自动选择出接口；多网口环境需强制指定网卡时填写 |
| `PORTAL_DISABLE_GRO` | `auto` | Linux 6.x 网卡 GRO/LRO 临时关闭策略：`auto`（按需自动关闭并还原）、`always` 或 `never` |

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
- **Bilibili**：[汤圆_Lyric](https://space.bilibili.com/7135720)
- **其他平台版本**：[ASUSWRT 路由器](https://github.com/Rabbit-Spec/Portal-High-Bitrate-ASUSGO) · [iStoreOS / OpenWrt](https://github.com/Rabbit-Spec/Portal-High-Bitrate-iStoreOS) · [macOS 独立版](https://github.com/Rabbit-Spec/Portal-High-Bitrate-macOS)
- **开源协议**：本项目基于 GPL-3.0 协议开源。
- **协议致谢**：PS Portal 握手阶段码率字段原理受 [atameric/ps5-portal-high-bitrate](https://github.com/atameric/ps5-portal-high-bitrate) 启发；本项目的底层 C 转发引擎与 Docker 容器及 Web 控制台均为独立实现，未复用上游代码。
