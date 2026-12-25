#!/usr/bin/env bash
set -euo pipefail

# ==============================================================================
# Portal High Bitrate 多架构镜像构建与离线包 (.tar.gz) 导出脚本
# 用法：
#   ./scripts/build-multiarch.sh local                 # 构建当前主机架构镜像
#   ./scripts/build-multiarch.sh export                # 导出 amd64 与 arm64 离线镜像包
#   ./scripts/build-multiarch.sh push <image_repo>     # 构建并推送双架构镜像
# ==============================================================================

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
cd "${ROOT_DIR}"

VERSION_FILE="${ROOT_DIR}/VERSION"
if [ -z "${VERSION:-}" ]; then
    if [ ! -f "${VERSION_FILE}" ]; then
        echo "[错误] 缺少 VERSION 文件: ${VERSION_FILE}" >&2
        exit 1
    fi
    VERSION="$(tr -d '[:space:]' < "${VERSION_FILE}")"
fi
if ! [[ "${VERSION}" =~ ^[0-9]+\.[0-9]+\.[0-9]+$ ]]; then
    echo "[错误] VERSION 格式不合规: '${VERSION}'（仅允许纯三段数字 X.Y.Z）" >&2
    exit 1
fi
BUILD_REV="$(git rev-parse --short HEAD 2>/dev/null || echo unknown)"
IMAGE_NAME="portal-high-bitrate"
MODE="${1:-export}"
TARGET_REPO="${2:-rabbitspec/${IMAGE_NAME}}"

ensure_builder() {
    if ! docker buildx inspect syspulse-builder >/dev/null 2>&1; then
        docker buildx create --name syspulse-builder --use
    else
        docker buildx use syspulse-builder
    fi
}

case "${MODE}" in
    local)
        echo "[构建] 正在构建当前架构镜像 ${IMAGE_NAME}:${VERSION} ..."
        docker build \
            --build-arg "APP_VERSION=${VERSION}" \
            --build-arg "BUILD_REV=${BUILD_REV}" \
            -t "${IMAGE_NAME}:${VERSION}" \
            -t "${IMAGE_NAME}:latest" \
            .
        echo "[完成] 镜像已加载至本机：${IMAGE_NAME}:${VERSION}"
        ;;
    export)
        ensure_builder
        mkdir -p "${ROOT_DIR}/dist"
        for ARCH in amd64 arm64; do
            OUT_TAR="${ROOT_DIR}/dist/${IMAGE_NAME}-v${VERSION}-linux-${ARCH}.tar"
            echo "[构建] 正在编译 linux/${ARCH} 离线镜像包 ..."
            docker buildx build \
                --platform "linux/${ARCH}" \
                --build-arg "APP_VERSION=${VERSION}" \
                --build-arg "BUILD_REV=${BUILD_REV}" \
                -t "${IMAGE_NAME}:${VERSION}" \
                -t "${IMAGE_NAME}:latest" \
                --output "type=docker,dest=${OUT_TAR}" \
                .
            gzip -f "${OUT_TAR}"
            echo "[输出] ${OUT_TAR}.gz"
        done
        echo "[完成] 双架构离线包已输出至 dist/ 目录"
        ;;
    push)
        ensure_builder
        echo "[推送] 正在构建并推送 linux/amd64,linux/arm64 -> ${TARGET_REPO}:${VERSION} ..."
        docker buildx build \
            --platform linux/amd64,linux/arm64 \
            --build-arg "APP_VERSION=${VERSION}" \
            --build-arg "BUILD_REV=${BUILD_REV}" \
            -t "${TARGET_REPO}:${VERSION}" \
            -t "${TARGET_REPO}:latest" \
            --push \
            .
        echo "[完成] 双架构镜像已推送至 ${TARGET_REPO}:${VERSION}"
        ;;
    *)
        echo "用法: $0 [local|export|push <repo/image>]"
        exit 1
        ;;
esac
