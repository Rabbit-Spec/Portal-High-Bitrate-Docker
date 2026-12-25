# syntax=docker/dockerfile:1
# ==============================================================================
# Portal High Bitrate
# 多架构镜像 (支持 linux/amd64, linux/arm64)
# ==============================================================================

FROM alpine:3.20 AS builder

RUN apk add --no-cache build-base linux-headers

WORKDIR /src
COPY engine/ /src/engine/

RUN mkdir -p /out && \
    gcc -std=gnu11 -O2 -Wall -Wextra -s \
        -DPORTAL_ROLE_BYPASS \
        /src/engine/portal_engine.c \
        -o /out/portal_engine && \
    chmod 0755 /out/portal_engine

# ==============================================================================
FROM alpine:3.20

ARG APP_VERSION=0.0.0
ARG BUILD_REV=unknown

LABEL org.opencontainers.image.title="Portal High Bitrate" \
      org.opencontainers.image.version="${APP_VERSION}" \
      org.opencontainers.image.revision="${BUILD_REV}" \
      org.opencontainers.image.description="PS Portal 串流码率增强容器" \
      org.opencontainers.image.licenses="GPL-3.0" \
      org.opencontainers.image.source="https://github.com/Rabbit-Spec/Portal-High-Bitrate-Docker" \
      net.unraid.docker.icon="https://raw.githubusercontent.com/Rabbit-Spec/Portal-High-Bitrate-Docker/main/app/static/icon.png"

RUN apk add --no-cache \
    python3 \
    iproute2 \
    iputils-ping \
    ethtool \
    nftables \
    iptables \
    iptables-legacy \
    tzdata \
    && rm -rf /var/cache/apk/*

ENV TZ=Asia/Shanghai \
    WEB_PORT=23333

COPY --from=builder /out/portal_engine /usr/local/bin/portal_engine
COPY VERSION /opt/syspulse-portal/VERSION
COPY app/ /opt/syspulse-portal/app/
COPY manifest.json /opt/syspulse-portal/manifest.json
COPY scripts/entrypoint.sh /usr/local/bin/entrypoint.sh

RUN python3 -c "import json,pathlib,re; v=pathlib.Path('/opt/syspulse-portal/VERSION').read_text(encoding='utf-8').strip(); assert re.fullmatch(r'\d+\.\d+\.\d+', v), f'Invalid VERSION: {v}'; p=pathlib.Path('/opt/syspulse-portal/manifest.json'); d=json.loads(p.read_text(encoding='utf-8')); d['version']=v; p.write_text(json.dumps(d, ensure_ascii=False, indent=2)+'\n', encoding='utf-8')" && \
    chmod 0755 /usr/local/bin/portal_engine /usr/local/bin/entrypoint.sh /opt/syspulse-portal/app/portal_manager.py && \
    mkdir -p /data /data/logs /var/run/syspulse-portal

VOLUME ["/data"]
EXPOSE 23333

HEALTHCHECK --interval=30s --timeout=5s --start-period=8s --retries=3 \
    CMD python3 -c "import os,socket; p=int(os.environ.get('WEB_PORT','23333')); p<=0 or socket.create_connection(('127.0.0.1',p),2).close()"

STOPSIGNAL SIGTERM
ENTRYPOINT ["/usr/local/bin/entrypoint.sh"]
