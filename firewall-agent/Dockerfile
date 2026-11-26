FROM golang:1.22-alpine AS builder

WORKDIR /src
COPY go.mod ./
COPY cmd/ ./cmd/
COPY internal/ ./internal/

RUN CGO_ENABLED=0 GOOS=linux go build -trimpath -ldflags="-s -w" -o /out/firewall-agent ./cmd/firewall-agent

FROM alpine:3.20

RUN apk add --no-cache nftables wget \
    && addgroup -g 10001 -S fwagent \
    && adduser -u 10001 -S -G fwagent -H -s /sbin/nologin fwagent

COPY --from=builder --chown=root:root /out/firewall-agent /usr/local/bin/firewall-agent

USER fwagent
EXPOSE 9108

HEALTHCHECK --interval=30s --timeout=3s --start-period=5s --retries=3 \
    CMD ["wget", "-qO-", "http://127.0.0.1:9108/healthz"]

ENTRYPOINT ["/usr/local/bin/firewall-agent"]
CMD ["--ban-file=/data/banned_ips.txt", "--mode=dry-run", "--metrics-addr=0.0.0.0:9108"]
