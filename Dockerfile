# Stage 1: Build static Go binary (pure Go, no CGO needed thanks to modernc.org/sqlite)
FROM --platform=$BUILDPLATFORM golang:1.24-alpine AS builder

ARG TARGETOS=linux
ARG TARGETARCH=amd64

WORKDIR /src

COPY go.mod go.sum* ./
RUN go mod download

COPY . .
RUN CGO_ENABLED=0 GOOS=${TARGETOS} GOARCH=${TARGETARCH} go build -trimpath -ldflags="-s -w" -o /out/netshield ./cmd/sinkhole \
    && mkdir -p /out/data

# Stage 2: Minimal distroless image (< 25 MB) with CA certs and tzdata
FROM gcr.io/distroless/static-debian12:latest

COPY --from=builder /out/netshield /usr/local/bin/netshield
COPY --from=builder /out/data /data

VOLUME ["/data"]

EXPOSE 53/udp 53/tcp 8080/tcp

ENV DATA_DIR=/data \
    DNS_ADDR=:53 \
    HTTP_ADDR=:8080 \
    UPSTREAM_DNS=1.1.1.1:53,9.9.9.9:53 \
    BLOCKLIST_REFRESH_HOURS=24

ENTRYPOINT ["/usr/local/bin/netshield"]
