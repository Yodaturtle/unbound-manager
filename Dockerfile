# Build of the web interface
FROM node:24-alpine3.23 AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci --no-audit --no-fund
COPY web/ ./
COPY locales/ /src/locales/
RUN npm run build

# Build of the application
FROM golang:1.27-alpine AS app
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY VERSION version.go ./
COPY locales/ ./locales/
COPY cmd/ ./cmd/
COPY internal/ ./internal/
COPY --from=web /src/web/dist/ ./web/dist/
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/unbound-dns-manager ./cmd/unbound-dns-manager

# Runtime image for the application and the resolver
FROM alpine:3.23
LABEL org.opencontainers.image.title="Unbound DNS Manager" \
      org.opencontainers.image.description="Web interface for Unbound with a bundled recursive resolver" \
      org.opencontainers.image.authors="Nassi" \
      org.opencontainers.image.licenses="GPL-3.0-or-later"
RUN apk upgrade --no-cache \
 && apk add --no-cache ca-certificates dnssec-root tzdata unbound \
 && install -d -o 65532 -g 65532 -m 0700 /data /resolver /var/lib/unbound
COPY --from=app /out/unbound-dns-manager /usr/local/bin/unbound-dns-manager
USER 65532:65532
EXPOSE 8080/tcp 53/tcp 53/udp
HEALTHCHECK --interval=30s --timeout=6s --start-period=20s --retries=3 CMD ["unbound-dns-manager", "healthcheck"]
ENTRYPOINT ["unbound-dns-manager"]
CMD ["serve"]
