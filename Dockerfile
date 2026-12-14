# Single image for all Warden services: warden core|gateway|broker|sandboxd|lab
FROM golang:1.26-alpine AS build
ARG GOPROXY=https://proxy.golang.org,direct
ENV GOPROXY=${GOPROXY}
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/warden ./cmd/warden

FROM alpine:3.22
ARG APK_MIRROR
RUN if [ -n "$APK_MIRROR" ]; then sed -i "s|https://dl-cdn.alpinelinux.org|${APK_MIRROR}|g" /etc/apk/repositories; fi
RUN apk add --no-cache ca-certificates git tzdata \
 && adduser -D -u 10001 -h /home/warden warden \
 && mkdir -p /run/warden-sandboxd /var/lib/warden \
 && chown 10001:10001 /run/warden-sandboxd /var/lib/warden && chmod 700 /var/lib/warden
COPY --from=build /out/warden /usr/local/bin/warden
COPY roles /opt/warden/roles
ENV WARDEN_ROLES_DIR=/opt/warden/roles
USER 10001
ENTRYPOINT ["/usr/local/bin/warden"]
