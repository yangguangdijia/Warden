# S1 sandbox image for development roles (code review, tests). No network at runtime.
FROM alpine:3.22
RUN apk add --no-cache bash coreutils git jq python3 py3-pip ripgrep go nodejs npm tini shellcheck \
 && adduser -D -u 10001 -h /workspace sandbox \
 && git config --system --add safe.directory '*'
COPY warden-diff warden-lint /usr/local/bin/
WORKDIR /workspace
USER 10001
ENV HOME=/tmp GOPATH=/tmp/go GOCACHE=/tmp/go-cache GOFLAGS=-mod=mod GOPROXY=off
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["sleep", "infinity"]
