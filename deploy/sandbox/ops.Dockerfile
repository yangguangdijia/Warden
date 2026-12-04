# S1 sandbox image for operations roles. No network at runtime; tools only.
FROM alpine:3.22
RUN apk add --no-cache bash coreutils curl jq python3 yq tini \
 && adduser -D -u 10001 -h /workspace sandbox
WORKDIR /workspace
USER 10001
ENTRYPOINT ["/sbin/tini", "--"]
CMD ["sleep", "infinity"]
