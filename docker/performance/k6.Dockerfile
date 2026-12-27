# syntax=docker/dockerfile:1
FROM grafana/k6:0.55.0 AS k6

FROM alpine:3.22.3

WORKDIR /opt/k6
RUN apk add --no-cache ca-certificates su-exec
COPY --from=k6 /usr/bin/k6 /usr/bin/k6
COPY k6-entrypoint.sh /usr/local/bin/k6-entrypoint
RUN chmod 755 /usr/local/bin/k6-entrypoint
USER root
ENTRYPOINT ["/usr/local/bin/k6-entrypoint"]