ARG ALPINE=alpine:3.21@sha256:bc21487101ae47172509130ee1092cc273a831968d64b617776d1f69c81e42ab
FROM --platform=$BUILDPLATFORM ${ALPINE} AS assets
RUN apk add --no-cache ca-certificates tzdata \
    && mkdir -p /assets/etc/ssl /assets/usr/share /assets/var/lib/meshtern \
    && cp -a /etc/ssl/certs /assets/etc/ssl/ \
    && cp -a /usr/share/ca-certificates /usr/share/zoneinfo /assets/usr/share/ \
    && chown 65532:65532 /assets/var/lib/meshtern && chmod 0700 /assets/var/lib/meshtern
COPY LICENSE NOTICE /assets/usr/share/licenses/meshtern/
COPY third-party/ /assets/usr/share/licenses/meshtern/third-party/
RUN chmod -R u=rw,go=r,a+X /assets/usr/share/licenses/meshtern

FROM ${ALPINE}
ARG TARGETARCH
ARG VERSION=0.1.1-beta.2
LABEL org.opencontainers.image.source="https://github.com/meshtern/meshtern" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND LGPL-3.0-only"
COPY --from=assets /assets/ /
COPY --chmod=0755 linux-${TARGETARCH}/meshtern /usr/local/bin/meshtern
USER 65532:65532
ENV MESHTERN_HOME=/var/lib/meshtern \
    MESHTERN_BIND=0.0.0.0 \
    MESHTERN_HTTP_PORT=3000 \
    MESHTERN_HTTPS_PORT=3001 \
    MESHTERN_CONTROL_PORT=28444
EXPOSE 3000 3001 28444 28444/udp
ENTRYPOINT ["/usr/local/bin/meshtern"]
CMD ["serve"]
