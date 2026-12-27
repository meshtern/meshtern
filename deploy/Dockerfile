FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
ARG TARGETARCH
ARG VERSION=0.0.1-alpha.3
LABEL org.opencontainers.image.source="https://github.com/r1172464137/MeshTern" \
      org.opencontainers.image.version="${VERSION}" \
      org.opencontainers.image.licenses="AGPL-3.0-only AND LGPL-3.0-only"
COPY LICENSE NOTICE /usr/share/licenses/meshtern/
COPY third-party/ /usr/share/licenses/meshtern/third-party/
RUN chmod -R u=rw,go=r,a+X /usr/share/licenses/meshtern \
    && mkdir /var/lib/meshtern && chown 65532:65532 /var/lib/meshtern && chmod 0700 /var/lib/meshtern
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
