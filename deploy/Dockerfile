FROM ubuntu:24.04@sha256:541f4bc68ba6724c7bbf055e3f8e9fd1be134f690a5521a22e7904249ed82f09
RUN mkdir /var/lib/meshtern && chown 65532:65532 /var/lib/meshtern && chmod 0700 /var/lib/meshtern
COPY meshtern /usr/local/bin/meshtern
RUN chmod 755 /usr/local/bin/meshtern
USER 65532:65532
ENV MESHTERN_HOME=/var/lib/meshtern
EXPOSE 8443 8444 8444/udp
ENTRYPOINT ["/usr/local/bin/meshtern"]
CMD ["serve", "--https", "0.0.0.0:8443", "--grpc", "0.0.0.0:8444"]
