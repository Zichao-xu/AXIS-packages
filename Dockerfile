FROM alpine:3.23
ARG TARGETARCH
LABEL org.opencontainers.image.source="https://github.com/Zichao-xu/AXIS-packages"
COPY docs/axis.rsa.pub /etc/apk/keys/
COPY docs/alpine/ /tmp/repository/
RUN apk add --no-cache --repository /tmp/repository axis && axis --version && rm -r /tmp/repository
ENTRYPOINT ["/usr/bin/axis"]
CMD ["--help"]
