# The voidwire image: the static Linux binary from the release build, on
# distroless (CA certificates, no shell), as the nonroot user. Nothing is
# compiled here: release.yml puts the binaries at
# target/image/amd64/voidwire and target/image/arm64/voidwire first.
#
# The server only makes outbound connections; it exposes no ports. The homes
# are in /data; mount a volume there to keep the server key and the pairings.
#
# The base is pinned by digest (the multi-platform index), so a moved tag
# can't change a release image; Dependabot bumps the digest.
FROM gcr.io/distroless/static-debian12:nonroot@sha256:afa5c872c891853ca7fcf1f12c3edb23f7eeef36189728842dd51042ff57f7ab
ARG TARGETARCH
LABEL org.opencontainers.image.source=https://github.com/taha-svc/voidwire
ENV VOIDWIRE_HOME=/data/server \
    VOIDWIRE_CLIENT_HOME=/data/client
COPY --chmod=755 target/image/${TARGETARCH}/voidwire /usr/local/bin/voidwire
# WORKDIR makes /data as the nonroot user, so voidwire can create the homes in
# it (there's no shell for a mkdir).
USER nonroot
WORKDIR /data
ENTRYPOINT ["/usr/local/bin/voidwire"]
CMD ["--help"]
