# Build role-only Linux amd64 images with --target cli, executor or dispatcher.
# --target full keeps the CLI, both daemons and samples for local development.
# All targets use the same compiled candidate and verified package installer.
# Build from a clean committed repository root including .git.

# Both base images are pinned by digest so a rebuild of one source revision
# resolves the same bytes. The builder digest is the same one the pipeline
# images use; move deploy/ci/images.env and this line together. The runtime
# retains the CA bundle and updates the shell from signed packages.
ARG GO_IMAGE=golang:1.26.12-bookworm@sha256:3b99e9aac875be108f84977411858dff8155b1ee26f154a4c025139f7b3353ff
ARG RUNTIME_IMAGE=alpine:3.24.3@sha256:be2656061b536c1883c4034790e21d0a09c5aaaf51968b89368a3c0371ea2c9a

FROM ${GO_IMAGE} AS payload
ENV GOTOOLCHAIN=local
WORKDIR /usr/src/debuglet
COPY go.mod go.sum ./
RUN go mod download
COPY . .
# The context is copied into a fresh root-owned directory, so git needs to be
# told that this checkout is the one it was asked about.
RUN git config --global --add safe.directory /usr/src/debuglet
# The same two steps as the CI build and package jobs. Both refuse to
# run against a modified checkout, so the payload identifies exactly this
# source revision.
RUN go run -mod=readonly ./internal/packaging build -dist .cache/ci/dist
RUN bash scripts/ci-package.sh
# Keep the full installation available to the deployment payload extractor.
RUN set -eu; \
	archive=$(ls .cache/ci/packages/debuglet-v*-linux-amd64.tar.gz); \
	version=${archive##*/debuglet-}; version=${version%-linux-amd64.tar.gz}; \
	sh .cache/ci/packages/install.sh --archive "$archive" \
		--checksums .cache/ci/packages/SHA256SUMS --version "$version" --prefix /opt/debuglet; \
	for role in dispatcher executor; do \
		ln -s "../lib/debuglet/$version/bin/debuglet-$role" "/opt/debuglet/bin/debuglet-$role"; \
	done; \
	for role in cli dispatcher executor; do \
		sh ".cache/ci/packages/$role/install-$role.sh" \
			--archive ".cache/ci/packages/$role/debuglet-$role-$version-linux-amd64.tar.gz" \
			--checksums ".cache/ci/packages/$role/SHA256SUMS-$role" \
			--version "$version" --prefix "/opt/debuglet-$role"; \
	done

# The Alpine base predates the BusyBox security update. Drop this stage
# when the pinned amd64 base ships 1.37.0-r35 or newer.
FROM scratch AS busybox-update
ADD --checksum=sha256:a3b1ce37f7196f6996a01815b530cbabbef2240880d453302b5a6e5bc9f24dc2 \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-1.37.0-r35.apk /
ADD --checksum=sha256:be137b9cc3e728ce2535d1f32eaeb7700865e7595562c61a2962913e21bf7b6e \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/busybox-binsh-1.37.0-r35.apk /
ADD --checksum=sha256:80d68aab6e9dbab419e3c0b1db4ad09ba3bd383fcb70661508fc2f1a2625bbcf \
    https://dl-cdn.alpinelinux.org/alpine/v3.24/main/x86_64/ssl_client-1.37.0-r35.apk /

FROM ${RUNTIME_IMAGE} AS runtime
# Upgrade the matching BusyBox packages together. Explicitly drop the
# temporary SSL helper with apk so its OpenSSL libraries leave the image
# as well. The static Go binaries use the CA bundle directly.
RUN --mount=type=bind,from=busybox-update,target=/updates \
    apk add --no-network ca-certificates-bundle /updates/*.apk && \
    apk del --no-network apk-tools ssl_client
ENV PATH=/opt/debuglet/bin:$PATH

FROM runtime AS full
COPY --from=payload /opt/debuglet /opt/debuglet
ENTRYPOINT ["dbl"]
CMD ["--help"]

FROM runtime AS cli
COPY --from=payload /opt/debuglet-cli /opt/debuglet
ENTRYPOINT ["dbl"]
CMD ["--help"]

FROM runtime AS dispatcher
COPY --from=payload /opt/debuglet-dispatcher /opt/debuglet
# HTTP/yamux and gRPC. TLS termination is a separate concern; see
# docker-compose.yml for the local nginx rig.
EXPOSE 9000 9001
ENTRYPOINT ["debuglet-dispatcher"]
CMD ["--config", "/etc/debuglet/dispatcher/dispatcher.toml"]

FROM runtime AS executor
COPY --from=payload /opt/debuglet-executor /opt/debuglet
ENTRYPOINT ["debuglet-executor"]
CMD ["--config", "/etc/debuglet/executor/executor.toml"]
