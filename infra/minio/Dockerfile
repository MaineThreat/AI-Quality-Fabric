# MinIO built from a pinned upstream source release.
# Why: MinIO no longer publishes freely pullable container images (quay.io answers 401 for release tags and the
# Docker Hub repository is gone - verified in CI on 2026-11-27), so the deployment must not depend on a registry
# image. Building from the tagged AGPL-3.0 source keeps the server version explicit and reproducible.
ARG GO_IMAGE=golang:1.24-bookworm
FROM ${GO_IMAGE} AS build
ARG MINIO_RELEASE=RELEASE.2025-04-22T22-12-26Z
# Commit the annotated release tag points to (peeled), so a re-pointed tag fails the build.
ARG MINIO_COMMIT=0d7408fc9969caf07de6a8c3a84f9fbb10a6739e
RUN git clone --depth 1 --branch "${MINIO_RELEASE}" https://github.com/minio/minio.git /src \
 && test "$(git -C /src rev-parse HEAD)" = "${MINIO_COMMIT}"
WORKDIR /src
RUN V="${MINIO_RELEASE#RELEASE.}" && CGO_ENABLED=0 go build -trimpath -ldflags "-s -w \
      -X github.com/minio/minio/cmd.Version=$(echo "$V" | sed -E 's/T([0-9]{2})-([0-9]{2})-([0-9]{2})Z/T\1:\2:\3Z/') \
      -X github.com/minio/minio/cmd.ReleaseTag=${MINIO_RELEASE} \
      -X github.com/minio/minio/cmd.CommitID=${MINIO_COMMIT} \
      -X github.com/minio/minio/cmd.ShortCommitID=$(echo ${MINIO_COMMIT} | cut -c1-12)" -o /out/minio .

FROM debian:bookworm-slim
RUN useradd -u 1000 -m minio && mkdir /data && chown minio /data
COPY --from=build /out/minio /usr/bin/minio
USER minio
EXPOSE 9000 9001
ENTRYPOINT ["minio"]
