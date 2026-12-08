# The scent image: one static binary at /scent. `scent k8s` runs it as the
# probe in ephemeral containers and node pods.
#
#   docker build -t scent:dev .
#   kind load docker-image scent:dev && scent k8s deploy/api --image scent:dev
FROM rust:alpine AS build
RUN apk add --no-cache musl-dev
WORKDIR /src
COPY . .
RUN cargo build --release -p scent && cp target/release/scent /scent

FROM scratch
COPY --from=build /scent /scent
ENTRYPOINT ["/scent"]
