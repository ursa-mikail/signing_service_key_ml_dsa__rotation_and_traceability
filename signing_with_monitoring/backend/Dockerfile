# syntax=docker/dockerfile:1
FROM golang:1.22-bookworm AS build
WORKDIR /src
COPY . .
# go.sum is generated here so the zip stays small; versions are pinned in go.mod.
RUN go mod tidy && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/signerd ./cmd/signerd && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/signctl ./cmd/signctl && \
    CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/sigprobe ./cmd/sigprobe

FROM alpine:3.20 AS signctl
RUN apk add --no-cache ca-certificates
COPY --from=build /out/signctl /usr/local/bin/signctl
ENTRYPOINT ["signctl"]

FROM alpine:3.20 AS sigprobe
RUN apk add --no-cache ca-certificates && adduser -D -u 10002 probe
COPY --from=build /out/sigprobe /usr/local/bin/sigprobe
USER probe
EXPOSE 9101
ENTRYPOINT ["sigprobe"]

FROM alpine:3.20 AS signerd
RUN apk add --no-cache ca-certificates && adduser -D -u 10001 signer
COPY --from=build /out/signerd /usr/local/bin/signerd
USER signer
EXPOSE 8081 9090 9100
HEALTHCHECK --interval=5s --timeout=3s --retries=20 CMD ["signerd", "-healthcheck"]
ENTRYPOINT ["signerd"]
