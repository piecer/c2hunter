FROM golang:1.26.12-alpine3.24@sha256:331a6c8bb44067c328e5bf9b1dece056b1583432ece8f14fd160166c12fc98ef AS build
RUN apk add --no-cache build-base linux-headers
WORKDIR /src
COPY sensor/go.mod sensor/go.sum ./
RUN go mod download
COPY sensor/ .
COPY proto/ /proto/
# Go tests also read these repository-level contracts from outside the module.
COPY deploy/sensor/c2hunter-sensor.service /deploy/sensor/
COPY scripts/install-sensor.sh scripts/build-sensor-tarball.sh /scripts/
COPY analysis/tests/fixtures/ddos-live-*.json /analysis/tests/fixtures/
ARG VERSION=dev
ARG COMMIT=unknown
RUN CGO_ENABLED=1 go test ./... && CGO_ENABLED=1 go build -trimpath -ldflags="-s -w -X main.version=${VERSION} -X main.commit=${COMMIT}" -o /out/c2hunter-sensor ./cmd/c2hunter-sensor
FROM alpine:3.24.4@sha256:f59abe656b692d901e184be3445e084786602108599d2a51d229c0f5a48c71bf
RUN apk add --no-cache ca-certificates && adduser -D -u 65532 sensor
COPY --from=build /out/c2hunter-sensor /usr/local/bin/c2hunter-sensor
USER sensor
EXPOSE 8081
ENTRYPOINT ["/usr/local/bin/c2hunter-sensor"]
