FROM golang:1.26-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY main.go main_test.go bgp.go domains.txt ./
RUN CGO_ENABLED=0 go test ./... && CGO_ENABLED=0 go build -buildvcs=false -trimpath -o /domainroute .
FROM alpine:3.23 AS rootfs
COPY --from=build /domainroute /app/domainroute
COPY domains.txt /app/domains.txt
FROM scratch
COPY --from=rootfs / /
ENV POLICY=/app/domains.txt
USER 65532:65532
ENTRYPOINT ["/app/domainroute"]
