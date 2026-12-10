FROM golang:1.24 AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 go build -trimpath -ldflags=-buildid= -o /attestd ./cmd/attestd

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /attestd /attestd
ENTRYPOINT ["/attestd"]
