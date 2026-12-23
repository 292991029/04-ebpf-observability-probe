FROM golang:1.24-alpine AS builder
WORKDIR /src
COPY go.mod ./
RUN go mod download
COPY main.go ./
RUN go mod tidy && CGO_ENABLED=0 GOOS=linux go build -ldflags="-s -w" -o /out/api-server main.go

FROM alpine:3.21
COPY --from=builder /out/api-server /api-server
EXPOSE 8081
CMD ["/api-server"]
