FROM golang:1.22 as builder
WORKDIR /app
COPY go.mod ./
COPY main.go ./
RUN CGO_ENABLED=0 GOOS=linux go build -o backend-go ./main.go

FROM gcr.io/distroless/base-debian12
WORKDIR /app
COPY --from=builder /app/backend-go /usr/local/bin/backend-go
CMD ["/usr/local/bin/backend-go"]
