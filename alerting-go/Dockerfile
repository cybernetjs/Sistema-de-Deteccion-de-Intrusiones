FROM golang:1.22 as builder
WORKDIR /app
COPY go.mod ./
COPY main.go ./
RUN go mod tidy
RUN CGO_ENABLED=0 GOOS=linux go build -o alerting-go ./main.go

FROM gcr.io/distroless/base-debian12
WORKDIR /app
COPY --from=builder /app/alerting-go /usr/local/bin/alerting-go
CMD ["/usr/local/bin/alerting-go"]
