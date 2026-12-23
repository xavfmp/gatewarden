# Service d'exemple placé derrière Caddy pendant les tests.
FROM golang:1.27-alpine AS build
WORKDIR /src
COPY main.go .
RUN CGO_ENABLED=0 go build -o /upstream main.go

FROM scratch
COPY --from=build /upstream /upstream
ENTRYPOINT ["/upstream"]
