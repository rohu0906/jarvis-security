# Multi-stage build -- final image contains only the compiled binary,
# no Go toolchain, no shell dependencies beyond what's needed to run it.
FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod ./
COPY . .
RUN CGO_ENABLED=0 GOOS=linux go build -o /out/jarvis-server ./cmd/server

FROM alpine:3.20
RUN adduser -D -u 10001 appuser
WORKDIR /app
COPY --from=build /out/jarvis-server ./jarvis-server
# api_keys.json is intentionally NOT baked into the image -- mount it at
# runtime (or set API_KEYS_FILE to a mounted path) so keys never end up
# in an image layer.
USER appuser
EXPOSE 8080
ENTRYPOINT ["./jarvis-server"]
