FROM node:22-alpine AS web
WORKDIR /src/web
COPY web/package.json web/package-lock.json ./
RUN npm ci
COPY web/ ./
# vite builds into ../internal/webui/dist
RUN mkdir -p /src/internal/webui && npm run build

FROM golang:1.22-alpine AS build
WORKDIR /src
COPY go.mod go.sum ./
RUN go mod download
COPY . .
COPY --from=web /src/internal/webui/dist ./internal/webui/dist
RUN CGO_ENABLED=0 go build -trimpath -ldflags="-s -w" -o /out/nomad-andy ./cmd/nomad-andy

FROM gcr.io/distroless/static-debian12:nonroot
COPY --from=build /out/nomad-andy /nomad-andy
ENV ANDY_DATA_DIR=/data ANDY_PROXY_ADDR=:14646 ANDY_ADMIN_ADDR=:8080
VOLUME /data
EXPOSE 14646 8080
USER nonroot
ENTRYPOINT ["/nomad-andy"]
