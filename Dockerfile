FROM golang:1.23-alpine AS build
WORKDIR /src
COPY main.go go.mod ./
RUN CGO_ENABLED=0 GOOS=linux GOARCH=amd64 go build -o /refresh .
FROM alpine:3.20
RUN apk add --no-cache ca-certificates curl tar gzip \
 && curl -sL -o /tmp/core.gz https://github.com/MetaCubeX/mihomo/releases/download/v1.19.35/mihomo-linux-amd64-compatible-v1.19.35.gz \
 && gunzip /tmp/core.gz && mv /tmp/core /usr/local/bin/core \
 && curl -sL -o /tmp/edge.tar.gz https://github.com/caddyserver/caddy/releases/download/v2.11.9/caddy_2.11.9_linux_amd64.tar.gz \
 && tar -xzf /tmp/edge.tar.gz -C /tmp caddy && mv /tmp/caddy /usr/local/bin/edge \
 && rm -f /tmp/edge.tar.gz
COPY core.yaml /etc/app/core.yaml
COPY edge.conf /etc/app/edge.conf
COPY countries.txt /etc/app/countries.txt
COPY start.sh /usr/local/bin/start.sh
COPY --from=build /refresh /usr/local/bin/refresh
RUN chmod +x /usr/local/bin/start.sh /usr/local/bin/core /usr/local/bin/edge /usr/local/bin/refresh
EXPOSE 8080
CMD ["/bin/sh", "/usr/local/bin/start.sh"]
