# syntax=docker/dockerfile:1
# Launcher only: this does not build Chromium. See the Makefile for how the
# targets are used.

FROM golang:1.27.5-bookworm AS source
WORKDIR /src
ENV CGO_ENABLED=0 GOFLAGS=-trimpath
COPY go.mod go.sum ./
RUN go mod download
COPY personas personas
COPY cmd cmd
COPY internal internal

FROM source AS test
RUN --mount=type=cache,target=/root/.cache/go-build go vet ./... && go test ./...

FROM golangci/golangci-lint:v2.16.0 AS lint
WORKDIR /src
ENV CGO_ENABLED=0
COPY --from=source /go/pkg/mod /go/pkg/mod
COPY --from=source /src .
COPY tests tests
COPY .golangci.yml .
RUN --mount=type=cache,target=/root/.cache golangci-lint run --build-tags integration --timeout 10m ./...

FROM source AS build
RUN --mount=type=cache,target=/root/.cache/go-build \
    go build -ldflags="-s -w" -o /out/ ./cmd/...

FROM source AS build-integration
COPY tests tests
RUN --mount=type=cache,target=/root/.cache/go-build \
    go test -c -tags integration -o /out/integration.test ./tests/integration

# Runtime. The browser itself is not included: mount it at /opt/browser.
FROM debian:bookworm-slim AS runtime
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        ca-certificates fonts-liberation iproute2 tini util-linux wireguard-tools \
        libasound2 libatk-bridge2.0-0 libatk1.0-0 libatspi2.0-0 libcairo2 libcups2 \
        libdbus-1-3 libdrm2 libgbm1 libglib2.0-0 libgtk-3-0 libnspr4 libnss3 \
        libpango-1.0-0 libx11-6 libxcb1 libxcomposite1 libxdamage1 libxext6 libxfixes3 \
        libxkbcommon0 libxrandr2 \
    && rm -rf /var/lib/apt/lists/*
RUN groupadd --system --gid 990 custombrowser \
    && useradd --create-home --uid 1000 --groups custombrowser app \
    && install -d -m 0700 /var/lib/custom-browser /var/lib/custom-browser/wg \
    && install -d -o app -g app -m 0700 /home/app/.local /home/app/.local/share /home/app/.local/share/custom-browser
COPY --from=build /out/browserctl /out/browser-netprobe /usr/local/bin/
COPY --from=build --chown=root:custombrowser --chmod=4750 /out/browser-nethelper /usr/local/bin/
COPY --chmod=0644 docker/helper.json /etc/custom-browser/helper.json
USER app
WORKDIR /home/app
ENTRYPOINT ["tini", "--", "browserctl"]

FROM runtime AS integration
USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends curl dnsmasq-base procps tcpdump \
    && rm -rf /var/lib/apt/lists/*
COPY --chmod=0755 docker/fake-browser.sh /opt/browser/fake-browser.sh
RUN ln -s fake-browser.sh /opt/browser/chrome
COPY --chown=app:app docker/launcher.test.json /home/app/.config/custom-browser/config.json
COPY --from=build-integration /out/integration.test /usr/local/bin/
ENTRYPOINT ["tini", "--", "integration.test", "-test.v", "-test.timeout=5m"]

# The same tests plus one with a real, sandboxed Chromium. Debian's build ignores
# the --fingerprint switches, so it is only good for testing the launcher.
FROM integration AS smoke
RUN apt-get update \
    && apt-get install -y --no-install-recommends chromium chromium-sandbox \
    && rm -rf /var/lib/apt/lists/*
ENV CB_REAL_BROWSER=/usr/lib/chromium/chromium
ENTRYPOINT ["tini", "--", "integration.test", "-test.v", "-test.timeout=5m", "-test.run=TestRealBrowser"]
