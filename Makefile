# Launcher build and tests. Everything runs in Docker, Go is not needed locally.
IMAGE ?= custom-browser

# The launcher needs these to manage namespaces from inside a container:
#   NET_ADMIN, SYS_ADMIN  create namespaces, interfaces and mounts
#   SYS_PTRACE            find the processes that run in a namespace
#   apparmor=unconfined   the default Docker profile forbids mount
CAPS = --cap-add NET_ADMIN --cap-add SYS_ADMIN --cap-add SYS_PTRACE --security-opt apparmor=unconfined

.PHONY: help lint test integration smoke check image up down

help:
	@echo "make test         unit tests"
	@echo "make lint         golangci-lint"
	@echo "make integration  end-to-end tests with real WireGuard and namespaces"
	@echo "make smoke        the launcher with a real, sandboxed Chromium"
	@echo "make check        all of the above"
	@echo "make image        build the runtime image $(IMAGE):dev"
	@echo "make up BROWSER=/dir WG=/dir   start the runtime container"
	@echo "make down         stop it (identities and endpoints stay in volumes)"

lint:
	docker build --target lint .

test:
	docker build --target test .

integration:
	docker build --target integration -t $(IMAGE):integration .
	docker run --rm $(CAPS) $(IMAGE):integration

smoke:
	docker build --target smoke -t $(IMAGE):smoke .
	docker run --rm --shm-size=512m $(CAPS) $(IMAGE):smoke

check: lint test integration smoke

image:
	docker build --target runtime -t $(IMAGE):dev .

# One long-lived container: `browserctl stop` and `cleanup` must see the processes
# and namespaces of `browserctl run`. BROWSER is a directory containing `chrome`,
# WG a directory with .conf files. DOCKER_ARGS is for extras such as X11.
up: image
	@test -x "$(BROWSER)/chrome" || { echo "BROWSER must be a directory containing chrome"; exit 1; }
	@test -d "$(WG)" || { echo "WG must be a directory with WireGuard configs"; exit 1; }
	docker run -d --name $(IMAGE) --shm-size=1g $(CAPS) \
		-v "$(BROWSER)":/opt/browser:ro -v "$(WG)":/wg:ro \
		-v $(IMAGE)-endpoints:/var/lib/custom-browser \
		-v $(IMAGE)-data:/home/app/.local/share/custom-browser \
		$(DOCKER_ARGS) --entrypoint tini $(IMAGE):dev -- sleep infinity
	@echo "next: docker exec -it $(IMAGE) browserctl endpoint import /wg"

down:
	docker rm -f $(IMAGE)
