FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables procps tcpdump conntrack && rm -rf /var/lib/apt/lists/*
COPY voidwire iroh-tcp-spike /usr/local/bin/
CMD ["sleep", "infinity"]
