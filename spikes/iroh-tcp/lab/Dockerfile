FROM debian:trixie-slim
RUN apt-get update && apt-get install -y --no-install-recommends iproute2 iptables procps tcpdump conntrack bc && rm -rf /var/lib/apt/lists/*
COPY iroh-tcp-spike /usr/local/bin/iroh-tcp-spike
CMD ["sleep", "infinity"]
