FROM ubuntu:22.04
RUN apt-get update && DEBIAN_FRONTEND=noninteractive apt-get install -y --no-install-recommends python3 python3-bcrypt ca-certificates curl openssl nginx openssh-server iproute2 nftables sudo && rm -rf /var/lib/apt/lists/*
CMD ["python3", "/work/integration_check.py"]
