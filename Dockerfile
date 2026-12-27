FROM ubuntu:24.04 AS tools
ENV DEBIAN_FRONTEND=noninteractive PYTHONDONTWRITEBYTECODE=1
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3 python3-dnspython openssl tcpdump tshark dnsmasq-base \
      iproute2 iptables iputils-ping && rm -rf /var/lib/apt/lists/*
WORKDIR /labs

FROM tools AS experiments
COPY experiments/ /labs/
CMD ["python3", "local.py"]

FROM tools AS automation
RUN apt-get update && apt-get install -y --no-install-recommends \
      python3-venv openssh-server ca-certificates && \
    rm -f /etc/ssh/ssh_host_* && rm -rf /var/lib/apt/lists/* && \
    useradd -m -s /bin/sh observer && mkdir -p /run/sshd && \
    python3 -m venv /opt/observer && \
    /opt/observer/bin/pip install --no-cache-dir netmiko==4.6.0
COPY experiments/ /labs/
CMD ["/opt/observer/bin/python", "automation.py"]
