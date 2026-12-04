FROM python:3.12-slim AS local-relay
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY bootstrap_tls.py /opt/bootstrap_tls.py
RUN python /opt/bootstrap_tls.py
COPY local_relay.py /opt/local_relay.py
USER 65534:65534
CMD ["python", "-u", "/opt/local_relay.py"]

FROM python:3.12-slim AS proxy
RUN apt-get update && apt-get install -y --no-install-recommends squid-openssl ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY bootstrap_tls.py /opt/bootstrap_tls.py
RUN python /opt/bootstrap_tls.py
COPY squid.conf /etc/squid/squid.conf
COPY allowed-hosts.txt /etc/squid/allowed-hosts.txt
RUN squid -k parse -f /etc/squid/squid.conf
COPY healthcheck.py /opt/healthcheck.py
USER proxy
EXPOSE 3128
CMD ["squid", "-N", "-f", "/etc/squid/squid.conf"]
