FROM python:3.12-slim AS base
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /opt/sbomgate
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates \
    && rm -rf /var/lib/apt/lists/*
COPY bootstrap_tls.py /opt/bootstrap_tls.py
RUN python /opt/bootstrap_tls.py
COPY pyproject.toml README.md ./
COPY audit ./audit
COPY broker ./broker
COPY cli ./cli
COPY manager ./manager
COPY packages ./packages
COPY sbom ./sbom
COPY scanning ./scanning
COPY validation ./validation
RUN python -m pip install --no-cache-dir .

FROM base AS broker
RUN apt-get update && apt-get install -y --no-install-recommends ca-certificates bubblewrap \
    && rm -rf /var/lib/apt/lists/* \
    && python -m pip install --no-cache-dir guarddog==3.2.0 \
    && useradd --uid 1000 --create-home broker \
    && mkdir -p /state /environments \
    && chown broker:broker /state /environments \
    && chown -R broker:broker /usr/local/lib/python3.12/site-packages/guarddog/analyzer/metadata/resources
RUN python /opt/bootstrap_tls.py --check
COPY broker.toml /etc/sbomgate.toml
USER broker
CMD ["sbomgate-broker", "--config", "/etc/sbomgate.toml", "serve", "--host", "0.0.0.0"]

