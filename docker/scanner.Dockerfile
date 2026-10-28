# Image for the external DAST scanners module 5b runs against the sandboxed target.
#
# This image is JOINED to the same isolated `--internal` Docker network as the target (see
# secai/http_target.running_target) and can therefore reach ONLY that one target container - no host, no
# internet. Nuclei's templates are baked in at BUILD time (which does have internet); at RUN time the tools
# never need to reach out, so running fully offline inside the internal network is fine.
#
# Versions are pinned so the toolchain is reproducible and auditable (supply chain); bump them deliberately.
FROM python:3.12-slim

ARG NUCLEI_VERSION=3.3.7

RUN apt-get update && apt-get install -y --no-install-recommends \
        nikto sqlmap wget unzip ca-certificates perl \
    && rm -rf /var/lib/apt/lists/*

# nuclei: install the pinned release binary, then bake its templates for offline use.
RUN wget -q "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
        -O /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /usr/local/bin nuclei \
    && rm /tmp/nuclei.zip \
    && nuclei -update-templates -disable-update-check || true

# wapiti (web application vulnerability scanner).
RUN pip install --no-cache-dir wapiti3==3.2.4

WORKDIR /scan
