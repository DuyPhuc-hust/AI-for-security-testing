# Image for the external DAST scanners module 5b runs against the sandboxed target.
#
# This image is JOINED to the same isolated `--internal` Docker network as the target (see
# secai/http_target.running_target) and can therefore reach ONLY that one target container - no host, no
# internet. Nuclei's templates are baked in at BUILD time (which does have internet); at RUN time the tools
# never need to reach out, so running fully offline inside the internal network is fine.
#
# Versions are pinned so the toolchain is reproducible and auditable (supply chain); bump them deliberately.
FROM python:3.12-slim-bookworm

ARG NUCLEI_VERSION=3.3.7
ARG NIKTO_VERSION=2.6.1

# nikto is not a Debian package (apt has sqlmap but never shipped nikto); install it the way its own
# instructions do, from a pinned release tag, with the Perl modules it loads at startup (XML::Writer for its
# -Format json/xml output, Net::SSLeay/LWP::Protocol::https for an https target). A wrapper script cd's into
# nikto's own directory first: it finds its config and plugins via FindBin, relative to the running script.
RUN apt-get update && apt-get install -y --no-install-recommends \
        sqlmap wget unzip ca-certificates git perl libxml-writer-perl libnet-ssleay-perl liblwp-protocol-https-perl \
    && rm -rf /var/lib/apt/lists/* \
    && git clone --depth 1 --branch "${NIKTO_VERSION}" https://github.com/sullo/nikto.git /opt/nikto \
    && chmod +x /opt/nikto/program/nikto.pl \
    && printf '#!/bin/sh\ncd /opt/nikto/program && exec perl nikto.pl "$@"\n' > /usr/local/bin/nikto \
    && chmod +x /usr/local/bin/nikto

# nuclei: install the pinned release binary, then bake its templates for offline use.
RUN wget -q "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
        -O /tmp/nuclei.zip \
    && unzip -q /tmp/nuclei.zip -d /usr/local/bin nuclei \
    && rm /tmp/nuclei.zip \
    && nuclei -update-templates -disable-update-check || true

# wapiti (web application vulnerability scanner).
RUN pip install --no-cache-dir wapiti3==3.2.4

WORKDIR /scan
