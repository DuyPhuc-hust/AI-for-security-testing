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
ARG GRAPHQLCOP_VERSION=1.16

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

# graphql-cop (MIT, dolevf/graphql-cop): GraphQL-specific checks (introspection, alias/batch overload DoS,
# field suggestions, mutation allowed over GET - CSRF-class). Run as an external tool, not vendored: secai's
# own run_oracle has two mechanically-confirmed equivalents (graphql_introspection, graphql_mutation_over_get);
# this gives the rest of its test suite (DoS-shaped checks that don't fit the oracle payload/control shape).
# its own requirements.txt pins a 2021-era requests (2.25.1) that would fight wapiti3's own dependency chain in
# this shared environment; it only needs requests to POST JSON and simplejson/termcolor for parsing/printing, so
# let pip resolve current compatible versions instead of the exact pin (Tor mode - PySocks - is not used here).
RUN git clone --depth 1 --branch "${GRAPHQLCOP_VERSION}" https://github.com/dolevf/graphql-cop.git /opt/graphql-cop \
    && pip install --no-cache-dir requests simplejson termcolor \
    && printf '#!/bin/sh\ncd /opt/graphql-cop && exec python3 graphql-cop.py "$@"\n' > /usr/local/bin/graphql-cop \
    && chmod +x /usr/local/bin/graphql-cop

WORKDIR /scan
