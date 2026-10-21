# Sandbox for executing AI-generated security tests. inprocess mode: run with --network none.
# http mode: run with --network <isolated internal network> (see secai/http_target.py).
FROM python:3.12-slim
RUN pip install --no-cache-dir flask==3.1.3 pytest==8.4.2 requests==2.32.3
WORKDIR /tests
