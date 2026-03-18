FROM python:3.13-slim

RUN apt-get update && apt-get install -y --no-install-recommends \
    nodejs \
    npm \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /app
COPY pyproject.toml README.md /app/
COPY resolver /app/resolver

RUN pip install . --no-cache-dir
RUN npm install @solidity-parser/parser -g

ENTRYPOINT ["/bin/sh"]
