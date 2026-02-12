# Stage 1: Build dependencies
FROM python:3.11-slim-bookworm AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Final Runtime
FROM python:3.11-slim-bookworm
WORKDIR /app

# Pin nuclei version for reproducible builds — bump ARG intentionally when upgrading
ARG NUCLEI_VERSION=3.3.2

# Install runtime tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl ca-certificates unzip \
    && curl -L "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" \
       -o nuclei.zip \
    && unzip nuclei.zip nuclei \
    && mv nuclei /usr/local/bin/ \
    && chmod +x /usr/local/bin/nuclei \
    && rm nuclei.zip \
    && rm -rf /var/lib/apt/lists/*

# Copy python packages and code
COPY --from=builder /install /usr/local
COPY . .

# Security: Run as non-root
RUN useradd -m securesme

# Create the data directory and set permissions
RUN mkdir -p /app/data && chown -R securesme:securesme /app

USER securesme

EXPOSE 5000

# Default command (docker-compose overrides this per service)
CMD ["sh", "-c", "python init_db.py && gunicorn --bind 0.0.0.0:5000 --workers 2 --timeout 120 app:app"]