# Stage 1: Build dependencies
FROM python:3.11-slim-bookworm AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Final Runtime
FROM python:3.11-slim-bookworm
WORKDIR /app

# Install Runtime Tools
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl ca-certificates unzip \
    && curl -s https://api.github.com/repos/projectdiscovery/nuclei/releases/latest \
    | grep "browser_download_url.*linux_amd64.zip" \
    | cut -d : -f 2,3 | tr -d \" | xargs curl -L -o nuclei.zip \
    && unzip nuclei.zip && mv nuclei /usr/local/bin/ \
    && rm nuclei.zip && rm -rf /var/lib/apt/lists/*

# Copy python packages and code
COPY --from=builder /install /usr/local
COPY . .

# Security: Run as non-root
RUN useradd -m securesme

# Create the data directory and set permissions
RUN mkdir -p /app/data && chown -R securesme:securesme /app

USER securesme

EXPOSE 5000