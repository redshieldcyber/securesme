# Stage 1: Build Python dependencies
FROM python:3.11-slim-bookworm AS builder
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir --prefix=/install -r requirements.txt

# Stage 2: Final Runtime
FROM python:3.11-slim-bookworm
WORKDIR /app

# Pin tool versions
ARG NUCLEI_VERSION=3.3.2
ARG SUBFINDER_VERSION=2.6.6
ARG HTTPX_VERSION=1.6.10

# Install runtime tools (Combined to reduce layers)
# We use curl and unzip instead of a full Go compiler to keep the image slim
RUN apt-get update && apt-get install -y --no-install-recommends \
    nmap curl ca-certificates unzip \
    && curl -sL "https://github.com/projectdiscovery/nuclei/releases/download/v${NUCLEI_VERSION}/nuclei_${NUCLEI_VERSION}_linux_amd64.zip" -o /tmp/nuclei.zip \
    && unzip /tmp/nuclei.zip nuclei -d /usr/local/bin/ \
    && curl -sL "https://github.com/projectdiscovery/subfinder/releases/download/v${SUBFINDER_VERSION}/subfinder_${SUBFINDER_VERSION}_linux_amd64.zip" -o /tmp/subfinder.zip \
    && unzip /tmp/subfinder.zip subfinder -d /usr/local/bin/ \
    && curl -sL "https://github.com/projectdiscovery/httpx/releases/download/v${HTTPX_VERSION}/httpx_${HTTPX_VERSION}_linux_amd64.zip" -o /tmp/httpx.zip \
    && unzip /tmp/httpx.zip httpx -d /usr/local/bin/ \
    && chmod +x /usr/local/bin/nuclei /usr/local/bin/subfinder /usr/local/bin/httpx \
    && rm /tmp/*.zip \
    && rm -rf /var/lib/apt/lists/*

# Copy python packages and code
COPY --from=builder /install /usr/local
COPY . .

# Security & Setup
RUN useradd -m securesme && \
    mkdir -p /app/data && \
    chown -R securesme:securesme /app

USER securesme

EXPOSE 5000

CMD ["sh", "-c", "python init_db.py && gunicorn --bind 0.0.0.0:5000 --workers 2 --timeout 120 app:app"]