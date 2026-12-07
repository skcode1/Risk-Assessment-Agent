# Cyber Risk Orchestration Engine - Production Dockerfile
# Multi-stage build for minimal attack surface and small image size

# Build stage
FROM python:3.12-slim-trixie AS builder

WORKDIR /app

# Install OS security patches and build dependencies
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        gcc \
        libpq-dev \
    && rm -rf /var/lib/apt/lists/*

# Upgrade packaging toolchain before installing pinned runtime dependencies
COPY backend/app/requirements.txt .
RUN pip install --no-cache-dir --upgrade "pip>=26.3" "setuptools>=84.1.0" "wheel>=0.46.2" \
    && pip install --no-cache-dir --user -r requirements.txt

# Runtime stage
FROM python:3.12-slim-trixie AS runtime

# Create non-root user
RUN groupadd -r appuser && useradd -r -g appuser appuser

WORKDIR /app

# Apply OS security patches, install runtime libpq5 only, and patch/prune base packaging toolchain
RUN apt-get update \
    && apt-get upgrade -y --no-install-recommends \
    && apt-get install -y --no-install-recommends \
        libpq5 \
    && apt-get autoremove -y \
    && rm -rf /var/lib/apt/lists/* /var/cache/apt/archives/* /tmp/* \
    && pip install --no-cache-dir --upgrade "pip>=26.3" "setuptools>=84.1.0" "wheel>=0.46.2" \
    && python -m pip uninstall -y pip wheel \
    && rm -rf /usr/local/lib/python3.12/ensurepip /root/.cache /tmp/*

# Copy Python dependencies from builder
COPY --from=builder /root/.local /home/appuser/.local

# Copy application code
COPY backend/app ./app

# Set ownership
RUN chown -R appuser:appuser /app /home/appuser/.local

# Switch to non-root user
USER appuser

# Ensure Python can find user-installed packages
ENV PATH=/home/appuser/.local/bin:$PATH
ENV PYTHONPATH=/app

# Health check
HEALTHCHECK --interval=30s --timeout=10s --start-period=5s --retries=3 \
    CMD python -c "import httpx; httpx.get('http://localhost:8000/health/live', timeout=5).raise_for_status()" || exit 1

# Expose port
EXPOSE 8000

# Run with 4 workers for production
CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000", "--workers", "4"]
