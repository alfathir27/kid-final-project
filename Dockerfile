# Use Python 3.10 slim image
FROM python:3.10-slim

# Set working directory
WORKDIR /app

# Install uv package manager
RUN pip install --no-cache-dir uv

# Copy project files
COPY pyproject.toml uv.lock ./

# Install dependencies using uv
RUN uv pip install --system -r pyproject.toml

# Copy application code
COPY api.py client.py main.py ./
COPY punk_records.json ./
COPY punkhazard-keys ./punkhazard-keys/

# Expose port
EXPOSE 5000

# Run the application
CMD ["uvicorn", "api:app", "--host", "0.0.0.0", "--port", "5000"]
