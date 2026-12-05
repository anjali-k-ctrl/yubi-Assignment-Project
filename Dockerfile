FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1 \
    PYTHONPATH=/app

WORKDIR /app

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY configs/ ./configs/
COPY src/ ./src/
COPY tests/ ./tests/
COPY sample_data/ ./sample_data/
COPY benchmarks/ ./benchmarks/
COPY run.py Makefile ./

EXPOSE 8000

CMD ["python", "run.py", "demo"]
