FROM python:3.11-slim

WORKDIR /app

RUN apt-get update && apt-get install -y --no-install-recommends \
    build-essential \
    libre2-dev \
    && rm -rf /var/lib/apt/lists/*

COPY services/threat-intel-grpc/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY services/threat-intel-grpc/app /app/app

RUN bash /app/shared/proto/generate.sh

ENV PYTHONPATH=/app
EXPOSE 50051

CMD ["python", "-m", "app.server"]
