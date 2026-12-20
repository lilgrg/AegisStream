FROM python:3.11-slim

WORKDIR /app

COPY services/detection-worker/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY services/detection-worker/app /app/app

ENV PYTHONPATH=/app

CMD ["python", "-m", "app.worker"]
