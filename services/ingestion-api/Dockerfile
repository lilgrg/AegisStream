FROM python:3.11-slim

WORKDIR /app

COPY services/ingestion-api/requirements.txt /app/requirements.txt
RUN pip install --no-cache-dir -r /app/requirements.txt

COPY shared /app/shared
COPY services/ingestion-api/app /app/app

RUN bash /app/shared/proto/generate.sh

ENV PYTHONPATH=/app
EXPOSE 8000

CMD ["uvicorn", "app.main:app", "--host", "0.0.0.0", "--port", "8000"]
