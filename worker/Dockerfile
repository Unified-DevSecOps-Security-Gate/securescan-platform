FROM python:3.12-slim

ENV PYTHONDONTWRITEBYTECODE=1 \
    PYTHONUNBUFFERED=1

WORKDIR /worker

RUN addgroup --system workergroup && adduser --system --ingroup workergroup workeruser

COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt

COPY . .
RUN chown -R workeruser:workergroup /worker

USER workeruser

CMD ["python", "-m", "app.runner"]
