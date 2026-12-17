FROM python:3.12-slim-bookworm
WORKDIR /app
ENV PYTHONUNBUFFERED=1 PYTHONDONTWRITEBYTECODE=1
COPY requirements.txt ./
RUN pip install --no-cache-dir --only-binary=:all: -r requirements.txt && python -m pip check
COPY service/ service/
COPY tests/ tests/
COPY docs/openapi.json docs/openapi.json
COPY examples/synthetic.jsonl examples/synthetic.jsonl
USER 65532:65532
EXPOSE 8080
CMD ["python","-m","uvicorn","service.main:app","--host","0.0.0.0","--port","8080","--no-access-log"]
