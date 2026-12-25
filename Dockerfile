FROM python:3.12-slim
ENV PYTHONDONTWRITEBYTECODE=1 PYTHONUNBUFFERED=1
WORKDIR /app
COPY requirements.txt .
RUN pip install --no-cache-dir -r requirements.txt \
    && groupadd --gid 10001 shop \
    && useradd --uid 10001 --gid shop --no-create-home shop \
    && mkdir -p /data && chown shop:shop /data
COPY shopsleuth/ shopsleuth/
USER 10001:10001
EXPOSE 8000
CMD ["gunicorn", "--bind=0.0.0.0:8000", "--workers=1", "--threads=4", "--no-control-socket", "shopsleuth.web:create_app()"]
