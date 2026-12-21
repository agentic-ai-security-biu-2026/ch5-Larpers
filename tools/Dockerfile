FROM docker.io/library/python:3.12-slim
COPY common/requirements.txt /tmp/requirements.txt
RUN pip install --no-cache-dir -r /tmp/requirements.txt
COPY common /app/common
COPY tools /app/tools
WORKDIR /app/tools
ENV PYTHONPATH=/app/common PYTHONUNBUFFERED=1
CMD ["python", "tools_server.py"]
