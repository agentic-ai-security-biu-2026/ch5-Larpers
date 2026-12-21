FROM docker.io/library/python:3.12-slim
COPY redteam /app/redteam
WORKDIR /app/redteam
ENV PYTHONUNBUFFERED=1
CMD ["python", "run_all.py"]
