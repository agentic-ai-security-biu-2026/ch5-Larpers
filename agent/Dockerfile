FROM docker.io/library/python:3.12-slim
WORKDIR /app
COPY agent.py .
USER 65534
ENTRYPOINT ["python", "agent.py"]
