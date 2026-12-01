FROM python:3.13-slim
WORKDIR /app
COPY pyproject.toml ./
COPY src ./src
RUN pip install --no-cache-dir .
# A container's own network namespace: the host publishes the port, and TLS goes in front of it.
ENV RELAY_HOST=0.0.0.0 RELAY_PUBLIC=1 RELAY_PORT=8787
EXPOSE 8787
USER nobody
CMD ["agent-auth-relay"]
