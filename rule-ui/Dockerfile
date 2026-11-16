FROM python:3.12-alpine
WORKDIR /app
COPY server.py /app/server.py
RUN adduser -D -u 10001 ruleui && mkdir -p /data && chown -R ruleui /data /app
USER ruleui
ENV RULE_UI_STATE=/data/profile_id.txt
EXPOSE 8081
HEALTHCHECK --interval=30s --timeout=3s --start-period=5s \
  CMD wget -qO- http://127.0.0.1:8081/ >/dev/null 2>&1 || exit 1
CMD ["python3", "/app/server.py"]
