FROM python:3.12-slim
WORKDIR /app
RUN pip install --no-cache-dir langchain-core==0.3.63
RUN mkdir -p /var/log/openshell && chmod 777 /app /var/log/openshell
COPY client.py /app/client.py
COPY workload.py /app/workload.py
# The VM driver uses /sandbox as the workspace; /app is outside the default
# read-only filesystem baseline. Keep an executable copy under /usr/local/bin.
COPY workload.py /usr/local/bin/workload.py
RUN chmod 0755 /usr/local/bin/workload.py
ENTRYPOINT ["python", "/app/client.py"]
