FROM jasonish/suricata:7.0
COPY entrypoint.sh /usr/local/bin/firecracker-suricata-entrypoint.sh
RUN chmod 0755 /usr/local/bin/firecracker-suricata-entrypoint.sh
ENTRYPOINT ["/usr/local/bin/firecracker-suricata-entrypoint.sh"]
