# CS365 Sarab container image. Build: docker build -t cs365-sarab .
FROM python:3.12-slim
LABEL org.opencontainers.image.title="CS365 Sarab" \
      org.opencontainers.image.licenses="LicenseRef-CS365-Sarab" \
      org.opencontainers.image.vendor="InfoSec4TC FZE"
RUN useradd --system --no-create-home --shell /usr/sbin/nologin sarab \
 && mkdir -p /var/lib/sarab /var/log/sarab /etc/sarab \
 && chown sarab:sarab /var/lib/sarab /var/log/sarab
COPY sarab /opt/sarab/sarab
COPY config/sarab.conf.example /etc/sarab/sarab.conf
# Inside a container the fake doors use high ports; map them to the real ones with -p (see docker-compose.yml).
RUN sed -i -e 's/^modbus = 502/modbus = 5020/' -e 's/^bind = 127.0.0.1/bind = 0.0.0.0/' /etc/sarab/sarab.conf
ENV PYTHONPATH=/opt/sarab PYTHONUNBUFFERED=1
USER sarab
EXPOSE 8080 2222 2323 6379 5020 8844
ENTRYPOINT ["python3", "-m", "sarab", "--config", "/etc/sarab/sarab.conf"]
CMD ["run"]
