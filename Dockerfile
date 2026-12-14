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
# v0.8.2: the dashboard is no longer opened on 0.0.0.0 by the image. It stays on the container's own loopback
# until you choose a login and open it yourself (see docker-compose.yml); the login file lives in the data
# volume, so it survives a rebuild. Sarab refuses to open the dashboard on a network address without a login.
RUN sed -i -e 's#^login_file =.*#login_file = /var/lib/sarab/dashboard.login#' /etc/sarab/sarab.conf
ENV PYTHONPATH=/opt/sarab PYTHONUNBUFFERED=1
USER sarab
EXPOSE 8080 2222 2323 6379 8844
ENTRYPOINT ["python3", "-m", "sarab", "--config", "/etc/sarab/sarab.conf"]
CMD ["run"]
