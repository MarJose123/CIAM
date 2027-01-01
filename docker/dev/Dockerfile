FROM serversideup/php:8.5-fpm-nginx-alpine-v5.2.9@sha256:ebbbdb499e6938d23e3821e3dcda58f6343c305f8f2322d50abf84e02f72cac5 AS web

USER root
WORKDIR /
RUN mkdir -p /workspace/var/cache /workspace/var/log /workspace/var/share /var/www \
    && chown -R www-data:www-data /workspace/var \
    && if [ -e /var/www/html ] || [ -L /var/www/html ]; then mv /var/www/html /var/www/html.image; fi \
    && ln -s /workspace /var/www/html
COPY --chmod=755 docker/s6-overlay/messenger-consumer/run /etc/s6-overlay/s6-rc.d/messenger-consumer/run
COPY docker/s6-overlay/messenger-consumer/type /etc/s6-overlay/s6-rc.d/messenger-consumer/type
COPY --chown=www-data:www-data docker/s6-overlay/messenger-worker-healthcheck.php /usr/local/bin/messenger-worker-healthcheck.php
RUN mkdir -p /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d /etc/s6-overlay/user-bundles.d/user/contents.d \
    && touch /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d/base /etc/s6-overlay/user-bundles.d/user/contents.d/messenger-consumer
WORKDIR /var/www/html
USER www-data
