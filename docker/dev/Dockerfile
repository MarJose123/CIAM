FROM serversideup/php:8.5-fpm-nginx-alpine@sha256:92998c9112212878486e077563c9c8db7a10b4d9942604d34c2a0ed53ea09e4e AS web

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
