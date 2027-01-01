FROM serversideup/php:8.5-fpm-nginx-alpine@sha256:92998c9112212878486e077563c9c8db7a10b4d9942604d34c2a0ed53ea09e4e AS dependencies

WORKDIR /var/www/html
COPY --chown=www-data:www-data composer.json composer.lock symfony.lock ./
USER www-data
RUN composer install --no-dev --no-interaction --prefer-dist --no-progress --no-autoloader --no-scripts
COPY --chown=www-data:www-data . .
COPY --chown=www-data:www-data docker/prod/runtime.env /var/www/html/.env
RUN composer dump-autoload --no-dev --no-interaction --classmap-authoritative --no-scripts \
    && mkdir -p var/cache var/log var/share

FROM node:24.15.0-alpine3.23@sha256:d1b3b4da11eefd5941e7f0b9cf17783fc99d9c6fc34884a665f40a06dbdfc94f AS email-build

WORKDIR /workspace
COPY --from=dependencies /var/www/html/vendor/symfony/ux-turbo/assets ./vendor/symfony/ux-turbo/assets
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN npm install --global pnpm@12.29.0 \
    && pnpm install --frozen-lockfile
COPY email-src/maizzle ./email-src/maizzle
RUN pnpm run build:emails

FROM serversideup/php:8.5-fpm-nginx-alpine@sha256:92998c9112212878486e077563c9c8db7a10b4d9942604d34c2a0ed53ea09e4e AS web

USER root
WORKDIR /var/www/html
RUN apk upgrade --no-cache
COPY --from=dependencies --chown=www-data:www-data /var/www/html /var/www/html
COPY --from=email-build --chown=www-data:www-data /workspace/templates/email/identity /var/www/html/templates/email/identity
COPY --chmod=755 docker/s6-overlay/messenger-consumer/run /etc/s6-overlay/s6-rc.d/messenger-consumer/run
COPY docker/s6-overlay/messenger-consumer/type /etc/s6-overlay/s6-rc.d/messenger-consumer/type
COPY --chown=www-data:www-data docker/s6-overlay/messenger-worker-healthcheck.php /usr/local/bin/messenger-worker-healthcheck.php
COPY --chown=www-data:www-data docker/prod/zzz-identity-request-limits.ini /usr/local/etc/php/conf.d/zzz-identity-request-limits.ini
COPY --chown=www-data:www-data docker/prod/request-limits.conf /etc/nginx/server-opts.d/identity-request-limits.conf
RUN mkdir -p /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d /etc/s6-overlay/user-bundles.d/user/contents.d \
    && touch /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d/base /etc/s6-overlay/user-bundles.d/user/contents.d/messenger-consumer
USER www-data
