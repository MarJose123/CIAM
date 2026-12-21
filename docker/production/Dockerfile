FROM serversideup/php:8.5-cli-v5.2.9@sha256:3ed6ae06beb8e47b6b47630629c7aa87e60c1372394490a41fba05d7b2f7bb37 AS dependencies

WORKDIR /var/www/html
COPY --chown=www-data:www-data . .
COPY --chown=www-data:www-data docker/production/runtime.env /var/www/html/.env
USER www-data
RUN composer install --no-dev --no-interaction --prefer-dist --no-progress --classmap-authoritative --no-scripts \
    && mkdir -p var/cache var/log var/share

FROM node:24.15.0-alpine3.23@sha256:d1b3b4da11eefd5941e7f0b9cf17783fc99d9c6fc34884a665f40a06dbdfc94f AS email-build

WORKDIR /workspace
COPY --from=dependencies /var/www/html/vendor/symfony/ux-turbo/assets ./vendor/symfony/ux-turbo/assets
COPY package.json pnpm-lock.yaml pnpm-workspace.yaml ./
RUN npm install --global pnpm@12.29.0 \
    && pnpm install --frozen-lockfile
COPY email-src/maizzle ./email-src/maizzle
RUN pnpm run build:emails

FROM serversideup/php:8.5-fpm-nginx-v5.2.9@sha256:af86b2abe249e58f203436b2cc165f803734c5cdfd085d46788bc2485f33a181 AS web

USER root
RUN apt-get update \
    && apt-get install -y --no-install-recommends \
        login.defs=1:4.17.5-0+deb13u1 \
        passwd=1:4.17.5-0+deb13u1 \
    && rm -rf /var/lib/apt/lists/*

WORKDIR /var/www/html
COPY --from=dependencies --chown=www-data:www-data /var/www/html /var/www/html
COPY --from=email-build --chown=www-data:www-data /workspace/templates/email/identity /var/www/html/templates/email/identity
COPY --chmod=755 docker/s6-overlay/messenger-consumer/run /etc/s6-overlay/s6-rc.d/messenger-consumer/run
COPY --chown=www-data:www-data docker/s6-overlay/messenger-worker-healthcheck.php /usr/local/bin/messenger-worker-healthcheck.php
COPY --chown=www-data:www-data docker/production/zzz-identity-request-limits.ini /usr/local/etc/php/conf.d/zzz-identity-request-limits.ini
COPY --chown=www-data:www-data docker/production/request-limits.conf /etc/nginx/server-opts.d/identity-request-limits.conf
RUN mkdir -p /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d /etc/s6-overlay/user-bundles.d/user/contents.d \
    && printf 'longrun\n' > /etc/s6-overlay/s6-rc.d/messenger-consumer/type \
    && touch /etc/s6-overlay/s6-rc.d/messenger-consumer/dependencies.d/base /etc/s6-overlay/user-bundles.d/user/contents.d/messenger-consumer
USER www-data
