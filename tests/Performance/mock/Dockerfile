FROM node:24-alpine

RUN apk add --no-cache openssl \
    && mkdir -p /app /certs \
    && openssl req -x509 -nodes -days 2 -newkey rsa:2048 \
        -keyout /certs/server.key \
        -out /certs/server.crt \
        -subj '/CN=mock-ciam' \
        -addext 'subjectAltName=DNS:mock-ciam' \
    && chown -R node:node /app /certs \
    && chmod 0400 /certs/server.key

WORKDIR /app
COPY --chown=node:node mock-ciam.js .

USER node
EXPOSE 8443
CMD ["node", "mock-ciam.js"]