'use strict';

const { createServer } = require('node:https');
const { readFileSync } = require('node:fs');
const { timingSafeEqual } = require('node:crypto');

const overloadAfter = Number(process.env.MOCK_OVERLOAD_AFTER ?? 25);
if (!Number.isInteger(overloadAfter) || overloadAfter < 1) {
  throw new Error('MOCK_OVERLOAD_AFTER must be a positive integer.');
}

const profileConfiguration = JSON.parse(readFileSync(process.env.CIAM_RESOURCE_PROFILES_FILE ?? '/profiles/resource-profiles.json', 'utf8'));
const consumerClientId = process.env[profileConfiguration.consumer_client.client_id_env];
const consumerClientSecret = process.env[profileConfiguration.consumer_client.client_secret_env];
if (!consumerClientId || !consumerClientSecret || !Array.isArray(profileConfiguration.resources) || profileConfiguration.resources.length === 0) {
  throw new Error('The mock requires consumer credentials and at least one resource profile.');
}
const clients = Object.fromEntries(profileConfiguration.resources.map((profile) => {
  const resourceClientId = process.env[profile.credential_client_id_env];
  const resourceClientSecret = process.env[profile.credential_client_secret_env];
  if (!profile.key || !Array.isArray(profile.scope_ids) || profile.scope_ids.length === 0 || !resourceClientId || !resourceClientSecret) {
    throw new Error('Each mock resource profile requires a key, scopes, and resource-server credentials.');
  }

  return [profile.key, {
    clientId: consumerClientId,
    clientSecret: consumerClientSecret,
    scope: profile.scope_ids.join(' '),
    resourceClientId,
    resourceClientSecret,
    token: `mock-access-token-${profile.key}`,
  }];
}));
const introspectionRequests = Object.fromEntries(Object.keys(clients).map((key) => [key, 0]));

const server = createServer({
  key: readFileSync('/certs/server.key'),
  cert: readFileSync('/certs/server.crt'),
}, async (request, response) => {
  try {
    const path = new URL(request.url ?? '/', 'https://mock-ciam').pathname;
    if (request.method === 'GET' && path === '/healthcheck') {
      return respond(response, 200, { status: 'ok' });
    }
    if (request.method !== 'POST' || (path !== '/token' && path !== '/introspect')) {
      return respond(response, 404, { error: 'not_found' });
    }

    const form = await readForm(request);
    if (path === '/token') {
      const requestedScope = form.get('scope');
      const resourceKey = Object.keys(clients).find((key) => clients[key].scope === requestedScope
        && hasBasicCredentials(request, clients[key].clientId, clients[key].clientSecret));
      if (resourceKey === undefined) {
        return respond(response, 401, { error: 'invalid_client' });
      }

      const client = clients[resourceKey];
      if (form.get('grant_type') !== 'client_credentials') {
        return respond(response, 400, { error: 'invalid_request' });
      }

      return respond(response, 200, {
        access_token: client.token,
        token_type: 'Bearer',
        expires_in: 300,
        scope: client.scope,
      });
    }

    const resourceKey = Object.keys(clients).find((key) => {
      const client = clients[key];
      return hasBasicCredentials(request, client.resourceClientId, client.resourceClientSecret);
    });
    if (resourceKey === undefined) {
      return respond(response, 401, { error: 'invalid_client' });
    }

    const client = clients[resourceKey];
    if (form.get('token') !== client.token) {
      return respond(response, 200, { active: false });
    }

    introspectionRequests[resourceKey] += 1;
    if (introspectionRequests[resourceKey] > overloadAfter) {
      return respond(response, 429, { error: 'rate_limited' });
    }

    return respond(response, 200, { active: true });
  } catch (error) {
    const status = error instanceof RangeError ? 413 : 400;
    return respond(response, status, { error: status === 413 ? 'request_too_large' : 'invalid_request' });
  }
});

server.listen(8443, '0.0.0.0');
for (const signal of ['SIGINT', 'SIGTERM']) {
  process.once(signal, () => {
    server.close(() => process.exit(0));
    server.closeAllConnections();
  });
}

function hasBasicCredentials(request, expectedId, expectedSecret) {
  const authorization = request.headers.authorization;
  if (typeof authorization !== 'string' || !authorization.startsWith('Basic ')) {
    return false;
  }

  const decoded = Buffer.from(authorization.slice(6), 'base64').toString('utf8');
  const separator = decoded.indexOf(':');
  if (separator < 0) {
    return false;
  }

  return constantTimeEquals(decoded.slice(0, separator), expectedId)
    && constantTimeEquals(decoded.slice(separator + 1), expectedSecret);
}

function constantTimeEquals(actual, expected) {
  const actualBytes = Buffer.from(actual);
  const expectedBytes = Buffer.from(expected);

  return actualBytes.length === expectedBytes.length && timingSafeEqual(actualBytes, expectedBytes);
}

async function readForm(request) {
  const chunks = [];
  let length = 0;
  for await (const chunk of request) {
    length += chunk.length;
    if (length > 16_384) {
      throw new RangeError('Request body exceeds mock limit.');
    }
    chunks.push(chunk);
  }

  return new URLSearchParams(Buffer.concat(chunks).toString('utf8'));
}

function respond(response, status, payload) {
  response.writeHead(status, {
    'Cache-Control': 'no-store',
    'Content-Type': 'application/json',
  });
  response.end(JSON.stringify(payload));
}