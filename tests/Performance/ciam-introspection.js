import http from 'k6/http';
import { check } from 'k6';
import exec from 'k6/execution';
import { Counter, Rate, Trend } from 'k6/metrics';
import encoding from 'k6/encoding';

const introspectionErrors = new Rate('introspection_errors');
const tokenErrors = new Rate('token_errors');
const saturationOverloadResponses = new Counter('saturation_overload_responses');
const saturationActiveOverloadResponses = new Counter('saturation_active_overload_responses');
const saturationUnexpectedResponses = new Counter('saturation_unexpected_responses');
const tokenDuration = new Trend('token_duration_ms');
const introspectionDuration = new Trend('introspection_duration_ms');
const ipRateLimitRemaining = new Trend('ip_rate_limit_remaining');
const tokenUrl = requiredEndpoint('CIAM_TOKEN_URL');
const introspectionUrl = requiredEndpoint('CIAM_INTROSPECTION_URL');
const profileConfiguration = JSON.parse(open(__ENV.CIAM_RESOURCE_PROFILES_FILE ?? '/scripts/resource-profiles.json'));
const resources = loadProfiles(profileConfiguration);
const resourcesByKey = Object.fromEntries(resources.map((resource) => [resource.key, resource]));
const tokenCache = {};
const scenarioResources = {};
const runBaseline = __ENV.CIAM_RUN_BASELINE !== 'false';
const runSmoke = __ENV.CIAM_RUN_SMOKE === 'true';
const introspectionTimeout = '1s';
const saturationTargetPerMinute = Number(__ENV.CIAM_SATURATION_TARGET_PER_MINUTE ?? 0);
const saturationLimitPerMinute = Number(__ENV.CIAM_SATURATION_LIMIT_PER_MINUTE ?? 6000);
const runSaturation = saturationTargetPerMinute > 0;
const baselineStartRatePerMinute = Number(__ENV.CIAM_BASELINE_START_RATE_PER_MINUTE ?? 60);
const baselineRampDuration = __ENV.CIAM_BASELINE_RAMP_DURATION ?? '10m';
const baselineHoldDuration = __ENV.CIAM_BASELINE_HOLD_DURATION ?? '15m';
const saturationRampDuration = __ENV.CIAM_SATURATION_RAMP_DURATION ?? '5s';
const saturationHoldDuration = __ENV.CIAM_SATURATION_HOLD_DURATION ?? '2m';

if (!runBaseline && !runSaturation && !runSmoke) {
  throw new Error('Enable either the baseline or saturation profile.');
}

if (runSmoke && (runBaseline || runSaturation)) {
  throw new Error('The one-request smoke profile must run by itself.');
}

if (!Number.isInteger(baselineStartRatePerMinute) || baselineStartRatePerMinute < 1 || baselineStartRatePerMinute > 600) {
  throw new Error('CIAM_BASELINE_START_RATE_PER_MINUTE must be an integer from 1 through 600.');
}

if (runSaturation && (!Number.isInteger(saturationLimitPerMinute)
    || saturationLimitPerMinute < 1
    || !Number.isInteger(saturationTargetPerMinute)
    || saturationTargetPerMinute <= 0
    || saturationTargetPerMinute * resources.length <= saturationLimitPerMinute
)) {
  throw new Error('CIAM_SATURATION_TARGET_PER_MINUTE must make aggregate traffic across resource profiles exceed CIAM_SATURATION_LIMIT_PER_MINUTE.');
}

const scenarios = {};
const thresholds = {};
resources.forEach((resource, index) => {
  const baselineName = `resource_${index}_introspection`;
  const saturationName = `resource_${index}_saturation`;
  scenarioResources[baselineName] = resource.key;
  scenarioResources[saturationName] = resource.key;

  if (runBaseline) {
    scenarios[baselineName] = {
      executor: 'ramping-arrival-rate',
      exec: 'baseline',
      startRate: baselineStartRatePerMinute,
      timeUnit: '1m',
      stages: [
        { duration: baselineRampDuration, target: 600 },
        { duration: baselineHoldDuration, target: 600 },
      ],
      preAllocatedVUs: 20,
      maxVUs: 50,
    };
    thresholds[`http_req_duration{operation:introspection,scenario:${baselineName}}`] = ['p(99)<500'];
    thresholds['token_duration_ms{phase:baseline}'] = ['p(99)<500'];
    thresholds['introspection_duration_ms{phase:baseline}'] = ['p(99)<500'];
    thresholds[`http_req_failed{scenario:${baselineName}}`] = ['rate<0.001'];
    thresholds[`dropped_iterations{scenario:${baselineName}}`] = ['count==0'];
  }


  if (runSaturation) {
    scenarios[saturationName] = {
      executor: 'ramping-arrival-rate',
      exec: 'saturation',
      startTime: runBaseline ? '25m' : '0s',
      startRate: 600,
      timeUnit: '1m',
      stages: [
        { duration: saturationRampDuration, target: saturationTargetPerMinute },
        { duration: saturationHoldDuration, target: saturationTargetPerMinute },
      ],
      preAllocatedVUs: 100,
      maxVUs: 200,
    };
    thresholds[`dropped_iterations{scenario:${saturationName}}`] = ['count==0'];
    thresholds[`saturation_overload_responses{resource:${resource.key}}`] = ['count>0'];
  }
});

if (runSmoke) {
  scenarios.resource_smoke = {
    executor: 'shared-iterations',
    exec: 'smoke',
    vus: 1,
    iterations: 1,
  };
  thresholds['checks{scenario:resource_smoke}'] = ['rate==1'];
  thresholds['http_req_failed{scenario:resource_smoke}'] = ['rate==0'];
  thresholds['dropped_iterations{scenario:resource_smoke}'] = ['count==0'];
  thresholds['token_duration_ms{phase:smoke}'] = ['p(99)<500'];
  thresholds['introspection_duration_ms{phase:smoke}'] = ['p(99)<500'];
}

if (runBaseline) {
  thresholds['introspection_errors{phase:baseline}'] = ['rate<0.001'];
  thresholds['token_errors{phase:baseline}'] = ['rate<0.001'];
  thresholds['http_req_failed{operation:token,phase:baseline}'] = ['rate<0.001'];
}
if (runSaturation) {
  thresholds.saturation_overload_responses = ['count>0'];
  thresholds.saturation_active_overload_responses = ['count==0'];
  thresholds.saturation_unexpected_responses = ['count==0'];
}

export const options = { scenarios, thresholds };

export function setup() {
  const tokens = {};
  for (const resource of resources) {
    tokens[resource.key] = issueToken(resource, runBaseline ? 'baseline' : runSaturation ? 'saturation' : 'smoke');
  }

  return tokens;
}

export function baseline(tokens) {
  runCurrentScenario(false, tokens);
}

export function saturation(tokens) {
  runCurrentScenario(true, tokens);
}

export function smoke(tokens) {
  for (const resource of resources) {
    introspect(resource.key, false, tokens, 'smoke');
  }
}

function runCurrentScenario(saturation, initialTokens, phase = saturation ? 'saturation' : 'baseline') {
  const resourceKey = scenarioResources[exec.scenario.name];
  if (!resourceKey) throw new Error('Current k6 scenario is not mapped to a resource profile.');
  introspect(resourceKey, saturation, initialTokens, phase);
}

function introspect(resourceKey, saturation = false, initialTokens = {}, phase = saturation ? 'saturation' : 'baseline') {
  const resource = resourcesByKey[resourceKey];
  const token = accessToken(resourceKey, resource, saturation, initialTokens, phase);
  if (token === null) {
    introspectionErrors.add(1, { resource: resourceKey, phase });
    return;
  }

  const credentials = `${resource.resourceClientId}:${resource.resourceClientSecret}`;
  const response = http.post(
    introspectionUrl,
    `token=${encodeURIComponent(token)}`,
    {
      headers: {
        Authorization: `Basic ${encoding.b64encode(credentials)}`,
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      timeout: introspectionTimeout,
      tags: { operation: 'introspection', resource: resourceKey, phase },
    },
  );
  introspectionDuration.add(response.timings.duration, { resource: resourceKey, phase });
  const remainingIpBudget = response.headers['X-Ciam-Performance-Ip-Remaining'];
  if (remainingIpBudget !== undefined) {
    ipRateLimitRemaining.add(Number(remainingIpBudget), { resource: resourceKey, phase });
  }
  if (phase === 'smoke') {
    console.log(`Server-Timing resource=${resourceKey} ${response.headers['Server-Timing'] ?? 'unavailable'}`);
    console.log(`IP-budget resource=${resourceKey} remaining=${remainingIpBudget ?? 'unavailable'}`);
  }

  const active = response.status === 200 && isActiveResponse(response);

  if (saturation) {
    const overloaded = response.status === 429 || response.status === 503;
    if (overloaded) {
      saturationOverloadResponses.add(1, { resource: resourceKey });
      if (isActiveResponse(response)) {
        saturationActiveOverloadResponses.add(1, { resource: resourceKey });
      }
    } else if (!active) {
      saturationUnexpectedResponses.add(1, { resource: resourceKey });
    }
    check(response, {
      'saturation returns active or explicit overload response': () => active || overloaded,
      'overload responses never report an active token': () => !overloaded || !isActiveResponse(response),
    });
  } else {
    introspectionErrors.add(active ? 0 : 1, { resource: resourceKey, phase });
    check(response, { 'introspection returns an active token': () => active });
  }
}

function accessToken(resourceKey, resource, saturation, initialTokens, phase) {
  const cached = tokenCache[resourceKey];
  if (cached !== undefined && cached.expiresAt > Date.now() + 60_000) {
    return cached.value;
  }

  const initial = initialTokens[resourceKey];
  if (cached === undefined && initial !== undefined && initial.expiresAt > Date.now() + 60_000) {
    tokenCache[resourceKey] = {
      value: initial.value,
      expiresAt: initial.expiresAt,
    };

    return initial.value;
  }

  const token = issueToken(resource, phase);
  tokenCache[resourceKey] = {
    value: token.value,
    expiresAt: token.expiresAt,
  };

  return token.value;
}

function issueToken(resource, phase) {
  const clientCredentials = `${resource.clientId}:${resource.clientSecret}`;
  const response = http.post(
    tokenUrl,
    `grant_type=client_credentials&scope=${encodeURIComponent(resource.scope)}`,
    {
      headers: {
        Authorization: `Basic ${encoding.b64encode(clientCredentials)}`,
        Accept: 'application/json',
        'Content-Type': 'application/x-www-form-urlencoded',
      },
      timeout: '5s',
      tags: { operation: 'token', resource: resource.key, phase },
    },
  );
  tokenDuration.add(response.timings.duration, { resource: resource.key, phase });

  let token = null;
  let responseKeys = [];
  let lifetime = Number.NaN;
  if (response.status === 200) {
    try {
      const payload = response.json();
      responseKeys = Object.keys(payload);
      lifetime = Number(payload.expires_in);
      if (typeof payload.access_token === 'string' && Number.isFinite(lifetime) && lifetime > 60) {
        token = payload.access_token;
      }
    } catch {
      token = null;
    }
  }

  tokenErrors.add(token === null ? 1 : 0, { resource: resource.key, phase });
  check(response, { 'client credentials token was issued': () => token !== null });

  if (token === null) {
    throw new Error(`Client credentials token was not issued for resource ${resource.key} (HTTP ${response.status}, fields: ${responseKeys.join(',')}, expiry: ${lifetime}).`);
  }

  return { value: token, expiresAt: Date.now() + Number(response.json().expires_in) * 1000 };
}

function loadProfiles(configuration) {
  const envNamePattern = /^[A-Z][A-Z0-9_]{1,127}$/;
  const scopePattern = /^[A-Za-z][A-Za-z0-9_-]*\.[A-Za-z][A-Za-z0-9_-]*\.(ALL|READ|CREATE|UPDATE|DELETE|WRITE|ADMIN|CUSTOM)$/;
  if (!Array.isArray(configuration?.resources) || configuration.resources.length === 0
    || !envNamePattern.test(configuration.consumer_client?.client_id_env ?? '')
    || !envNamePattern.test(configuration.consumer_client?.client_secret_env ?? '')) {
    throw new Error('CIAM resource profiles must define a consumer client and at least one resource.');
  }

  const consumerClientId = required(configuration.consumer_client.client_id_env);
  const consumerClientSecret = required(configuration.consumer_client.client_secret_env);
  const keys = new Set();
  const scopes = new Set();

  return configuration.resources.map((profile) => {
    if (typeof profile?.key !== 'string' || !/^[A-Za-z][A-Za-z0-9_-]{0,63}$/.test(profile.key)
      || keys.has(profile.key)
      || !Array.isArray(profile.scope_ids) || profile.scope_ids.length === 0
      || !envNamePattern.test(profile.credential_client_id_env ?? '')
      || !envNamePattern.test(profile.credential_client_secret_env ?? '')) {
      throw new Error('Invalid or duplicate CIAM resource profile.');
    }
    const profileScopes = new Set();
    profile.scope_ids.forEach((scope) => {
      if (typeof scope !== 'string' || !scopePattern.test(scope) || profileScopes.has(scope) || scopes.has(scope)) {
        throw new Error('Resource profiles must use unique exact OAuth scope IDs.');
      }
      profileScopes.add(scope);
      scopes.add(scope);
    });
    keys.add(profile.key);

    return {
      key: profile.key,
      clientId: consumerClientId,
      clientSecret: consumerClientSecret,
      scope: [...profileScopes].join(' '),
      resourceClientId: required(profile.credential_client_id_env),
      resourceClientSecret: required(profile.credential_client_secret_env),
    };
  });
}

function required(name) {
  const value = __ENV[name];
  if (typeof value !== 'string' || value === '') {
    throw new Error(`Missing required environment variable ${name}.`);
  }

  return value;
}

function requiredEndpoint(name) {
  const value = required(name);
  if (/\s|\\/.test(value)) throw new Error(`${name} must not contain whitespace or backslashes.`);

  const parsed = /^(https?):\/\/([^/?#@]+)(\/[^?#]*)?$/.exec(value);
  if (!parsed) throw new Error(`${name} must be a valid URL without user info, query, or fragment.`);

  const authority = /^(?:([A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?(?:\.[A-Za-z0-9](?:[A-Za-z0-9-]{0,61}[A-Za-z0-9])?)*)|\[([0-9A-Fa-f:.]+)\])(?::([0-9]{1,5}))?$/.exec(parsed[2]);
  if (!authority) throw new Error(`${name} must have a valid host and port.`);

  const protocol = parsed[1];
  const hostname = (authority[1] ?? `[${authority[2]}]`).toLowerCase();
  const port = Number(authority[3] ?? (protocol === 'https' ? '443' : '80'));
  if (port < 1 || port > 65535) throw new Error(`${name} must have a valid port.`);

  const isHttps = protocol === 'https';
  const isExplicitLocalHttp = __ENV.CIAM_ALLOW_LOCAL_HTTP === 'true'
    && protocol === 'http'
    && ['localhost', '127.0.0.1'].includes(hostname)
    && port === 8080;
  if (!isHttps && !isExplicitLocalHttp) {
    throw new Error(`${name} must use HTTPS; HTTP is allowed only with CIAM_ALLOW_LOCAL_HTTP=true on localhost:8080.`);
  }

  return value;
}

function isActiveResponse(response) {
  try {
    return response.json('active') === true;
  } catch {
    return false;
  }
}