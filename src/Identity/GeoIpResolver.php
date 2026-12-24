<?php

declare(strict_types=1);

namespace App\Identity;

use GeoIp2\Database\Reader;
use GeoIp2\Exception\AddressNotFoundException;
use MaxMind\Db\Reader\InvalidDatabaseException;
use Symfony\Component\Intl\Countries;
use Symfony\Contracts\HttpClient\Exception\ExceptionInterface;
use Symfony\Contracts\HttpClient\HttpClientInterface;

final readonly class GeoIpResolver
{
    private const MAX_RESPONSE_BYTES = 16384;

    public function __construct(
        private HttpClientInterface $httpClient,
        private string $ipinfoToken,
        private string $countryDatabasePath,
        private string $asnDatabasePath,
        private float $timeoutSeconds = 1.5,
    ) {
    }

    public function resolve(string $ipAddress): ?ResolvedIpMetadata
    {
        if (!$this->isPublicIp($ipAddress)) {
            return null;
        }

        $ipquery = $this->requestJson('https://api.ipquery.io/'.rawurlencode($ipAddress).'?format=json');
        $resolved = $ipquery === null ? null : $this->fromIpquery($ipquery);
        if ($resolved !== null) {
            return $resolved;
        }

        if ($this->ipinfoToken !== '') {
            $url = 'https://api.ipinfo.io/lite/'.rawurlencode($ipAddress);
            $ipinfo = $this->requestJson($url, ['Authorization' => 'Bearer '.$this->ipinfoToken]);
            $resolved = $ipinfo === null ? null : $this->fromIpinfo($ipinfo);
            if ($resolved !== null) {
                return $resolved;
            }
        }

        return $this->fromMaxMind($ipAddress);
    }

    /** @param array<string, mixed> $payload */
    private function fromIpquery(array $payload): ?ResolvedIpMetadata
    {
        $location = $payload['location'] ?? null;
        $isp = $payload['isp'] ?? null;
        if (!is_array($location)) {
            return null;
        }

        return $this->metadata(
            $location['country_code'] ?? null,
            $location['country'] ?? null,
            is_array($isp) ? ($isp['asn'] ?? null) : null,
            is_array($isp) ? ($isp['org'] ?? null) : null,
        );
    }

    /** @param array<string, mixed> $payload */
    private function fromIpinfo(array $payload): ?ResolvedIpMetadata
    {
        return $this->metadata(
            $payload['country_code'] ?? null,
            $payload['country'] ?? null,
            $payload['asn'] ?? null,
            $payload['as_name'] ?? null,
        );
    }

    private function fromMaxMind(string $ipAddress): ?ResolvedIpMetadata
    {
        if ($this->countryDatabasePath === '' || !is_readable($this->countryDatabasePath)) {
            return null;
        }

        $countryReader = null;
        $asnReader = null;
        try {
            $countryReader = new Reader($this->countryDatabasePath);
            $country = $countryReader->country($ipAddress)->country;
            $asn = null;
            $organization = null;
            if ($this->asnDatabasePath !== '' && is_readable($this->asnDatabasePath)) {
                try {
                    $asnReader = new Reader($this->asnDatabasePath);
                    $record = $asnReader->asn($ipAddress);
                    $asn = $record->autonomousSystemNumber === null ? null : 'AS'.$record->autonomousSystemNumber;
                    $organization = $record->autonomousSystemOrganization;
                } catch (AddressNotFoundException|InvalidDatabaseException|\RuntimeException|\BadMethodCallException|\InvalidArgumentException) {
                    $asnReader?->close();
                    $asnReader = null;
                }
            }

            return $this->metadata($country->isoCode, $country->name, $asn, $organization);
        } catch (AddressNotFoundException|InvalidDatabaseException|\RuntimeException|\BadMethodCallException|\InvalidArgumentException) {
            return null;
        } finally {
            $countryReader?->close();
            $asnReader?->close();
        }
    }

    /**
     * @param array<string, string> $headers
     *
     * @return array<string, mixed>|null
     */
    private function requestJson(string $url, array $headers = []): ?array
    {
        $response = null;
        try {
            $response = $this->httpClient->request('GET', $url, [
                'timeout' => min(max($this->timeoutSeconds, 0.25), 2.0),
                'max_duration' => min(max($this->timeoutSeconds, 0.25), 2.0),
                'max_redirects' => 0,
                'headers' => array_merge(['Accept' => 'application/json'], $headers),
            ]);
            if ($response->getStatusCode() !== 200) {
                return null;
            }

            $body = '';
            foreach ($this->httpClient->stream($response, $this->timeoutSeconds) as $chunk) {
                if ($chunk->isTimeout()) {
                    return null;
                }

                $body .= $chunk->getContent();
                if (strlen($body) > self::MAX_RESPONSE_BYTES) {
                    return null;
                }
            }

            $payload = json_decode($body, true, flags: JSON_THROW_ON_ERROR);
            if (!is_array($payload)) {
                return null;
            }

            $object = [];
            foreach ($payload as $key => $value) {
                if (!is_string($key)) {
                    return null;
                }

                $object[$key] = $value;
            }

            return $object;
        } catch (ExceptionInterface|\JsonException|\RuntimeException) {
            return null;
        } finally {
            $response?->cancel();
        }
    }

    private function metadata(mixed $rawCountryCode, mixed $rawCountryName, mixed $rawAsn, mixed $rawOrganization): ?ResolvedIpMetadata
    {
        if (
            !is_string($rawCountryCode)
            || preg_match('/\A[A-Za-z]{2}\z/D', $rawCountryCode) !== 1
            || !Countries::exists(strtoupper($rawCountryCode))
        ) {
            return null;
        }

        $countryName = $this->safeLabel($rawCountryName, 100) ?? Countries::getName(strtoupper($rawCountryCode));
        $asn = null;
        if (is_string($rawAsn) && preg_match('/\A(?:AS)?(\d{1,10})\z/iD', trim($rawAsn), $matches) === 1) {
            $asn = 'AS'.$matches[1];
        } elseif (is_int($rawAsn) && $rawAsn > 0) {
            $asn = 'AS'.$rawAsn;
        }
        $organization = $this->safeLabel($rawOrganization, 100);
        $networkLabel = $asn === null ? $organization : $asn.($organization === null ? '' : ' '.$organization);

        return new ResolvedIpMetadata(strtoupper($rawCountryCode), $countryName, $networkLabel);
    }

    private function safeLabel(mixed $value, int $maximumLength): ?string
    {
        if (!is_string($value)) {
            return null;
        }

        $value = trim(preg_replace('/[\x00-\x1f\x7f]+/u', ' ', $value) ?? '');

        return $value === '' ? null : mb_substr($value, 0, $maximumLength);
    }

    private function isPublicIp(string $ipAddress): bool
    {
        return filter_var(
            $ipAddress,
            FILTER_VALIDATE_IP,
            FILTER_FLAG_NO_PRIV_RANGE | FILTER_FLAG_NO_RES_RANGE,
        ) !== false;
    }
}
