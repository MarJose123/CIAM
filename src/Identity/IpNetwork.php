<?php

declare(strict_types=1);

namespace App\Identity;

final readonly class IpNetwork
{
    public function normalize(string $network): string
    {
        $parts = explode('/', trim($network), 2);
        $address = $parts[0];
        $packed = inet_pton($address);
        if ($packed === false) {
            throw new \InvalidArgumentException('Enter a valid IPv4 or IPv6 address or network.');
        }

        $bits = strlen($packed) * 8;
        $prefix = $parts[1] ?? (string) $bits;
        if (!ctype_digit($prefix) || (int) $prefix > $bits) {
            throw new \InvalidArgumentException('Enter a valid IPv4 or IPv6 network prefix.');
        }
        $prefixLength = (int) $prefix;

        if (
            strlen($packed) === 16
            && substr($packed, 0, 12) === str_repeat("\0", 10)."\xff\xff"
            && $prefixLength >= 96
        ) {
            $packed = substr($packed, 12);
            $prefixLength -= 96;
        }

        $mask = '';
        for ($offset = 0; $offset < strlen($packed); ++$offset) {
            $remainingBits = max(0, min(8, $prefixLength - ($offset * 8)));
            $mask .= chr($remainingBits === 0 ? 0 : (0xFF << (8 - $remainingBits)) & 0xFF);
        }

        $normalizedAddress = inet_ntop($packed & $mask);
        if ($normalizedAddress === false) {
            throw new \InvalidArgumentException('Enter a valid IPv4 or IPv6 network.');
        }

        return strtolower($normalizedAddress).'/'.$prefixLength;
    }

    public function contains(string $network, string $address): bool
    {
        try {
            $normalizedNetwork = $this->normalize($network);
            $normalizedAddress = $this->normalize($address);
        } catch (\InvalidArgumentException) {
            return false;
        }

        [$networkAddress, $networkPrefix] = explode('/', $normalizedNetwork, 2);
        [$candidateAddress] = explode('/', $normalizedAddress, 2);
        $networkBytes = inet_pton($networkAddress);
        $candidateBytes = inet_pton($candidateAddress);
        if ($networkBytes === false || $candidateBytes === false || strlen($networkBytes) !== strlen($candidateBytes)) {
            return false;
        }

        $mask = '';
        $prefixLength = (int) $networkPrefix;
        for ($offset = 0; $offset < strlen($networkBytes); ++$offset) {
            $remainingBits = max(0, min(8, $prefixLength - ($offset * 8)));
            $mask .= chr($remainingBits === 0 ? 0 : (0xFF << (8 - $remainingBits)) & 0xFF);
        }

        return ($networkBytes & $mask) === ($candidateBytes & $mask);
    }
}
