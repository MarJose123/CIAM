<?php

declare(strict_types=1);

namespace App\Identity;

use App\Entity\AccountSecurityRule;
use App\Entity\LocalAccount;
use App\Repository\AccountSecurityRuleRepository;
use Doctrine\ORM\EntityManagerInterface;
use Symfony\Component\Intl\Countries;

final readonly class AccountSecurityPolicyService
{
    public function __construct(
        private AccountSecurityRuleRepository $rules,
        private EntityManagerInterface $entityManager,
        private GeoIpResolver $geoIp,
        private IpNetwork $networks,
        private IdentityAuditLogger $audit,
    ) {
    }

    /** @return list<AccountSecurityRule> */
    public function rulesFor(LocalAccount $account): array
    {
        return $this->rules->findForAccount($account);
    }

    public function addRule(
        LocalAccount $account,
        AccountRuleType $type,
        AccountRuleEffect $effect,
        string $value,
    ): bool {
        $normalizedValue = $this->normalizeRuleValue($type, $value);
        if ($normalizedValue === null) {
            return false;
        }

        foreach ($this->rules->findForAccountAndType($account, $type) as $existing) {
            if ($existing->getEffect() === $effect && $existing->getValue() === $normalizedValue) {
                return false;
            }
        }

        $this->entityManager->persist(new AccountSecurityRule($account, $type, $effect, $normalizedValue));
        $this->entityManager->flush();
        $this->audit->record('account.security_rule_added', $account);

        return true;
    }

    public function removeRule(LocalAccount $account, int $ruleId): bool
    {
        $rule = $this->rules->findOwnedById($account, $ruleId);
        if ($rule === null) {
            return false;
        }

        if (
            $account->isCountryAllowlistEnabled()
            && $rule->getType() === AccountRuleType::Country
            && $rule->getEffect() === AccountRuleEffect::Allow
            && $this->countryAllowRuleCount($account) === 1
        ) {
            throw new \DomainException('Country allowlisting requires at least one country Allow rule.');
        }

        $this->entityManager->remove($rule);
        $this->entityManager->flush();
        $this->audit->record('account.security_rule_removed', $account);

        return true;
    }

    public function setCountryAllowlistEnabled(LocalAccount $account, bool $enabled): void
    {
        if ($account->isCountryAllowlistEnabled() === $enabled) {
            return;
        }

        if ($enabled && $this->countryAllowRuleCount($account) === 0) {
            throw new \DomainException('Country allowlisting requires at least one country Allow rule.');
        }

        $account->setCountryAllowlistEnabled($enabled);
        $this->entityManager->flush();
        $this->audit->record('account.country_allowlist_updated', $account);
    }

    public function permitsLocalSignIn(LocalAccount $account, ?string $clientIp): bool
    {
        $ipRules = $this->rules->findForAccountAndType($account, AccountRuleType::Ip);
        if ($ipRules !== []) {
            if ($clientIp === null || !$this->matchesIpRules($ipRules, $clientIp)) {
                return false;
            }
        }

        $countryRules = $this->rules->findForAccountAndType($account, AccountRuleType::Country);
        $hasCountryDeny = false;
        foreach ($countryRules as $rule) {
            if ($rule->getEffect() === AccountRuleEffect::Deny) {
                $hasCountryDeny = true;
                break;
            }
        }
        if (!$account->isCountryAllowlistEnabled() && !$hasCountryDeny) {
            return true;
        }

        $location = $clientIp === null ? null : $this->geoIp->resolve($clientIp);
        if ($location === null) {
            return false;
        }

        foreach ($countryRules as $rule) {
            if ($rule->getEffect() === AccountRuleEffect::Deny && $rule->getValue() === $location->countryCode) {
                return false;
            }
        }

        if (!$account->isCountryAllowlistEnabled()) {
            return true;
        }

        foreach ($countryRules as $rule) {
            if ($rule->getEffect() === AccountRuleEffect::Allow && $rule->getValue() === $location->countryCode) {
                return true;
            }
        }

        return false;
    }

    /** @param list<AccountSecurityRule> $rules */
    private function matchesIpRules(array $rules, string $clientIp): bool
    {
        $hasAllowRules = false;
        $matchesAllowRule = false;
        foreach ($rules as $rule) {
            if ($rule->getEffect() === AccountRuleEffect::Allow) {
                $hasAllowRules = true;
                $matchesAllowRule = $matchesAllowRule || $this->networks->contains($rule->getValue(), $clientIp);
            } elseif ($this->networks->contains($rule->getValue(), $clientIp)) {
                return false;
            }
        }

        return !$hasAllowRules || $matchesAllowRule;
    }

    private function countryAllowRuleCount(LocalAccount $account): int
    {
        $count = 0;
        foreach ($this->rules->findForAccountAndType($account, AccountRuleType::Country) as $rule) {
            if ($rule->getEffect() === AccountRuleEffect::Allow) {
                ++$count;
            }
        }

        return $count;
    }

    private function normalizeRuleValue(AccountRuleType $type, string $value): ?string
    {
        $value = trim($value);
        if ($type === AccountRuleType::Ip) {
            try {
                return $this->networks->normalize($value);
            } catch (\InvalidArgumentException) {
                return null;
            }
        }

        $countryCode = strtoupper($value);

        return Countries::exists($countryCode) ? $countryCode : null;
    }
}
