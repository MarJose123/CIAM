<?php

declare(strict_types=1);

namespace App\Entity;

use App\Identity\AccountRuleEffect;
use App\Identity\AccountRuleType;
use App\Repository\AccountSecurityRuleRepository;
use Doctrine\ORM\Mapping as ORM;

#[ORM\Entity(repositoryClass: AccountSecurityRuleRepository::class)]
#[ORM\Table(name: 'account_security_rules')]
#[ORM\UniqueConstraint(name: 'uniq_account_security_rule', columns: ['account_id', 'rule_type', 'effect', 'rule_value'])]
#[ORM\Index(name: 'idx_account_security_rule_scope', columns: ['account_id', 'rule_type'])]
class AccountSecurityRule
{
    #[ORM\Id]
    #[ORM\GeneratedValue]
    #[ORM\Column]
    /** @phpstan-ignore property.unusedType (Doctrine assigns the generated identifier after insertion.) */
    private ?int $id = null;

    #[ORM\ManyToOne(targetEntity: LocalAccount::class)]
    #[ORM\JoinColumn(name: 'account_id', nullable: false, onDelete: 'CASCADE')]
    private LocalAccount $account;

    #[ORM\Column(name: 'rule_type', length: 16)]
    private string $type;

    #[ORM\Column(length: 8)]
    private string $effect;

    #[ORM\Column(name: 'rule_value', length: 255)]
    private string $value;

    public function __construct(
        LocalAccount $account,
        AccountRuleType $type,
        AccountRuleEffect $effect,
        string $value,
    ) {
        $this->account = $account;
        $this->type = $type->value;
        $this->effect = $effect->value;
        $this->value = $value;
    }

    public function getId(): ?int
    {
        return $this->id;
    }

    public function getAccount(): LocalAccount
    {
        return $this->account;
    }

    public function getType(): AccountRuleType
    {
        return AccountRuleType::from($this->type);
    }

    public function getEffect(): AccountRuleEffect
    {
        return AccountRuleEffect::from($this->effect);
    }

    public function getValue(): string
    {
        return $this->value;
    }
}
