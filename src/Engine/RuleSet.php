<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

use InvalidArgumentException;
use LogicException;
use Loogaroo\Parry\Rules\CommandInjectionRule;
use Loogaroo\Parry\Rules\Contracts\RequestRule;
use Loogaroo\Parry\Rules\Contracts\Rule;
use Loogaroo\Parry\Rules\FileUploadRule;
use Loogaroo\Parry\Rules\FormulaInjectionRule;
use Loogaroo\Parry\Rules\HeaderInjectionRule;
use Loogaroo\Parry\Rules\JndiInjectionRule;
use Loogaroo\Parry\Rules\LdapInjectionRule;
use Loogaroo\Parry\Rules\NoSqlInjectionRule;
use Loogaroo\Parry\Rules\PathTraversalRule;
use Loogaroo\Parry\Rules\PatternRule;
use Loogaroo\Parry\Rules\PhpInjectionRule;
use Loogaroo\Parry\Rules\ProtocolAnomalyRule;
use Loogaroo\Parry\Rules\RemoteFileInclusionRule;
use Loogaroo\Parry\Rules\ScannerUserAgentRule;
use Loogaroo\Parry\Rules\SensitivePathProbeRule;
use Loogaroo\Parry\Rules\ServerSideIncludeRule;
use Loogaroo\Parry\Rules\Signature;
use Loogaroo\Parry\Rules\SqlInjectionRule;
use Loogaroo\Parry\Rules\SsrfRule;
use Loogaroo\Parry\Rules\TemplateInjectionRule;
use Loogaroo\Parry\Rules\UnsignedTokenRule;
use Loogaroo\Parry\Rules\XssRule;
use Loogaroo\Parry\Rules\XxeRule;
use Loogaroo\Parry\Settings;

/**
 * Active rule set: filtered by paranoia level and disabled rules, compiled
 * once and indexed by value source.
 */
final class RuleSet
{
    /**
     * Rules shipped with Parry, in evaluation order (from the cheapest and
     * most frequent to the rarest).
     *
     * @var list<class-string<Rule|RequestRule>>
     */
    public const DEFAULT_RULES = [
        ProtocolAnomalyRule::class,
        ScannerUserAgentRule::class,
        SensitivePathProbeRule::class,
        SqlInjectionRule::class,
        XssRule::class,
        PathTraversalRule::class,
        CommandInjectionRule::class,
        PhpInjectionRule::class,
        RemoteFileInclusionRule::class,
        SsrfRule::class,
        XxeRule::class,
        HeaderInjectionRule::class,
        TemplateInjectionRule::class,
        ServerSideIncludeRule::class,
        LdapInjectionRule::class,
        NoSqlInjectionRule::class,
        JndiInjectionRule::class,
        FileUploadRule::class,
        FormulaInjectionRule::class,
        UnsignedTokenRule::class,
    ];

    /** @var array<string, list<CompiledRule>> Value rules per source (key: TargetSource::value). */
    private array $bySource = [];

    /** @var list<CompiledRule> */
    private array $compiled = [];

    /**
     * Combined gates per source and subject (0: normalized, 1: decoded):
     * false = no rule, null = always evaluate, string = regex to satisfy.
     *
     * @var array<string, array{0: string|false|null, 1: string|false|null}>
     */
    private array $gates = [];

    /** @var list<RequestRule> */
    private array $requestRules = [];

    /** @var array<string, Signature> Active signatures, indexed by id. */
    private array $enabled = [];

    /** @var list<array{signature: Signature, category: Category, enabled: bool}> */
    private array $catalog = [];

    /**
     * @param  iterable<Rule|RequestRule>  $rules
     * @param  int|null  $paranoia  Forced paranoia level (tester), otherwise the configured one.
     */
    public function __construct(Settings $settings, iterable $rules, ?int $paranoia = null)
    {
        $disabled = array_fill_keys($settings->disabledRules, true);
        $level = $paranoia ?? $settings->paranoiaLevel;
        $seen = [];

        foreach ($rules as $rule) {
            $active = [];

            foreach ($rule->signatures() as $signature) {
                if (isset($seen[$signature->id])) {
                    throw new LogicException("Duplicate Parry rule id [{$signature->id}].");
                }
                $seen[$signature->id] = true;

                $isEnabled = $signature->paranoia <= $level && ! isset($disabled[$signature->id]);
                $this->catalog[] = ['signature' => $signature, 'category' => $rule->category(), 'enabled' => $isEnabled];

                if ($isEnabled) {
                    $active[] = $signature;
                    $this->enabled[$signature->id] = $signature;
                }
            }

            if ($rule instanceof RequestRule) {
                if ($active !== []) {
                    $this->requestRules[] = $rule;
                }

                continue;
            }

            $compiled = CompiledRule::from($rule, $active);
            if ($compiled === null) {
                continue;
            }

            $this->compiled[] = $compiled;
            foreach ($rule->sources() as $source) {
                $this->bySource[$source->value][] = $compiled;
            }
        }

        foreach ($this->bySource as $source => $list) {
            $this->gates[$source] = [$this->combineGates($list, false), $this->combineGates($list, true)];
        }
    }

    /**
     * Combined gate of a source for a subject type.
     *
     * @return string|false|null false = no rule of this type, null = no gate (always evaluate).
     */
    public function gate(TargetSource $source, bool $decoded): string|false|null
    {
        // Beware: null ("always evaluate") is a value in its own right, not an absence.
        if (! \array_key_exists($source->value, $this->gates)) {
            return false;
        }

        return $this->gates[$source->value][$decoded ? 1 : 0];
    }

    /**
     * @param  list<CompiledRule>  $rules
     */
    private function combineGates(array $rules, bool $decoded): string|false|null
    {
        $parts = [];

        foreach ($rules as $compiled) {
            if ($compiled->rule->usesDecodedSubject() !== $decoded) {
                continue;
            }

            $gate = $compiled->rule instanceof PatternRule ? $compiled->rule->gate() : null;
            if ($gate === null) {
                return null;
            }

            $parts[] = '(?:'.$gate.')';
        }

        return $parts === [] ? false : CompiledRule::wrap(implode('|', $parts));
    }

    /**
     * Instantiates the default rules and the custom rules.
     *
     * @param  callable(string): object  $resolve
     */
    public static function make(Settings $settings, callable $resolve, ?int $paranoia = null): self
    {
        $rules = [];

        foreach ([...self::DEFAULT_RULES, ...$settings->customRules] as $class) {
            $rule = $resolve($class);

            if (! $rule instanceof Rule && ! $rule instanceof RequestRule) {
                throw new InvalidArgumentException("Parry rule [{$class}] must implement Rule or RequestRule.");
            }

            $rules[] = $rule;
        }

        return new self($settings, $rules, $paranoia);
    }

    /**
     * Active signature by id (null when unknown or inactive).
     */
    public function enabledSignature(string $id): ?Signature
    {
        return $this->enabled[$id] ?? null;
    }

    /**
     * Description of a signature (admin), empty string when unknown.
     */
    public function describe(string $id): string
    {
        foreach ($this->catalog as $entry) {
            if ($entry['signature']->id === $id) {
                return $entry['signature']->description;
            }
        }

        return '';
    }

    /**
     * Value rules that apply to a source.
     *
     * @return list<CompiledRule>
     */
    public function forSource(TargetSource $source): array
    {
        return $this->bySource[$source->value] ?? [];
    }

    /**
     * All active value rules.
     *
     * @return list<CompiledRule>
     */
    public function compiled(): array
    {
        return $this->compiled;
    }

    /**
     * Active request rules.
     *
     * @return list<RequestRule>
     */
    public function requestRules(): array
    {
        return $this->requestRules;
    }

    /**
     * Whether a signature is active.
     */
    public function isEnabled(string $id): bool
    {
        return isset($this->enabled[$id]);
    }

    /**
     * Full catalog of signatures (active or not), for the admin and the commands.
     *
     * @return list<array{signature: Signature, category: Category, enabled: bool}>
     */
    public function catalog(): array
    {
        return $this->catalog;
    }
}
