<?php

declare(strict_types=1);

namespace Loogaroo\Parry\Engine;

/**
 * Value extracted from the request, ready to be inspected.
 */
final readonly class Target
{
    /**
     * @param  string  $key  Value key (dot notation for nested arrays: "user.email").
     * @param  string  $value  Raw value, already truncated to the maximum inspected size.
     * @param  bool  $truncated  The original value could not be inspected in full.
     */
    public function __construct(
        public TargetSource $source,
        public string $key,
        public string $value,
        public bool $truncated = false,
    ) {}

    /**
     * Full target name, used in logs: "query.q", "body.user.email", "header.user-agent".
     */
    public function name(): string
    {
        return $this->key === '' ? $this->source->value : $this->source->value.'.'.$this->key;
    }
}
