<?php

declare(strict_types=1);

namespace OPNsense\BlankVpn;

final class ListOverlap extends \DomainException
{
    public function __construct(public readonly array $details)
    {
        parent::__construct('A Multi-Path entry overlaps another routed list. Open Details to see the conflict.');
    }
}
