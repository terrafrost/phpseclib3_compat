<?php

/**
 * PKCS#8 Formatted DH Key Handler
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt\DH\Formats\Keys;

use phpseclib4\Crypt\DH\Formats\Keys\PKCS8 as PKCS8New;

/**
 * PKCS#8 Formatted DH Key Handler
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS8
{
    public static function __callStatic(string $name, array $args): mixed
    {
        $r = PKCS8New::$name(...$args);
        \phpseclib3\File\ASN1::convertPrimitives($r);
        return $r;
    }
}
