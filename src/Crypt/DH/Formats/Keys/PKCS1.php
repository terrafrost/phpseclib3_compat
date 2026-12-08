<?php

/**
 * PKCS#1 Formatted DH Key Handler
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt\DH\Formats\Keys;

use phpseclib4\Crypt\DH\Formats\Keys\PKCS1 as PKCS1New;

/**
 * PKCS#1 Formatted DH Key Handler
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
abstract class PKCS1
{
    public static function __callStatic(string $name, array $args): mixed
    {
        $r = PKCS1New::$name(...$args);
        \phpseclib3\File\ASN1::convertPrimitives($r);
        return $r;
    }
}
