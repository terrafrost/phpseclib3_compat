<?php

/**
 * Pure-PHP implementation of Salsa20.
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt;

use phpseclib3\Common\ExceptionConverter;
use phpseclib3\Crypt\Common\StreamCipher;
use phpseclib4\Crypt\Salsa20 as Salsa20New;

/**
 * Pure-PHP implementation of Salsa20.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class Salsa20 extends StreamCipher
{
    /**
     * @see Salsa20::crypt()
     */
    public const ENCRYPT = 0;

    /**
     * @see Salsa20::crypt()
     */
    public const DECRYPT = 1;

    private Salsa20New $cipher;

    /**
     * Default Constructor.
     */
    public function __construct()
    {
        $this->cipher = new Salsa20New();
    }

    /**
     * Passes calls through to phpseclib4\Crypt\Salsa20
     */
    public function __call(string $name, array $args): mixed
    {
        try {
            return self::engineResult($name, $this->cipher->$name(...self::engineArgs($name, $args)));
        } catch (\Throwable $e) {
            throw ExceptionConverter::convert($e);
        }
    }
}
