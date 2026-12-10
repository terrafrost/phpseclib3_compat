<?php

/**
 * Pure-PHP implementation of ChaCha20.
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
use phpseclib4\Crypt\ChaCha20 as ChaCha20New;

/**
 * Pure-PHP implementation of ChaCha20.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class ChaCha20 extends StreamCipher
{
    /**
     * In phpseclib 3 ChaCha20 extends Salsa20 and inherits these from it
     *
     * @see Salsa20::crypt()
     */
    public const ENCRYPT = 0;

    /**
     * @see Salsa20::crypt()
     */
    public const DECRYPT = 1;

    private ChaCha20New $cipher;

    /**
     * Default Constructor.
     */
    public function __construct()
    {
        $this->cipher = new ChaCha20New();
    }

    /**
     * Passes calls through to phpseclib4\Crypt\ChaCha20
     */
    public function __call(string $name, array $args): mixed
    {
        $arg = $args[array_key_first($args)] ?? null;

        // v3 checks this explicitly; in v4 it's a type declaration, which, without strict_types, would coerce ints
        // and floats to strings and would throw a TypeError for everything else
        if ($name === 'setNonce' && !is_string($arg)) {
            throw new \UnexpectedValueException('The nonce should be a string');
        }

        try {
            return self::engineResult($name, $this->cipher->$name(...self::engineArgs($name, $args)));
        } catch (\Throwable $e) {
            throw ExceptionConverter::convert($e);
        }
    }
}
