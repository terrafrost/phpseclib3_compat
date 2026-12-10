<?php

/**
 * Pure-PHP implementation of AES.
 *
 * PHP version 8.1+
 *
 * If {@link self::setKeyLength() setKeyLength()} isn't called, it'll be calculated from
 * {@link self::setKey() setKey()}.  ie. if the key is 128-bits, the key length will be 128-bits.  If it's 136-bits
 * it'll be null-padded to 192-bits and 192 bits will be the key length until {@link self::setKey() setKey()}
 * is called, again, at which point, it'll be recalculated.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $aes = new \phpseclib3\Crypt\AES('ctr');
 *
 *    $aes->setKey('abcdefghijklmnop');
 *
 *    $plaintext = str_repeat('a', 10 * 1024);
 *
 *    echo $aes->decrypt($aes->encrypt($plaintext));
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt;

use phpseclib3\Common\ExceptionConverter;
use phpseclib3\Crypt\Common\BlockCipher;
use phpseclib3\Exception\BadModeException;
use phpseclib4\Crypt\AES as AESNew;
use phpseclib4\Exception\{
    InvalidArgumentException,
    InvalidModeException
};

/**
 * Pure-PHP implementation of AES.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class AES extends BlockCipher
{
    private AESNew $cipher;

    /**
     * Default Constructor.
     */
    public function __construct(string $mode)
    {
        try {
            $this->cipher = new AESNew($mode);
        } catch (InvalidModeException | InvalidArgumentException $e) {
            // v4 throws InvalidArgumentException for unknown modes and for stream mode. v3 throws BadModeException
            throw new BadModeException($e->getMessage());
        }
    }

    /**
     * Passes calls through to phpseclib4\Crypt\AES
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
