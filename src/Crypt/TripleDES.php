<?php

/**
 * Pure-PHP implementation of Triple DES.
 *
 * Uses mcrypt, if available, and an internal implementation, otherwise.  Operates in the EDE3 mode (encrypt-decrypt-encrypt).
 *
 * PHP version 8.1+
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $des = new \phpseclib3\Crypt\TripleDES('ctr');
 *
 *    $des->setKey('abcdefghijklmnopqrstuvwx');
 *
 *    $plaintext = str_repeat('a', 1024);
 *
 *    echo $des->decrypt($des->encrypt($plaintext));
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
use phpseclib3\Exception\{
    BadModeException,
    InsufficientSetupException
};
use phpseclib4\Crypt\TripleDES as TripleDESNew;
use phpseclib4\Exception\{
    InvalidArgumentException,
    InvalidModeException
};

/**
 * Pure-PHP implementation of Triple DES.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class TripleDES extends BlockCipher
{
    /**
     * Encrypt / decrypt using inner chaining
     *
     * Inner chaining is used by SSH-1 and is generally considered to be less secure then outer chaining (self::MODE_CBC3).
     */
    public const MODE_3CBC = -2;

    /**
     * Encrypt / decrypt using outer chaining
     *
     * Outer chaining is used by SSH-2 and when the mode is set to \phpseclib3\Crypt\Common\BlockCipher::MODE_CBC.
     */
    public const MODE_CBC3 = self::MODE_CBC;

    private TripleDESNew $cipher;

    /**
     * Is the 3CBC (inner chaining) mode being used?
     *
     * phpseclib4\Crypt\TripleDES doesn't expose this - getMode() returns 'cbc' for 3CBC
     */
    private bool $mode3cbc = false;

    /**
     * Has a key been set?
     *
     * Only tracked to work around phpseclib4\Crypt\TripleDES throwing a TypeError in 3CBC mode when no key has been
     * set (it calls strlen() on the null key)
     */
    private bool $keySet = false;

    /**
     * Default Constructor.
     */
    public function __construct(string $mode)
    {
        try {
            $this->cipher = new TripleDESNew($mode);
        } catch (InvalidModeException | InvalidArgumentException $e) {
            // v4 throws InvalidArgumentException for unknown modes and for stream mode and InvalidModeException
            // for GCM (DES's block size is too small for it). v3 throws BadModeException for all of them
            throw new BadModeException($e->getMessage());
        }
        $this->mode3cbc = strtolower($mode) === '3cbc';
    }

    /**
     * Passes calls through to phpseclib4\Crypt\TripleDES
     */
    public function __call(string $name, array $args): mixed
    {
        if ($this->mode3cbc && !$this->keySet && in_array($name, ['encrypt', 'decrypt'], true)) {
            throw new InsufficientSetupException('No key has been defined - call setKey() first');
        }

        try {
            $result = self::engineResult($name, $this->cipher->$name(...self::engineArgs($name, $args)));
        } catch (\Throwable $e) {
            throw ExceptionConverter::convert($e);
        }

        if ($name === 'setKey' || $name === 'setPassword') {
            $this->keySet = true;
        }

        return $result;
    }
}
