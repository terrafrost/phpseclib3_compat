<?php

/**
 * Pure-PHP implementation of EC.
 *
 * Here's an example of how to create signatures and verify signatures with this library:
 * <code>
 * <?php
 * include 'vendor/autoload.php';
 *
 * $private = \phpseclib3\Crypt\EC::createKey('secp256k1');
 * $public = $private->getPublicKey();
 *
 * $plaintext = 'terrafrost';
 *
 * $signature = $private->sign($plaintext);
 *
 * echo $public->verify($plaintext, $signature) ? 'verified' : 'unverified';
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib3\Crypt;

use phpseclib3\Common\ExceptionConverter;
use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\EC\{Parameters, PrivateKey, PublicKey};
use phpseclib4\Crypt\{Hash as Hash2, EC as EC2};
use phpseclib4\Exception\{
    BadMethodCallException,
    UnexpectedValueException
};

/**
 * Pure-PHP implementation of EC.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @method static PrivateKey createKey(string $curve)
 * @method string|array getCurve()
 * @method int getLength()
 * @method string getEncodedCoordinates()
 * @method static PublicKey|string convertPointToPublicKey(string $curveName, string $secret, bool $toPublicKey = true)
 * @method Parameters getParameters(string $type = 'PKCS1')
 * @method EC withSignatureFormat(string $format)
 * @method string getSignatureFormat()
 * @method EC withContext(?string $context = null)
 * @method string getContext()
 */
abstract class EC extends AsymmetricKey
{
    protected EC2 $key;

    public function __call(string $name, array $args): mixed
    {
        $emptyPassword = $this->preparePassword($name, $args);
        try {
            $result = $this->keyForCall($name, $args)->$name(...$args);
        } catch (\Throwable $e) {
            if ($name === 'getContext' && $e instanceof BadMethodCallException) {
                // phpseclib 4 throws an exception when no context has been set whereas phpseclib 3 returns null
                return null;
            }
            if ($name === 'verify' && $e instanceof UnexpectedValueException && ($e->getTrace()[0]['function'] ?? '') === 'verify') {
                // phpseclib 4 throws an exception when the signature is an array and the signature format isn't Raw (or
                // vice versa) whereas phpseclib 3 returns false
                return false;
            }
            throw ExceptionConverter::convert($e);
        }
        if ($result instanceof EC2) {
            $temp = match ($result::class) {
                // needed for EC::getParameters()
                EC2\Parameters::class => new EC\Parameters(),
                // needed for withHash() and the like
                EC2\PrivateKey::class => new EC\PrivateKey(),
                EC2\PublicKey::class => new EC\PublicKey()
            };
            $temp->key = $result;
            $temp->emptyPassword = $emptyPassword;
            return $temp;
        }
        // this bit is needed for PublicKey::getHash(), PrivateKey::getHash(), etc.
        if ($result instanceof Hash2) {
            return new Hash($result->getHash());
        }
        return $result;
    }

    public static function __callStatic(string $name, array $args): mixed
    {
        if (substr($name, 0, 4) == 'load' && ($args[1] ?? false) === false) {
            $args[1] = null;
        }
        static::checkStaticCall($name, $args);
        try {
            $result = (static::newClass())::$name(...$args);
        } catch (\Throwable $e) {
            throw ExceptionConverter::convert($e);
        }
        // this bit is needed for EC::createKey(), EC::loadFormat(), etc.
        if ($result instanceof EC2) {
            $temp = match ($result::class) {
                EC2\PrivateKey::class => new EC\PrivateKey(),
                EC2\PublicKey::class => new EC\PublicKey()
            };
            $temp->key = $result;
            return $temp;
        }
        return $result;
    }

    public function __toString(): string
    {
        return (string) $this->key;
    }
}
