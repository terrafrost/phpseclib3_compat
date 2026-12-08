<?php

/**
 * Base Class for all asymmetric key ciphers
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      https://phpseclib.com/
 */

declare(strict_types=1);

namespace phpseclib3\Crypt\Common;

use phpseclib3\Crypt\Hash;
use phpseclib3\Exception\{
    BadConfigurationException,
    BadDecryptionException,
    InconsistentSetupException,
    InsufficientSetupException,
    NoKeyLoadedException,
    UnsupportedAlgorithmException,
    UnsupportedCurveException,
    UnsupportedFormatException,
    UnsupportedOperationException
};
use phpseclib4\Crypt\{EC as ECNew, RSA as RSANew};
use phpseclib4\Exception\{
    BadConfigurationException as BadConfigurationExceptionNew,
    BadDecryptionException as BadDecryptionExceptionNew,
    BadMethodCallException,
    BaseException,
    InvalidArgumentException,
    InvalidStateException,
    KeyConstraintException,
    LengthException,
    NoKeyLoadedException as NoKeyLoadedExceptionNew,
    PasswordNeededException,
    ResourceLimitException,
    UnexpectedValueException,
    UnsupportedAlgorithmException as UnsupportedAlgorithmExceptionNew,
    UnsupportedCurveException as UnsupportedCurveExceptionNew,
    UnsupportedValueException
};

/**
 * Base Class for all asymmetric cipher classes
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @method Hash getHash()
 * @method AsymmetricKey withHash(string $hash)
 * @method static ?string getForcedEngine()
 * @method static void forceEngine(string $engine)
 * @method ?string getComment()
 * @method string getLoadedFormat()
 * @method static void addFileFormat(string $format)
 * @method static void setOpenSSLConfigPath(string $val)
 * @method static array getSupportedKeyFormats()
 * @method static AsymmetricKey loadParametersFormat(string $type, string $key)
 * @method static PublicKey loadPublicKeyFormat(string $type, string|array $key)
 * @method static PrivateKey loadPrivateKeyFormat(string $type, string|array $key, string|false $password = false)
 * @method static AsymmetricKey loadFormat(string $type, string|array $key, string|false $password = false)
 * @method static AsymmetricKey loadParameters(string $key)
 * @method static PublicKey loadPublicKey(string|array $key)
 * @method static PrivateKey loadPrivateKey(string|array $key)
 * @method static AsymmetricKey load(string|array $key, string|false $password = false)
 * @method string|array toString(string $type, array $options = [])
 */
abstract class AsymmetricKey
{
    /**
     * Was the password set to ''?
     *
     * In v3, false, null and '' all mean "no password", except for PuTTY keys, where '' is a password. v4 treats ''
     * as a password for every format so '' is passed to v4 as null and this is used to restore v3's PuTTY behavior
     */
    protected bool $emptyPassword = false;

    /**
     * Returns the phpseclib 4 key this object wraps
     *
     * Needed when one type of key has to be passed to another class, eg. EC keys being passed to DH::computeSecret()
     */
    public function toNew(): \phpseclib4\Crypt\Common\AsymmetricKey
    {
        return $this->key;
    }

    /**
     * Converts v3 "no password" values passed to withPassword() to v4's
     *
     * Returns the value $emptyPassword should have for the key that's returned
     */
    protected function preparePassword(string $name, array &$args): bool
    {
        if ($name !== 'withPassword') {
            return $this->emptyPassword;
        }
        $key = array_key_first($args);
        $password = isset($key) ? $args[$key] : false;
        if ($password === false || $password === null || $password === '') {
            $args = [null];
        }
        return $password === '';
    }

    /**
     * Returns the v4 key a call should be passed through to
     */
    protected function keyForCall(string $name, array $args): object
    {
        $type = $args[array_key_first($args)] ?? null;
        if ($name === 'toString' && $this->emptyPassword && is_string($type) && strtolower($type) === 'putty') {
            return $this->key->withPassword('');
        }
        return $this->key;
    }

    /**
     * Returns the phpseclib 4 class a static call should be passed through to
     *
     * eg. RSA\PrivateKey::createKey() is passed through to the phpseclib 4 RSA\PrivateKey class so that phpseclib 4
     * can throw an exception, since createKey() shouldn't be called from final classes
     */
    protected static function newClass(): string
    {
        return 'phpseclib4' . substr(static::class, strlen('phpseclib3'));
    }

    /**
     * Throws the exceptions phpseclib 3 would have thrown, before a static call is passed through to phpseclib 4
     */
    protected static function checkStaticCall(string $name, array $args): void
    {
        // phpseclib 3's PuTTY plugin returned false for keys that weren't PuTTY keys, resulting in loadFormat()
        // throwing a NoKeyLoadedException, whereas phpseclib 4's throws an UnexpectedValueException
        if (
            preg_match('#^load\w*Format$#', $name) &&
            is_string($args[0] ?? null) && strtolower($args[0]) === 'putty' &&
            is_string($args[1] ?? null) &&
            !str_contains($args[1], 'BEGIN SSH2 PUBLIC KEY') &&
            !str_starts_with(trim($args[1]), 'PuTTY-User-Key-File-')
        ) {
            throw new NoKeyLoadedException('Unable to read key');
        }
    }

    /**
     * Converts the phpseclib 4 exceptions that RSA, DSA and EC can throw to the phpseclib 3 equivalents
     *
     * Which phpseclib 3 exception a phpseclib 4 exception corresponds to can depend on where it was thrown. eg.
     * phpseclib 4 throws LengthException both when an RSA modulus is too short (phpseclib 3 throws \LengthException)
     * and when an RSA message representative is out of range (phpseclib 3 throws \OutOfRangeException). Those are
     * told apart by the method that's being called ($name), its arguments, or, failing that, the phpseclib 4
     * function that threw the exception (from the stack trace)
     */
    protected static function convertKeyException(\Throwable $e, string $name, array $args = [], ?self $key = null): \Throwable
    {
        if ($e instanceof \TypeError && $name === 'createKey' && static::class === \phpseclib3\Crypt\DSA::class) {
            // eg. DSA::createKey('zzz')
            return new InsufficientSetupException('Valid parameters are either two integers (L and N), a single DSA object or no parameters at all.', 0, $e);
        }
        if (!$e instanceof BaseException) {
            return $e;
        }

        $frame = $e->getTrace()[0] ?? [];
        $function = $frame['function'] ?? '';
        $class = $frame['class'] ?? '';
        $shortClass = substr($class, strrpos($class, '\\') + 1);
        $isFormat = (bool) preg_match('#^load\w*Format$#', $name);
        $new = $key?->toNew();
        $isMontgomery = $new instanceof ECNew && in_array($new->getCurve(), ['Curve25519', 'Curve448'], true);
        $isMultiPrime = $new instanceof RSANew\PrivateKey && count($new->toArray()['primes'] ?? []) > 2;
        $message = $e->getMessage();

        return match (true) {
            $e instanceof NoKeyLoadedExceptionNew => new NoKeyLoadedException($message, 0, $e),

            // phpseclib 3 didn't distinguish between missing and incorrect passwords. load() threw a
            // NoKeyLoadedException for both but loadFormat() threw whatever the format threw for the wrong password
            $e instanceof PasswordNeededException => match (true) {
                $isFormat && $shortClass === 'PuTTY' => new \UnexpectedValueException('MAC validation error', 0, $e),
                $isFormat && in_array($shortClass, ['OpenSSH', 'PKCS1'], true) => new BadDecryptionException($message, 0, $e),
                $isFormat && $shortClass === 'PKCS8' => new \RuntimeException($message, 0, $e),
                default => new NoKeyLoadedException($message, 0, $e)
            },

            $e instanceof BadConfigurationExceptionNew => match (true) {
                $function === 'forceEngine' => new \InvalidArgumentException($message, 0, $e),
                // phpseclib 4 throws BadConfigurationException for malformed XML keys and when the dom extension
                // isn't available
                $function === 'load' && $shortClass === 'XML' && class_exists('DOMDocument') => new \UnexpectedValueException($message, 0, $e),
                default => new BadConfigurationException($message, 0, $e)
            },

            $e instanceof UnsupportedAlgorithmExceptionNew => new UnsupportedAlgorithmException($message, 0, $e),
            $e instanceof UnsupportedCurveExceptionNew => new UnsupportedCurveException($message, 0, $e),

            $e instanceof BadDecryptionExceptionNew => match (true) {
                $shortClass === 'PuTTY' => new \UnexpectedValueException($message, 0, $e),
                in_array($function, ['rsaes_oaep_decrypt', 'rsaes_pkcs1_v1_5_decrypt'], true) => new \RuntimeException($message, 0, $e),
                default => new BadDecryptionException($message, 0, $e)
            },

            $e instanceof KeyConstraintException => match ($function) {
                'getPublicKey' => new \RuntimeException($message, 0, $e),
                default => new \LengthException($message, 0, $e)
            },

            $e instanceof LengthException => match (true) {
                in_array($function, ['i2osp', 'rsadp', 'rsasp1', 'rsaep', 'rsavp1'], true) => new \OutOfRangeException($message, 0, $e),
                // eg. "SSH only supports keys with an N (length of Group Order q) of 160"
                str_starts_with($class, 'phpseclib4\Crypt\DSA\Formats\Keys\\') => new \InvalidArgumentException($message, 0, $e),
                default => new \LengthException($message, 0, $e)
            },

            $e instanceof ResourceLimitException => match ($class) {
                'phpseclib4\Math\BinaryField' => new \OutOfBoundsException($message, 0, $e),
                default => $e
            },

            $e::class === UnsupportedValueException::class => match (true) {
                $function === 'validatePlugin' => new UnsupportedFormatException($message, 0, $e),
                $function === 'getEncryptionMode' => new \UnexpectedValueException($message, 0, $e),
                $class === 'phpseclib4\Crypt\DSA\Formats\Keys\PKCS1' => new \UnexpectedValueException($message, 0, $e),
                $class === 'phpseclib4\Math\BinaryField' => new \InvalidArgumentException($message, 0, $e),
                // eg. "$format contains an invalid character"
                $class === 'phpseclib4\Common\Functions\Strings' => new \InvalidArgumentException($message, 0, $e),
                default => $e
            },

            $e instanceof UnexpectedValueException => match (true) {
                // eg. "At least four byte needs to be present for successful N / i / s / L decodes"
                $function === 'unpackSSH2' => new \LengthException($message, 0, $e),
                $function === 'extractSecret' => new \LengthException($message, 0, $e),
                in_array($shortClass, ['MontgomeryPrivate', 'MontgomeryPublic'], true) => new \LengthException($message, 0, $e),
                $function === 'rangeCheck' => new \RangeException($message, 0, $e),
                $function === 'formatSignature' => new UnsupportedOperationException($message, 0, $e),
                default => new \UnexpectedValueException($message, 0, $e)
            },

            $e instanceof BadMethodCallException => match (true) {
                $name === 'withContext' => new UnsupportedCurveException($message, 0, $e),
                $name === 'withHash' && !$isMontgomery => new UnsupportedAlgorithmException($message, 0, $e),
                $isMontgomery && in_array($name, ['withHash', 'withSignatureFormat', 'sign', 'verify'], true) => new UnsupportedOperationException($message, 0, $e),
                default => $e
            },

            $e instanceof InvalidArgumentException => match (true) {
                // phpseclib 4 throws InvalidArgumentException both for multi-prime RSA keys being saved in formats
                // that don't support them (phpseclib 3 throws \InvalidArgumentException) and for private keys
                // being saved with passwords in formats that don't support encryption (UnsupportedFormatException)
                $function === 'savePrivateKey' && !$isMultiPrime => new UnsupportedFormatException($message, 0, $e),
                // "The PSS format can only be used when the signature method has been explicitly set to PSS"
                $function === 'toString' && str_starts_with($class, 'phpseclib4\Crypt\RSA') => new UnsupportedFormatException($message, 0, $e),
                $function === 'createKey' && $class === 'phpseclib4\Crypt\DSA' => new InsufficientSetupException($message, 0, $e),
                // eg. "PrimeField requires a prime number be passed to the constructor"
                in_array($class, ['phpseclib4\Math\PrimeField', 'phpseclib4\Math\PrimeField\Integer', 'phpseclib4\Math\BinaryField\Integer'], true) => new \UnexpectedValueException($message, 0, $e),
                default => new \InvalidArgumentException($message, 0, $e)
            },

            $e instanceof InvalidStateException => match ($function) {
                'withPadding' => new InconsistentSetupException($message, 0, $e),
                default => $e
            },

            default => $e
        };
    }
}
