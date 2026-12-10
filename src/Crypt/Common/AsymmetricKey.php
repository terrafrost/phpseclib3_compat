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
use phpseclib3\Exception\NoKeyLoadedException;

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
}
