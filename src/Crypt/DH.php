<?php

/**
 * Pure-PHP (EC)DH implementation
 *
 * PHP version 8.1+
 *
 * Here's an example of how to compute a shared secret with this library:
 * <code>
 * <?php
 * include 'vendor/autoload.php';
 *
 * $ourPrivate = \phpseclib3\Crypt\DH::createKey();
 * $secret = DH::computeSecret($ourPrivate, $theirPublic);
 *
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

use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\DH\{Parameters, PrivateKey, PublicKey};
use phpseclib3\Exception\{
    BadConfigurationException,
    NoKeyLoadedException,
    UnsupportedFormatException,
    UnsupportedOperationException
};
use phpseclib3\Math\BigInteger;
use phpseclib4\Crypt\DH as DHNew;
use phpseclib4\Exception\{
    BadConfigurationException as BadConfigurationExceptionNew,
    BadMethodCallException,
    InvalidArgumentException,
    NoKeyLoadedException as NoKeyLoadedExceptionNew,
    PasswordNeededException,
    UnsupportedAlgorithmException,
    UnsupportedValueException
};
use phpseclib4\Math\BigInteger as BigIntegerNew;

/**
 * Pure-PHP (EC)DH implementation
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @method static Parameters createParameters(BigInteger|int|string ...$args)
 * @method static PrivateKey createKey(Parameters $params, int $length = 0)
 * @method static string computeSecret(PrivateKey|EC\PrivateKey $private, PublicKey|EC\PublicKey|BigInteger|string $public)
 * @method Parameters getParameters()
 * @method PublicKey getPublicKey()
 * @method BigInteger toBigInteger()
 * @method int getLength()
 */
abstract class DH extends AsymmetricKey
{
    /**
     * Algorithm Name
     */
    public const ALGORITHM = 'DH';

    protected DHNew $key;

    public function __call(string $name, array $args): mixed
    {
        $emptyPassword = $this->preparePassword($name, $args);
        try {
            $result = $this->keyForCall($name, $args)->$name(...$args);
        } catch (BadMethodCallException $e) {
            // withHash() / getHash(), which DH doesn't use
            throw new UnsupportedOperationException($e->getMessage());
        } catch (UnsupportedValueException $e) {
            // eg. toString() with an unknown format
            throw new UnsupportedFormatException($e->getMessage());
        } catch (InvalidArgumentException $e) {
            throw new \InvalidArgumentException($e->getMessage());
        }
        return self::wrap($result, $emptyPassword);
    }

    public static function __callStatic(string $name, array $args): mixed
    {
        if (substr($name, 0, 4) == 'load' && ($args[1] ?? false) === false) {
            $args[1] = null;
        }
        switch ($name) {
            case 'createParameters':
            case 'createKey':
                // v4 does this check too but the v4 method is always called on phpseclib4\Crypt\DH
                if (static::class !== self::class) {
                    throw new \RuntimeException("$name() should not be called from final classes (" . static::class . ')');
                }
                break;
            case 'computeSecret':
                // v3 checked the types of both parameters itself. v4 uses type declarations, which, without
                // strict_types, would convert ints and floats to strings and throw TypeErrors for everything else
                [$private, $public] = array_values($args) + [null, null];
                if (!$private instanceof PrivateKey && !$private instanceof EC\PrivateKey) {
                    return null;
                }
                if ($private instanceof PrivateKey && !is_string($public) && !$public instanceof BigInteger && !$public instanceof PublicKey) {
                    throw new \InvalidArgumentException('$public needs to be an instance of DH\PublicKey, a BigInteger or a string');
                }
                if ($private instanceof EC\PrivateKey && !is_string($public) && !$public instanceof EC\PublicKey) {
                    throw new \InvalidArgumentException('$public needs to be an instance of EC\PublicKey or a string (an encoded coordinate)');
                }
        }
        // computeSecret() accepts DH and EC keys and BigIntegers
        foreach ($args as &$arg) {
            if ($arg instanceof AsymmetricKey || $arg instanceof BigInteger) {
                $arg = $arg->toNew();
            }
        }
        unset($arg);
        try {
            $result = DHNew::$name(...$args);
        } catch (NoKeyLoadedExceptionNew | PasswordNeededException $e) {
            // v3 throws NoKeyLoadedException when a key is encrypted and no password (or the wrong one) is given
            throw new NoKeyLoadedException($e->getMessage());
        } catch (BadMethodCallException $e) {
            // eg. createParameters() / createKey() being called from a final class
            throw new \RuntimeException($e->getMessage());
        } catch (InvalidArgumentException | UnsupportedAlgorithmException $e) {
            // eg. invalid / unknown parameters or mismatched keys being passed to computeSecret()
            throw new \InvalidArgumentException($e->getMessage());
        } catch (BadConfigurationExceptionNew $e) {
            // eg. computeSecret() with a forced engine that can't be used
            throw new BadConfigurationException($e->getMessage());
        }
        // v4 can't tell DH keys and DH parameters apart here because DH keys don't implement Common\PrivateKey or
        // Common\PublicKey (DH keys can't sign / verify)
        if (in_array($name, ['loadParameters', 'loadParametersFormat'], true) && !$result instanceof DHNew\Parameters) {
            throw new NoKeyLoadedException('The key that was loaded was not a parameter');
        }
        return self::wrap($result);
    }

    /**
     * Converts phpseclib 4 return values to phpseclib 3 ones
     */
    private static function wrap(mixed $result, bool $emptyPassword = false): mixed
    {
        // this bit is needed for DH::createParameters(), DH::createKey(), DH::getPublicKey(), etc
        if ($result instanceof DHNew) {
            $temp = match ($result::class) {
                DHNew\Parameters::class => new Parameters(),
                DHNew\PrivateKey::class => new PrivateKey(),
                DHNew\PublicKey::class => new PublicKey()
            };
            $temp->key = $result;
            $temp->emptyPassword = $emptyPassword;
            return $temp;
        }
        // this bit is needed for PublicKey::toBigInteger()
        if ($result instanceof BigIntegerNew) {
            return new BigInteger($result);
        }
        return $result;
    }

    public function __toString(): string
    {
        return (string) $this->key;
    }
}
