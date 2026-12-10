<?php

/**
 * Converts phpseclib 4 exceptions to phpseclib 3 exceptions
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Common;

use phpseclib3\Exception\{
    BadModeException,
    InconsistentSetupException,
    InsufficientSetupException,
    NoKeyLoadedException,
    UnableToConnectException,
    UnsupportedFormatException
};
use phpseclib4\Exception\{
    BadMethodCallException,
    BaseException,
    InvalidArgumentException,
    InvalidModeException,
    InvalidStateException,
    KeyConstraintException,
    LengthException,
    PasswordNeededException,
    ResourceLimitException,
    ServiceUnavailableException,
    UnexpectedValueException,
    UnsupportedValueException
};

/**
 * Converts phpseclib 4 exceptions to phpseclib 3 exceptions
 *
 * phpseclib 3 exceptions that have a phpseclib 4 exception with the same name (eg. NoKeyLoadedException and
 * TimeoutException) are aliases of the phpseclib 4 exception (see bootstrap.php) so they don't need to be converted.
 * The rest are converted to their closest phpseclib 3 equivalent. phpseclib 3 didn't always throw the same exception
 * as the phpseclib 3 equivalent of the phpseclib 4 exception but the differences are mostly in exceptions that
 * phpseclib 3 users are unlikely to be catching
 *
 * @internal
 */
abstract class ExceptionConverter
{
    public static function convert(\Throwable $e): \Throwable
    {
        if (!$e instanceof BaseException) {
            return $e;
        }

        // the function that threw the exception
        $frame = $e->getTrace()[0] ?? [];
        $function = $frame['function'] ?? '';
        $class = $frame['class'] ?? '';
        $message = $e->getMessage();

        // subclasses need to be checked before their parent classes
        return match (true) {
            // eg. setKey() being called with a key whose length differs from what setKeyLength() was called with
            $e instanceof LengthException && $class === 'phpseclib4\Crypt\Common\SymmetricKey' && in_array($function, ['setKey', 'setKeyLength'], true) =>
                new InconsistentSetupException($message, 0, $e),
            $e instanceof LengthException, $e instanceof KeyConstraintException => new \LengthException($message, 0, $e),
            // phpseclib 3 throws NoKeyLoadedException when a key is encrypted and no password is given
            $e instanceof PasswordNeededException => new NoKeyLoadedException($message, 0, $e),
            $e instanceof ResourceLimitException => new \OutOfBoundsException($message, 0, $e),
            $e instanceof ServiceUnavailableException => new UnableToConnectException($message, 0, $e),
            // UnexpectedValueException is matched exactly, not with instanceof, because some of its subclasses are
            // aliases of phpseclib 3 exceptions (eg. NoKeyLoadedException, BadDecryptionException) and need to be
            // passed through as is
            $e::class === UnsupportedValueException::class && $class === 'phpseclib4\Math\BinaryField' => new \InvalidArgumentException($message, 0, $e),

            $e instanceof InvalidModeException => new BadModeException($message, 0, $e),
            $e instanceof BadMethodCallException => new \BadMethodCallException($message, 0, $e),
            // eg. a private key being saved with a password in a format that doesn't support encryption
            $e instanceof InvalidArgumentException && $function === 'savePrivateKey' => new UnsupportedFormatException($message, 0, $e),
            $e instanceof InvalidArgumentException => new \InvalidArgumentException($message, 0, $e),
            // eg. encrypt() being called without a key having been set
            $e::class === InvalidStateException::class => new InsufficientSetupException($message, 0, $e),

            $e::class === UnexpectedValueException::class && $function === 'rangeCheck' => new \RangeException($message, 0, $e),
            $e::class === UnexpectedValueException::class => new \UnexpectedValueException($message, 0, $e),

            default => $e
        };
    }
}
