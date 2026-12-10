<?php

/**
 * Bootstrapping File for phpseclib3_compat
 *
 * PHP version 8.1+
 *
 * @license http://www.opensource.org/licenses/mit-license.html MIT License
 */

declare(strict_types=1);

/*
 phpseclib 3 exceptions that have a phpseclib 4 counterpart with the same name are aliases of the phpseclib 4
 exception so that catch (\phpseclib3\Exception\NoKeyLoadedException $e) catches the exceptions phpseclib 4 throws
 without them having to be converted.

 the aliases need to be created up front because PHP doesn't autoload the classes in catch statements - if
 phpseclib3\Exception\NoKeyLoadedException wasn't defined when a catch statement for it was reached the catch
 statement wouldn't catch anything
*/
foreach (
    [
        'BadConfigurationException',
        'BadDecryptionException',
        'ConnectionClosedException',
        'DivisionByZeroException',
        'InvalidPacketLengthException',
        'NoKeyLoadedException',
        'NoSupportedAlgorithmsException',
        'TimeoutException',
        'UnsupportedAlgorithmException',
        'UnsupportedCurveException'
    ] as $exception
) {
    if (!class_exists("phpseclib3\\Exception\\$exception", false)) {
        class_alias("phpseclib4\\Exception\\$exception", "phpseclib3\\Exception\\$exception");
    }
}
unset($exception);
