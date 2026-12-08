<?php

/**
 * Wrapper around hash() and hash_hmac() functions supporting truncated hashes
 * such as sha256-96.  Any hash algorithm returned by hash_algos() (and
 * truncated versions thereof) are supported.
 *
 * If {@link self::setKey() setKey()} is called, {@link self::hash() hash()} will
 * return the HMAC as opposed to the hash.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $hash = new \phpseclib3\Crypt\Hash('sha512');
 *
 *    $hash->setKey('abcdefg');
 *
 *    echo base64_encode($hash->hash('abcdefg'));
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2015 Jim Wigginton
 * @author    Andreas Fischer <bantu@phpbb.com>
 * @copyright 2015 Andreas Fischer
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt;

use phpseclib3\Exception\{
    InsufficientSetupException,
    UnsupportedAlgorithmException
};
use phpseclib4\Crypt\Hash as HashNew;
use phpseclib4\Exception\{
    BadMethodCallException,
    InvalidStateException,
    LengthException,
    UnexpectedValueException,
    UnsupportedAlgorithmException as UnsupportedAlgorithmExceptionNew,
    UnsupportedValueException
};

/**
 * We can't extend HashNew because of stuff like setNonce() and setKey() which, in phpseclib 4, accepts
 * ?string, whereas in phpseclib 3 it accepted string|false.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @author Andreas Fischer <bantu@phpbb.com>
 * @method int getLength()
 * @method int getLengthInBytes()
 * @method int getBlockLength()
 * @method int getBlockLengthInBytes()
 * @method void setHash(string $hash)
 * @method void setKey(string|false $key = false)
 * @method void setNonce(string|false $nonce = false)
 * @method string getHash()
 * @method string hash(string $text)
 */
class Hash
{
    private HashNew $hash;

    public function __construct(string $hash = 'sha256')
    {
        try {
            $this->hash = new HashNew($hash);
        } catch (UnsupportedAlgorithmExceptionNew $e) {
            throw new UnsupportedAlgorithmException($e->getMessage());
        }
    }

    /**
     * Passes calls through to phpseclib4\Crypt\Hash, converting phpseclib 4 exceptions to phpseclib 3 exceptions
     *
     * BadMethodCallException extends InvalidStateException so it needs to be caught before InvalidStateException is
     */
    public function __call(string $name, array $args): mixed
    {
        $key = array_key_first($args);
        switch ($name) {
            case 'setKey':
            case 'setNonce':
                // in v3 false (the default) unsets the key / nonce; in v4 null does
                if (isset($key) && $args[$key] === false) {
                    $args[$key] = null;
                }
                break;
            case 'hash':
                // v3 converted scalars (and objects with __toString()) to strings. v4 accepts strings and
                // resources and throws an UnexpectedValueException for everything else
                if (isset($key) && !is_string($args[$key]) && !is_resource($args[$key])) {
                    $text = $args[$key];
                    if (!is_scalar($text) && !is_null($text) && !$text instanceof \Stringable) {
                        throw new \TypeError('phpseclib3\Crypt\Hash::hash(): Argument #1 ($text) must be of type string, ' . get_debug_type($text) . ' given');
                    }
                    $args[$key] = (string) $text;
                }
        }

        try {
            return $this->hash->$name(...$args);
        } catch (UnsupportedAlgorithmExceptionNew $e) {
            throw new UnsupportedAlgorithmException($e->getMessage());
        } catch (LengthException $e) {
            // eg. aes_cmac / umac keys that aren't 16 bytes long or nonces that aren't between 1 and 16 bytes long
            throw new \LengthException($e->getMessage());
        } catch (BadMethodCallException $e) {
            throw new \BadMethodCallException($e->getMessage());
        } catch (InvalidStateException $e) {
            // eg. aes_cmac / umac without a key or umac without a nonce
            throw new InsufficientSetupException($e->getMessage());
        } catch (UnexpectedValueException | UnsupportedValueException $e) {
            // eg. aes_cmac / umac with a resource, which v3 doesn't support at all
            throw new \UnexpectedValueException($e->getMessage());
        }
    }

    /**
     *  __toString() magic method
     */
    public function __toString(): string
    {
        return $this->hash->getHash();
    }
}
