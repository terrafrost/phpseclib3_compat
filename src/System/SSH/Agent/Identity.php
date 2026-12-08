<?php

/**
 * Pure-PHP ssh-agent client.
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\System\SSH\Agent;

use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\Common\PrivateKey;
use phpseclib3\Crypt\Common\PublicKey;
use phpseclib3\Crypt\PublicKeyLoader;
use phpseclib3\System\SSH\Agent;
use phpseclib4\System\SSH\Agent\Identity as IdentityNew;

/**
 * Pure-PHP ssh-agent client identity object
 *
 * Instantiation should only be performed by \phpseclib3\System\SSH\Agent class.
 * This could be thought of as implementing an interface that phpseclib3\Crypt\RSA
 * implements. ie. maybe a Net_SSH_Auth_PublicKey interface or something.
 * The methods in this interface would be getPublicKey and sign since those are the
 * methods phpseclib looks for to perform public key authentication.
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 * @method string getCurve()
 * @method string sign(string $message)
 * @method string toString(string $type, array $options = [])
 * @method string|null getComment()
 */
class Identity implements PrivateKey
{
    // Signature Flags
    // See https://tools.ietf.org/html/draft-miller-ssh-agent-00#section-5.3
    public const SSH_AGENT_RSA2_256 = 2;
    public const SSH_AGENT_RSA2_512 = 4;

    private IdentityNew $identity;

    /**
     * Default Constructor.
     *
     * Unlike phpseclib 3, this takes the phpseclib 4 identity it wraps rather than a socket
     */
    public function __construct(IdentityNew $identity)
    {
        $this->identity = $identity;
    }

    /**
     * Returns the phpseclib 4 object this object wraps
     */
    public function toNew(): IdentityNew
    {
        return $this->identity;
    }

    public function __call(string $name, array $args): mixed
    {
        foreach ($args as &$arg) {
            if ($arg instanceof AsymmetricKey) {
                $arg = $arg->toNew();
            }
        }
        unset($arg);
        $result = Agent::call(fn () => $this->identity->$name(...$args));
        // eg. withPublicKey(), withHash(), withPadding(), withSignatureFormat(), withComment()
        return $result instanceof IdentityNew ? new self($result) : $result;
    }

    /**
     * Get Public Key
     *
     * Wrapper for $this->key->getPublicKey()
     */
    public function getPublicKey(): PublicKey
    {
        return PublicKeyLoader::loadPublicKey($this->identity->getPublicKey()->toString('PKCS8'));
    }

    /**
     * Sets the password
     *
     * ssh-agent doesn't provide a mechanism to get the private key so this always throws an exception
     */
    public function withPassword(#[\SensitiveParameter] string|false $password = false): never
    {
        throw new \RuntimeException('ssh-agent does not provide a mechanism to get the private key');
    }
}
