<?php

/**
 * Pure-PHP ssh-agent client.
 *
 * PHP version 8.1+
 *
 * Here are some examples of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $agent = new \phpseclib3\System\SSH\Agent();
 *
 *    $ssh = new \phpseclib3\Net\SSH2('www.domain.tld');
 *    if (!$ssh->login('username', $agent)) {
 *        exit('Login Failed');
 *    }
 *
 *    echo $ssh->exec('pwd');
 *    echo $ssh->exec('ls -la');
 * ?>
 * </code>
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\System\SSH;

use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\Common\PublicKey;
use phpseclib3\Exception\BadConfigurationException;
use phpseclib3\Exception\UnsupportedAlgorithmException;
use phpseclib3\Net\SSH2;
use phpseclib3\System\SSH\Agent\Identity;
use phpseclib4\Exception\BadConfigurationException as BadConfigurationExceptionNew;
use phpseclib4\Exception\UnsupportedAlgorithmException as UnsupportedAlgorithmExceptionNew;
use phpseclib4\System\SSH\Agent as AgentNew;
use phpseclib4\System\SSH\Agent\Identity as IdentityNew;

/**
 * Pure-PHP ssh-agent client identity factory
 *
 * requestIdentities() method pumps out \phpseclib3\System\SSH\Agent\Identity objects
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class Agent
{
    // Message numbers

    // to request SSH1 keys you have to use SSH_AGENTC_REQUEST_RSA_IDENTITIES (1)
    public const SSH_AGENTC_REQUEST_IDENTITIES = 11;
    // this is the SSH2 response; the SSH1 response is SSH_AGENT_RSA_IDENTITIES_ANSWER (2).
    public const SSH_AGENT_IDENTITIES_ANSWER = 12;
    // the SSH1 request is SSH_AGENTC_RSA_CHALLENGE (3)
    public const SSH_AGENTC_SIGN_REQUEST = 13;
    // the SSH1 response is SSH_AGENT_RSA_RESPONSE (4)
    public const SSH_AGENT_SIGN_RESPONSE = 14;

    // Agent forwarding status

    // no forwarding requested and not active
    public const FORWARD_NONE = 0;
    // request agent forwarding when opportune
    public const FORWARD_REQUEST = 1;
    // forwarding has been request and is active
    public const FORWARD_ACTIVE = 2;

    /**
     * Unused
     */
    public const SSH_AGENT_FAILURE = 5;

    private AgentNew $agent;

    /**
     * Default Constructor
     */
    public function __construct(?string $address = null)
    {
        $this->agent = self::call(fn () => new AgentNew($address));
    }

    /**
     * Returns the phpseclib 4 object this object wraps
     */
    public function toNew(): AgentNew
    {
        return $this->agent;
    }

    /**
     * Calls a phpseclib 4 method, converting phpseclib 4 exceptions to phpseclib 3 exceptions
     *
     * Apart from BadConfigurationException and UnsupportedAlgorithmException, phpseclib 3's Agent only throws
     * \RuntimeException's
     */
    public static function call(\Closure $callback): mixed
    {
        try {
            return $callback();
        } catch (BadConfigurationExceptionNew $e) {
            throw new BadConfigurationException($e->getMessage());
        } catch (UnsupportedAlgorithmExceptionNew $e) {
            throw new UnsupportedAlgorithmException($e->getMessage());
        } catch (\phpseclib4\Exception\BaseException $e) {
            throw new \RuntimeException($e->getMessage());
        }
    }

    /**
     * Request Identities
     *
     * See "2.5.2 Requesting a list of protocol 2 keys"
     * Returns an array containing zero or more \phpseclib3\System\SSH\Agent\Identity objects
     */
    public function requestIdentities(): array
    {
        return array_map(fn (IdentityNew $identity): Identity => new Identity($identity), self::call(fn () => $this->agent->requestIdentities()));
    }

    /**
     * Returns the SSH Agent identity matching a given public key or null if no identity is found
     */
    public function findIdentityByPublicKey(PublicKey $key): ?Identity
    {
        $identity = self::call(fn () => $this->agent->findIdentityByPublicKey($key instanceof AsymmetricKey ? $key->toNew() : $key));
        return isset($identity) ? new Identity($identity) : null;
    }

    /**
     * Signal that agent forwarding should be requested when a channel is opened
     */
    public function startSSHForwarding(): void
    {
        $this->agent->startSSHForwarding();
    }

    /**
     * Request agent forwarding of remote server
     */
    public function registerChannelOpen(SSH2 $ssh): void
    {
        self::call(fn () => $this->agent->registerChannelOpen($ssh->toNew()));
    }

    /**
     * Returns whether or not agent forwarding is enabled
     */
    public function isForwardingEnabled(): bool
    {
        return $this->agent->isForwardingEnabled();
    }

    /**
     * Forward data to SSH Agent and return data reply
     *
     * phpseclib 4 returns null when it's waiting on more data whereas phpseclib 3 returns false
     */
    public function forwardData(string $data): string|false
    {
        return self::call(fn () => $this->agent->forwardData($data)) ?? false;
    }
}
