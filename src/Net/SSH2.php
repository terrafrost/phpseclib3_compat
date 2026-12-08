<?php

/**
 * Pure-PHP implementation of SSHv2.
 *
 * PHP version 8.1+
 *
 * Here are some examples of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $ssh = new \phpseclib3\Net\SSH2('www.domain.tld');
 *    if (!$ssh->login('username', 'password')) {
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

namespace phpseclib3\Net;

use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Crypt\Common\PrivateKey;
use phpseclib3\Exception\{
    ConnectionClosedException,
    InsufficientSetupException,
    InvalidPacketLengthException,
    NoSupportedAlgorithmsException,
    TimeoutException,
    UnableToConnectException,
    UnsupportedAlgorithmException,
    UnsupportedCurveException
};
use phpseclib3\System\SSH\Agent;
use phpseclib3\System\SSH\Agent\Identity;
use phpseclib4\Exception\{
    ConnectionClosedException as ConnectionClosedExceptionNew,
    InvalidArgumentException,
    InvalidModeException,
    InvalidPacketLengthException as InvalidPacketLengthExceptionNew,
    InvalidStateException,
    LengthException,
    NoSupportedAlgorithmsException as NoSupportedAlgorithmsExceptionNew,
    ServiceUnavailableException,
    TimeoutException as TimeoutExceptionNew,
    UnexpectedValueException,
    UnsupportedAlgorithmException as UnsupportedAlgorithmExceptionNew,
    UnsupportedCurveException as UnsupportedCurveExceptionNew,
    UnsupportedValueException
};
use phpseclib4\Net\SSH2 as SSH2New;

/**
 * Pure-PHP implementation of SSHv2.
 *
 * phpseclib 4's SSH2 can't be extended because many of its methods have return types (eg. void) that are
 * incompatible with phpseclib 3's (eg. bool) so this wraps it instead.
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @method bool isConnected(int $level = 0)
 * @method bool isAuthenticated()
 * @method bool ping()
 * @method void disconnect()
 * @method bool|string read(string $expect = '', int $mode = self::READ_SIMPLE, ?int $channel = null)
 * @method bool write(string $cmd, ?int $channel = null)
 * @method string getServerIdentification()
 * @method array getServerAlgorithms()
 * @method array getAlgorithmsNegotiated()
 * @method void setPreferredAlgorithms(array $methods)
 * @method void setTimeout(int $timeout)
 * @method void enableQuietMode()
 * @method void enablePTY()
 * @method string getStdError()
 */
class SSH2
{
    // Logging constants
    public const LOG_SIMPLE = 1;
    public const LOG_COMPLEX = 2;
    public const LOG_REALTIME = 3;
    public const LOG_REALTIME_FILE = 4;
    public const LOG_SIMPLE_REALTIME = 5;
    public const LOG_REALTIME_SIMPLE = 5;
    public const LOG_MAX_SIZE = 1048576; // 1024 * 1024

    // Read constants
    public const READ_SIMPLE = 1;
    public const READ_REGEX = 2;
    public const READ_NEXT = 3;

    /**
     * The phpseclib 4 object calls are passed through to
     *
     * SFTP extends this class and puts a phpseclib4\Net\SFTP object here
     */
    protected SSH2New $ssh;

    /**
     * Errors
     *
     * phpseclib 4 throws exceptions instead of logging errors. when an exception is converted back to a false
     * return value its message is logged here so that getErrors() / getLastError() still report something
     */
    protected array $errors = [];

    /**
     * Default Constructor.
     *
     * $host can either be a string, representing the host, or a stream resource.
     */
    public function __construct(mixed $host, int $port = 22, int $timeout = 10)
    {
        $this->ssh = $this->createConnection($host, $port, $timeout);
    }

    /**
     * Creates the phpseclib 4 object that calls are passed through to
     */
    protected function createConnection(mixed $host, int $port, int $timeout): SSH2New
    {
        return new SSH2New($host, $port, $timeout);
    }

    /**
     * Returns the phpseclib 4 object this object wraps
     *
     * Needed when the connection has to be passed to another phpseclib 4 class, eg. Agent::startSSHForwarding()
     */
    public function toNew(): SSH2New
    {
        return $this->ssh;
    }

    /**
     * Converts the phpseclib 4 exceptions SSH2 can throw to phpseclib 3 ones
     *
     * Most of these map one to one. The ones that don't depend on which method threw them.
     */
    protected function convertException(\Throwable $e, string $name): \Throwable
    {
        $message = $e->getMessage();
        return match (true) {
            // phpseclib 4 sometimes throws an UnexpectedValueException when a read times out whereas phpseclib 3
            // throws a TimeoutException
            $e instanceof UnexpectedValueException && $this->ssh->isTimeout() => new TimeoutException($message),
            $e instanceof ConnectionClosedExceptionNew => new ConnectionClosedException($message),
            $e instanceof TimeoutExceptionNew => new TimeoutException($message),
            $e instanceof NoSupportedAlgorithmsExceptionNew => new NoSupportedAlgorithmsException($message),
            $e instanceof UnsupportedAlgorithmExceptionNew => new UnsupportedAlgorithmException($message),
            $e instanceof UnsupportedCurveExceptionNew => new UnsupportedCurveException($message),
            $e instanceof InvalidPacketLengthExceptionNew => new InvalidPacketLengthException($message),
            // the only place phpseclib 4's SSH2 throws this, outside of login(), is when it can't connect
            $e instanceof ServiceUnavailableException && in_array($name, ['copy', 'posix_rename', 'statvfs', 'hardlink'], true) => new \RuntimeException($message),
            $e instanceof ServiceUnavailableException => new UnableToConnectException($message),
            // eg. "Cannot connect to SSH 1.99 servers"
            $e instanceof UnsupportedValueException && str_starts_with($name, '__') => new UnableToConnectException($message),
            $e instanceof UnsupportedValueException => new \RuntimeException($message),
            // eg. "Please close the channel (1) before trying to open it again"
            $e instanceof InvalidStateException && in_array($name, ['openShell', 'read', 'write'], true) => new InsufficientSetupException($message),
            $e instanceof InvalidStateException => new \RuntimeException($message),
            $e instanceof InvalidArgumentException => new \InvalidArgumentException($message),
            $e instanceof LengthException => new \LengthException($message),
            $e instanceof UnexpectedValueException => new \UnexpectedValueException($message),
            default => $e
        };
    }

    /**
     * Converts phpseclib 3 arguments to phpseclib 4 ones
     *
     * phpseclib 4 only accepts Closures as callbacks and doesn't know about the phpseclib 3 key / agent wrappers
     */
    protected static function convertArgs(array $args): array
    {
        foreach ($args as &$arg) {
            if ($arg instanceof AsymmetricKey || $arg instanceof Agent || $arg instanceof Identity) {
                $arg = $arg->toNew();
            } elseif (!is_string($arg) && is_callable($arg) && !$arg instanceof \Closure) {
                $arg = \Closure::fromCallable($arg);
            }
        }
        return $args;
    }

    /**
     * Logs the message of an exception that's being converted into a false return value
     */
    protected function logError(\Throwable $e): void
    {
        $this->errors[] = $e->getMessage();
    }

    public function __call(string $name, array $args): mixed
    {
        try {
            return $this->ssh->$name(...self::convertArgs($args));
        } catch (\Throwable $e) {
            throw $this->convertException($e, $name);
        }
    }

    /**
     * Login
     *
     * The $password parameter can be a plaintext password, a \phpseclib3\Crypt\RSA|EC|DSA object, a
     * \phpseclib3\System\SSH\Agent object or an array
     */
    public function login(string $username, #[\SensitiveParameter] string|PrivateKey|array|Agent ...$args): bool
    {
        try {
            return $this->ssh->login($username, ...self::convertArgs($args));
        } catch (ServiceUnavailableException $e) {
            // phpseclib 4 throws this both when it can't connect (phpseclib 3 throws UnableToConnectException) and
            // when the server wants the password to be changed (phpseclib 3 logs an error and returns false)
            if (str_starts_with($e->getMessage(), 'Cannot connect')) {
                throw new UnableToConnectException($e->getMessage());
            }
            $this->logError($e);
            return false;
        } catch (\Throwable $e) {
            throw $this->convertException($e, 'login');
        }
    }

    /**
     * Execute Command
     *
     * If $callback is set to false then \phpseclib3\Net\SSH2::get_channel_packet(self::CHANNEL_EXEC) will need to be
     * called manually. In all likelihood, this is not a feature you want to be taking advantage of.
     */
    public function exec(string $command, ?callable $callback = null): string|bool
    {
        try {
            // phpseclib 4 only accepts Closures. phpseclib 3 accepted any callable, including function names
            if (isset($callback) && !$callback instanceof \Closure) {
                $callback = \Closure::fromCallable($callback);
            }
            $result = $this->ssh->exec($command, $callback);
        } catch (InvalidStateException $e) {
            // phpseclib 3 returns false when exec() is called before login() or after the connection was closed
            $this->logError($e);
            return false;
        } catch (\Throwable $e) {
            throw $this->convertException($e, 'exec');
        }
        // phpseclib 4 returns null when a callback is used; phpseclib 3 returns true
        return $result ?? true;
    }

    /**
     * Returns the exit status of an SSH command or false.
     */
    public function getExitStatus(): int|false
    {
        return $this->ssh->getExitStatus() ?? false;
    }

    /**
     * Returns a log of the packets that have been sent and received.
     *
     * Returns a string if NET_SSH2_LOGGING == self::LOG_COMPLEX, an array if NET_SSH2_LOGGING == self::LOG_SIMPLE and
     * false if !defined('NET_SSH2_LOGGING')
     */
    public function getLog(): array|string|false
    {
        try {
            return $this->ssh->getLog() ?? false;
        } catch (InvalidModeException $e) {
            return false;
        }
    }

    /**
     * Returns all errors
     */
    public function getErrors(): array
    {
        return $this->errors;
    }

    /**
     * Returns the last error
     */
    public function getLastError(): ?string
    {
        $count = count($this->errors);
        return $count > 0 ? $this->errors[$count - 1] : null;
    }

    /**
     * How many bytes until the next key re-exchange?
     *
     * phpseclib 4 renamed this to setBytesUntilKeyReexchange()
     */
    public function bytesUntilKeyReexchange(int $bytes): void
    {
        $this->ssh->setBytesUntilKeyReexchange($bytes);
    }

    /**
     * Passes static calls (eg. getConnections()) through to phpseclib4\Net\SSH2
     */
    public static function __callStatic(string $name, array $args): mixed
    {
        return SSH2New::$name(...$args);
    }

    /**
     * Returns the resource id of the phpseclib 4 object so that sftp://{resource id}/ URLs work
     */
    public function __toString(): string
    {
        return (string) $this->ssh;
    }
}
