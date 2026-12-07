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

namespace phpseclib3\Net;

use phpseclib3\Crypt\Common\AsymmetricKey;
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
 * @author  Jim Wigginton <terrafrost@php.net>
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
    // Execution Bitmap Masks
    public const MASK_CONSTRUCTOR   = 0x00000001;
    public const MASK_CONNECTED     = 0x00000002;
    public const MASK_LOGIN_REQ     = 0x00000004;
    public const MASK_LOGIN         = 0x00000008;
    public const MASK_SHELL         = 0x00000010;
    public const MASK_DISCONNECT    = 0x00000020;

    // Channel constants
    public const CHANNEL_EXEC          = 1; // PuTTY uses 0x100
    public const CHANNEL_SHELL         = 2;
    public const CHANNEL_SUBSYSTEM     = 3;
    public const CHANNEL_AGENT_FORWARD = 4;
    public const CHANNEL_KEEP_ALIVE    = 5;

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

    // Compression constants
    public const NET_SSH2_COMPRESSION_NONE = 1;
    public const NET_SSH2_COMPRESSION_ZLIB = 2;
    public const NET_SSH2_COMPRESSION_ZLIB_AT_OPENSSH = 3;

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

    private string $resourceId;

    /**
     * @var array<string, \WeakReference<SSH2>>
     */
    private static array $connections = [];

    private static array $message_numbers = [];
    private static array $disconnect_reasons = [];
    private static array $channel_open_failure_reasons = [];
    private static array $terminal_modes = [];
    private static array $channel_extended_data_type_codes = [];

    /**
     * Default Constructor.
     *
     * $host can either be a string, representing the host, or a stream resource.
     */
    public function __construct($host, int $port = 22, int $timeout = 10)
    {
        self::defineConstants();

        $this->resourceId = '{' . bin2hex(random_bytes(16)) . '}';
        self::$connections[$this->resourceId] = \WeakReference::create($this);

        $this->ssh = $this->createConnection($host, $port, $timeout);
    }

    /**
     * Creates the phpseclib 4 object that calls are passed through to
     */
    protected function createConnection($host, int $port, int $timeout): SSH2New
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
     * Defines the NET_SSH2_* constants, like phpseclib 3 does
     */
    private static function defineConstants(): void
    {
        if (empty(self::$message_numbers)) {
            self::$message_numbers = [
                1 => 'NET_SSH2_MSG_DISCONNECT',
                2 => 'NET_SSH2_MSG_IGNORE',
                3 => 'NET_SSH2_MSG_UNIMPLEMENTED',
                4 => 'NET_SSH2_MSG_DEBUG',
                5 => 'NET_SSH2_MSG_SERVICE_REQUEST',
                6 => 'NET_SSH2_MSG_SERVICE_ACCEPT',
                7 => 'NET_SSH2_MSG_EXT_INFO', // RFC 8308
                20 => 'NET_SSH2_MSG_KEXINIT',
                21 => 'NET_SSH2_MSG_NEWKEYS',
                30 => 'NET_SSH2_MSG_KEXDH_INIT',
                31 => 'NET_SSH2_MSG_KEXDH_REPLY',
                50 => 'NET_SSH2_MSG_USERAUTH_REQUEST',
                51 => 'NET_SSH2_MSG_USERAUTH_FAILURE',
                52 => 'NET_SSH2_MSG_USERAUTH_SUCCESS',
                53 => 'NET_SSH2_MSG_USERAUTH_BANNER',

                80 => 'NET_SSH2_MSG_GLOBAL_REQUEST',
                81 => 'NET_SSH2_MSG_REQUEST_SUCCESS',
                82 => 'NET_SSH2_MSG_REQUEST_FAILURE',
                90 => 'NET_SSH2_MSG_CHANNEL_OPEN',
                91 => 'NET_SSH2_MSG_CHANNEL_OPEN_CONFIRMATION',
                92 => 'NET_SSH2_MSG_CHANNEL_OPEN_FAILURE',
                93 => 'NET_SSH2_MSG_CHANNEL_WINDOW_ADJUST',
                94 => 'NET_SSH2_MSG_CHANNEL_DATA',
                95 => 'NET_SSH2_MSG_CHANNEL_EXTENDED_DATA',
                96 => 'NET_SSH2_MSG_CHANNEL_EOF',
                97 => 'NET_SSH2_MSG_CHANNEL_CLOSE',
                98 => 'NET_SSH2_MSG_CHANNEL_REQUEST',
                99 => 'NET_SSH2_MSG_CHANNEL_SUCCESS',
                100 => 'NET_SSH2_MSG_CHANNEL_FAILURE'
            ];
            self::$disconnect_reasons = [
                1 => 'NET_SSH2_DISCONNECT_HOST_NOT_ALLOWED_TO_CONNECT',
                2 => 'NET_SSH2_DISCONNECT_PROTOCOL_ERROR',
                3 => 'NET_SSH2_DISCONNECT_KEY_EXCHANGE_FAILED',
                4 => 'NET_SSH2_DISCONNECT_RESERVED',
                5 => 'NET_SSH2_DISCONNECT_MAC_ERROR',
                6 => 'NET_SSH2_DISCONNECT_COMPRESSION_ERROR',
                7 => 'NET_SSH2_DISCONNECT_SERVICE_NOT_AVAILABLE',
                8 => 'NET_SSH2_DISCONNECT_PROTOCOL_VERSION_NOT_SUPPORTED',
                9 => 'NET_SSH2_DISCONNECT_HOST_KEY_NOT_VERIFIABLE',
                10 => 'NET_SSH2_DISCONNECT_CONNECTION_LOST',
                11 => 'NET_SSH2_DISCONNECT_BY_APPLICATION',
                12 => 'NET_SSH2_DISCONNECT_TOO_MANY_CONNECTIONS',
                13 => 'NET_SSH2_DISCONNECT_AUTH_CANCELLED_BY_USER',
                14 => 'NET_SSH2_DISCONNECT_NO_MORE_AUTH_METHODS_AVAILABLE',
                15 => 'NET_SSH2_DISCONNECT_ILLEGAL_USER_NAME'
            ];
            self::$channel_open_failure_reasons = [
                1 => 'NET_SSH2_OPEN_ADMINISTRATIVELY_PROHIBITED'
            ];
            self::$terminal_modes = [
                0 => 'NET_SSH2_TTY_OP_END'
            ];
            self::$channel_extended_data_type_codes = [
                1 => 'NET_SSH2_EXTENDED_DATA_STDERR'
            ];

            self::define_array(
                self::$message_numbers,
                self::$disconnect_reasons,
                self::$channel_open_failure_reasons,
                self::$terminal_modes,
                self::$channel_extended_data_type_codes,
                [60 => 'NET_SSH2_MSG_USERAUTH_PASSWD_CHANGEREQ'],
                [60 => 'NET_SSH2_MSG_USERAUTH_PK_OK'],
                [60 => 'NET_SSH2_MSG_USERAUTH_INFO_REQUEST',
                    61 => 'NET_SSH2_MSG_USERAUTH_INFO_RESPONSE'],
                // RFC 4419 - diffie-hellman-group-exchange-sha{1,256}
                [30 => 'NET_SSH2_MSG_KEXDH_GEX_REQUEST_OLD',
                    31 => 'NET_SSH2_MSG_KEXDH_GEX_GROUP',
                    32 => 'NET_SSH2_MSG_KEXDH_GEX_INIT',
                    33 => 'NET_SSH2_MSG_KEXDH_GEX_REPLY',
                    34 => 'NET_SSH2_MSG_KEXDH_GEX_REQUEST'],
                // RFC 5656 - Elliptic Curves (for curve25519-sha256@libssh.org)
                [30 => 'NET_SSH2_MSG_KEX_ECDH_INIT',
                    31 => 'NET_SSH2_MSG_KEX_ECDH_REPLY']
            );
        }
    }

    /**
     * Define Array
     *
     * Takes any number of arrays whose indices are integers and whose values are strings and defines a bunch of
     * named constants from it, using the value as the name of the constant and the index as the value of the constant.
     * If any of the constants that would be defined already exists, none of the constants will be defined.
     */
    protected static function define_array(...$args): void
    {
        foreach ($args as $arg) {
            foreach ($arg as $key => $value) {
                if (!defined($value)) {
                    define($value, $key);
                } else {
                    break 2;
                }
            }
        }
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
    public function login($username, ...$args): bool
    {
        try {
            return $this->ssh->login((string) $username, ...self::convertArgs($args));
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
    public function exec($command, $callback = null)
    {
        try {
            // phpseclib 4 only accepts Closures. phpseclib 3 accepted any callable, including function names
            if (isset($callback) && is_callable($callback) && !$callback instanceof \Closure) {
                $callback = \Closure::fromCallable($callback);
            }
            $result = $this->ssh->exec((string) $command, $callback);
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
    public function getExitStatus()
    {
        return $this->ssh->getExitStatus() ?? false;
    }

    /**
     * Returns a log of the packets that have been sent and received.
     *
     * Returns a string if NET_SSH2_LOGGING == self::LOG_COMPLEX, an array if NET_SSH2_LOGGING == self::LOG_SIMPLE and
     * false if !defined('NET_SSH2_LOGGING')
     */
    public function getLog()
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
    public function bytesUntilKeyReexchange($bytes): void
    {
        $this->ssh->setBytesUntilKeyReexchange((int) $bytes);
    }

    /**
     * Returns the resource id
     *
     * phpseclib 4 tracks phpseclib 4 objects so phpseclib 3 objects have to be tracked separately
     */
    public function getResourceId(): string
    {
        return $this->resourceId;
    }

    /**
     * Return the SSH2 object for a given resource id
     */
    public static function getConnectionByResourceId($id)
    {
        if (isset(self::$connections[$id])) {
            return self::$connections[$id]->get();
        }
        return false;
    }

    /**
     * Return all excluding the SFTP connections
     *
     * @return array<string, SSH2>
     */
    public static function getConnections(): array
    {
        $temp = [];
        foreach (self::$connections as $key => $ref) {
            $temp[$key] = $ref->get();
        }
        return $temp;
    }

    public function __toString(): string
    {
        return $this->getResourceId();
    }

    /**
     * Provides access to $fsock, which was a public property in phpseclib 3 (and is in phpseclib 4)
     *
     * eg. \phpseclib3\Net\SFTP\Stream uses it so that stream_select() works with sftp:// streams
     */
    public function __get(string $name): mixed
    {
        if ($name === 'fsock') {
            return $this->ssh->fsock;
        }
        trigger_error('Undefined property: ' . static::class . '::$' . $name, E_USER_WARNING);
        return null;
    }

    public function __set(string $name, mixed $value): void
    {
        if ($name === 'fsock') {
            $this->ssh->fsock = $value;
            return;
        }
        $this->$name = $value;
    }

    public function __isset(string $name): bool
    {
        return $name === 'fsock' && isset($this->ssh->fsock);
    }
}
