<?php

/**
 * Pure-PHP implementation of SFTP.
 *
 * PHP version 8.1+
 *
 * Supports SFTPv2/3/4/5/6. Defaults to v3.
 *
 * The API for this library is modeled after the API from PHP's {@link http://php.net/book.ftp FTP extension}.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $sftp = new \phpseclib3\Net\SFTP('www.domain.tld');
 *    if (!$sftp->login('username', 'password')) {
 *        exit('Login Failed');
 *    }
 *
 *    echo $sftp->pwd() . "\r\n";
 *    $sftp->put('filename.ext', 'hello, world!');
 *    print_r($sftp->nlist());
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

use phpseclib3\Exception\FileNotFoundException;
use phpseclib4\Exception\{
    FileSystemException,
    InvalidArgumentException,
    InvalidModeException,
    InvalidStateException,
    UnsupportedValueException
};
use phpseclib4\Net\SFTP as SFTPNew;
use phpseclib4\Net\SFTP\FileType;
use phpseclib4\Net\SFTP\StatusCode;
use phpseclib4\Net\SSH2 as SSH2New;

/**
 * Pure-PHP implementations of SFTP.
 *
 * phpseclib 4 throws exceptions where phpseclib 3 returns false so, unlike phpseclib 4's SFTP, failures are
 * reported through false return values and getSFTPErrors() / getLastSFTPError(), like they were in phpseclib 3
 *
 * @author Jim Wigginton <terrafrost@php.net>
 * @method bool|string pwd()
 * @method bool|string realpath(string $path)
 * @method bool chdir(string $dir)
 * @method bool|array nlist(string $dir = '.', bool $recursive = false)
 * @method bool|array rawlist(string $dir = '.', bool $recursive = false)
 * @method bool|array stat(string $filename)
 * @method bool|array lstat(string $filename)
 * @method bool touch(string $filename, ?int $time = null, ?int $atime = null)
 * @method bool chown(string $filename, int $uid, bool $recursive = false)
 * @method bool chgrp(string $filename, int $gid, bool $recursive = false)
 * @method bool truncate(string $filename, int $new_size)
 * @method bool|string readlink(string $link)
 * @method bool symlink(string $target, string $link)
 * @method bool rmdir(string $dir)
 * @method bool file_exists(string $path)
 * @method bool is_dir(string $path)
 * @method bool is_file(string $path)
 * @method bool is_link(string $path)
 * @method bool is_readable(string $path)
 * @method bool is_writable(string $path)
 * @method bool is_writeable(string $path)
 * @method bool|int fileatime(string $path)
 * @method bool|int filemtime(string $path)
 * @method bool|int fileperms(string $path)
 * @method bool|int fileowner(string $path)
 * @method bool|int filegroup(string $path)
 * @method bool|int|float filesize(string $path, bool $recursive = false)
 * @method bool rename(string $oldname, string $newname)
 * @method bool copy(string $oldname, string $newname)
 * @method bool posix_rename(string $oldname, string $newname)
 * @method bool hardlink(string $oldpath, string $newpath)
 * @method bool|array statvfs(string $path)
 */
class SFTP extends SSH2
{
    /**
     * Reads data from a local file.
     */
    public const SOURCE_LOCAL_FILE = 1;
    /**
     * Reads data from a string.
     */
    // this value isn't really used anymore but i'm keeping it reserved for historical reasons
    public const SOURCE_STRING = 2;
    /**
     * Reads data from callback:
     * function callback($length) returns string to proceed, null for EOF
     */
    public const SOURCE_CALLBACK = 16;
    /**
     * Resumes an upload
     */
    public const RESUME = 4;
    /**
     * Append a local file to an already existing remote file
     */
    public const RESUME_START = 8;

    /**
     * The methods phpseclib 3's SFTP class adds to SSH2 that are passed through to phpseclib 4 by __call()
     *
     * Every other method is handled by SSH2::__call()
     */
    private const SFTP_METHODS = [
        'chdir',
        'chgrp',
        'chown',
        'clearStatCache',
        'copy',
        'delete',
        'disableArbitraryLengthPackets',
        'disableDatePreservation',
        'disablePathCanonicalization',
        'disableStatCache',
        'enableArbitraryLengthPackets',
        'enableDatePreservation',
        'enablePathCanonicalization',
        'enableStatCache',
        'file_exists',
        'fileatime',
        'filegroup',
        'filemtime',
        'fileowner',
        'fileperms',
        'filesize',
        'getNegotiatedVersion',
        'getSFTPLog',
        'getSupportedExtensions',
        'getSupportedVersions',
        'hardlink',
        'is_dir',
        'is_file',
        'is_link',
        'is_readable',
        'is_writable',
        'is_writeable',
        'lstat',
        'mkdir',
        'nlist',
        'posix_rename',
        'pwd',
        'rawlist',
        'readlink',
        'realpath',
        'rename',
        'rmdir',
        'setListOrder',
        'setPreferredVersion',
        'stat',
        'statvfs',
        'symlink',
        'touch',
        'truncate'
    ];

    /**
     * Error information
     */
    private array $sftp_errors = [];

    /**
     * Default Constructor.
     *
     * Connects to an SFTP server
     */
    public function __construct(mixed $host, int $port = 22, int $timeout = 10)
    {
        // phpseclib 3 defines these in its constructor and they're used by the public facing documentation
        // to interpret the type returned by stat(), lstat(), rawlist(), etc
        if (!defined('NET_SFTP_TYPE_REGULAR')) {
            define('NET_SFTP_TYPE_REGULAR', FileType::REGULAR);
            define('NET_SFTP_TYPE_DIRECTORY', FileType::DIRECTORY);
            define('NET_SFTP_TYPE_SYMLINK', FileType::SYMLINK);
            define('NET_SFTP_TYPE_SPECIAL', FileType::SPECIAL);
            define('NET_SFTP_TYPE_UNKNOWN', FileType::UNKNOWN);
            // the following types were first defined for use in SFTPv5+
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-05#section-5.2
            define('NET_SFTP_TYPE_SOCKET', FileType::SOCKET);
            define('NET_SFTP_TYPE_CHAR_DEVICE', FileType::CHAR_DEVICE);
            define('NET_SFTP_TYPE_BLOCK_DEVICE', FileType::BLOCK_DEVICE);
            define('NET_SFTP_TYPE_FIFO', FileType::FIFO);
        }

        parent::__construct($host, $port, $timeout);
    }

    /**
     * Creates the phpseclib 4 object that calls are passed through to
     */
    protected function createConnection(mixed $host, int $port, int $timeout): SSH2New
    {
        return new SFTPNew($host, $port, $timeout);
    }

    /**
     * Logs a phpseclib 4 FileSystemException the way phpseclib 3 logged SFTP errors
     *
     * phpseclib 4 puts the SFTP status code in the exception code and the server's message after "): "
     */
    private function logFileSystemException(FileSystemException $e): void
    {
        $status = $e->getCode();
        $name = $status === 0 ? null : StatusCode::findConstantNameByValue($status);
        if (!isset($name)) {
            // not an error from the server (eg. "The file in question is not a symlink")
            $this->logError($e);
            return;
        }
        $error = 'NET_SFTP_STATUS_' . $name;
        $this->sftp_errors[] = preg_match('~\): (.*)$~s', $e->getMessage(), $m) ? "$error: $m[1]" : $error;
    }

    /**
     * Moves the errors phpseclib 4 logged (eg. during recursive operations) to $this->sftp_errors
     *
     * phpseclib 4 logs errors as "OPENDIR /path (SSH_FX_NO_SUCH_FILE): message" whereas phpseclib 3 logged them as
     * "NET_SFTP_STATUS_NO_SUCH_FILE: message"
     */
    private function moveErrors(): void
    {
        foreach ($this->ssh->getErrors() as $error) {
            $this->sftp_errors[] = preg_match('~\(SSH_FX_(\w+)\)(?:: (.*))?$~s', $error, $m) ?
                'NET_SFTP_STATUS_' . $m[1] . (isset($m[2]) ? ": $m[2]" : '') :
                $error;
        }
    }

    /**
     * Calls a phpseclib 4 SFTP method, converting phpseclib 4 exceptions back to phpseclib 3 false return values
     *
     * phpseclib 4 methods that return void return true, like their phpseclib 3 equivalents
     */
    private function sftpCall(string $name, array $args): mixed
    {
        try {
            $result = $this->ssh->$name(...$args);
            $this->moveErrors();
            return $result ?? true;
        } catch (FileSystemException $e) {
            $this->moveErrors();
            $this->logFileSystemException($e);
            return false;
        } catch (InvalidStateException $e) {
            // phpseclib 3 returns false if SFTP methods are called before login()
            $this->moveErrors();
            return false;
        } catch (UnsupportedValueException $e) {
            // eg. "Property mtime is not available for /path"
            $this->moveErrors();
            return false;
        } catch (\Throwable $e) {
            $this->moveErrors();
            throw $this->convertException($e, $name);
        }
    }

    public function __call(string $name, array $args): mixed
    {
        if (!in_array($name, self::SFTP_METHODS, true)) {
            return parent::__call($name, $args);
        }
        return $this->sftpCall($name, self::convertArgs($args));
    }

    /**
     * Returns all errors on the SFTP layer
     */
    public function getSFTPErrors(): array
    {
        return $this->sftp_errors;
    }

    /**
     * Returns the last error on the SFTP layer
     */
    public function getLastSFTPError(): string
    {
        return count($this->sftp_errors) ? $this->sftp_errors[count($this->sftp_errors) - 1] : '';
    }

    /**
     * Returns the SFTP log
     *
     * Returns a string if NET_SFTP_LOGGING == self::LOG_COMPLEX, an array if NET_SFTP_LOGGING == self::LOG_SIMPLE and
     * false if !defined('NET_SFTP_LOGGING')
     */
    public function getSFTPLog(): array|string|false
    {
        try {
            return $this->ssh->getSFTPLog() ?? false;
        } catch (InvalidModeException $e) {
            return false;
        }
    }

    /**
     * Set permissions on a file.
     *
     * Returns the new file mode or false on error. If $recursive is true than this just returns true or false.
     *
     * Unlike phpseclib 4, the mode comes first. Like phpseclib 3, the parameters can also be swapped.
     */
    public function chmod(int|string $mode, int|string $filename, bool $recursive = false): int|bool
    {
        if (is_string($mode) && is_int($filename)) {
            $temp = $mode;
            $mode = $filename;
            $filename = $temp;
        }

        if ($this->sftpCall('chmod', [(string) $filename, (int) $mode, $recursive]) === false) {
            return false;
        }
        if ($recursive) {
            return true;
        }

        // rather than return what the permissions *should* be, we'll return what they actually are
        $stat = $this->sftpCall('stat', [(string) $filename]);
        return is_array($stat) ? $stat['mode'] : false;
    }

    /**
     * Return the file type
     *
     * phpseclib 4's filetype() doesn't return the same values for every type that phpseclib 3's did
     */
    public function filetype(string $path): string|false
    {
        $stat = $this->sftpCall('stat', [$path]);
        if (!is_array($stat) || !isset($stat['type'])) {
            return false;
        }

        switch ($stat['type']) {
            case NET_SFTP_TYPE_BLOCK_DEVICE:
                return 'block';
            case NET_SFTP_TYPE_CHAR_DEVICE:
                return 'char';
            case NET_SFTP_TYPE_DIRECTORY:
                return 'dir';
            case NET_SFTP_TYPE_FIFO:
                return 'fifo';
            case NET_SFTP_TYPE_REGULAR:
                return 'file';
            case NET_SFTP_TYPE_SYMLINK:
                return 'link';
            default:
                return false;
        }
    }

    /**
     * Uploads a file to the SFTP server.
     *
     * See phpseclib 3's documentation for the meaning of the parameters.
     */
    public function put(
        string $remote_file,
        #[\SensitiveParameter] mixed $data,
        int $mode = self::SOURCE_STRING,
        int $start = -1,
        int $local_start = -1,
        ?callable $progressCallback = null
    ): bool {
        if ($mode & self::SOURCE_CALLBACK) {
            if (!is_callable($data)) {
                throw new \BadFunctionCallException("\$data should be is_callable() if you specify SOURCE_CALLBACK flag");
            }
            if (!$data instanceof \Closure) {
                $data = \Closure::fromCallable($data);
            }
        }
        if (isset($progressCallback) && !$progressCallback instanceof \Closure) {
            $progressCallback = \Closure::fromCallable($progressCallback);
        }

        try {
            $this->ssh->put($remote_file, $data, $mode, $start, $local_start, $progressCallback);
            $this->moveErrors();
            return true;
        } catch (FileSystemException $e) {
            $this->moveErrors();
            // phpseclib 4 throws a FileSystemException without a status code when the local file doesn't exist
            if ($mode & self::SOURCE_LOCAL_FILE && $e->getCode() === 0) {
                throw new FileNotFoundException($e->getMessage());
            }
            $this->logFileSystemException($e);
            return false;
        } catch (InvalidStateException $e) {
            $this->moveErrors();
            return false;
        } catch (InvalidArgumentException $e) {
            $this->moveErrors();
            throw new \BadFunctionCallException($e->getMessage());
        } catch (\Throwable $e) {
            $this->moveErrors();
            throw $this->convertException($e, 'put');
        }
    }

    /**
     * Creates a directory.
     *
     * phpseclib 4 doesn't do anything if the directory already exists whereas phpseclib 3 would try to create it
     * anyway, which would fail
     */
    public function mkdir(string $dir, int $mode = -1, bool $recursive = false): bool
    {
        $isDir = $this->sftpCall('is_dir', [$dir]);
        if ($isDir === true) {
            return false;
        }
        return $this->sftpCall('mkdir', [$dir, $mode, $recursive]);
    }

    /**
     * Deletes a file on the SFTP server.
     *
     * When $recursive is true phpseclib 4 logs errors instead of throwing exceptions. it'll always log the failed
     * attempt to delete $path as a file before deleting it as a directory. any other errors mean that phpseclib 3
     * would have returned false
     */
    public function delete(string $path, bool $recursive = true): bool
    {
        if (!$recursive) {
            return $this->sftpCall('delete', [$path, false]);
        }

        $errors = count($this->sftp_errors);
        $result = $this->sftpCall('delete', [$path, true]);
        if ($result === false) {
            return false;
        }
        return count($this->sftp_errors) - $errors <= 1;
    }

    /**
     * Downloads a file from the SFTP server.
     *
     * Returns a string containing the contents of $remote_file if $local_file is left undefined or a boolean false if
     * the operation was unsuccessful. If $local_file is defined, returns true or false depending on the success of the
     * operation.
     */
    public function get(string $remote_file, mixed $local_file = false, int $offset = 0, int $length = -1, ?callable $progressCallback = null): string|bool
    {
        if ($local_file === false) {
            $local_file = null;
        }
        if (isset($progressCallback) && !$progressCallback instanceof \Closure) {
            $progressCallback = \Closure::fromCallable($progressCallback);
        }
        return $this->sftpCall('get', [$remote_file, $local_file, $offset, $length, $progressCallback]);
    }
}
