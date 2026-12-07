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

namespace phpseclib3\Net;

use phpseclib3\Exception\FileNotFoundException;
use phpseclib4\Exception\{
    FileSystemException,
    InvalidArgumentException,
    InvalidModeException,
    InvalidStateException,
    UnexpectedValueException,
    UnsupportedValueException
};
use phpseclib4\Net\SFTP as SFTPNew;
use phpseclib4\Net\SFTP\StatusCode;
use phpseclib4\Net\SSH2 as SSH2New;

/**
 * Pure-PHP implementations of SFTP.
 *
 * phpseclib 4 throws exceptions where phpseclib 3 returns false so, unlike phpseclib 4's SFTP, failures are
 * reported through false return values and getSFTPErrors() / getLastSFTPError(), like they were in phpseclib 3
 *
 * @author  Jim Wigginton <terrafrost@php.net>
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
     * SFTP channel constant
     *
     * \phpseclib3\Net\SSH2::exec() uses 0 and \phpseclib3\Net\SSH2::read() / \phpseclib3\Net\SSH2::write() use 1.
     */
    public const CHANNEL = 0x100;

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

    private static array $packet_types = [];
    private static array $status_codes = [];
    private static array $attributes = [];
    private static array $open_flags = [];
    private static array $open_flags5 = [];
    private static array $file_types = [];

    /**
     * Default Constructor.
     *
     * Connects to an SFTP server
     */
    public function __construct($host, int $port = 22, int $timeout = 10)
    {
        parent::__construct($host, $port, $timeout);

        if (empty(self::$packet_types)) {
            self::$packet_types = [
                1  => 'NET_SFTP_INIT',
                2  => 'NET_SFTP_VERSION',
                3  => 'NET_SFTP_OPEN',
                4  => 'NET_SFTP_CLOSE',
                5  => 'NET_SFTP_READ',
                6  => 'NET_SFTP_WRITE',
                7  => 'NET_SFTP_LSTAT',
                9  => 'NET_SFTP_SETSTAT',
                10 => 'NET_SFTP_FSETSTAT',
                11 => 'NET_SFTP_OPENDIR',
                12 => 'NET_SFTP_READDIR',
                13 => 'NET_SFTP_REMOVE',
                14 => 'NET_SFTP_MKDIR',
                15 => 'NET_SFTP_RMDIR',
                16 => 'NET_SFTP_REALPATH',
                17 => 'NET_SFTP_STAT',
                18 => 'NET_SFTP_RENAME',
                19 => 'NET_SFTP_READLINK',
                20 => 'NET_SFTP_SYMLINK',
                21 => 'NET_SFTP_LINK',

                101 => 'NET_SFTP_STATUS',
                102 => 'NET_SFTP_HANDLE',
                103 => 'NET_SFTP_DATA',
                104 => 'NET_SFTP_NAME',
                105 => 'NET_SFTP_ATTRS',

                200 => 'NET_SFTP_EXTENDED',
                201 => 'NET_SFTP_EXTENDED_REPLY'
            ];
            self::$status_codes = [
                0 => 'NET_SFTP_STATUS_OK',
                1 => 'NET_SFTP_STATUS_EOF',
                2 => 'NET_SFTP_STATUS_NO_SUCH_FILE',
                3 => 'NET_SFTP_STATUS_PERMISSION_DENIED',
                4 => 'NET_SFTP_STATUS_FAILURE',
                5 => 'NET_SFTP_STATUS_BAD_MESSAGE',
                6 => 'NET_SFTP_STATUS_NO_CONNECTION',
                7 => 'NET_SFTP_STATUS_CONNECTION_LOST',
                8 => 'NET_SFTP_STATUS_OP_UNSUPPORTED',
                9 => 'NET_SFTP_STATUS_INVALID_HANDLE',
                10 => 'NET_SFTP_STATUS_NO_SUCH_PATH',
                11 => 'NET_SFTP_STATUS_FILE_ALREADY_EXISTS',
                12 => 'NET_SFTP_STATUS_WRITE_PROTECT',
                13 => 'NET_SFTP_STATUS_NO_MEDIA',
                14 => 'NET_SFTP_STATUS_NO_SPACE_ON_FILESYSTEM',
                15 => 'NET_SFTP_STATUS_QUOTA_EXCEEDED',
                16 => 'NET_SFTP_STATUS_UNKNOWN_PRINCIPAL',
                17 => 'NET_SFTP_STATUS_LOCK_CONFLICT',
                18 => 'NET_SFTP_STATUS_DIR_NOT_EMPTY',
                19 => 'NET_SFTP_STATUS_NOT_A_DIRECTORY',
                20 => 'NET_SFTP_STATUS_INVALID_FILENAME',
                21 => 'NET_SFTP_STATUS_LINK_LOOP',
                22 => 'NET_SFTP_STATUS_CANNOT_DELETE',
                23 => 'NET_SFTP_STATUS_INVALID_PARAMETER',
                24 => 'NET_SFTP_STATUS_FILE_IS_A_DIRECTORY',
                25 => 'NET_SFTP_STATUS_BYTE_RANGE_LOCK_CONFLICT',
                26 => 'NET_SFTP_STATUS_BYTE_RANGE_LOCK_REFUSED',
                27 => 'NET_SFTP_STATUS_DELETE_PENDING',
                28 => 'NET_SFTP_STATUS_FILE_CORRUPT',
                29 => 'NET_SFTP_STATUS_OWNER_INVALID',
                30 => 'NET_SFTP_STATUS_GROUP_INVALID',
                31 => 'NET_SFTP_STATUS_NO_MATCHING_BYTE_RANGE_LOCK'
            ];
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-13#section-7.1
            // the order, in this case, matters quite a lot - see \phpseclib3\Net\SFTP::_parseAttributes() to understand why
            self::$attributes = [
                0x00000001 => 'NET_SFTP_ATTR_SIZE',
                0x00000002 => 'NET_SFTP_ATTR_UIDGID',          // defined in SFTPv3, removed in SFTPv4+
                0x00000080 => 'NET_SFTP_ATTR_OWNERGROUP',      // defined in SFTPv4+
                0x00000004 => 'NET_SFTP_ATTR_PERMISSIONS',
                0x00000008 => 'NET_SFTP_ATTR_ACCESSTIME',
                0x00000010 => 'NET_SFTP_ATTR_CREATETIME',      // SFTPv4+
                0x00000020 => 'NET_SFTP_ATTR_MODIFYTIME',
                0x00000040 => 'NET_SFTP_ATTR_ACL',
                0x00000100 => 'NET_SFTP_ATTR_SUBSECOND_TIMES',
                0x00000200 => 'NET_SFTP_ATTR_BITS',            // SFTPv5+
                0x00000400 => 'NET_SFTP_ATTR_ALLOCATION_SIZE', // SFTPv6+
                0x00000800 => 'NET_SFTP_ATTR_TEXT_HINT',
                0x00001000 => 'NET_SFTP_ATTR_MIME_TYPE',
                0x00002000 => 'NET_SFTP_ATTR_LINK_COUNT',
                0x00004000 => 'NET_SFTP_ATTR_UNTRANSLATED_NAME',
                0x00008000 => 'NET_SFTP_ATTR_CTIME',
                // 0x80000000 will yield a floating point on 32-bit systems and converting floating points to integers
                // yields inconsistent behavior depending on how php is compiled.  so we left shift -1 (which, in
                // two's compliment, consists of all 1 bits) by 31.  on 64-bit systems this'll yield 0xFFFFFFFF80000000.
                // that's not a problem, however, and 'anded' and a 32-bit number, as all the leading 1 bits are ignored.
                (PHP_INT_SIZE == 4 ? (-1 << 31) : 0x80000000) => 'NET_SFTP_ATTR_EXTENDED'
            ];
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-04#section-6.3
            // the flag definitions change somewhat in SFTPv5+.  if SFTPv5+ support is added to this library, maybe name
            // the array for that $this->open5_flags and similarly alter the constant names.
            self::$open_flags = [
                0x00000001 => 'NET_SFTP_OPEN_READ',
                0x00000002 => 'NET_SFTP_OPEN_WRITE',
                0x00000004 => 'NET_SFTP_OPEN_APPEND',
                0x00000008 => 'NET_SFTP_OPEN_CREATE',
                0x00000010 => 'NET_SFTP_OPEN_TRUNCATE',
                0x00000020 => 'NET_SFTP_OPEN_EXCL',
                0x00000040 => 'NET_SFTP_OPEN_TEXT' // defined in SFTPv4
            ];
            // SFTPv5+ changed the flags up:
            // https://datatracker.ietf.org/doc/html/draft-ietf-secsh-filexfer-13#section-8.1.1.3
            self::$open_flags5 = [
                // when SSH_FXF_ACCESS_DISPOSITION is a 3 bit field that controls how the file is opened
                0x00000000 => 'NET_SFTP_OPEN_CREATE_NEW',
                0x00000001 => 'NET_SFTP_OPEN_CREATE_TRUNCATE',
                0x00000002 => 'NET_SFTP_OPEN_OPEN_EXISTING',
                0x00000003 => 'NET_SFTP_OPEN_OPEN_OR_CREATE',
                0x00000004 => 'NET_SFTP_OPEN_TRUNCATE_EXISTING',
                // the rest of the flags are not supported
                0x00000008 => 'NET_SFTP_OPEN_APPEND_DATA', // "the offset field of SS_FXP_WRITE requests is ignored"
                0x00000010 => 'NET_SFTP_OPEN_APPEND_DATA_ATOMIC',
                0x00000020 => 'NET_SFTP_OPEN_TEXT_MODE',
                0x00000040 => 'NET_SFTP_OPEN_BLOCK_READ',
                0x00000080 => 'NET_SFTP_OPEN_BLOCK_WRITE',
                0x00000100 => 'NET_SFTP_OPEN_BLOCK_DELETE',
                0x00000200 => 'NET_SFTP_OPEN_BLOCK_ADVISORY',
                0x00000400 => 'NET_SFTP_OPEN_NOFOLLOW',
                0x00000800 => 'NET_SFTP_OPEN_DELETE_ON_CLOSE',
                0x00001000 => 'NET_SFTP_OPEN_ACCESS_AUDIT_ALARM_INFO',
                0x00002000 => 'NET_SFTP_OPEN_ACCESS_BACKUP',
                0x00004000 => 'NET_SFTP_OPEN_BACKUP_STREAM',
                0x00008000 => 'NET_SFTP_OPEN_OVERRIDE_OWNER',
            ];
            // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-04#section-5.2
            // see \phpseclib3\Net\SFTP::_parseLongname() for an explanation
            self::$file_types = [
                1 => 'NET_SFTP_TYPE_REGULAR',
                2 => 'NET_SFTP_TYPE_DIRECTORY',
                3 => 'NET_SFTP_TYPE_SYMLINK',
                4 => 'NET_SFTP_TYPE_SPECIAL',
                5 => 'NET_SFTP_TYPE_UNKNOWN',
                // the following types were first defined for use in SFTPv5+
                // http://tools.ietf.org/html/draft-ietf-secsh-filexfer-05#section-5.2
                6 => 'NET_SFTP_TYPE_SOCKET',
                7 => 'NET_SFTP_TYPE_CHAR_DEVICE',
                8 => 'NET_SFTP_TYPE_BLOCK_DEVICE',
                9 => 'NET_SFTP_TYPE_FIFO'
            ];
            self::define_array(
                self::$packet_types,
                self::$status_codes,
                self::$attributes,
                self::$open_flags,
                self::$open_flags5,
                self::$file_types
            );
        }

        if (!defined('NET_SFTP_QUEUE_SIZE')) {
            define('NET_SFTP_QUEUE_SIZE', 32);
        }
        if (!defined('NET_SFTP_UPLOAD_QUEUE_SIZE')) {
            define('NET_SFTP_UPLOAD_QUEUE_SIZE', 1024);
        }
    }

    /**
     * Creates the phpseclib 4 object that calls are passed through to
     */
    protected function createConnection($host, int $port, int $timeout): SSH2New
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
        if (!isset(self::$status_codes[$status]) || $status === 0) {
            // not an error from the server (eg. "The file in question is not a symlink")
            $this->logError($e);
            return;
        }
        $error = self::$status_codes[$status];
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
    public function getSFTPLog()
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
    public function chmod($mode, $filename, $recursive = false)
    {
        if (is_string($mode) && is_int($filename)) {
            $temp = $mode;
            $mode = $filename;
            $filename = $temp;
        }

        if ($this->sftpCall('chmod', [(string) $filename, (int) $mode, (bool) $recursive]) === false) {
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
    public function filetype($path)
    {
        $stat = $this->sftpCall('stat', [(string) $path]);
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
    public function put($remote_file, $data, $mode = self::SOURCE_STRING, $start = -1, $local_start = -1, $progressCallback = null)
    {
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
            $this->ssh->put((string) $remote_file, $data, (int) $mode, (int) $start, (int) $local_start, $progressCallback);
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
    public function mkdir($dir, $mode = -1, $recursive = false)
    {
        $isDir = $this->sftpCall('is_dir', [(string) $dir]);
        if ($isDir === true) {
            return false;
        }
        return $this->sftpCall('mkdir', [(string) $dir, (int) $mode, (bool) $recursive]);
    }

    /**
     * Deletes a file on the SFTP server.
     *
     * When $recursive is true phpseclib 4 logs errors instead of throwing exceptions. it'll always log the failed
     * attempt to delete $path as a file before deleting it as a directory. any other errors mean that phpseclib 3
     * would have returned false
     */
    public function delete($path, $recursive = true)
    {
        if (!$recursive) {
            return $this->sftpCall('delete', [(string) $path, false]);
        }

        $errors = count($this->sftp_errors);
        $result = $this->sftpCall('delete', [(string) $path, true]);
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
    public function get($remote_file, $local_file = false, $offset = 0, $length = -1, $progressCallback = null)
    {
        if ($local_file === false) {
            $local_file = null;
        }
        if (isset($progressCallback) && !$progressCallback instanceof \Closure) {
            $progressCallback = \Closure::fromCallable($progressCallback);
        }
        return $this->sftpCall('get', [(string) $remote_file, $local_file, (int) $offset, (int) $length, $progressCallback]);
    }
}
