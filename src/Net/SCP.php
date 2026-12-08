<?php

/**
 * Pure-PHP implementation of SCP.
 *
 * PHP version 8.1+
 *
 * The API for this library is modeled after the API from PHP's {@link http://php.net/book.ftp FTP extension}.
 *
 * Here's a short example of how to use this library:
 * <code>
 * <?php
 *    include 'vendor/autoload.php';
 *
 *    $scp = new \phpseclib3\Net\SCP('www.domain.tld');
 *    if (!$scp->login('username', 'password')) {
 *        exit('bad login');
 *    }
 *    echo $scp->exec('pwd') . "\r\n";
 *    $scp->put('abcd', str_repeat('x', 1024*1024));
 *    echo $scp->exec('ls -latr');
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
    InvalidStateException,
    UnexpectedSSHMessageException
};
use phpseclib4\Net\SCP as SCPNew;
use phpseclib4\Net\SSH2 as SSH2New;

/**
 * Pure-PHP implementations of SCP.
 *
 * phpseclib 4 throws exceptions where phpseclib 3 returns false so, unlike phpseclib 4's SCP, failures are
 * reported through false return values and getSCPErrors() / getLastSCPError(), like they were in phpseclib 3
 *
 * @author  Jim Wigginton <terrafrost@php.net>
 */
class SCP extends SSH2
{
    /**
     * Reads data from a local file.
     */
    public const SOURCE_LOCAL_FILE = 1;
    /**
     * Reads data from a string.
     */
    public const SOURCE_STRING = 2;

    /**
     * Error information
     */
    private array $scp_errors = [];

    /**
     * Creates the phpseclib 4 object that calls are passed through to
     */
    protected function createConnection(mixed $host, int $port, int $timeout): SSH2New
    {
        return new SCPNew($host, $port, $timeout);
    }

    /**
     * Logs a phpseclib 4 FileSystemException the way phpseclib 3 logged SCP errors
     *
     * phpseclib 4 throws "Received a warning from server: message" whereas phpseclib 3 logged "warning: message"
     */
    private function logSCPError(FileSystemException $e): void
    {
        $this->scp_errors[] = preg_match('~^Received an? (\w+) from server: (.*)$~s', $e->getMessage(), $m) ?
            "$m[1]: $m[2]" :
            $e->getMessage();
    }

    /**
     * Uploads a file to the SCP server.
     *
     * By default, \phpseclib3\Net\SCP::put() does not read from the local filesystem.  $data is dumped directly into
     * $remote_file. So, for example, if you set $data to 'filename.ext' and then do \phpseclib3\Net\SCP::get(), you
     * will get a file, twelve bytes long, containing 'filename.ext' as its contents.
     *
     * Setting $mode to self::SOURCE_LOCAL_FILE will change the above behavior.  With self::SOURCE_LOCAL_FILE,
     * $remote_file will contain as many bytes as filename.ext does on your local filesystem.
     */
    public function put(string $remote_file, #[\SensitiveParameter] mixed $data, int $mode = self::SOURCE_STRING, ?callable $callback = null): bool
    {
        if (isset($callback) && !$callback instanceof \Closure) {
            $callback = \Closure::fromCallable($callback);
        }

        try {
            $this->ssh->put($remote_file, $data, $mode, $callback);
            return true;
        } catch (FileSystemException $e) {
            // phpseclib 4 throws a FileSystemException when the local file doesn't exist
            if ($mode == self::SOURCE_LOCAL_FILE && !str_starts_with($e->getMessage(), 'Received a')) {
                throw new FileNotFoundException($e->getMessage());
            }
            $this->logSCPError($e);
            return false;
        } catch (InvalidStateException | InvalidArgumentException $e) {
            // eg. "Unable to upload file. Not connected." or "Remote Filename cannot be blank"
            return false;
        } catch (\Throwable $e) {
            throw $this->convertException($e, 'put');
        }
    }

    /**
     * Downloads a file from the SCP server.
     *
     * Returns a string containing the contents of $remote_file if $local_file is left undefined or a boolean false if
     * the operation was unsuccessful.  If $local_file is defined, returns true or false depending on the success of the
     * operation
     */
    public function get(string $remote_file, mixed $local_file = null, ?callable $progressCallback = null): string|bool
    {
        if ($local_file === false) {
            $local_file = null;
        }
        if (isset($progressCallback) && !$progressCallback instanceof \Closure) {
            $progressCallback = \Closure::fromCallable($progressCallback);
        }

        try {
            return $this->ssh->get($remote_file, $local_file, $progressCallback) ?? true;
        } catch (FileSystemException $e) {
            $this->logSCPError($e);
            return false;
        } catch (InvalidStateException | UnexpectedSSHMessageException $e) {
            // eg. "Unable to download file. Not connected." or "Response did not meet expected format"
            return false;
        } catch (\Throwable $e) {
            throw $this->convertException($e, 'get');
        }
    }

    /**
     * Returns all errors on the SCP layer
     */
    public function getSCPErrors(): array
    {
        return $this->scp_errors;
    }

    /**
     * Returns the last error on the SCP layer
     */
    public function getLastSCPError(): string
    {
        return count($this->scp_errors) ? $this->scp_errors[count($this->scp_errors) - 1] : '';
    }
}
