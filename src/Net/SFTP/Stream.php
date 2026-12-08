<?php

/**
 * SFTP Stream Wrapper
 *
 * Creates an sftp:// protocol handler that can be used with, for example, fopen(), dir(), etc.
 *
 * PHP version 8.1+
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2013 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Net\SFTP;

use phpseclib3\Crypt\Common\AsymmetricKey;
use phpseclib3\Net\SSH2;
use phpseclib4\Net\SFTP\Stream as StreamNew;

/**
 * SFTP Stream Wrapper
 *
 * phpseclib 4's stream wrapper only knows about phpseclib 4 objects so phpseclib 3 objects passed in via the
 * stream context are replaced with the phpseclib 4 objects they wrap
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class Stream extends StreamNew
{
    protected function parse_path(string $path): ?string
    {
        $scheme = parse_url($path, PHP_URL_SCHEME);
        if (is_string($scheme)) {
            $context = $this->context ?? stream_context_get_default();
            $options = stream_context_get_options($context)[$scheme] ?? [];
            foreach (['session', 'sftp', 'privkey'] as $key) {
                if (isset($options[$key]) && ($options[$key] instanceof SSH2 || $options[$key] instanceof AsymmetricKey)) {
                    stream_context_set_option($context, $scheme, $key, $options[$key]->toNew());
                }
            }
        }

        return parent::parse_path($path);
    }
}
