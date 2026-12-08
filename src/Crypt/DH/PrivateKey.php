<?php

/**
 * DH Private Key
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2026 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\Crypt\DH;

use phpseclib3\Crypt\DH;

/**
 * DH Private Key
 *
 * Like phpseclib 3's DH keys, this doesn't implement Common\PrivateKey because DH keys can't sign / verify
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
final class PrivateKey extends DH
{
}
