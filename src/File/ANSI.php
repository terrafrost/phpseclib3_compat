<?php

/**
 * Pure-PHP ANSI Decoder
 *
 * PHP version 8.1+
 *
 * If you call read() in \phpseclib3\Net\SSH2 you may get {@link http://en.wikipedia.org/wiki/ANSI_escape_code ANSI escape codes} back.
 * They'd look like chr(0x1B) . '[00m' or whatever (0x1B = ESC).  They tell a
 * {@link http://en.wikipedia.org/wiki/Terminal_emulator terminal emulator} how to format the characters, what
 * color to display them in, etc. \phpseclib3\File\ANSI is a {@link http://en.wikipedia.org/wiki/VT100 VT100} terminal emulator.
 *
 * @author    Jim Wigginton <terrafrost@php.net>
 * @copyright 2012 Jim Wigginton
 * @license   http://www.opensource.org/licenses/mit-license.html  MIT License
 * @link      http://phpseclib.sourceforge.net
 */

declare(strict_types=1);

namespace phpseclib3\File;

use phpseclib4\File\ANSI as ANSINew;

/**
 * Pure-PHP ANSI Decoder
 *
 * phpseclib 4's ANSI class only differs from phpseclib 3's by its type hints so it can just be extended
 *
 * @author Jim Wigginton <terrafrost@php.net>
 */
class ANSI extends ANSINew
{
}
