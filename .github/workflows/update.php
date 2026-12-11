<?php

function replaceFileContents($fileName, $search, $replace)
{
    $fileContents = file_get_contents($fileName);
    $updatedFileContents = preg_replace($search, $replace, $fileContents);
    file_put_contents($fileName, $updatedFileContents);
}

replaceFileContents('tests/Unit/File/X509/X509Test.php', '~ public function testComputeKeyIdentifier~', ' private function skiptestComputeKeyIdentifier');
// these use reflection to call ChaCha20's protected poly1305() / createPoly1305Key() methods
replaceFileContents('tests/Unit/Crypt/ChaCha20Test.php', '~ public function test252~', ' private function skiptest252');
replaceFileContents('tests/Unit/Crypt/ChaCha20Test.php', '~ public function test262~', ' private function skiptest262');
// getConnectionByResourceId() returns the phpseclib 4 object and not the phpseclib3_compat object
replaceFileContents('tests/Unit/Net/SSH2ResourceIdTest.php', '~ public function testResourceIdIdentifiesTheConnection~', ' private function skiptestResourceIdIdentifiesTheConnection');
// phpseclib3_compat passes validateSignature() through to phpseclib 4 so it's phpseclib 4's URL fetch deadline that needs to be reset
replaceFileContents('tests/Unit/File/X509/X509Test.php', "~self::setVar\\(new X509\\(\\), 'urlFetchDeadline', null\\);~", "self::setVar(new \\\\phpseclib4\\\\File\\\\X509(), 'urlFetchDeadline', null);");
// these call phpseclib 3's private fetchURL() / testForIntermediate() methods, which phpseclib3_compat doesn't have since
// phpseclib 4 does the URL fetching. phpseclib 4 has the same tests
replaceFileContents('tests/Unit/File/X509/X509Test.php', '~ public function (testURLFetch\w+|testIntermediateURLFetchesShareTheTimeout)~', ' private function skip$1');
// these set SSH2's internal properties and constants, which phpseclib3_compat's SSH2 doesn't have
replaceFileContents('tests/Unit/Net/SSH2UnitTest.php', '~ public function (testChannelDataForUnopenedChannel|testChannelOpenTimeout)~', ' private function skip$1');
// this builds its key with ASN1::encodeDER(), which phpseclib3_compat's ASN1 doesn't have. phpseclib 4 has the same test
replaceFileContents('tests/Unit/Crypt/RSA/LoadKeyTest.php', '~ public function testPKCS8RC2CBCWithoutVersion~', ' private function skiptestPKCS8RC2CBCWithoutVersion');
