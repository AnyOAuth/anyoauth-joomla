<?php
/**
 * Dependency-free checks for the Joomla AnyOAuth client helpers.
 */

define('_JEXEC', 'test');

require_once __DIR__ . '/../src/Client.php';

$failures = [];

function check(bool $condition, string $message): void
{
	global $failures;

	if (!$condition) {
		$failures[] = $message;
	}
}

$client = new AnyOAuthClient([
	'client_id'     => 'prj_test',
	'client_secret' => 'secret',
	'api_base'      => 'https://api.anyoauth.com/',
]);

check($client->isConfigured(), 'configured client');
check(!(new AnyOAuthClient([]))->isConfigured(), 'unconfigured client');

$verifier  = 'dBjftJeZ4CVP-mB92K27uhbUJU1p1r_wW1gFWFOEjXk';
$challenge = AnyOAuthClient::codeChallenge($verifier);
check('E9Melhoa2OwvFrEMTJguCHaoeK1t8URWbuGJSstw-cM' === $challenge, 'RFC 7636 challenge');

$url   = $client->authorizeUrl('github', 'state-value', $challenge, 'https://app.example/index.php?anyoauth=callback');
$query = [];
parse_str((string) parse_url($url, PHP_URL_QUERY), $query);
check('https://api.anyoauth.com/authorize' === strtok($url, '?'), 'authorize origin');
check('prj_test' === $query['client_id'], 'client id');
check('github' === $query['provider'], 'provider');
check('state-value' === $query['state'], 'state');
check('S256' === $query['code_challenge_method'], 'PKCE method');
check($challenge === $query['code_challenge'], 'PKCE challenge');

$token = AnyOAuthClient::randomToken(32);
check(43 === strlen($token), 'random token length');
check($token !== AnyOAuthClient::randomToken(32), 'random token uniqueness');

if ($failures) {
	fwrite(STDERR, "FAIL\n" . implode("\n", $failures) . "\n");
	exit(1);
}

echo "PASS AnyOAuth Joomla client helpers\n";
