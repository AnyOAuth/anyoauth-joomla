<?php
/**
 * AnyOAuth HTTP client for Joomla.
 *
 * @package     AnyOAuth Login
 * @subpackage  plg_system_anyoauth
 * @license     MIT
 */

defined('_JEXEC') or die;

use Joomla\CMS\Http\HttpFactory;

/**
 * Minimal AnyOAuth client using Joomla's HTTP layer.
 */
class AnyOAuthClient
{
	private string $baseUrl;
	private string $clientId;
	private string $clientSecret;

	public function __construct(array $settings)
	{
		$this->baseUrl      = rtrim((string) ($settings['api_base'] ?? 'https://api.anyoauth.com'), '/');
		$this->clientId     = (string) ($settings['client_id'] ?? '');
		$this->clientSecret = (string) ($settings['client_secret'] ?? '');
	}

	public function isConfigured(): bool
	{
		return $this->clientId !== '' && $this->clientSecret !== '';
	}

	public function authorizeUrl(string $provider, string $state, string $challenge, string $redirect): string
	{
		return $this->baseUrl . '/authorize?' . http_build_query([
			'client_id'             => $this->clientId,
			'provider'              => $provider,
			'redirect_uri'          => $redirect,
			'response_type'         => 'code',
			'state'                 => $state,
			'code_challenge'        => $challenge,
			'code_challenge_method' => 'S256',
		], '', '&', PHP_QUERY_RFC3986);
	}

	/**
	 * @return array|\Throwable
	 */
	public function exchangeCode(string $code, string $verifier, string $redirect)
	{
		try {
			$response = HttpFactory::getHttp()->post(
				$this->baseUrl . '/v1/token',
				[
					'grant_type'    => 'authorization_code',
					'client_id'     => $this->clientId,
					'client_secret' => $this->clientSecret,
					'code'          => $code,
					'redirect_uri'  => $redirect,
					'code_verifier' => $verifier,
				],
				['Content-Type' => 'application/x-www-form-urlencoded', 'Accept' => 'application/json'],
				15
			);
		} catch (\Throwable $e) {
			return $e;
		}

		return $this->decode($response->code, $response->body);
	}

	/**
	 * @return array|\Throwable
	 */
	public function profile(string $accessToken)
	{
		try {
			$response = HttpFactory::getHttp()->get(
				$this->baseUrl . '/v1/profile',
				['Accept' => 'application/json', 'Authorization' => 'Bearer ' . $accessToken],
				15
			);
		} catch (\Throwable $e) {
			return $e;
		}

		$profile = $this->decode($response->code, $response->body);
		if (is_array($profile) && (!isset($profile['subject']) || !is_string($profile['subject']) || $profile['subject'] === '')) {
			return new \RuntimeException('AnyOAuth returned an invalid profile.');
		}

		return $profile;
	}

	/**
	 * @return array|\Throwable
	 */
	private function decode(int $status, string $body)
	{
		if ($status < 200 || $status >= 300) {
			return new \RuntimeException('AnyOAuth returned HTTP ' . $status . '.');
		}

		$data = json_decode($body, true);
		if (!is_array($data)) {
			return new \RuntimeException('AnyOAuth returned an invalid response.');
		}

		return $data;
	}

	public static function codeChallenge(string $verifier): string
	{
		return rtrim(strtr(base64_encode(hash('sha256', $verifier, true)), '+/', '-_'), '=');
	}

	public static function randomToken(int $bytes = 32): string
	{
		return rtrim(strtr(base64_encode(random_bytes($bytes)), '+/', '-_'), '=');
	}
}
