<?php
/**
 * AnyOAuth system plugin for Joomla.
 *
 * @package     AnyOAuth Login
 * @subpackage  plg_system_anyoauth
 * @license     MIT
 */

defined('_JEXEC') or die;

use Joomla\CMS\Authentication\Authentication;
use Joomla\CMS\Event\Content\ContentPrepareEvent;
use Joomla\CMS\Event\Application\AfterInitialiseEvent;
use Joomla\CMS\Event\User\LoginEvent;
use Joomla\CMS\Factory;
use Joomla\CMS\Plugin\CMSPlugin;
use Joomla\CMS\Plugin\PluginHelper;
use Joomla\CMS\Uri\Uri;
use Joomla\CMS\User\User;
use Joomla\CMS\User\UserHelper;
use Joomla\Database\DatabaseInterface;

require_once __DIR__ . '/src/Client.php';

/**
 * Adds AnyOAuth sign-in, the callback and a {anyoauth_login} content tag.
 */
class PlgSystemAnyOAuth extends CMSPlugin
{
	protected $autoloadLanguage = true;

	/**
	 * Handle the login and callback routes before Joomla renders a page.
	 */
	public function onAfterInitialise(AfterInitialiseEvent $event): void
	{
		$app = Factory::getApplication();

		if (!$app->isClient('site')) {
			return;
		}

		$action = $app->getInput()->getCmd('anyoauth', '');

		if ($action === 'login') {
			$this->handleLogin();
		}

		if ($action === 'callback') {
			$this->handleCallback();
		}
	}

	/**
	 * Replace {anyoauth_login} in content.
	 *
	 * @param string $context Context.
	 * @param object $row     Content row.
	 * @param object $params  Params.
	 * @param int    $page    Page.
	 */
	public function onContentPrepare(ContentPrepareEvent $event): void
	{
		$row = $event->getItem();

		if (!isset($row->text) || !is_string($row->text) || !str_contains($row->text, '{anyoauth_login}')) {
			return;
		}

		$row->text = str_replace('{anyoauth_login}', $this->button(), $row->text);
	}

	/**
	 * Start a login.
	 */
	private function handleLogin(): void
	{
		$app      = Factory::getApplication();
		$settings = $this->settings();
		$client   = new AnyOAuthClient($settings);
		$provider = $app->getInput()->getCmd('provider', $settings['provider']);

		if (!in_array($provider, ['google', 'github', 'email'], true) || !$client->isConfigured()) {
			$this->fail('not_configured');
		}

		$state     = AnyOAuthClient::randomToken(24);
		$verifier  = AnyOAuthClient::randomToken(64);
		$challenge = AnyOAuthClient::codeChallenge($verifier);

		Factory::getSession()->set(
			'anyoauth.pending',
			['state' => $state, 'verifier' => $verifier, 'provider' => $provider],
			'plg_system_anyoauth'
		);

		$url = $client->authorizeUrl($provider, $state, $challenge, $this->callbackUrl());
		$app->redirect($url);
		$app->close();
	}

	/**
	 * Complete a login.
	 */
	private function handleCallback(): void
	{
		$app      = Factory::getApplication();
		$session  = Factory::getSession();
		$pending  = $session->get('anyoauth.pending', null, 'plg_system_anyoauth');
		$session->clear('anyoauth.pending', 'plg_system_anyoauth');

		$state = $app->getInput()->getString('state', '');
		$code  = $app->getInput()->getString('code', '');

		if (!is_array($pending) || empty($pending['state']) || !hash_equals((string) $pending['state'], $state) || $code === '') {
			$this->fail('invalid_state');
		}

		$client = new AnyOAuthClient($this->settings());
		$token  = $client->exchangeCode($code, (string) $pending['verifier'], $this->callbackUrl());

		if (!is_array($token) || empty($token['access_token'])) {
			$this->fail('token_exchange_failed');
		}

		$profile = $client->profile((string) $token['access_token']);

		if (!is_array($profile)) {
			$this->fail('profile_failed');
		}

		$user = $this->findOrCreateUser($profile);

		if (!$user) {
			$this->fail('user_failed');
		}

		$this->login($user);
		$app->redirect(Uri::root());
		$app->close();
	}

	/**
	 * Find the subject, or create a user without email linking.
	 *
	 * @return User|null
	 */
	private function findOrCreateUser(array $profile): ?User
	{
		$db      = Factory::getContainer()->get(DatabaseInterface::class);
		$subject = (string) $profile['subject'];

		$query = $db->getQuery(true)
			->select($db->quoteName('id'))
			->from($db->quoteName('#__users'))
			->where("JSON_UNQUOTE(JSON_EXTRACT(" . $db->quoteName('params') . ", '$.anyoauth_subject')) = :subject")
			->bind(':subject', $subject);

		$id = (int) $db->setQuery($query)->loadResult();

		if ($id > 0) {
			$user = new User();
			return $user->load($id) ? $user : null;
		}

		$email = isset($profile['email']) ? (string) $profile['email'] : '';

		if ($email !== '') {
			$query = $db->getQuery(true)
				->select($db->quoteName('id'))
				->from($db->quoteName('#__users'))
				->where($db->quoteName('email') . ' = :email')
				->bind(':email', $email);

			if ((int) $db->setQuery($query)->loadResult() > 0) {
				return null;
			}
		}

		$base = trim((string) ($profile['username'] ?? $profile['name'] ?? 'anyoauth'));
		$base = preg_replace('/[^a-zA-Z0-9_.-]+/', '-', $base) ?: 'anyoauth';
		$username = $base;
		$suffix   = 1;
		while (UserHelper::getUserId($username) > 0) {
			$username = $base . '-' . $suffix++;
		}

		$user = new User();
		$user->name         = (string) ($profile['name'] ?? $username);
		$user->username     = $username;
		$user->email        = $email;
		$user->password     = UserHelper::hashPassword(bin2hex(random_bytes(32)));
		$user->groups       = [(int) $this->params->get('default_group', 2)];
		$user->registerDate = Factory::getDate()->toSql();
		$user->setParam('anyoauth_subject', $subject);
		$user->setParam('anyoauth_provider', (string) ($profile['provider'] ?? ''));

		if (!$user->save()) {
			return null;
		}

		return $user->load($user->id) ? $user : null;
	}

	/**
	 * Log the user into the Joomla session via the normal user plugin.
	 */
	private function login(User $user): void
	{
		$dispatcher = Factory::getApplication()->getDispatcher();
		PluginHelper::importPlugin('user', null, true, $dispatcher);

		$event = new LoginEvent('onUserLogin', [
			'subject' => [
				'status'         => Authentication::STATUS_SUCCESS,
				'type'           => 'AnyOAuth',
				'username'       => $user->username,
				'fullname'       => $user->name,
				'email'          => $user->email,
				'password_clear' => '',
				'language'       => '*',
				'params'         => (string) $user->params,
			],
			'options' => [
				'action'       => 'core.login.site',
				'autoregister' => 0,
				'group'        => 'USERS',
			],
		]);

		$dispatcher->dispatch('onUserLogin', $event);
	}

	/**
	 * Settings from plugin params.
	 */
	private function settings(): array
	{
		return [
			'client_id'     => (string) $this->params->get('client_id', ''),
			'client_secret' => (string) $this->params->get('client_secret', ''),
			'provider'      => (string) $this->params->get('provider', 'google'),
			'api_base'      => (string) $this->params->get('api_base', 'https://api.anyoauth.com'),
		];
	}

	/**
	 * Login button markup.
	 */
	private function button(): string
	{
		$provider = (string) $this->params->get('provider', 'google');
		$label    = (string) $this->params->get('button_label', 'Continue with AnyOAuth');
		$url      = Uri::root() . 'index.php?anyoauth=login&provider=' . rawurlencode($provider);

		return '<a class="btn btn-primary anyoauth-login-button" rel="nofollow" href="' . htmlspecialchars($url, ENT_QUOTES, 'UTF-8') . '">'
			. htmlspecialchars($label, ENT_QUOTES, 'UTF-8') . '</a>';
	}

	private function callbackUrl(): string
	{
		return Uri::root() . 'index.php?anyoauth=callback';
	}

	private function fail(string $code): void
	{
		$app = Factory::getApplication();
		$app->enqueueMessage('AnyOAuth sign-in failed: ' . $code, 'error');
		$app->redirect(Uri::root());
		$app->close();
	}
}
