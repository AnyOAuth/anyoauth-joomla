# AnyOAuth Login for Joomla

A Joomla 5 system plugin for Google, GitHub and passwordless email through AnyOAuth. It handles the
OAuth redirect, the one-time state/PKCE transaction, the callback, user creation and Joomla login,
and replaces `{anyoauth_login}` in content with a button.

The plugin is built and tested in `integrations/kits/joomla`. Joomla Extensions Directory (JED)
submission and a self-hosted update server are human gates.

## Install for development

Build the install package:

```sh
zip -qr anyoauth-login-0.1.0.zip anyoauth.xml anyoauth.php src language
```

In Joomla: **System → Install → Extensions → Upload Package File**, or from the CLI:

```sh
php cli/joomla.php extension:install --path=/path/to/anyoauth-login-0.1.0.zip
```

Enable **System - AnyOAuth Login** under **System → Plugins**.

## Configure

1. Create a project at `https://app.anyoauth.com`.
2. Open the plugin settings.
3. Register this exact callback in the AnyOAuth project:

```
https://example.com/index.php?anyoauth=callback
```

4. Paste the client ID and secret, choose the default provider and new-user group, and save.

Add the button to an article, module or custom HTML block:

```
{anyoauth_login}
```

The button uses the configured provider. For a different provider, link directly to:

```
/index.php?anyoauth=login&provider=github
```

## Security model

- Every login stores a one-time state and PKCE S256 verifier in the Joomla session.
- The callback validates the state with `hash_equals`, consumes it once, and exchanges the code.
- The AnyOAuth profile token is used only for `/v1/profile` and is not stored.
- Existing users are found by the `anyoauth_subject` user parameter, never by email.
- If the email belongs to an existing Joomla user, sign-in fails instead of linking accounts.
- New users are placed in the configured group; choose a low-privilege group.

## Test

```sh
php -l anyoauth.php
php -l src/Client.php
php tests/client-test.php
```

The dependency-free test covers the RFC 7636 challenge, authorize URL, configured state and random
token generation. A full integration test needs a Joomla staging site and a configured AnyOAuth
project.

## Release checklist

- [ ] Build the zip and install it on a Joomla 5 staging site.
- [ ] Test the settings, button, callback, new-user group and existing-user match.
- [ ] Add a JED listing (human gate) and self-hosted update server.
- [ ] Tag `v0.1.0` and attach the zip to the GitHub release.
