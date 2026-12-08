# Signet Dart SDK (Flutter)

[Signet](https://signetzero.com/) licensing for Flutter apps (iOS, Android, desktop) and Dart command-line tools and
servers. Activate a key, check it offline whenever you like, re-check it in the
background, free the seat, and find updates.

Setup, from the console to the first check, is in the [Dart SDK guide](https://signetzero.com/docs/sdks/dart-sdk/) on
[signetzero.com](https://signetzero.com/).

It implements the [client spec](https://signetzero.com/docs/sdks/client-spec/) (`<server>/kit/spec.md`) exactly, and its tests run every
case in the kit's test vectors, on the Dart VM and in a browser. Tokens are checked with a
built-in Ed25519 written to RFC 8032, since Dart has none. The two dependencies are the
Dart team's own: `crypto` (SHA-512, SHA-256) and `http` (a client for every platform).
Dart 3.4 or newer (Flutter 3.22 or newer).

## Install

From [pub.dev](https://pub.dev/packages/signet_license), in a Flutter app:

```sh
flutter pub add signet_license
```

Or in a Dart command-line tool or server:

```sh
dart pub add signet_license
```

The source is on GitHub at [signetzero/signet-dart](https://github.com/signetzero/signet-dart).

## Flutter apps

On a phone, keep the license and the install ID in secure storage (the Keychain on iOS,
the Keystore on Android). With `flutter_secure_storage`:

```dart
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:signet_license/signet_license.dart';

// In your code, never in a file or setting the user can edit.
const licensePublicKey = '<64 hex characters>';

// Readable after the first unlock (background re-checks), and it stays on this device.
const _store = FlutterSecureStorage(
  iOptions: IOSOptions(accessibility: KeychainAccessibility.first_unlock_this_device),
);

class SecureLicenseStorage implements LicenseStorage {
  @override
  Future<StoredLicense?> get() async {
    final text = await _store.read(key: 'signet-license');
    return text == null ? null : StoredLicense.fromJson(text);
  }

  @override
  Future<void> set(StoredLicense value) => _store.write(key: 'signet-license', value: value.toJson());

  @override
  Future<void> clear() => _store.delete(key: 'signet-license');
}

Future<LicenseClient> makeLicense() async {
  var seed = await _store.read(key: 'signet-install-id');
  if (seed == null) await _store.write(key: 'signet-install-id', value: seed = Instance.newSeed());
  return LicenseClient(
    serverUrl: 'https://api.example.com/t/your-account', // add /sandbox while testing
    product: 'my-app',                                   // the product's ID
    publicKey: licensePublicKey,
    instance: Instance.fromSeed(seed),
    storage: SecureLicenseStorage(),
  );
}
```

Then:

```dart
final license = await makeLicense(); // once at startup; keep it

// Activation screen
try {
  await license.activate(keyTheUserTyped);
} on LicenseException catch (e) {
  showMessage(e.message); // a sentence written for the user
}

// On every use: offline
if (await license.hasEntitlement('pro')) enablePremium();
if ((await license.status()).state == LicenseState.grace) showRenewalNotice();

// When the app resumes (AppLifecycleState.resumed): only calls the server when a re-check is due
await license.revalidateIfDue();
```

- **Reinstalls:** iOS currently keeps Keychain items when an app is deleted, so a
  reinstall on the same iPhone is the same machine. Android deletes the app's secure
  storage with it; to keep the seat there, use `ANDROID_ID` as the seed (for example
  `await const AndroidId().getId()` from the `android_id` package). Either way only its
  SHA-256 is sent.
- **Restored backups:** a license restored to another phone doesn't verify there (the
  instance differs), and the buyer activates again.
- **Store rules:** Apple and Google generally require their own in-app purchases to
  unlock features in store apps. License keys fit business and enterprise apps, apps
  installed outside the stores where that's allowed, and apps where a customer uses what
  they bought elsewhere where the rules permit it. Check the current App Store and Google
  Play rules before you ship.
- **Web:** the package runs in a browser, but a web page can only call a license server
  that allows its site; prefer `Instance.domain` there.

## Desktop apps, command-line tools, servers

`package:signet_license/io.dart` keeps both in files:

```dart
import 'dart:io';

import 'package:signet_license/io.dart';
import 'package:signet_license/signet_license.dart';

Future<LicenseClient> makeLicense(Directory data) async => LicenseClient(
      serverUrl: 'https://api.example.com/t/your-account',
      product: 'my-app',
      publicKey: licensePublicKey,
      instance: await machineInstance(File('${data.path}/install-id')), // a random ID kept in that file
      storage: FileStorage(File('${data.path}/license.json')),
    );
```

`machineInstance` creates a random ID on first run and sends its SHA-256: no hostnames,
MAC addresses or serials. Losing the file makes a new machine, so call `deactivate()` from
a "sign out" or "remove license" command. The file has the same format as the other
Signet SDKs'. For something served on a domain, use `Instance.domain(configuredUrl)`.

## Updates

Publishing a release in the console is covered in [Ship an update](https://signetzero.com/docs/releases/ship-an-update/).

```dart
final update = await license.checkForUpdate(currentVersion); // null when up to date
if (update != null) download(update.downloadUrl);              // valid for 15 minutes
```

With a build per platform (added under Releases, Platform builds), pass `target` (for
example `'windows-x86_64'`) and check your own update signature (`update.signature`)
before installing.

## What it handles for you

- **Verification in the spec's order:** three parts, EdDSA only (no `none`, no HMAC),
  the signature over the bytes as received, `exp`, then product and instance.
  `status().reason` says which step failed.
- **Re-check rules:** a verified token replaces the stored one; only `revoked`,
  `refunded`, `Instance not activated` and `Unknown license key` remove a license.
  Outages, proxies, captive portals and bad signatures keep it, and a failed attempt is
  retried after 6 hours.
- **HTTPS only**, with plain HTTP allowed for `localhost` while developing. The default
  transport times out after 10 seconds, follows no redirects and reads at most 1 MiB.
- **Paths are appended to your account URL**, never resolved against the host, so
  `/t/<account>` is kept. The same goes for update download links.
- **No malleable signatures:** a signature with a non-canonical `S` is refused.

For a proxy, your own certificates or tests, pass `httpClient:` or `transport:`.

## A note on compiled apps

A user who patches the app can still remove any check. What this stops is the common
case: a key shared between machines, a refunded copy that keeps working, a copy installed
past its seats. Keep the public key in your code, so nobody can swap in their own and sign
their own tokens; `flutter build --obfuscate` makes the checks harder to find.

## Developing against the sandbox

Test without real customers first: the [sandbox guide](https://signetzero.com/docs/getting-started/sandbox-testing/) explains the setup.

Point the server URL at `<your server URL>/sandbox` and use the sandbox public key from
`<server>/kit/keys.json`. The test keys `TEST-VALID`, `TEST-LIFETIME`, `TEST-EXPIRED`,
`TEST-REVOKED`, `TEST-SEATS-FULL` and `TEST-SERVER-DOWN` behave as the spec lists. The
sandbox key must never ship in your app: switch to the live key and server URL for
release builds.

## Development

```text
dart pub get
dart test -p vm,chrome
```

`test/fixtures.dart` holds the kit's vectors and Ed25519 cases signed by Python's
`cryptography` package, so the tests run in a browser too; `tool/fixtures.py` writes it,
and a VM test fails if the vectors change. With `SIGNET_E2E` set to the data folder of a
running `scripts/sdk_e2e_server.py`, the VM tests also run end to end: the sandbox test
keys, then a live license through update, download, seats and revocation. GitHub Actions
runs them all (`.github/workflows/tests.yml`), and runs the same flow inside a Flutter app
on an Android emulator with the license in `flutter_secure_storage`
(`flutter-check/`, `.github/workflows/flutter-android.yml`).

## Other languages

Signet has SDKs for ten languages, all built on the same client spec: see
[Signet SDKs](https://signetzero.com/docs/sdks/).
