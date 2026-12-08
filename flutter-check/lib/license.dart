// The README's Flutter setup, as an app would have it. Only difference: makeLicense takes
// the server URL and public key, so the check can use the sandbox and the live account.
import 'package:flutter_secure_storage/flutter_secure_storage.dart';
import 'package:signet_license/signet_license.dart';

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

Future<Instance> installInstance() async {
  var seed = await _store.read(key: 'signet-install-id');
  if (seed == null) await _store.write(key: 'signet-install-id', value: seed = Instance.newSeed());
  return Instance.fromSeed(seed);
}

Future<LicenseClient> makeLicense(String serverUrl, String licensePublicKey) async => LicenseClient(
      serverUrl: serverUrl,
      product: 'cli-tool',
      publicKey: licensePublicKey,
      instance: await installInstance(),
      storage: SecureLicenseStorage(),
    );
