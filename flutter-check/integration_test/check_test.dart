// The Dart SDK inside a Flutter app on an Android emulator: the kit's vectors, then the
// sandbox test keys and a live license through update, download, seats and revocation,
// with the license and install ID in flutter_secure_storage as the README shows. The
// throwaway server (scripts/sdk_e2e_server.py) is reached through adb reverse; the
// workflow passes its console token and license id as --dart-define.
import 'dart:convert';
import 'dart:io';

import 'package:flutter_test/flutter_test.dart';
import 'package:integration_test/integration_test.dart';
import 'package:signet_check/license.dart';
import 'package:signet_license/signet_license.dart';

const base = 'http://127.0.0.1:5191/t/demo';
const consoleToken = String.fromEnvironment('CONSOLE_TOKEN');
const licenseId = String.fromEnvironment('LICENSE_ID');

Future<(int, String)> http(String url, {String method = 'GET', String? bearer}) async {
  final client = HttpClient();
  try {
    final req = await client.openUrl(method, Uri.parse(url));
    if (bearer != null) req.headers.set('Authorization', 'Bearer $bearer');
    final res = await req.close();
    return (res.statusCode, await res.transform(utf8.decoder).join());
  } finally {
    client.close();
  }
}

Future<Map<String, dynamic>> getJson(String url) async => jsonDecode((await http(url)).$2) as Map<String, dynamic>;

Matcher refused(int status, [String words = '']) => throwsA(isA<LicenseException>()
    .having((e) => e.status, 'status', status)
    .having((e) => e.message, 'message', contains(words)));

const reasons = {
  'expired': Reason.expired, 'wrong-product': Reason.product, 'wrong-instance': Reason.instance,
  'tampered-claims': Reason.signature, 'tampered-signature': Reason.signature, 'wrong-key': Reason.signature,
  'alg-none': Reason.algorithm, 'alg-hs256': Reason.algorithm, 'malformed': Reason.malformed,
};

void main() {
  IntegrationTestWidgetsFlutterBinding.ensureInitialized();

  testWidgets('kit vectors', (_) async {
    final v = await getJson('$base/kit/test-vectors.json');
    final key = PublicKey.fromHex(v['public_key']['hex'] as String);
    final product = v['expect']['product'] as String, instance = v['expect']['instance'] as String;
    for (final c in v['tokens'] as List) {
      final r = verifyToken(c['token'] as String, key, product, instance);
      expect(r.isValid, c['valid'], reason: c['name'] as String);
      if (!r.isValid) expect(r.reason, reasons[c['name']], reason: c['name'] as String);
    }
    for (final c in v['validate_responses'] as List) {
      final action = decideValidate((c['status_code'] as int?) ?? 0, c['body'],
          (t) => verifyToken(t, key, product, instance).isValid);
      expect(action.name.toLowerCase(), (c['action'] as String).toLowerCase(), reason: c['name'] as String);
    }
  });

  testWidgets('sandbox, then a live license in secure storage', (_) async {
    expect(consoleToken, isNotEmpty, reason: 'pass --dart-define=CONSOLE_TOKEN and LICENSE_ID');
    final keys = await getJson('$base/kit/keys.json');
    final sandboxKey = keys['sandbox']['hex'] as String, liveKey = keys['live']['hex'] as String;
    final machine = await installInstance();
    expect((await installInstance()).id, machine.id, reason: 'the install ID is kept');
    LicenseClient client(String url, String key, Instance inst, LicenseStorage st) =>
        LicenseClient(serverUrl: url, product: 'cli-tool', publicKey: key, instance: inst, storage: st);
    const sandbox = '$base/sandbox';

    // sandbox
    final sbStore = MemoryStorage();
    final sb = client(sandbox, sandboxKey, machine, sbStore);
    final claims = await sb.activate('TEST-VALID');
    expect(claims.plan, 'pro');
    expect(claims.instance, machine.id);
    expect(await sb.hasEntitlement('export'), isTrue);
    expect(await sb.revalidate(), Recheck.replace);
    final sandboxToken = (await sbStore.get())!.token;
    await sb.deactivate();
    expect((await sb.status()).state, LicenseState.none);
    expect((await sb.activate('TEST-LIFETIME')).exp, isNull);
    await expectLater(sb.activate('TEST-SEATS-FULL'), refused(409, '3 of 3'));
    await expectLater(sb.activate('TEST-EXPIRED'), refused(403, 'expired'));
    await expectLater(sb.activate('TEST-SERVER-DOWN'), refused(503, 'having trouble'));
    await expectLater(sb.activate('NOPE'), refused(404, 'Unknown license key'));
    final revoked = client(sandbox, sandboxKey, machine, MemoryStorage(const StoredLicense('TEST-REVOKED', 'x', 0, 0)));
    expect(await revoked.revalidate(), Recheck.drop);

    // live, kept in secure storage
    await SecureLicenseStorage().clear();
    final live = await makeLicense(base, liveKey);
    expect((await live.activate('DEMO-SDK-0001')).plan, 'pro');
    expect((await SecureLicenseStorage().get())!.key, 'DEMO-SDK-0001', reason: 'in secure storage');
    final restarted = await makeLicense(base, liveKey);
    expect((await restarted.status()).state, LicenseState.active, reason: 'a fresh client finds it');
    final swapped = client(base, liveKey, machine, MemoryStorage(StoredLicense('K', sandboxToken, 0, 0)));
    expect((await swapped.status()).reason, Reason.signature, reason: 'a sandbox token never unlocks live');
    expect(await live.revalidate(), Recheck.replace);
    expect(await live.revalidateIfDue(), Recheck.notDue);

    // updates: the key travels as X-License-Key, the server answers only if it got it
    final u = (await live.checkForUpdate('1.0.0'))!;
    expect(u.latest, '1.2.0');
    expect(u.downloadUrl, isNot(contains('DEMO-SDK')));
    expect((await http(u.downloadUrl)).$2, 'zip bytes 1.2.0');
    final w = (await live.checkForUpdate('1.0.0', target: 'windows-x86_64'))!;
    expect(w.signature, 'sig-abc');
    expect((await http(w.downloadUrl)).$2, 'msi bytes 1.2.0');
    expect(await live.checkForUpdate('1.2.0'), isNull, reason: 'up to date: nothing offered');

    // two seats
    LicenseClient seat(String c) => client(base, liveKey, Instance('machine', c * 64), MemoryStorage());
    final other = seat('a'), third = seat('b');
    await other.activate('DEMO-SDK-0001');
    await expectLater(third.activate('DEMO-SDK-0001'), refused(409));
    await other.deactivate();
    expect((await third.activate('DEMO-SDK-0001')).plan, 'pro', reason: 'a freed seat lets another device in');

    // revoked in the console: the next re-check removes it from secure storage
    final (status, _) = await http('http://127.0.0.1:5191/admin/api/licenses/$licenseId/revoke',
        method: 'POST', bearer: consoleToken);
    expect(status, 200, reason: 'revoked in the console');
    expect(await live.revalidate(), Recheck.drop);
    expect((await live.status()).state, LicenseState.none);
    expect(await SecureLicenseStorage().get(), isNull, reason: 'and secure storage is empty');
    await expectLater(live.activate('DEMO-SDK-0001'), refused(403, 'revoked'));
  });
}
