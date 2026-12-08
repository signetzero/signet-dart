// The Dart VM only: the fixtures still match the kit's vectors, the license file and install
// ID, and the SDK against a running server (scripts/sdk_e2e_server.py) through its default
// transport. The end to end test is skipped unless SIGNET_E2E names that server's data folder.
@TestOn('vm')
library;

import 'dart:convert';
import 'dart:io';

import 'package:signet_license/io.dart';
import 'package:signet_license/signet_license.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

const base = 'http://127.0.0.1:5191/t/demo';
final e2e = Platform.environment['SIGNET_E2E'];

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

Matcher refused(int status, [String words = '']) => throwsA(isA<LicenseException>()
    .having((e) => e.status, 'status', status)
    .having((e) => e.message, 'message', contains(words)));

void main() {
  test('the fixtures hold the current kit vectors', () {
    final file = File('testdata/test-vectors.json').readAsStringSync().replaceAll('\r\n', '\n');
    expect(vectorsJson, file, reason: 'run the fixtures script again');
  });

  test('files', () async {
    final dir = await Directory.systemTemp.createTemp('signet-dart-');
    try {
      final m1 = await machineInstance(File('${dir.path}/install-id'));
      expect(RegExp(r'^[0-9a-f]{64}$').hasMatch(m1.id), isTrue);
      expect((await machineInstance(File('${dir.path}/install-id'))).id, m1.id, reason: 'the same on the next run');
      expect(Instance.fromSeed(File('${dir.path}/install-id').readAsStringSync()).id, m1.id);
      expect((await machineInstance(File('${dir.path}/other-id'))).id, isNot(m1.id));

      final path = File('${dir.path}/data/license.json');
      final fs = FileStorage(path);
      expect(await fs.get(), isNull);
      await fs.set(const StoredLicense('K', 'T', 1, 2));
      expect((await fs.get())!.key, 'K');
      expect((await fs.get())!.triedAt, 2);
      expect(path.parent.listSync().map((f) => f.uri.pathSegments.last), ['license.json'], reason: 'no temp files left');
      await fs.set(const StoredLicense('K2', 'T', 1, 2));
      expect((await fs.get())!.key, 'K2');
      // The other SDKs' file reads the same.
      path.writeAsStringSync('{"checked_at":1,"key":"K","token":"T","tried_at":2}');
      expect((await fs.get())!.triedAt, 2);
      for (final damaged in ['{not json', 'null', '{"key":"K"}', '{"key":1,"token":"T"}']) {
        path.writeAsStringSync(damaged);
        expect(await fs.get(), isNull, reason: damaged);
      }
      await fs.clear();
      await fs.clear();
      expect(await fs.get(), isNull);
    } finally {
      await dir.delete(recursive: true);
    }
  });

  test('against a running server', () async {
    final dir = e2e!;
    final ids = jsonDecode(File('$dir/ids.json').readAsStringSync()) as Map<String, dynamic>;
    final keys = jsonDecode((await http('$base/kit/keys.json')).$2) as Map<String, dynamic>;
    final sandboxKey = keys['sandbox']['hex'] as String, liveKey = keys['live']['hex'] as String;
    final machine = await machineInstance(File('$dir/dart-client/install-id'), label: 'Test laptop');
    LicenseClient client(String url, String key, Instance inst, LicenseStorage st) =>
        LicenseClient(serverUrl: url, product: 'cli-tool', publicKey: key, instance: inst, storage: st);
    const sandbox = '$base/sandbox';

    // sandbox
    final sbStore = MemoryStorage();
    final sb = client(sandbox, sandboxKey, machine, sbStore);
    final claims = await sb.activate('TEST-VALID');
    expect(claims.plan, 'pro');
    expect([...claims.entitlements]..sort(), ['export', 'pro']);
    expect(claims.instance, machine.id);
    expect((await sb.status()).state, LicenseState.active);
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
    expect((await revoked.status()).state, LicenseState.none);
    final downStore = MemoryStorage(const StoredLicense('TEST-SERVER-DOWN', 'x', 0, 0));
    expect(await client(sandbox, sandboxKey, machine, downStore).revalidate(), Recheck.keep);
    expect((await downStore.get())!.key, 'TEST-SERVER-DOWN');
    expect(sandboxKey, isNot(liveKey));

    // live
    final file = FileStorage(File('$dir/dart-client/license.json'));
    final live = client(base, liveKey, machine, file);
    expect((await live.activate('DEMO-SDK-0001')).plan, 'pro');
    expect((await live.status()).state, LicenseState.active);
    final swapped = client(base, liveKey, machine, MemoryStorage(StoredLicense('K', sandboxToken, 0, 0)));
    expect((await swapped.status()).reason, Reason.signature, reason: 'a sandbox token never unlocks live');
    expect(jsonDecode(file.file.readAsStringSync())['key'], 'DEMO-SDK-0001');
    expect(await live.revalidate(), Recheck.replace);
    expect(await live.revalidateIfDue(), Recheck.notDue);

    final u = (await live.checkForUpdate('1.0.0'))!;
    expect(u.latest, '1.2.0');
    expect(u.downloadUrl, startsWith('$base/v1/download/'));
    expect((await http(u.downloadUrl)).$2, 'zip bytes 1.2.0');
    final w = (await live.checkForUpdate('1.0.0', target: 'windows-x86_64'))!;
    expect(w.signature, 'sig-abc');
    expect((await http(w.downloadUrl)).$2, 'msi bytes 1.2.0');
    expect(await live.checkForUpdate('1.2.0'), isNull, reason: 'up to date: nothing offered');

    LicenseClient seat(String c) => client(base, liveKey, Instance('machine', c * 64), MemoryStorage());
    final other = seat('a'), third = seat('b');
    await other.activate('DEMO-SDK-0001');
    await expectLater(third.activate('DEMO-SDK-0001'), refused(409));
    await other.deactivate();
    expect((await third.activate('DEMO-SDK-0001')).plan, 'pro', reason: 'freeing a seat lets another machine in');

    final (status, _) = await http('http://127.0.0.1:5191/admin/api/licenses/${ids['license_id']}/revoke',
        method: 'POST', bearer: ids['console_token'] as String);
    expect(status, 200, reason: 'revoked in the console');
    expect(await live.revalidate(), Recheck.drop);
    expect((await live.status()).state, LicenseState.none);
    expect(file.file.existsSync(), isFalse, reason: 'and the file is gone');
    await expectLater(live.activate('DEMO-SDK-0001'), refused(403, 'revoked'));
  }, skip: e2e == null || !File('$e2e/ids.json').existsSync() ? 'Set SIGNET_E2E to the data folder of scripts/sdk_e2e_server.py' : false);
}
