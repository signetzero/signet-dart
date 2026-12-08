// Every case in the kit's test vectors, as the spec requires of any client, then tokens and
// Ed25519 cases signed by another implementation, then the client against a scripted
// transport. No dart:io, so it runs on the VM and in a browser (dart test -p chrome).
import 'dart:convert';
import 'dart:typed_data';

import 'package:signet_license/signet_license.dart';
import 'package:test/test.dart';

import 'fixtures.dart';

final vectors = jsonDecode(vectorsJson) as Map<String, dynamic>;
final keyHex = vectors['public_key']['hex'] as String;
final product = vectors['expect']['product'] as String;
final instanceId = vectors['expect']['instance'] as String;
final kitKey = PublicKey.fromHex(keyHex);
final ed = jsonDecode(ed25519Json) as Map<String, dynamic>;

String token(String name) => (vectors['tokens'] as List).firstWhere((c) => c['name'] == name)['token'] as String;

Uint8List bytes(String hex) =>
    Uint8List.fromList([for (var i = 0; i < hex.length; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);

const reasons = {
  'expired': Reason.expired, 'wrong-product': Reason.product, 'wrong-instance': Reason.instance,
  'tampered-claims': Reason.signature, 'tampered-signature': Reason.signature, 'wrong-key': Reason.signature,
  'alg-none': Reason.algorithm, 'alg-hs256': Reason.algorithm, 'malformed': Reason.malformed,
};

/// Answers from a table: path -> (status, body); a null body is a network error.
class Script {
  Script([Map<String, (int, String?)>? routes]) : routes = routes ?? {};

  final Map<String, (int, String?)> routes;
  final calls = <(String, String, String?)>[];
  final headers = <Map<String, String>>[];

  Future<HttpAnswer> send(String method, Uri url, String? json, Map<String, String> headers) async {
    calls.add((method, url.toString(), json));
    this.headers.add(headers);
    final path = url.toString().replaceFirst('https://api.example.com/t/acme', '').split('?').first;
    final (status, body) = routes[path] ?? (404, '{"detail":"Not Found"}');
    if (body == null) throw StateError('network down');
    return HttpAnswer(status, body);
  }
}

(LicenseClient, MemoryStorage) client(Script script, [StoredLicense? stored]) {
  final storage = MemoryStorage(stored);
  return (
    LicenseClient(serverUrl: 'https://api.example.com/t/acme/', product: product, publicKey: keyHex,
        instance: Instance('machine', instanceId), storage: storage, transport: script.send),
    storage,
  );
}

StoredLicense stored(String name, [int checkedAt = 0, int triedAt = 0]) => StoredLicense('TEST-VALID', token(name), checkedAt, triedAt);

int now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

void main() {
  group('vectors', () {
    test('tokens', () {
      for (final c in vectors['tokens'] as List) {
        final r = verifyToken(c['token'] as String, kitKey, product, instanceId);
        expect(r.isValid, c['valid'], reason: c['name'] as String);
        if (!r.isValid) expect(r.reason, reasons[c['name']], reason: c['name'] as String);
      }
      expect(verifyToken(token('in-grace'), kitKey, product, instanceId).inGrace, isTrue);
      final valid = verifyToken(token('valid'), kitKey, product, instanceId).claims!;
      expect(valid.plan, 'pro');
      expect(valid.entitlements, ['pro']);
      expect(verifyToken(token('lifetime'), kitKey, product, instanceId).claims!.exp, isNull);
    });

    test('re-check answers', () {
      for (final c in vectors['validate_responses'] as List) {
        final action = decideValidate((c['status_code'] as int?) ?? 0, c['body'],
            (t) => verifyToken(t, kitKey, product, instanceId).isValid);
        expect(action.name.toLowerCase(), (c['action'] as String).toLowerCase(), reason: c['name'] as String);
      }
    });
  });

  group('tokens', () {
    test('signed elsewhere: grace, lifetime, expired, product, not an object', () {
      final own = ed['own'] as Map<String, dynamic>;
      final key = PublicKey.fromHex(own['key'] as String);
      TokenResult check(String name) => verifyToken(own['tokens'][name] as String, key, 'p', 'm');
      expect(check('grace').isValid && check('grace').inGrace, isTrue);
      final lifetime = check('lifetime');
      expect(lifetime.isValid && !lifetime.inGrace && lifetime.claims!.exp == null, isTrue);
      expect(lifetime.claims!.entitlements, ['a', 'b']);
      expect(check('expired').reason, Reason.expired);
      expect(check('wrong-product').reason, Reason.product);
      expect(check('array').reason, Reason.malformed);
    });

    test('the built-in Ed25519 agrees with Python on random keys, and refuses a malleable S', () {
      for (final c in ed['cases'] as List) {
        final key = PublicKey.fromHex(c['key'] as String);
        final msg = bytes(c['msg'] as String);
        expect(verifyEd25519(key, msg, bytes(c['sig'] as String)), isTrue);
        expect(verifyEd25519(key, msg, bytes(c['altered'] as String)), isFalse);
        expect(verifyEd25519(key, msg, bytes(c['malleable'] as String)), isFalse);
        if (msg.isNotEmpty) {
          final other = Uint8List.fromList(msg)..[0] ^= 1;
          expect(verifyEd25519(key, other, bytes(c['sig'] as String)), isFalse);
        }
      }
      expect(verifyEd25519(kitKey, [], Uint8List(63)), isFalse);
    });

    test('public keys', () {
      expect(() => PublicKey.fromHex('abc'), throwsArgumentError);
      expect(() => PublicKey.fromHex('z' * 64), throwsArgumentError);
      expect(PublicKey.fromHex(keyHex.toUpperCase()).bytes, kitKey.bytes);
    });
  });

  group('client', () {
    final ok = '{"status":"ok","token":"${token('valid')}"}';

    test('activate and status', () async {
      final script = Script({'/v1/activate': (200, ok)});
      final (c, s) = client(script);
      expect((await c.status()).state, LicenseState.none);
      expect((await c.activate(' TEST-VALID ')).plan, 'pro');
      expect(script.calls.first.$2, 'https://api.example.com/t/acme/v1/activate', reason: 'appended, not resolved');
      final sent = jsonDecode(script.calls.first.$3!) as Map<String, dynamic>;
      expect(sent['license_key'], 'TEST-VALID');
      expect(sent['instance'], {'type': 'machine', 'id': instanceId});
      expect((await s.get())!.key, 'TEST-VALID');
      expect((await c.status()).state, LicenseState.active);
      expect(await c.hasEntitlement('pro'), isTrue);
      expect(await c.hasEntitlement('agency'), isFalse);

      Future<void> refused(int status, String? body, String words) async {
        final (r, rs) = client(Script({'/v1/activate': (status, body)}));
        await expectLater(r.activate('K'), throwsA(isA<LicenseException>().having((e) => e.message, 'message', contains(words))));
        expect(await rs.get(), isNull, reason: 'nothing stored on $status');
      }

      await refused(409, '{"detail":"Activation limit reached (3 of 3 seats in use)"}', '3 of 3');
      await refused(200, '{"status":"ok","token":"${token('tampered-signature')}"}', "couldn't be verified");
      await refused(200, null, "Couldn't reach");
      await refused(500, '{"detail":"boom"}', 'having trouble');
      await refused(429, 'slow down', 'Too many attempts');

      expect((await client(Script(), stored('in-grace')).$1.status()).state, LicenseState.grace);
      expect((await client(Script(), stored('expired')).$1.status()).state, LicenseState.expired);
      final wrong = await client(Script(), stored('wrong-instance')).$1.status();
      expect(wrong.state, LicenseState.none);
      expect(wrong.reason, Reason.instance);
    });

    test('revalidate', () async {
      final (c, s) = client(Script({'/v1/validate': (200, '{"status":"ok","token":"${token('lifetime')}"}')}), stored('valid'));
      expect(await c.revalidate(), Recheck.replace);
      expect((await s.get())!.token, token('lifetime'));
      expect((await s.get())!.checkedAt, greaterThan(0));
      for (final (status, body) in [(500, '{}'), (200, null), (200, '<html>portal</html>'), (403, '{"detail":"x"}')]) {
        final (k, ks) = client(Script({'/v1/validate': (status, body)}), stored('valid'));
        expect(await k.revalidate(), Recheck.keep, reason: '$status $body');
        expect((await ks.get())!.token, token('valid'));
        expect((await ks.get())!.triedAt > 0 && (await ks.get())!.checkedAt == 0, isTrue, reason: 'the attempt is claimed');
      }
      for (final (status, body) in [
        (200, '{"status":"revoked"}'),
        (200, '{"status":"refunded"}'),
        (404, '{"detail":"Instance not activated"}'),
      ]) {
        final (d, ds) = client(Script({'/v1/validate': (status, body)}), stored('valid'));
        expect(await d.revalidate(), Recheck.drop);
        expect(await ds.get(), isNull);
      }
      expect(await client(Script()).$1.revalidate(), Recheck.none);
    });

    test('revalidateIfDue', () async {
      const day = 86400;
      final t = now();
      Future<Recheck> due(int checkedAt, int triedAt) =>
          client(Script({'/v1/validate': (503, '{}')}), stored('valid', checkedAt, triedAt)).$1.revalidateIfDue();
      expect(await due(t - day, t - day), Recheck.notDue);
      expect(await due(t - 6 * day, t - 6 * day), Recheck.keep);
      expect(await due(t - 6 * day, t - 3600), Recheck.notDue, reason: 'a failed attempt waits 6 hours');
      expect(await due(t - 6 * day, t - 7 * 3600), Recheck.keep);
    });

    test('deactivate', () async {
      for (final (status, body) in [(200, '{"status":"ok"}'), (404, '{"detail":"Instance not activated"}')]) {
        final (c, s) = client(Script({'/v1/deactivate': (status, body)}), stored('valid'));
        await c.deactivate();
        expect(await s.get(), isNull, reason: 'cleared on $status');
      }
      final (offline, s) = client(Script({'/v1/deactivate': (200, null)}), stored('valid'));
      await expectLater(offline.deactivate(), throwsA(isA<LicenseException>().having((e) => e.status, 'status', 0)));
      expect((await s.get())!.key, 'TEST-VALID', reason: 'kept, so the user can retry');
    });

    test('updates', () async {
      String release([String extra = '']) =>
          '{"latest":"1.10.0","changelog":null,"download_url":"/v1/download/3?lic=1&exp=9&sig=x"$extra}';
      final script = Script({'/v1/update': (200, release())});
      final (c, _) = client(script, stored('valid'));
      final u = (await c.checkForUpdate('1.9.2'))!;
      expect(u.latest, '1.10.0');
      expect(u.downloadUrl, 'https://api.example.com/t/acme/v1/download/3?lic=1&exp=9&sig=x');
      expect(u.raw['download_url'], u.downloadUrl);
      expect(script.calls.first.$2,
          endsWith('/v1/update?product=test-app&version=1.9.2&channel=stable'));
      expect(script.calls.first.$2, isNot(contains('license_key')), reason: 'the key is not in the URL');
      expect(script.headers.first['X-License-Key'], 'TEST-VALID', reason: 'the key travels in a header');
      expect(await c.checkForUpdate('1.10.0'), isNull, reason: 'up to date');
      expect(await client(Script({'/v1/update': (404, '{"detail":"No releases"}')}), stored('valid')).$1.checkForUpdate('1.0'), isNull);
      await expectLater(
          client(Script({'/v1/update': (403, '{"detail":"License expired"}')}), stored('valid')).$1.checkForUpdate('1.0'),
          throwsA(isA<LicenseException>().having((e) => e.message, 'message', 'License expired')));
      final win = Script({'/v1/update': (200, release(',"signature":"sig-win"'))});
      expect((await client(win, stored('valid')).$1.checkForUpdate('1.0', target: 'windows-x86_64'))!.signature, 'sig-win');
      expect(win.calls.first.$2, endsWith('&target=windows-x86_64'));
      final cdn = Script({'/v1/update': (200, '{"latest":"2.0.0","download_url":"HTTPS://cdn.example.com/f.zip"}')});
      expect((await client(cdn, stored('valid')).$1.checkForUpdate('1.0'))!.downloadUrl, 'HTTPS://cdn.example.com/f.zip');
      expect(await client(Script()).$1.checkForUpdate('1.0'), isNull, reason: 'no license, no update');
    });

    test('setup', () {
      LicenseClient make(String url, [String p = 'p']) => LicenseClient(
          serverUrl: url, product: p, publicKey: keyHex, instance: Instance('machine', 'm'), storage: MemoryStorage());
      for (final bad in ['http://api.example.com/t/acme', 'not a url', 'ftp://localhost/']) {
        expect(() => make(bad), throwsArgumentError, reason: bad);
      }
      make('http://127.0.0.1:5180/t/demo/sandbox');
      make('HTTP://LOCALHOST:8000');
      make('https://api.example.com/t/acme');
      expect(() => make('https://a.example.com', ''), throwsArgumentError);
      expect(Instance.domain('https://www.Shop.example.com:8443/x').id, 'shop.example.com');
      expect(() => Instance('site', 'x'), throwsArgumentError);
      expect(() => Instance.domain('https://'), throwsArgumentError);
      // SHA-256 of the seed's UTF-8 bytes, as the other SDKs hash it.
      expect(Instance.fromSeed('ünï-1', label: 'Phone').id, 'a3adacc2518ae188d9af50dcec368794fb279a3b8182b0f6131a661ed8dba081');
      expect(RegExp(r'^[0-9a-f]{32}$').hasMatch(Instance.newSeed()), isTrue);
      expect(Instance.newSeed(), isNot(Instance.newSeed()));
    });

    test('versions', () {
      for (final (a, b, want) in [
        ('1.10.0', '1.9.2', 1), ('1.2', '1.2.0', 0), ('v2.0.0', '2.0.0+build.7', 0), ('2.0.0-beta', '2.0.0', -1),
        ('2.0.0-alpha', '2.0.0-beta', -1), ('2.0.0-rc.2', '2.0.0-rc.10', -1), ('2.0.0', '1.99', 1), (' 1.0.1 ', '1.0.0', 1),
        ('1.0.0-1', '1.0.0-a', -1),
      ]) {
        expect(compareVersions(a, b), want, reason: '$a vs $b');
      }
    });
  });
}
