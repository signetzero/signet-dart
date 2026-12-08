/// Licensing for Flutter and Dart apps: iOS, Android, desktop and web, command-line tools
/// and servers. Activate a key, check it offline whenever you like, re-check it in the
/// background, free the seat, and find updates. Implements the client spec
/// (<server>/kit/spec.md) exactly; the tests run every kit test vector, on the Dart VM and
/// in a browser.
///
/// Tokens are checked with a built-in Ed25519 written to RFC 8032 (Dart has none). The two
/// dependencies are the Dart team's own: `crypto` for SHA-512 and SHA-256, `http` for a
/// client that works on every platform. Files (desktop, CLI, server) are in
/// `package:signet_license/io.dart`; in a Flutter app, keep the license in secure storage
/// (see the README).
library;

import 'dart:convert';
import 'dart:math';
import 'dart:typed_data';

import 'package:crypto/crypto.dart' as crypto;
import 'package:http/http.dart' as http;

/// A refusal from the license server. [message] is a sentence written for the user: show
/// it as is. [status] is the HTTP status, or 0 when the server couldn't be reached (or the
/// license couldn't be stored).
class LicenseException implements Exception {
  LicenseException(this.status, this.message);

  final int status;
  final String message;

  @override
  String toString() => message;
}

/// The step that rejected a token, as the spec names them.
enum Reason { malformed, algorithm, signature, expired, product, instance }

/// What a verified token says. Times are Unix seconds.
class Claims {
  Claims._(this.raw);

  /// Every claim as signed, including any not listed here.
  final Map<String, Object?> raw;

  String get key => _text('key');
  String get product => _text('product');
  String get instance => _text('instance');

  /// The plan's name, for display.
  String get plan => _text('plan');

  /// The features this license unlocks: gate features on these.
  List<String> get entitlements {
    final e = raw['entitlements'];
    return e is List ? e.whereType<String>().toList() : const [];
  }

  /// When the license expires, for display; null = lifetime.
  int? get expiresAt => _at('expires_at');

  /// When it stops working: [expiresAt] plus the grace period; null = never.
  int? get exp => _at('exp');
  int? get issuedAt => _at('iat');

  String _text(String k) {
    final v = raw[k];
    return v is String ? v : '';
  }

  int? _at(String k) {
    final v = raw[k];
    return v is num && v.isFinite && v.abs() < 9e15 ? v.toInt() : null;
  }
}

/// The result of checking a token. [inGrace]: past expiresAt but before exp, so the
/// license still works; show a renewal notice.
class TokenResult {
  TokenResult._(this.reason, this.claims, this.inGrace);

  /// Which step failed, or null when the token is valid.
  final Reason? reason;
  final Claims? claims;
  final bool inGrace;

  bool get isValid => reason == null;
}

/// The license public key: raw Ed25519, written as the console's 64 hex characters.
class PublicKey {
  PublicKey._(this.bytes, this._point);

  final Uint8List bytes;
  final _Point _point;

  factory PublicKey.fromHex(String hex) {
    if (!RegExp(r'^[0-9a-fA-F]{64}$').hasMatch(hex)) {
      throw ArgumentError('The public key is 64 hex characters (raw Ed25519)');
    }
    final bytes = Uint8List.fromList([for (var i = 0; i < 64; i += 2) int.parse(hex.substring(i, i + 2), radix: 16)]);
    final point = _Ed25519.decode(bytes);
    if (point == null) throw ArgumentError('The public key is not a valid Ed25519 key');
    return PublicKey._(bytes, point);
  }
}

/// Checks a license token in the order the spec gives. [now] is Unix seconds (defaults to
/// the clock).
TokenResult verifyToken(String token, PublicKey publicKey, String product, String instance, {double? now}) =>
    _verify(token, publicKey, product, instance, null, now);

// signed: a token already known to carry a good signature (the very same string), so step
// 3 can be skipped; every other step still runs.
TokenResult _verify(String token, PublicKey publicKey, String product, String instance, String? signed, double? now) {
  TokenResult fail(Reason r) => TokenResult._(r, null, false);

  // 1. Three parts, or reject.
  final parts = token.split('.');
  if (parts.length != 3) return fail(Reason.malformed);

  // 2. Only EdDSA: never "none" or HMAC (the algorithm-confusion attack).
  final header = _jsonPart(parts[0]);
  if (header == null) return fail(Reason.malformed);
  if (header['alg'] != 'EdDSA') return fail(Reason.algorithm);

  // 3. The signature over the bytes as received, never re-encoded JSON. A non-canonical S
  //    is refused, so a signature can't be altered and still pass.
  final sig = _b64url(parts[2]);
  final known = signed != null && token == signed;
  if (!known && (sig == null || sig.length != 64 || !_Ed25519.verify(publicKey, utf8.encode('${parts[0]}.${parts[1]}'), sig))) {
    return fail(Reason.signature);
  }
  final claims = _jsonPart(parts[1]);
  if (claims == null) return fail(Reason.malformed);

  // 4. exp absent = lifetime; exp passed = the license is over.
  final t = now ?? DateTime.now().millisecondsSinceEpoch / 1000;
  final exp = claims['exp'];
  if (exp is num && t >= exp) return fail(Reason.expired);

  // 5. Signed for this product and this site or machine.
  if (claims['product'] != product) return fail(Reason.product);
  if (claims['instance'] != instance) return fail(Reason.instance);

  final expiresAt = claims['expires_at'];
  return TokenResult._(null, Claims._(claims), expiresAt is num && t > expiresAt);
}

/// base64url without padding, as JWS uses it. Decoded by hand, the same way on every
/// platform (small numbers only: the web's bit operations are 32-bit).
Uint8List? _b64url(String s) {
  if (s.length % 4 == 1) return null;
  final out = <int>[];
  var acc = 0, bits = 0;
  for (final c in s.codeUnits) {
    int v;
    if (c >= 65 && c <= 90) {
      v = c - 65; // A-Z
    } else if (c >= 97 && c <= 122) {
      v = c - 71; // a-z
    } else if (c >= 48 && c <= 57) {
      v = c + 4; // 0-9
    } else if (c == 45) {
      v = 62; // -
    } else if (c == 95) {
      v = 63; // _
    } else {
      return null;
    }
    acc = (acc << 6) | v;
    bits += 6;
    if (bits >= 8) {
      bits -= 8;
      out.add((acc >> bits) & 0xff);
      acc &= (1 << bits) - 1;
    }
  }
  return Uint8List.fromList(out);
}

Map<String, Object?>? _jsonPart(String part) {
  final raw = _b64url(part);
  if (raw == null) return null;
  try {
    final v = jsonDecode(utf8.decode(raw));
    return v is Map<String, dynamic> ? v : null;
  } on FormatException {
    return null;
  }
}

class _Point {
  const _Point(this.x, this.y, this.z, this.t);

  final BigInt x, y, z, t;
}

/// Ed25519 verification (RFC 8032, section 5.1.7), on BigInt.
class _Ed25519 {
  static final BigInt p = (BigInt.one << 255) - BigInt.from(19);
  static final BigInt l = (BigInt.one << 252) + BigInt.parse('27742317777372353535851937790883648493');
  static final BigInt _d = _mod(BigInt.from(-121665) * _inv(BigInt.from(121666)));
  static final BigInt _sqrtM1 = BigInt.two.modPow((p - BigInt.one) ~/ BigInt.from(4), p);
  static final BigInt _gy = _mod(BigInt.from(4) * _inv(BigInt.from(5)));
  static final _Point g = _Point(_recoverX(_gy, 0)!, _gy, BigInt.one, _mod(_recoverX(_gy, 0)! * _gy));

  static BigInt _mod(BigInt a) => a % p; // Euclidean: never negative

  static BigInt _inv(BigInt a) => _mod(a).modPow(p - BigInt.two, p);

  static _Point add(_Point a, _Point b) {
    final x = _mod((a.y - a.x) * (b.y - b.x));
    final y = _mod((a.y + a.x) * (b.y + b.x));
    final c = _mod(BigInt.two * a.t * b.t * _d);
    final d = _mod(BigInt.two * a.z * b.z);
    final e = y - x, f = d - c, g = d + c, h = y + x;
    return _Point(_mod(e * f), _mod(g * h), _mod(f * g), _mod(e * h));
  }

  static _Point mul(BigInt s, _Point pt) {
    var r = _Point(BigInt.zero, BigInt.one, BigInt.one, BigInt.zero);
    while (s > BigInt.zero) {
      if (s.isOdd) r = add(r, pt);
      pt = add(pt, pt);
      s = s >> 1;
    }
    return r;
  }

  static BigInt? _recoverX(BigInt y, int sign) {
    if (y >= p) return null; // a non-canonical encoding
    final x2 = _mod((y * y - BigInt.one) * _inv(_d * y * y + BigInt.one));
    if (x2 == BigInt.zero) return sign == 1 ? null : BigInt.zero;
    var x = x2.modPow((p + BigInt.from(3)) ~/ BigInt.from(8), p);
    if (_mod(x * x - x2) != BigInt.zero) x = _mod(x * _sqrtM1);
    if (_mod(x * x - x2) != BigInt.zero) return null;
    return (x.isOdd ? 1 : 0) != sign ? p - x : x;
  }

  static BigInt _unsigned(List<int> littleEndian) {
    var n = BigInt.zero;
    for (var i = littleEndian.length - 1; i >= 0; i--) {
      n = (n << 8) | BigInt.from(littleEndian[i]);
    }
    return n;
  }

  static _Point? decode(List<int> b) {
    final n = _unsigned(b);
    final y = n & ((BigInt.one << 255) - BigInt.one);
    final x = _recoverX(y, (n >> 255).toInt());
    return x == null ? null : _Point(x, y, BigInt.one, _mod(x * y));
  }

  static bool verify(PublicKey key, List<int> message, Uint8List sig) {
    final r = decode(sig.sublist(0, 32));
    final s = _unsigned(sig.sublist(32));
    if (r == null || s >= l) return false; // S must be canonical: no malleable signatures
    final h = crypto.sha512.convert([...sig.sublist(0, 32), ...key.bytes, ...message]).bytes;
    final k = _unsigned(h) % l;
    final left = mul(s, g);
    final right = add(r, mul(k, key._point));
    return _mod(left.x * right.z - right.x * left.z) == BigInt.zero &&
        _mod(left.y * right.z - right.y * left.z) == BigInt.zero;
  }
}

/// Checks a raw Ed25519 signature with the built-in check (exposed for tests and tools).
bool verifyEd25519(PublicKey key, List<int> message, Uint8List signature) =>
    signature.length == 64 && _Ed25519.verify(key, message, signature);

/// What is being licensed: a site ("domain") or an installed copy ("machine"). A domain is
/// reduced to its bare host; a machine ID is used as is.
class Instance {
  const Instance._(this.type, this.id, this.label);

  factory Instance(String type, String id, {String? label}) {
    final String normalized;
    if (type == 'domain') {
      normalized = host(id);
    } else if (type == 'machine') {
      normalized = id.trim();
    } else {
      throw ArgumentError('The instance type is "domain" or "machine"');
    }
    if (normalized.isEmpty) throw ArgumentError('The instance ID is empty');
    return Instance._(type, normalized, label);
  }

  /// A site, from its URL or host: https://www.Shop.example.com/x becomes shop.example.com.
  /// Pass the URL your app is configured with, never a request's Host header.
  factory Instance.domain(String urlOrHost, {String? label}) => Instance('domain', urlOrHost, label: label);

  /// An installed copy from an ID you keep (a [newSeed] in secure storage, or Android's
  /// ANDROID_ID), sent only as its SHA-256. No hostnames, MAC addresses or serials.
  factory Instance.fromSeed(String seed, {String? label}) {
    if (seed.trim().isEmpty) throw ArgumentError('The seed is empty');
    return Instance('machine', crypto.sha256.convert(utf8.encode(seed)).toString(), label: label);
  }

  final String type;
  final String id;

  /// Free text shown to the seller, such as "Office laptop".
  final String? label;

  /// A fresh random install ID (32 hex characters) to keep and pass to [Instance.fromSeed].
  static String newSeed() {
    final r = Random.secure();
    return [for (var i = 0; i < 16; i++) r.nextInt(256).toRadixString(16).padLeft(2, '0')].join();
  }

  /// The server's own normalization, so the token's instance always equals ours.
  static String host(String value) {
    var d = value.trim().toLowerCase();
    for (final prefix in const ['https://', 'http://', 'www.']) {
      if (d.startsWith(prefix)) d = d.substring(prefix.length);
    }
    return d.split('/').first.split(':').first;
  }

  Map<String, Object> toJson() => {'type': type, 'id': id, if (label != null) 'label': label!};
}

/// What is kept between runs: the key, its latest verified token, and when it was last
/// re-checked and last tried, in Unix seconds. Its JSON is the license file of the other
/// Signet SDKs.
class StoredLicense {
  const StoredLicense(this.key, this.token, this.checkedAt, this.triedAt);

  final String key;
  final String token;
  final int checkedAt;
  final int triedAt;

  String toJson() => jsonEncode({'key': key, 'token': token, 'checked_at': checkedAt, 'tried_at': triedAt});

  /// Null for anything that isn't a stored license: damaged data reads as no license.
  static StoredLicense? fromJson(String text) {
    Object? m;
    try {
      m = jsonDecode(text);
    } on FormatException {
      return null;
    }
    if (m is! Map) return null;
    final key = m['key'], token = m['token'];
    if (key is! String || token is! String) return null;
    return StoredLicense(key, token, _time(m['checked_at']), _time(m['tried_at']));
  }

  static int _time(Object? v) => v is num && v.isFinite && v.abs() < 9e15 ? v.toInt() : 0;
}

/// Where the license is kept. Any class with these three methods works (secure storage, a
/// database row); [StoredLicense.toJson] and [StoredLicense.fromJson] give the text to keep.
abstract interface class LicenseStorage {
  /// Null when there is none.
  Future<StoredLicense?> get();
  Future<void> set(StoredLicense value);
  Future<void> clear();
}

/// Keeps the license in memory only: for tests and one-off tools.
class MemoryStorage implements LicenseStorage {
  MemoryStorage([this._value]);

  StoredLicense? _value;

  @override
  Future<StoredLicense?> get() async => _value;

  @override
  Future<void> set(StoredLicense value) async {
    _value = value;
  }

  @override
  Future<void> clear() async {
    _value = null;
  }
}

/// The license as checked offline. [grace] still works: show a renewal notice.
enum LicenseState { active, grace, expired, none }

class LicenseStatus {
  const LicenseStatus._(this.state, this.claims, this.reason);

  final LicenseState state;

  /// Set when the state is active or grace.
  final Claims? claims;

  /// Why a stored token was refused.
  final Reason? reason;
}

/// What a re-check did.
enum Recheck {
  /// A verified token replaced the stored one (renewals and plan changes arrive this way).
  replace,

  /// The stored license was kept: no answer could be trusted (offline, an outage, a proxy
  /// or captive portal, a token that didn't verify).
  keep,

  /// A definitive answer (revoked, refunded, deactivated elsewhere): the license was removed.
  drop,

  /// No license is stored.
  none,

  /// From revalidateIfDue: not time yet.
  notDue,
}

/// The newest release, offered when it is newer than the running version.
class Update {
  const Update._(this.latest, this.downloadUrl, this.changelog, this.signature, this.raw);

  final String latest;

  /// Absolute, and valid for 15 minutes: download right away.
  final String downloadUrl;
  final String? changelog;

  /// A platform build's own update signature: yours to verify before installing.
  final String? signature;

  /// The whole answer, including metadata such as "mandatory".
  final Map<String, Object?> raw;
}

/// One HTTP answer: the status and the body text.
class HttpAnswer {
  const HttpAnswer(this.status, this.body);

  final int status;
  final String body;
}

/// Sends one request with any extra [headers] (often empty); throws when there was no answer.
/// Pass your own for a proxy or tests.
typedef Transport = Future<HttpAnswer> Function(String method, Uri url, String? json, Map<String, String> headers);

/// package:http, no redirects (never down to http; a browser follows them itself), answers
/// capped at 1 MiB.
Transport _httpTransport(http.Client client, Duration timeout) => (method, url, json, headers) async {
      final req = http.Request(method, url)
        ..followRedirects = false
        ..headers['Accept'] = 'application/json'
        ..headers.addAll(headers);
      if (json != null) {
        req.headers['Content-Type'] = 'application/json; charset=utf-8';
        req.body = json;
      }
      final res = await client.send(req).timeout(timeout);
      final bytes = <int>[];
      await for (final chunk in res.stream.timeout(timeout)) {
        bytes.addAll(chunk);
        if (bytes.length > 1 << 20) throw const FormatException('The answer is too large');
      }
      return HttpAnswer(res.statusCode, utf8.decode(bytes, allowMalformed: true));
    };

/// The only two 404 answers that mean "not licensed here" (spec, Re-checking).
const _dropping = {'Instance not activated', 'Unknown license key for this product'};

/// The spec's re-check table: status 0 is a network error, body the parsed JSON (a string
/// when it wasn't JSON). Only definitive verdicts remove a license: an answer that can't be
/// verified is no answer.
Recheck decideValidate(int status, Object? body, bool Function(String token) verifies) {
  if (status == 200 && body is Map) {
    final s = body['status'];
    if (s == 'revoked' || s == 'refunded') return Recheck.drop;
    final token = body['token'];
    if (s == 'ok' && token is String && verifies(token)) return Recheck.replace;
    return Recheck.keep;
  }
  if (status == 404 && body is Map && _dropping.contains(body['detail'])) return Recheck.drop;
  return Recheck.keep;
}

/// -1, 0 or 1. Numeric parts (1.10.0 > 1.9.2, 1.2 == 1.2.0), and a pre-release below its
/// release (2.0.0-beta < 2.0.0). A leading v and build metadata (+...) are ignored.
int compareVersions(String a, String b) {
  final x = _VersionKey(a), y = _VersionKey(b);
  final c = _compareLists<int>(x.numbers, y.numbers, (p, q) => p.compareTo(q));
  if (c != 0) return c;
  if (x.release != y.release) return x.release ? 1 : -1;
  // Numbers sort before text, as in semver.
  return _compareLists<(String?, int)>(x.parts, y.parts, (p, q) {
    if (p.$1 != null && q.$1 != null) return p.$1!.compareTo(q.$1!);
    if (p.$1 != null) return 1;
    if (q.$1 != null) return -1;
    return p.$2.compareTo(q.$2);
  });
}

int _compareLists<T>(List<T> a, List<T> b, int Function(T, T) compare) {
  for (var i = 0; i < a.length && i < b.length; i++) {
    final c = compare(a[i], b[i]);
    if (c != 0) return c.sign;
  }
  return a.length.compareTo(b.length).sign;
}

class _VersionKey {
  factory _VersionKey(String version) {
    var v = version.trim();
    while (v.startsWith('v') || v.startsWith('V')) {
      v = v.substring(1);
    }
    v = v.split('+').first;
    final dash = v.indexOf('-');
    final main = dash < 0 ? v : v.substring(0, dash), pre = dash < 0 ? '' : v.substring(dash + 1);
    final numbers = [for (final x in main.split('.')) RegExp(r'^[0-9]+$').hasMatch(x) ? _number(x) : 0];
    while (numbers.isNotEmpty && numbers.last == 0) {
      numbers.removeLast();
    }
    final parts = <(String?, int)>[];
    for (final m in RegExp(r'[0-9]+|[^0-9]+').allMatches(pre)) {
      final run = m[0]!;
      parts.add(RegExp(r'^[0-9]').hasMatch(run) ? (null, _number(run)) : (run, 0));
    }
    return _VersionKey._(numbers, pre.isEmpty, parts);
  }

  _VersionKey._(this.numbers, this.release, this.parts);

  final List<int> numbers;
  final bool release;
  final List<(String?, int)> parts;

  static int _number(String s) => int.tryParse(s) ?? 9007199254740991;
}

/// Activates, checks, re-checks, deactivates and finds updates for one product on one site
/// or machine.
class LicenseClient {
  /// [serverUrl]: your account's server URL from the console, for example
  /// https://api.example.com/t/acme (append /sandbox while developing). [publicKey]: the
  /// live public key, 64 hex characters, written into your code; never fetch it at runtime
  /// or read it from a file or setting the user can edit. [instance]: what is licensed.
  /// [storage]: where the license is kept. [transport] or [httpClient]: optional, for a
  /// proxy, your own certificates or tests.
  LicenseClient({
    required String serverUrl,
    required this.product,
    required String publicKey,
    required this.instance,
    required this.storage,
    Transport? transport,
    http.Client? httpClient,
    Duration timeout = const Duration(seconds: 10),
  })  : _base = _checkUrl(serverUrl),
        _key = PublicKey.fromHex(publicKey),
        _transport = transport ?? _httpTransport(httpClient ?? http.Client(), timeout) {
    if (product.isEmpty) throw ArgumentError('The product ID is empty');
  }

  static const version = '1.0.1';
  static const _day = 86400, _retry = 6 * 3600; // a failed re-check is retried after 6 hours

  final String product;
  final Instance instance;
  final LicenseStorage storage;
  final String _base;
  final PublicKey _key;
  final Transport _transport;

  // The last token that verified. Its signature isn't checked again, so status() is cheap
  // enough to call often; expiry, product and instance still are.
  String? _verified;

  static String _checkUrl(String serverUrl) {
    final u = RegExp(r'^(https?)://(?:[^/?#@]*@)?(\[[^\]]*\]|[^/?#:]+)', caseSensitive: false).firstMatch(serverUrl.trim());
    final scheme = u?[1]?.toLowerCase(), host = u?[2]?.toLowerCase();
    if (!(scheme == 'https' || scheme == 'http' && const {'localhost', '127.0.0.1', '[::1]'}.contains(host))) {
      throw ArgumentError('The server URL must use https (http is allowed for localhost only)');
    }
    // Appended to as given: resolving against the host would lose /t/<account>.
    return serverUrl.trim().replaceFirst(RegExp(r'/+$'), '');
  }

  /// Checks a token against this client's key, product and instance.
  TokenResult verify(String token) {
    final r = _verify(token, _key, product, instance.id, _verified, null);
    if (r.isValid) _verified = token;
    return r;
  }

  /// Activates this site or machine and stores the license. On refusal it throws a
  /// [LicenseException] with a sentence to show the user, and nothing is stored.
  Future<Claims> activate(String licenseKey, {String? email}) async {
    final k = licenseKey.trim();
    final (status, body) = await _call('POST', '/v1/activate', _payload(k, email));
    if (status != 200) throw _refusal(status, body);
    final token = _field(body, 'token') ?? '';
    final v = verify(token);
    if (!v.isValid) throw LicenseException(200, "The server's answer couldn't be verified. Nothing was stored.");
    final t = _now();
    try {
      await storage.set(StoredLicense(k, token, t, t));
    } catch (e) {
      throw LicenseException(0, "The license couldn't be stored ($e).");
    }
    return v.claims!;
  }

  /// The stored license, checked offline: no network.
  Future<LicenseStatus> status() async {
    final s = await storage.get();
    if (s == null) return const LicenseStatus._(LicenseState.none, null, null);
    final v = verify(s.token);
    if (v.isValid) return LicenseStatus._(v.inGrace ? LicenseState.grace : LicenseState.active, v.claims, null);
    return LicenseStatus._(v.reason == Reason.expired ? LicenseState.expired : LicenseState.none, null, v.reason);
  }

  /// Gates features on entitlements from a verified token, never on a flag the user can edit.
  Future<bool> hasEntitlement(String name) async => (await status()).claims?.entitlements.contains(name) ?? false;

  /// The background re-check: replaces the token, keeps it, or drops the license exactly as
  /// the spec's table says. Server trouble never removes a license.
  Future<Recheck> revalidate() async {
    final s = await storage.get();
    if (s == null) return Recheck.none;
    final t = _now();
    // ponytail: storage errors here are ignored; the stored license stays as it was and the
    // next re-check tries again. Claim the attempt first, so callers arriving during a slow
    // check don't all repeat it.
    await _quietly(() => storage.set(StoredLicense(s.key, s.token, s.checkedAt, t)));
    final (status, body) = await _call('POST', '/v1/validate', _payload(s.key, null));
    final action = decideValidate(status, body, (token) => verify(token).isValid);
    if (action == Recheck.replace) {
      await _quietly(() => storage.set(StoredLicense(s.key, _field(body, 'token')!, t, t)));
    } else if (action == Recheck.drop) {
      await _quietly(storage.clear);
    }
    return action;
  }

  /// For startup or a timer: re-checks once [everyDays] have passed since the last success
  /// (the spec asks for 3 to 7), and retries a failed attempt after 6 hours.
  Future<Recheck> revalidateIfDue({int everyDays = 5}) async {
    final s = await storage.get();
    if (s == null) return Recheck.none;
    final now = _now();
    if (now - s.checkedAt < everyDays * _day || now - s.triedAt < _retry) return Recheck.notDue;
    return revalidate();
  }

  /// Frees this seat. The local license is removed when the server confirms (or says it
  /// wasn't active); on a network failure it throws and keeps the license, so the user can
  /// retry.
  Future<void> deactivate() async {
    final s = await storage.get();
    if (s == null) return;
    final (status, body) = await _call('POST', '/v1/deactivate', _payload(s.key, null));
    if (status != 200 && status != 404) throw _refusal(status, body);
    try {
      await storage.clear();
    } catch (e) {
      throw LicenseException(0, "The license couldn't be stored ($e).");
    }
  }

  /// The newest release when it is newer than [currentVersion], else null. Pass [target]
  /// (for example "android-arm64" or "windows-x86_64") for that platform's build and its
  /// signature. Throws a [LicenseException] when the license can't get updates (expired,
  /// revoked, refunded).
  Future<Update?> checkForUpdate(String currentVersion, {String channel = 'stable', String? target}) async {
    final s = await storage.get();
    if (s == null) return null;
    final q = Uri.encodeQueryComponent;
    final query = 'product=${q(product)}&version=${q(currentVersion)}&channel=${q(channel)}'
        '${target == null ? '' : '&target=${q(target)}'}';
    final (status, body) = await _call('GET', '/v1/update?$query', null, {'X-License-Key': s.key});
    if (status == 404) return null; // nothing published yet, or no build for this platform
    if (status != 200) throw _refusal(status, body);
    if (body is! Map<String, dynamic>) return null;
    final m = Map<String, Object?>.of(body);
    final latest = m['latest'], link = m['download_url'];
    if (latest is! String || link is! String || compareVersions(latest, currentVersion) <= 0) return null;
    // Relative to the account URL: appended like every path here, never resolved against the host.
    final lower = link.toLowerCase();
    final url = lower.startsWith('https://') || lower.startsWith('http://') ? link : _base + link;
    m['download_url'] = url;
    final changelog = m['changelog'], signature = m['signature'];
    return Update._(latest, url, changelog is String ? changelog : null, signature is String ? signature : null, m);
  }

  String _payload(String key, String? email) => jsonEncode({
        'license_key': key,
        'product': product,
        'instance': instance.toJson(),
        if (email != null && email.isNotEmpty) 'email': email,
      });

  /// The status (0 when there was no answer) and the body: parsed JSON, or the text when it
  /// wasn't JSON.
  Future<(int, Object?)> _call(String method, String path, String? json,
      [Map<String, String> headers = const {}]) async {
    final HttpAnswer a;
    try {
      a = await _transport(method, Uri.parse(_base + path), json, headers);
    } catch (_) {
      return (0, null); // ponytail: any transport failure is "no answer"
    }
    try {
      return (a.status, jsonDecode(a.body));
    } on FormatException {
      return (a.status, a.body);
    }
  }

  static Future<void> _quietly(Future<void> Function() write) async {
    try {
      await write();
    } catch (_) {}
  }

  static String? _field(Object? body, String key) {
    if (body is! Map) return null;
    final v = body[key];
    return v is String ? v : null;
  }

  static int _now() => DateTime.now().millisecondsSinceEpoch ~/ 1000;

  static LicenseException _refusal(int status, Object? body) {
    final detail = _field(body, 'detail');
    String orElse(String fallback) => detail == null || detail.isEmpty ? fallback : detail;
    if (status == 0) return LicenseException(0, "Couldn't reach the license server. Try again later.");
    if (status == 429) return LicenseException(429, orElse('Too many attempts. Wait a minute and try again.'));
    if (status >= 500) return LicenseException(status, 'The license server is having trouble. Try again later.');
    return LicenseException(status, orElse('The license server refused ($status).'));
  }
}
