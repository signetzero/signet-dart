/// Files, for desktop apps, command-line tools and servers (not the web): the license as
/// JSON in a file, and an install ID kept in a file. In a Flutter app on a phone, keep both
/// in secure storage instead (see the README).
library;

import 'dart:io';
import 'dart:math';

import 'signet_license.dart';

/// The license as JSON in one file, the same file as the other Signet SDKs write. It holds
/// the license key: keep it with the app's private data. Written to a temp file and renamed
/// over the old one, so a reader never sees half a write.
class FileStorage implements LicenseStorage {
  FileStorage(this.file);

  final File file;

  @override
  Future<StoredLicense?> get() async {
    try {
      return StoredLicense.fromJson(await file.readAsString());
    } on FileSystemException {
      return null;
    }
  }

  @override
  Future<void> set(StoredLicense value) => _writeReplacing(file, value.toJson());

  @override
  Future<void> clear() async {
    if (await file.exists()) await file.delete();
  }
}

/// An installed copy: a random ID created on first run and kept in [idFile], sent as its
/// SHA-256. No hostnames, MAC addresses or serials. Losing the file makes a new machine, so
/// deactivate on uninstall or sign-out.
Future<Instance> machineInstance(File idFile, {String? label}) async {
  var seed = '';
  try {
    seed = (await idFile.readAsString()).trim();
  } on FileSystemException {
    // first run
  }
  if (seed.isEmpty) {
    seed = Instance.newSeed();
    await _writeReplacing(idFile, seed);
  }
  return Instance.fromSeed(seed, label: label);
}

// ponytail: Dart can't set file permissions, so the file has the folder's defaults; an
// app's own data folder is private to its user.
Future<void> _writeReplacing(File file, String text) async {
  await file.parent.create(recursive: true);
  final tag = Random.secure().nextInt(1 << 30).toRadixString(16);
  final tmp = File('${file.parent.path}${Platform.pathSeparator}.signet-$tag.tmp');
  try {
    await tmp.writeAsString(text, flush: true);
    await tmp.rename(file.path);
  } catch (_) {
    if (await tmp.exists()) await tmp.delete();
    rethrow;
  }
}
