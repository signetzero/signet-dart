// A command-line tool that keeps its license in a .signet folder.
// Activate once with `dart run example/main.dart <license key>`, then run it without a key.
// Setup, from the console to the first check: https://signetzero.com/docs/sdks/dart-sdk/
import 'dart:io';

import 'package:signet_license/io.dart';
import 'package:signet_license/signet_license.dart';

// From the console (Products, your product, Integrate). Keep it in code, never in a file
// or setting the user can edit.
const licensePublicKey = '<64 hex characters>';

Future<void> main(List<String> args) async {
  final data = Directory('.signet')..createSync(recursive: true);
  final license = LicenseClient(
    serverUrl: 'https://api.example.com/t/your-account', // add /sandbox while testing
    product: 'my-app', // the product's ID
    publicKey: licensePublicKey,
    instance: await machineInstance(File('${data.path}/install-id')),
    storage: FileStorage(File('${data.path}/license.json')),
  );

  if (args.isNotEmpty) {
    try {
      await license.activate(args.first);
    } on LicenseException catch (e) {
      stderr.writeln(e.message); // a sentence written for the user
      exitCode = 1;
      return;
    }
  }

  // Only calls the server when a re-check is due; every other check is offline.
  await license.revalidateIfDue();
  final status = await license.status();
  print('License: ${status.state.name}');
  if (await license.hasEntitlement('pro')) print('Pro features are on.');
}
