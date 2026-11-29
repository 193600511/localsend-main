import 'dart:async';

import 'package:localsend_app/provider/favorites_provider.dart';
import 'package:localsend_app/provider/local_ip_provider.dart';
import 'package:localsend_app/provider/network/custom_scan_provider.dart';
import 'package:localsend_app/provider/network/nearby_devices_provider.dart';
import 'package:localsend_app/provider/settings_provider.dart';
import 'package:localsend_app/util/network/scan_range.dart';
import 'package:refena_flutter/refena_flutter.dart';

/// Discovers devices in stages, cheapest first: multicast announcement and
/// favorite probes right away, http-based discovery on the subnets only when
/// nothing was confirmed within 1 second.
///
/// Afterwards the scan is widened to every network of this machine, expanded
/// from the interface netmask (`10.51.162.5/16` also covers `10.51.0.*`
/// … `10.51.255.*`), plus the ranges the user saved. The local part is skipped
/// when `customScanProvider.autoMode` is off; the saved ranges are always
/// scanned.
class StartSmartScan extends AsyncGlobalAction {
  /// Maximum number of interfaces to scan.
  /// If there are more interfaces, the first ones will be used or the user needs to select one.
  static const maxInterfaces = 3;

  @override
  Future<void> reduce() async {
    final favorites = ref.read(favoritesProvider);
    final settings = ref.read(settingsProvider);
    final networkInterfaces = ref.read(localIpProvider).localIps.take(maxInterfaces).toList();

    await ref
        .redux(nearbyDevicesProvider)
        .dispatchAsync(
          StartStagedScan(
            favorites: favorites,
            interfaces: networkInterfaces,
            port: settings.port,
            https: settings.https,
            grace: const Duration(seconds: 1),
          ),
        );

    await _widenToLocalSubnets(networkInterfaces);
  }

  /// Scans every `/24` of the local networks (and of the saved ranges) that
  /// the staged scan above did not already cover.
  Future<void> _widenToLocalSubnets(List<String> networkInterfaces) async {
    final scan = ref.notifier(customScanProvider);
    final covered = networkInterfaces.map(ScanRange.baseOf).where((base) => base.isNotEmpty).toSet();

    final bases = await scan.planBases();
    final remaining = bases.where((base) => !covered.contains(base)).toList();

    await scan.scanBases(remaining);
  }
}

/// HTTP based discovery on a fixed set of subnets.
class StartLegacySubnetScan extends AsyncGlobalAction {
  final List<String> subnets;

  StartLegacySubnetScan({
    required this.subnets,
  });

  @override
  Future<void> reduce() async {
    final settings = ref.read(settingsProvider);
    final port = settings.port;
    final https = settings.https;

    // send announcement in parallel
    ref.redux(nearbyDevicesProvider).dispatch(StartMulticastScan());

    await Future.wait<void>([
      for (final subnet in subnets) ref.redux(nearbyDevicesProvider).dispatchAsync(StartLegacyScan(port: port, localIp: subnet, https: https)),
    ]);
  }
}
