import 'dart:math' as math;

import 'package:localsend_app/provider/network/nearby_devices_provider.dart';
import 'package:localsend_app/provider/persistence_provider.dart';
import 'package:localsend_app/provider/settings_provider.dart';
import 'package:localsend_app/util/network/local_subnets.dart';
import 'package:localsend_app/util/network/scan_range.dart';
import 'package:refena_flutter/refena_flutter.dart';

/// State of the cross-subnet scan: the ranges the user saved, the local
/// networks that were detected, and the progress of a running scan.
class CustomScanState {
  const CustomScanState({
    required this.subnets,
    required this.autoMode,
    this.detected = const [],
    this.scanning = false,
    this.finished = 0,
    this.total = 0,
  });

  /// Saved entries, e.g. `10.51.162.*`. Persisted outside [SettingsState] on
  /// purpose: adding a field there would require regenerating the
  /// `dart_mappable` mapper.
  final List<String> subnets;

  /// Whether a scan also covers every network of this machine, expanded from
  /// the netmask of the interface. This is what "scan all subnets" means: a
  /// machine on `10.51.162.5/16` scans all 256 `/24`s of `10.51.0.0/16`
  /// without the user typing anything.
  final bool autoMode;

  /// The networks found by the last [CustomScanService.detectLocal] call.
  final List<LocalSubnet> detected;

  final bool scanning;

  /// Number of `/24`s the running scan has finished.
  final int finished;

  /// Number of `/24`s the running scan covers.
  final int total;

  double get progress => total == 0 ? 0 : finished / total;

  CustomScanState copyWith({
    List<String>? subnets,
    bool? autoMode,
    List<LocalSubnet>? detected,
    bool? scanning,
    int? finished,
    int? total,
  }) {
    return CustomScanState(
      subnets: subnets ?? this.subnets,
      autoMode: autoMode ?? this.autoMode,
      detected: detected ?? this.detected,
      scanning: scanning ?? this.scanning,
      finished: finished ?? this.finished,
      total: total ?? this.total,
    );
  }
}

final customScanProvider = NotifierProvider<CustomScanService, CustomScanState>(
  (ref) => CustomScanService(ref.read(persistenceProvider)),
);

/// Scans arbitrary IPv4 ranges by handing the discovery one `/24` base address
/// at a time.
///
/// Nothing here touches the protocol: the discovery probes every host of the
/// given `/24` with a regular `register` request, which the official app
/// answers exactly like any other discovery probe. A device on a foreign
/// subnet therefore shows up in the send tab as soon as the host route from
/// this machine to that subnet works.
class CustomScanService extends PureNotifier<CustomScanState> {
  CustomScanService(this._persistence);

  final PersistenceService _persistence;

  /// How many `/24`s are scanned at once. Every `/24` runs 50 probes in
  /// parallel inside the discovery, so this multiplies out: keep it low enough
  /// that a scan does not look like a port scan to the switch.
  static const int parallelism = 4;

  /// Upper bound of one scan, across all ranges. 512 `/24`s is roughly
  /// 130k hosts, which at [parallelism] takes a few minutes.
  static const int maxBases = 512;

  bool _cancelRequested = false;

  @override
  CustomScanState init() {
    return CustomScanState(
      subnets: _persistence.getCustomScanSubnets(),
      autoMode: _persistence.getAutoScanAll(),
    );
  }

  Future<void> setSubnets(List<String> subnets) async {
    final cleaned = subnets.map((e) => e.trim()).where((e) => e.isNotEmpty).toList();
    await _persistence.setCustomScanSubnets(cleaned);
    state = state.copyWith(subnets: cleaned);
  }

  Future<void> setAutoMode(bool autoMode) async {
    await _persistence.setAutoScanAll(autoMode);
    state = state.copyWith(autoMode: autoMode);
  }

  /// Detects the networks of this machine and remembers them for the UI.
  Future<List<LocalSubnet>> detectLocal({bool forceRefresh = false}) async {
    final detected = await LocalSubnets.detect(forceRefresh: forceRefresh);
    state = state.copyWith(detected: detected);
    return detected;
  }

  /// Scans the saved ranges, plus every local network when
  /// [CustomScanState.autoMode] is on, and clears the device list beforehand.
  ///
  /// The found devices arrive on the regular discovery stream, so the send tab
  /// updates while this runs. Returns once every `/24` has finished or
  /// [cancel] was called (the batch in flight is allowed to complete).
  Future<void> scan() async {
    if (state.scanning) {
      return;
    }

    final bases = await planBases();
    if (bases.isEmpty) {
      return;
    }

    ref.redux(nearbyDevicesProvider).dispatch(ClearFoundDevicesAction());
    await _runBases(bases);
  }

  /// Scans [bases] without clearing the device list first, for callers that
  /// already found devices (the staged scan) and only want to widen the net.
  Future<void> scanBases(Iterable<String> bases) async {
    if (state.scanning) {
      return;
    }
    final list = bases.toList();
    if (list.isEmpty) {
      return;
    }
    await _runBases(list);
  }

  /// Every `/24` base a scan should cover: the saved ranges, plus the local
  /// networks when [CustomScanState.autoMode] is on.
  Future<List<String>> planBases() async {
    final bases = <String>{...ScanRange.parse(state.subnets).subnetBases};

    if (state.autoMode) {
      final detected = state.detected.isNotEmpty ? state.detected : await detectLocal();
      bases.addAll(LocalSubnets.basesOf(detected));
    }

    final sorted = bases.toList()..sort();
    return sorted.take(maxBases).toList();
  }

  /// Stops after the batch that is currently running.
  void cancel() {
    _cancelRequested = true;
  }

  Future<void> _runBases(List<String> bases) async {
    final settings = ref.read(settingsProvider);
    final capped = bases.take(maxBases).toList();

    _cancelRequested = false;
    state = state.copyWith(scanning: true, finished: 0, total: capped.length);

    for (var i = 0; i < capped.length; i += parallelism) {
      if (_cancelRequested) {
        break;
      }

      final batch = capped.skip(i).take(parallelism).toList();
      await Future.wait<void>([
        for (final base in batch)
          ref.redux(nearbyDevicesProvider).dispatchAsync(
            StartLegacyScan(
              port: settings.port,
              localIp: base,
              https: settings.https,
            ),
          ),
      ]);

      state = state.copyWith(finished: math.min(i + batch.length, capped.length));
    }

    state = state.copyWith(scanning: false);
  }
}
