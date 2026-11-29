import 'dart:convert';
import 'dart:io';

import 'package:localsend_app/util/network/scan_range.dart';
import 'package:logging/logging.dart';

final _logger = Logger('LocalSubnets');

/// One IPv4 network of a local interface.
class LocalSubnet {
  const LocalSubnet({
    required this.address,
    required this.prefix,
    this.adapter,
  });

  /// The address of the interface, e.g. `10.51.162.5`.
  final String address;

  /// The prefix length of its netmask, e.g. `16` for `255.255.0.0`.
  final int prefix;

  /// The name of the interface, e.g. `以太网`. `null` when the platform did
  /// not report one (the `ipconfig` fallback).
  final String? adapter;

  /// `10.51.0.0/16`, for display.
  String get cidr {
    final ip = ScanRange.parseIpv4(address);
    if (ip == null) {
      return '$address/$prefix';
    }
    return '${ScanRange.formatIpv4(ScanRange.networkOf(ip, prefix))}/$prefix';
  }

  /// Number of `/24`s the discovery has to probe to cover this network.
  /// Capped, so a `/8` does not turn into a day long scan.
  int get subnetCount {
    final effective = prefix.clamp(16, 24).toInt();
    return 1 << (24 - effective);
  }

  @override
  String toString() => adapter == null ? '$address/$prefix' : '$adapter $address/$prefix';
}

/// Detects the IPv4 networks of this machine, including their netmask.
///
/// The discovery can only probe whole `/24`s, so every network is expanded into
/// the `/24` bases that cover it — that is what makes "scan everything this
/// machine can reach" a single call.
///
/// The netmask is not available through `dart:io` (`NetworkInterface` only
/// exposes addresses), hence the platform commands. Their output is parsed for
/// ASCII only, so the OEM code page of the system does not matter.
///
/// Virtual adapters (Radmin VPN, Tailscale, ZeroTier, Hyper-V, …) are dropped:
/// they carry huge fake networks — a Radmin adapter reports `26.29.127.82/8` —
/// that would add hundreds of pointless `/24`s to every scan.
class LocalSubnets {
  const LocalSubnets._();

  /// Prefixes narrower than this are widened, so a host route or a `/32`
  /// address from a VPN adapter still yields a scannable network.
  static const int _minPrefix = 16;

  /// Interface names (lower case) that carry no useful LocalSend peers.
  static const List<String> _virtualAdapterHints = [
    'vpn',
    'radmin',
    'tailscale',
    'zerotier',
    'wireguard',
    'openvpn',
    'hamachi',
    'vethernet',
    'hyper-v',
    'vmware',
    'virtualbox',
    'docker',
    'wsl',
    'loopback',
    'bluetooth',
  ];

  /// Cached detection, so opening the dialog twice does not spawn PowerShell
  /// twice.
  static const Duration cacheTtl = Duration(seconds: 30);

  static List<LocalSubnet>? _cache;
  static DateTime? _cachedAt;

  static final _ipv4WithPrefix = RegExp(r'(\d{1,3}(?:\.\d{1,3}){3})/(\d{1,2})');
  static final _ipv4 = RegExp(r'\b(\d{1,3}(?:\.\d{1,3}){3})\b');

  /// Returns the local networks, most specific first, loopback, link-local and
  /// virtual adapters excluded. Never throws; an empty list means "nothing
  /// detectable".
  static Future<List<LocalSubnet>> detect({bool forceRefresh = false}) async {
    final cachedAt = _cachedAt;
    if (!forceRefresh && _cache != null && cachedAt != null && DateTime.now().difference(cachedAt) < cacheTtl) {
      return _cache!;
    }

    final subnets = <LocalSubnet>[];

    try {
      if (Platform.isWindows) {
        subnets.addAll(await _detectWindows());
      } else if (Platform.isLinux) {
        subnets.addAll(await _detectOutput('ip', ['-o', '-4', 'addr', 'show']));
      } else if (Platform.isMacOS) {
        subnets.addAll(await _detectMacOs());
      }
    } catch (e) {
      _logger.warning('Could not read the local networks', e);
    }

    if (subnets.isEmpty) {
      subnets.addAll(await _detectFromInterfaces());
    }

    final physical = subnets.where((subnet) => !_isVirtualAdapter(subnet.adapter)).toList();
    // A machine whose only adapter looks virtual (a remote workstation behind a
    // VPN) still gets its networks: dropping everything helps nobody.
    final result = _sanitize(physical.isEmpty ? subnets : physical);

    _cache = result;
    _cachedAt = DateTime.now();
    return result;
  }

  static bool _isVirtualAdapter(String? adapter) {
    if (adapter == null || adapter.isEmpty) {
      return false;
    }
    final name = adapter.toLowerCase();
    return _virtualAdapterHints.any(name.contains);
  }

  /// Every `/24` base address that covers [subnets], as `a.b.c.1`.
  static List<String> basesOf(Iterable<LocalSubnet> subnets) {
    final bases = <String>{};

    for (final subnet in subnets) {
      final ip = ScanRange.parseIpv4(subnet.address);
      if (ip == null) {
        continue;
      }

      final prefix = subnet.prefix.clamp(_minPrefix, 24).toInt();
      final network = ScanRange.networkOf(ip, prefix);
      final count = 1 << (24 - prefix);

      for (var i = 0; i < count; i++) {
        bases.add(ScanRange.formatIpv4(network + (i << 8) + 1));
      }
    }

    final sorted = bases.toList()..sort();
    return sorted;
  }

  static List<LocalSubnet> _sanitize(Iterable<LocalSubnet> raw) {
    final seen = <String>{};
    final result = <LocalSubnet>[];

    for (final subnet in raw) {
      final ip = ScanRange.parseIpv4(subnet.address);
      if (ip == null) {
        continue;
      }

      // Loopback, link-local, "any" and multicast.
      final first = (ip >> 24) & 0xFF;
      final second = (ip >> 16) & 0xFF;
      if (first == 127 || ip == 0 || first >= 224) {
        continue;
      }
      if (first == 169 && second == 254) {
        continue;
      }

      final prefix = subnet.prefix.clamp(_minPrefix, 24).toInt();
      final network = ScanRange.formatIpv4(ScanRange.networkOf(ip, prefix));
      final key = '$network/$prefix';
      if (!seen.add(key)) {
        continue;
      }

      result.add(LocalSubnet(address: subnet.address, prefix: prefix, adapter: subnet.adapter));
    }

    result.sort((a, b) => b.prefix.compareTo(a.prefix));
    return result;
  }

  static Future<List<LocalSubnet>> _detectWindows() async {
    // `Get-NetIPAddress` prints `alias|address/prefix`: no parsing of the
    // localized `ipconfig` output. The encoding is forced to UTF-8 so the
    // adapter name survives.
    const script =
        "[Console]::OutputEncoding=[Text.Encoding]::UTF8; "
        "Get-NetIPAddress -AddressFamily IPv4 | "
        "ForEach-Object { \$_.InterfaceAlias + '|' + \$_.IPAddress + '/' + \$_.PrefixLength }";

    final result = await _run('powershell', ['-NoProfile', '-NonInteractive', '-Command', script]);
    final parsed = _parseAliasedLines(result);
    if (parsed.isNotEmpty) {
      return parsed;
    }

    // Fallback for machines where PowerShell is blocked: pair the address line
    // with the following netmask line of `ipconfig`.
    final ipconfig = await _run('ipconfig', []);
    return _parseIpconfig(ipconfig);
  }

  static Future<List<LocalSubnet>> _detectMacOs() async {
    final output = await _run('ifconfig', []);
    final subnets = <LocalSubnet>[];

    for (final line in output.split('\n')) {
      final inet = RegExp(r'\binet (\d{1,3}(?:\.\d{1,3}){3})').firstMatch(line);
      if (inet == null) {
        continue;
      }
      final mask = RegExp(r'netmask (0x[0-9a-fA-F]+|\d{1,3}(?:\.\d{1,3}){3})').firstMatch(line);
      if (mask == null) {
        continue;
      }

      final maskRaw = mask.group(1)!;
      final maskValue = maskRaw.startsWith('0x') ? int.tryParse(maskRaw.substring(2), radix: 16) : ScanRange.parseIpv4(maskRaw);
      if (maskValue == null) {
        continue;
      }

      subnets.add(LocalSubnet(address: inet.group(1)!, prefix: _prefixOfMask(maskValue)));
    }

    return subnets;
  }

  static Future<List<LocalSubnet>> _detectOutput(String executable, List<String> arguments) async {
    final output = await _run(executable, arguments);
    return _parseAliasedLines(output);
  }

  /// Parses lines of the form `alias|address/prefix`, and plain
  /// `address/prefix` lines (Linux `ip`, which has no alias there).
  static List<LocalSubnet> _parseAliasedLines(String output) {
    final subnets = <LocalSubnet>[];

    for (final line in output.split('\n')) {
      final trimmed = line.trim();
      if (trimmed.isEmpty) {
        continue;
      }

      final separator = trimmed.indexOf('|');
      final alias = separator > 0 ? trimmed.substring(0, separator).trim() : null;

      for (final match in _ipv4WithPrefix.allMatches(trimmed)) {
        final prefix = int.tryParse(match.group(2)!);
        if (prefix == null || prefix < 0 || prefix > 32) {
          continue;
        }
        subnets.add(LocalSubnet(address: match.group(1)!, prefix: prefix, adapter: alias));
      }
    }

    return subnets;
  }

  static List<LocalSubnet> _parseIpconfig(String output) {
    final subnets = <LocalSubnet>[];
    String? pendingAddress;

    for (final line in output.split('\n')) {
      final match = _ipv4.firstMatch(line);
      if (match == null) {
        continue;
      }

      final value = ScanRange.parseIpv4(match.group(1)!);
      if (value == null) {
        continue;
      }

      if (pendingAddress == null) {
        // The address line comes before the netmask line.
        pendingAddress = match.group(1)!;
        continue;
      }

      final prefix = _prefixOfMask(value);
      if (prefix < 0) {
        // Not a netmask (e.g. a gateway); restart the pairing.
        pendingAddress = match.group(1)!;
        continue;
      }

      subnets.add(LocalSubnet(address: pendingAddress, prefix: prefix));
      pendingAddress = null;
    }

    return subnets;
  }

  /// Prefix length of a dotted netmask, or `-1` when [mask] is not one.
  static int _prefixOfMask(int mask) {
    var prefix = 0;
    while (prefix < 32 && (mask & (1 << (31 - prefix))) != 0) {
      prefix++;
    }

    // All bits after the prefix must be zero, otherwise it is no netmask.
    if ((mask & ((~_maskOf(prefix)) & 0xFFFFFFFF)) != 0) {
      return -1;
    }

    // `0.0.0.0` is what an unconfigured adapter reports; scanning it is useless.
    if (prefix < 8) {
      return -1;
    }
    return prefix;
  }

  static int _maskOf(int prefix) {
    if (prefix <= 0) {
      return 0;
    }
    if (prefix >= 32) {
      return 0xFFFFFFFF;
    }
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
  }

  static Future<List<LocalSubnet>> _detectFromInterfaces() async {
    final subnets = <LocalSubnet>[];
    for (final interface in await NetworkInterface.list(type: InternetAddressType.IPv4, includeLoopback: false)) {
      for (final address in interface.addresses) {
        subnets.add(LocalSubnet(address: address.address, prefix: 24, adapter: interface.name));
      }
    }
    return subnets;
  }

  /// Runs [executable] and returns its stdout as UTF-8 text. Never throws.
  static Future<String> _run(String executable, List<String> arguments) async {
    try {
      final result = await Process.run(
        executable,
        arguments,
        stdoutEncoding: const Utf8Codec(allowMalformed: true),
        stderrEncoding: const Utf8Codec(allowMalformed: true),
      ).timeout(const Duration(seconds: 6));

      if (result.exitCode != 0) {
        return '';
      }
      return (result.stdout as String?) ?? '';
    } catch (e) {
      _logger.fine('Could not run $executable', e);
      return '';
    }
  }
}
