/// Parses user entered IPv4 ranges into the `/24` bases the discovery scans.
///
/// The discovery probes exactly one `/24` per address it is handed: the Rust
/// implementation (`packages/core/src/discovery/mod.rs`, `scan_subnet`) takes
/// the first three octets of `interface_ip` and probes `0..=255` of the last
/// one. A base of `10.51.161.1` therefore means `10.51.161.0/24`, and handing
/// it an address that is not configured on a local interface is fine — the
/// probe is a plain HTTP register request, routed like any other connection.
/// That is what makes scanning a foreign subnet possible without touching the
/// protocol.
///
/// Accepted input, one entry per line:
/// * `10.51.161.*` — the `/24` of that prefix
/// * `10.52.*.*` — all 256 `/24`s of `10.52.0.0/16`
/// * `10.52.13.0/24` — CIDR, prefixes `/16` … `/24`
/// * `10.51.160.1-10.51.163.254` — every `/24` the range touches
/// * `10.51.161.7` — the `/24` that contains that host
library;

/// A parsed scan plan: the `/24` bases to hand to the discovery, plus what
/// could not be understood.
class ScanRange {
  const ScanRange({
    required this.subnetBases,
    required this.errors,
    required this.truncated,
  });

  static const ScanRange empty = ScanRange(subnetBases: [], errors: [], truncated: false);

  /// Upper bound of `/24`s a single plan may contain. A `/16` is exactly at
  /// the limit, a `/8` (65536 of them) is rejected instead of silently
  /// hammering the network for hours.
  static const int maxSubnets = 256;

  /// Hosts probed per `/24`. `.0` (network) and `.255` (broadcast) are probed
  /// as well by the discovery, but are not counted here.
  static const int hostsPerSubnet = 254;

  /// Concurrency the discovery uses inside one `/24` (`SCAN_CONCURRENCY`).
  static const int probeConcurrency = 50;

  /// Base addresses, e.g. `10.51.161.1`, sorted and deduplicated.
  final List<String> subnetBases;

  /// Human readable reasons for the entries that were skipped.
  final List<String> errors;

  /// True when more ranges were entered than [maxSubnets] allows.
  final bool truncated;

  bool get isEmpty => subnetBases.isEmpty;

  int get hostCount => subnetBases.length * hostsPerSubnet;

  /// Rough duration of a sequential scan of every subnet, from the cost of one
  /// `/24`: 254 probes at a concurrency of [probeConcurrency], each bounded by
  /// the discovery timeout.
  Duration estimate(int timeoutMs) {
    if (subnetBases.isEmpty) {
      return Duration.zero;
    }
    final perSubnet = (hostsPerSubnet / probeConcurrency).ceil() * timeoutMs;
    return Duration(milliseconds: perSubnet * subnetBases.length);
  }

  /// `10.51.162.5` -> `10.51.162.1`, the base of its `/24`. Empty when
  /// [address] is not an IPv4 address.
  static String baseOf(String address) {
    final ip = parseIpv4(address);
    if (ip == null) {
      return '';
    }
    return formatIpv4((ip & 0xFFFFFF00) | 1);
  }

  /// `10.51.161.1` -> `10.51.161.0/24`, for display.
  static String labelOf(String base) {
    final ip = parseIpv4(base);
    if (ip == null) {
      return base;
    }
    return '${formatIpv4(ip & 0xFFFFFF00)}/24';
  }

  /// Parses [specs] (one entry each) into a plan. Never throws: unusable
  /// entries end up in [errors].
  static ScanRange parse(Iterable<String> specs) {
    final bases = <int>{};
    final errors = <String>[];
    var truncated = false;

    for (final raw in specs) {
      final spec = raw.trim();
      if (spec.isEmpty) {
        continue;
      }

      final resolved = _resolve(spec, errors);
      if (resolved == null) {
        continue;
      }

      for (final base in resolved) {
        if (bases.length >= maxSubnets) {
          truncated = true;
          break;
        }
        bases.add(base);
      }
    }

    final sorted = bases.toList()..sort();
    return ScanRange(
      subnetBases: sorted.map(formatIpv4).toList(),
      errors: errors,
      truncated: truncated,
    );
  }

  /// Resolves one entry into the base addresses (as integers) of the `/24`s
  /// it covers, or `null` when it cannot be understood.
  static Iterable<int>? _resolve(String spec, List<String> errors) {
    if (spec.contains('/')) {
      return _resolveCidr(spec, errors);
    }
    if (spec.contains('-')) {
      return _resolveRange(spec, errors);
    }
    if (spec.contains('*')) {
      return _resolveWildcard(spec, errors);
    }

    final ip = parseIpv4(spec);
    if (ip == null) {
      errors.add('无法识别的地址：$spec');
      return null;
    }
    return [_baseOf(ip)];
  }

  static Iterable<int>? _resolveCidr(String spec, List<String> errors) {
    final parts = spec.split('/');
    if (parts.length != 2) {
      errors.add('CIDR 格式错误：$spec');
      return null;
    }

    final ip = parseIpv4(parts[0].trim());
    final prefix = int.tryParse(parts[1].trim());
    if (ip == null || prefix == null || prefix < 0 || prefix > 32) {
      errors.add('CIDR 格式错误：$spec');
      return null;
    }

    if (prefix >= 24) {
      // Smaller than a /24: the discovery cannot probe a single host, so the
      // whole /24 is scanned.
      return [_baseOf(ip)];
    }

    final count = 1 << (24 - prefix);
    if (count > maxSubnets) {
      errors.add('$spec 太大：最多 $maxSubnets 个 /24（/16）');
      return null;
    }

    final network = ip & _maskOf(prefix);
    return [for (var i = 0; i < count; i++) _baseOf(network + (i << 8))];
  }

  static Iterable<int>? _resolveRange(String spec, List<String> errors) {
    final dash = spec.indexOf('-');
    final from = parseIpv4(spec.substring(0, dash).trim());
    final to = parseIpv4(spec.substring(dash + 1).trim());
    if (from == null || to == null || from > to) {
      errors.add('范围格式错误：$spec');
      return null;
    }

    final first = from & 0xFFFFFF00;
    final last = to & 0xFFFFFF00;
    final count = ((last - first) >> 8) + 1;
    if (count > maxSubnets) {
      errors.add('$spec 太大：最多 $maxSubnets 个 /24（/16）');
      return null;
    }

    return [for (var i = 0; i < count; i++) _baseOf(first + (i << 8))];
  }

  static Iterable<int>? _resolveWildcard(String spec, List<String> errors) {
    final parts = spec.split('.');
    if (parts.length != 4) {
      errors.add('格式错误：$spec');
      return null;
    }

    final octets = <int>[];
    for (final part in parts) {
      if (part == '*') {
        octets.add(-1);
        continue;
      }
      final value = int.tryParse(part);
      if (value == null || value < 0 || value > 255) {
        errors.add('格式错误：$spec');
        return null;
      }
      octets.add(value);
    }

    final firstWildcard = octets.indexOf(-1);
    if (firstWildcard != -1 && octets.skip(firstWildcard).any((octet) => octet != -1)) {
      errors.add('通配符只能出现在末尾：$spec');
      return null;
    }
    if (firstWildcard < 2) {
      errors.add('$spec 太大：最多 10.x.*.*（/16）');
      return null;
    }

    final network = (octets[0] << 24) | (octets[1] << 16) | (firstWildcard <= 2 ? 0 : octets[2] << 8);
    final count = firstWildcard == 2 ? 256 : 1;
    return [for (var i = 0; i < count; i++) _baseOf(network + (i << 8))];
  }

  /// `.1` of the `/24` that contains [ip].
  static int _baseOf(int ip) => (ip & 0xFFFFFF00) | 1;

  static int _maskOf(int prefix) {
    if (prefix <= 0) {
      return 0;
    }
    if (prefix >= 32) {
      return 0xFFFFFFFF;
    }
    return (0xFFFFFFFF << (32 - prefix)) & 0xFFFFFFFF;
  }

  /// `10.51.161.7` -> 169_xxx, or `null` when [value] is not an IPv4 address.
  static int? parseIpv4(String value) {
    final parts = value.split('.');
    if (parts.length != 4) {
      return null;
    }

    var ip = 0;
    for (final part in parts) {
      if (part.isEmpty || part.length > 3) {
        return null;
      }
      final octet = int.tryParse(part);
      if (octet == null || octet < 0 || octet > 255) {
        return null;
      }
      ip = (ip << 8) | octet;
    }
    return ip;
  }

  /// The network address of [ip] under [prefix].
  static int networkOf(int ip, int prefix) => ip & _maskOf(prefix);

  static String formatIpv4(int ip) {
    return '${(ip >> 24) & 0xFF}.${(ip >> 16) & 0xFF}.${(ip >> 8) & 0xFF}.${ip & 0xFF}';
  }
}
