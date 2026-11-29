import 'dart:async';
import 'dart:math' as math;

import 'package:flutter/material.dart';
import 'package:localsend_app/config/theme.dart';
import 'package:localsend_app/provider/local_ip_provider.dart';
import 'package:localsend_app/provider/network/custom_scan_provider.dart';
import 'package:localsend_app/provider/settings_provider.dart';
import 'package:localsend_app/util/network/local_subnets.dart';
import 'package:localsend_app/util/network/scan_range.dart';
import 'package:refena_flutter/refena_flutter.dart';
import 'package:routerino/routerino.dart';

/// Opens the cross-subnet scan dialog.
Future<void> showCustomScanDialog(BuildContext context) async {
  await showDialog<void>(
    context: context,
    builder: (_) => const CustomScanDialog(),
  );
}

/// Lets the user enter IPv4 ranges (`10.51.161.*`, `10.52.*.*`,
/// `10.52.13.0/24`, `10.51.160.1-10.51.163.254`) and scans them.
///
/// The ranges are saved, so the next visit starts from them. A scan keeps
/// running in the background when the dialog is closed; the send tab shows the
/// devices it finds as they answer.
class CustomScanDialog extends StatefulWidget {
  const CustomScanDialog({super.key});

  @override
  State<CustomScanDialog> createState() => _CustomScanDialogState();
}

class _CustomScanDialogState extends State<CustomScanDialog> with Refena {
  TextEditingController? _controller;
  ScanRange _plan = ScanRange.empty;
  bool _detecting = false;

  @override
  void didChangeDependencies() {
    super.didChangeDependencies();
    if (_controller == null) {
      final saved = ref.read(customScanProvider).subnets;
      _controller = TextEditingController(text: saved.join('\n'));
      _plan = ScanRange.parse(saved);
      unawaited(_detect());
    }
  }

  Future<void> _detect({bool forceRefresh = false}) async {
    setState(() => _detecting = true);
    await ref.notifier(customScanProvider).detectLocal(forceRefresh: forceRefresh);
    if (mounted) {
      setState(() => _detecting = false);
    }
  }

  @override
  void dispose() {
    _controller?.dispose();
    super.dispose();
  }

  List<String> get _lines => (_controller?.text ?? '').split('\n').map((e) => e.trim()).where((e) => e.isNotEmpty).toList();

  void _reparse(String _) {
    setState(() {
      _plan = ScanRange.parse(_lines);
    });
  }

  /// Appends `a.b.c-1.*` and `a.b.c+1.*` for every local `/24`, so the usual
  /// "my neighbour subnet" case is one tap.
  void _addNeighbourSubnets() {
    final localIps = ref.read(localIpProvider).localIps;
    final existing = {..._lines};
    final added = <String>[];

    for (final ip in localIps) {
      final parts = ip.split('.');
      if (parts.length != 4) {
        continue;
      }
      final third = int.tryParse(parts[2]);
      if (third == null) {
        continue;
      }
      for (final candidate in [third - 1, third + 1]) {
        if (candidate < 0 || candidate > 255) {
          continue;
        }
        final spec = '${parts[0]}.${parts[1]}.$candidate.*';
        if (existing.add(spec)) {
          added.add(spec);
        }
      }
    }

    if (added.isEmpty) {
      return;
    }

    _controller?.text = [..._lines, ...added].join('\n');
    _reparse('');
  }

  Future<void> _saveAndScan({required bool scan}) async {
    final subnets = _lines;
    await ref.notifier(customScanProvider).setSubnets(subnets);

    if (scan) {
      unawaited(ref.notifier(customScanProvider).scan());
      return;
    }

    if (!mounted) {
      return;
    }
    context.pop();
  }

  @override
  Widget build(BuildContext context) {
    final state = ref.watch(customScanProvider);
    final settings = ref.watch(settingsProvider);
    final theme = Theme.of(context);
    final busy = state.scanning;

    final localBases = state.autoMode ? LocalSubnets.basesOf(state.detected).length : 0;
    final totalBases = math.min(_plan.subnetBases.length + localBases, CustomScanService.maxBases);

    return AlertDialog(
      title: const Text('自定义扫描网段 / Custom scan range'),
      content: SizedBox(
        width: math.min(480, MediaQuery.sizeOf(context).width * 0.9),
        child: SingleChildScrollView(
          child: Column(
            mainAxisSize: MainAxisSize.min,
            crossAxisAlignment: CrossAxisAlignment.start,
            children: [
              TextField(
                controller: _controller,
                enabled: !busy,
                minLines: 4,
                maxLines: 8,
                style: const TextStyle(fontFamily: 'monospace', fontSize: 13),
                decoration: const InputDecoration(
                  border: OutlineInputBorder(),
                  hintText: '10.51.162.*\n10.52.*.*\n10.52.13.0/24\n10.51.160.1-10.51.163.254',
                ),
                onChanged: _reparse,
              ),
              const SizedBox(height: 8),
              Wrap(
                spacing: 8,
                runSpacing: 4,
                children: [
                  TextButton.icon(
                    onPressed: busy ? null : _addNeighbourSubnets,
                    icon: const Icon(Icons.add_road, size: 18),
                    label: const Text('添加相邻网段'),
                  ),
                  TextButton.icon(
                    onPressed: busy
                        ? null
                        : () {
                            _controller?.text = '';
                            _reparse('');
                          },
                    icon: const Icon(Icons.clear_all, size: 18),
                    label: const Text('清空'),
                  ),
                ],
              ),
              const Divider(height: 16),
              SwitchListTile(
                dense: true,
                contentPadding: EdgeInsets.zero,
                value: state.autoMode,
                onChanged: busy ? null : (value) => ref.notifier(customScanProvider).setAutoMode(value),
                title: const Text('自动扫描本机所有网段'),
                subtitle: Text(
                  _describeLocal(state),
                  style: const TextStyle(fontSize: 12),
                ),
                secondary: _detecting
                    ? const SizedBox.square(dimension: 20, child: CircularProgressIndicator(strokeWidth: 2))
                    : IconButton(
                        tooltip: '重新检测',
                        icon: const Icon(Icons.refresh, size: 20),
                        onPressed: busy ? null : () => _detect(forceRefresh: true),
                      ),
              ),
              if (state.detected.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(bottom: 8),
                  child: Wrap(
                    spacing: 6,
                    runSpacing: 4,
                    children: [
                      for (final subnet in state.detected)
                        Tooltip(
                          message: subnet.adapter ?? subnet.address,
                          child: Chip(
                            label: Text(
                              '${subnet.cidr}${subnet.subnetCount > 1 ? ' × ${subnet.subnetCount}' : ''}',
                              style: const TextStyle(fontSize: 11),
                            ),
                            visualDensity: VisualDensity.compact,
                            materialTapTargetSize: MaterialTapTargetSize.shrinkWrap,
                          ),
                        ),
                    ],
                  ),
                ),
              const Divider(height: 16),
              if (_plan.errors.isNotEmpty)
                Padding(
                  padding: const EdgeInsets.only(bottom: 6),
                  child: Column(
                    crossAxisAlignment: CrossAxisAlignment.start,
                    children: [
                      for (final error in _plan.errors)
                        Text(
                          error,
                          style: TextStyle(color: theme.colorScheme.warning, fontSize: 12),
                        ),
                    ],
                  ),
                ),
              Text(
                totalBases == 0
                    ? '每行一个网段，或打开上面的自动扫描。'
                    : '将扫描 $totalBases 个 /24（约 ${totalBases * ScanRange.hostsPerSubnet} 个地址），'
                          '顺序执行预计 ${_formatDuration(Duration(milliseconds: totalBases * _perSubnetMs(settings.discoveryTimeout)))}。',
                style: TextStyle(color: theme.colorScheme.onSurfaceVariant, fontSize: 12),
              ),
              if (_plan.truncated)
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Text(
                    '超出上限：自定义网段最多 ${ScanRange.maxSubnets} 个 /24，多余的已忽略。',
                    style: TextStyle(color: theme.colorScheme.warning, fontSize: 12),
                  ),
                ),
              if (totalBases >= CustomScanService.maxBases)
                Padding(
                  padding: const EdgeInsets.only(top: 4),
                  child: Text(
                    '已到单次扫描上限 ${CustomScanService.maxBases} 个 /24，其余自动跳过。',
                    style: TextStyle(color: theme.colorScheme.warning, fontSize: 12),
                  ),
                ),
              if (busy) ...[
                const SizedBox(height: 16),
                LinearProgressIndicator(value: state.progress),
                const SizedBox(height: 6),
                Text(
                  '正在扫描 ${state.finished} / ${state.total} 个 /24',
                  style: const TextStyle(fontSize: 12),
                ),
              ],
            ],
          ),
        ),
      ),
      actions: [
        TextButton(
          onPressed: () => context.pop(),
          child: Text(busy ? '后台继续 / Close' : '取消'),
        ),
        if (busy)
          TextButton(
            onPressed: () => ref.notifier(customScanProvider).cancel(),
            child: const Text('停止 / Stop'),
          )
        else ...[
          TextButton(
            onPressed: totalBases == 0 ? null : () => _saveAndScan(scan: false),
            child: const Text('仅保存'),
          ),
          FilledButton(
            onPressed: totalBases == 0 ? null : () => _saveAndScan(scan: true),
            child: const Text('保存并扫描'),
          ),
        ],
      ],
    );
  }

  /// One line describing what the automatic part covers.
  String _describeLocal(CustomScanState state) {
    if (_detecting) {
      return '正在检测网卡掩码…';
    }
    if (state.detected.isEmpty) {
      return '未检测到网卡，将只扫描手动填写的网段。';
    }
    final count = LocalSubnets.basesOf(state.detected).length;
    return '按网卡掩码展开：${state.detected.length} 个网段 → $count 个 /24';
  }

  /// Duration of one `/24`: 254 probes at the discovery's concurrency.
  static int _perSubnetMs(int timeoutMs) {
    final rounds = (ScanRange.hostsPerSubnet / ScanRange.probeConcurrency).ceil();
    return rounds * timeoutMs;
  }

  static String _formatDuration(Duration duration) {
    if (duration.inSeconds < 60) {
      return '${duration.inSeconds} 秒';
    }
    final minutes = (duration.inSeconds / 60).ceil();
    return '$minutes 分钟';
  }
}
