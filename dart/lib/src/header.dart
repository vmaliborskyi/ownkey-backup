import 'dart:convert';
import 'dart:typed_data';

import 'errors.dart';
import 'strict_json.dart';

/// Authenticated, readable part of an OKB1 file (SPEC.md §4). Not secret.
class OkbHeader {
  OkbHeader._(this.json, this.raw);

  static const supportedVersion = 1;
  static const maxHeaderLength = 65536;
  static const minChunkSize = 4096;
  static const maxChunkSize = 16 * 1024 * 1024;
  static const _knownCritical = <String>{};

  final Map<String, Object?> json;

  /// Header bytes exactly as stored; chunk AAD is computed from them.
  final Uint8List raw;

  int get version => json['version'] as int;
  String get suite => json['suite'] as String;
  String get app => json['app'] as String;
  String get kind => json['kind'] as String? ?? 'backup';
  DateTime? get createdAt {
    final v = json['createdAt'];
    return v is String ? DateTime.tryParse(v) : null;
  }

  String get appVersion => json['appVersion'] as String? ?? '';
  int get chunkSize => json['chunkSize'] as int;
  Uint8List get salt => base64.decode(json['salt'] as String);
  Uint8List get commitment => base64.decode(json['commitment'] as String);

  /// Parses and checks format bounds; never runs expensive crypto.
  static OkbHeader parse(Uint8List raw) {
    final String text;
    try {
      text = utf8.decode(raw);
    } on FormatException {
      throw const Corrupted('header is not valid UTF-8');
    }
    final Object? decoded;
    try {
      decoded = strictJsonDecode(text);
    } on FormatException {
      throw const Corrupted('header is not valid JSON');
    }
    if (decoded is! Map) throw const Corrupted('header is not a JSON object');
    final j = decoded.cast<String, Object?>();
    if (j['format'] != 'ownkey-backup') throw const NotABackup();
    final v = j['version'];
    if (v is! int || v < 1) throw const BadParameters('bad version');
    if (v > supportedVersion) throw const TooNew();
    final critical = j['critical'];
    if (critical != null) {
      if (critical is! List) throw const BadParameters('bad critical list');
      for (final c in critical) {
        if (c is! String || !_knownCritical.contains(c)) {
          throw BadParameters('unknown critical field "$c"');
        }
      }
    }
    if (j['suite'] is! String) throw const BadParameters('missing suite');
    final app = j['app'];
    if (app is! String || app.isEmpty || app.length > 128 ||
        app.codeUnits.any((u) => u < 0x21 || u > 0x7e)) {
      throw const BadParameters('bad app id');
    }
    final av = j['appVersion'];
    if (av != null && (av is! String || av.length > 64)) {
      throw const BadParameters('bad appVersion');
    }
    final kind = j['kind'];
    if (kind != null && (kind is! String || kind.isEmpty || kind.length > 64)) {
      throw const BadParameters('bad kind');
    }
    final cs = j['chunkSize'];
    if (cs is! int || cs < minChunkSize || cs > maxChunkSize) {
      throw const BadParameters('chunkSize out of bounds');
    }
    if (b64Length(j['salt']) != 32) throw const BadParameters('bad salt');
    if (b64Length(j['commitment']) != 32) {
      throw const BadParameters('bad commitment');
    }
    if (j['payload'] != 'files-v1') {
      throw const BadParameters('unknown payload encoding');
    }
    return OkbHeader._(j, raw);
  }

  static int b64Length(Object? s) {
    if (s is! String) return -1;
    try {
      return base64.decode(s).length;
    } on FormatException {
      return -1;
    }
  }
}
