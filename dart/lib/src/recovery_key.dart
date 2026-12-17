import 'dart:math';
import 'dart:typed_data';

/// Crockford Base32 alphabet (no I, L, O, U).
const _alphabet = '0123456789ABCDEFGHJKMNPQRSTVWXYZ';

/// Recovery key: 32 random bytes (256 bits), shown once as 52 characters in
/// 13 groups of 4 (SPEC.md §7.2).
class RecoveryKey {
  RecoveryKey.fromBytes(List<int> bytes) : bytes = Uint8List.fromList(bytes) {
    if (bytes.length != length) {
      throw ArgumentError('recovery key must be $length bytes');
    }
  }

  static const length = 32;
  static const textLength = 52;

  final Uint8List bytes;

  factory RecoveryKey.generate([Random? random]) {
    final r = random ?? Random.secure();
    return RecoveryKey.fromBytes(List.generate(length, (_) => r.nextInt(256)));
  }

  /// Accepts any case, ignores spaces and hyphens, reads I/L as 1 and O as 0.
  factory RecoveryKey.parse(String input) {
    final values = <int>[];
    for (final rune in input.toUpperCase().runes) {
      final ch = String.fromCharCode(rune);
      if (ch == '-' || ch.trim().isEmpty) continue;
      final c = switch (ch) { 'I' || 'L' => '1', 'O' => '0', _ => ch };
      final v = _alphabet.indexOf(c);
      if (v < 0) throw const FormatException('invalid character in recovery key');
      values.add(v);
    }
    if (values.length != textLength) {
      throw const FormatException('recovery key must have 52 characters');
    }
    final out = <int>[];
    var buffer = 0, bits = 0;
    for (final v in values) {
      buffer = ((buffer << 5) | v) & 0xffff;
      bits += 5;
      if (bits >= 8) {
        bits -= 8;
        out.add((buffer >> bits) & 0xff);
      }
    }
    // 52 × 5 = 260 bits: 4 unused bits at the end must be zero.
    if ((buffer & ((1 << bits) - 1)) != 0) {
      throw const FormatException('recovery key does not check out');
    }
    return RecoveryKey.fromBytes(out);
  }

  String format() {
    final s = StringBuffer();
    var buffer = 0, bits = 0;
    for (final b in bytes) {
      buffer = ((buffer << 8) | b) & 0xffff;
      bits += 8;
      while (bits >= 5) {
        bits -= 5;
        s.write(_alphabet[(buffer >> bits) & 31]);
      }
    }
    if (bits > 0) s.write(_alphabet[(buffer << (5 - bits)) & 31]);
    final str = s.toString();
    return [for (var i = 0; i < str.length; i += 4) str.substring(i, i + 4)]
        .join('-');
  }

  @override
  String toString() => 'RecoveryKey(****)';
}
