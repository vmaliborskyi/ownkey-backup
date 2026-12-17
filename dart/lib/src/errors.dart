/// Error classes of SPEC.md §8.
sealed class OkbException implements Exception {
  const OkbException(this.message);
  final String message;
  String get code;
  @override
  String toString() => '$code: $message';
}

/// Wrong magic or `format`.
class NotABackup extends OkbException {
  const NotABackup([super.message = 'not an ownkey-backup file']);
  @override
  String get code => 'NotABackup';
}

/// `version` higher than supported.
class TooNew extends OkbException {
  const TooNew([super.message = 'written by a newer version']);
  @override
  String get code => 'TooNew';
}

/// A header field outside its bounds, duplicate keys, unknown critical field.
class BadParameters extends OkbException {
  const BadParameters(super.message);
  @override
  String get code => 'BadParameters';
}

/// Unwrapping the content key failed: wrong password or recovery key.
class WrongSecret extends OkbException {
  const WrongSecret([super.message = 'wrong password or recovery key']);
  @override
  String get code => 'WrongSecret';
}

/// A chunk failed authentication, the file is truncated or has trailing data,
/// or a payload entry is invalid.
class Corrupted extends OkbException {
  const Corrupted(super.message);
  @override
  String get code => 'Corrupted';
}
