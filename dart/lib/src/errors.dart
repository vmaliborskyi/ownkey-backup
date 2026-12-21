/// Error classes of SPEC.md §11.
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

/// Unknown or forbidden suite or KDF: the app should be updated.
class UnsupportedAlgorithm extends OkbException {
  const UnsupportedAlgorithm(super.message);
  @override
  String get code => 'UnsupportedAlgorithm';
}

/// A field outside format bounds, duplicate keys, unknown critical field.
class BadParameters extends OkbException {
  const BadParameters(super.message);
  @override
  String get code => 'BadParameters';
}

/// A valid file that needs more than this reader allows (SPEC.md §10).
class ExceedsLimits extends OkbException {
  const ExceedsLimits(super.message);
  @override
  String get code => 'ExceedsLimits';
}

/// No slot of the given kind unwraps: wrong password or recovery key.
class WrongSecret extends OkbException {
  const WrongSecret([super.message = 'wrong password or recovery key']);
  @override
  String get code => 'WrongSecret';
}

/// Commitment mismatch, chunk failed authentication, truncated file,
/// trailing data or an invalid payload entry.
class Corrupted extends OkbException {
  const Corrupted(super.message);
  @override
  String get code => 'Corrupted';
}

/// Writer side, not in the file format: a source file did not yield the
/// length declared before the backup started (decision D15, S4). Nothing
/// incomplete is kept; the app may try again later.
class SourceChanged extends OkbException {
  const SourceChanged(super.message);
  @override
  String get code => 'SourceChanged';
}

/// The app cancelled a backup or restore (decision D15, S7).
class Cancelled extends OkbException {
  const Cancelled([super.message = 'cancelled']);
  @override
  String get code => 'Cancelled';
}
