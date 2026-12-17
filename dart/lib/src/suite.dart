import 'crypto/provider.dart';
import 'errors.dart';

enum SuiteStatus { recommended, allowed, deprecated, forbidden }

/// One row of the suite registry (SPEC.md §5). Changing an algorithm's
/// status, or adding a suite, is a change to [OkbSuite.registry] only.
class OkbSuite {
  const OkbSuite(this.id, this.aead, this.hash, this.status);

  final String id;
  final AeadAlg aead;
  final HashAlg hash;
  final SuiteStatus status;

  static const aes256gcmSha512 = OkbSuite(
      'aes256gcm-sha512', AeadAlg.aes256gcm, HashAlg.sha512, SuiteStatus.recommended);
  static const chacha20poly1305Sha512 = OkbSuite('chacha20poly1305-sha512',
      AeadAlg.chacha20poly1305, HashAlg.sha512, SuiteStatus.allowed);

  static const registry = <String, OkbSuite>{
    'aes256gcm-sha512': aes256gcmSha512,
    'chacha20poly1305-sha512': chacha20poly1305Sha512,
  };

  /// Suite named in a file. Unknown or forbidden: [UnsupportedAlgorithm].
  static OkbSuite forReading(Object? id, CryptoProvider provider) {
    final s = id is String ? registry[id] : null;
    if (s == null || s.status == SuiteStatus.forbidden) {
      throw UnsupportedAlgorithm('suite "$id"');
    }
    if (!provider.supportsAead(s.aead)) {
      throw UnsupportedAlgorithm('suite "$id" not available in ${provider.name}');
    }
    return s;
  }

  /// Writers may only use recommended or allowed suites.
  void checkWritable() {
    if (status != SuiteStatus.recommended && status != SuiteStatus.allowed) {
      throw ArgumentError('suite $id is ${status.name}; it may not be written');
    }
  }
}
