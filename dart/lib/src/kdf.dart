import 'errors.dart';

/// Argon2id parameters of a password slot (SPEC.md §7.1).
class KdfParams {
  const KdfParams({
    required this.memoryKiB,
    required this.iterations,
    required this.parallelism,
  });

  /// RFC 9106 second recommended option: 64 MiB, 3 passes, 4 lanes.
  static const standard =
      KdfParams(memoryKiB: 65536, iterations: 3, parallelism: 4);

  /// Format bounds: anything outside is not a valid file.
  static const maxMemoryKiB = 4194304;
  static const maxIterations = 64;
  static const maxParallelism = 16;

  final int memoryKiB;
  final int iterations;
  final int parallelism;

  Map<String, Object?> toJson() => {
        'alg': 'argon2id',
        'memoryKiB': memoryKiB,
        'iterations': iterations,
        'parallelism': parallelism,
      };

  /// Validates format bounds. Reader limits are checked separately with
  /// [OkbLimits.check], also before any hashing.
  factory KdfParams.fromJson(Object? j) {
    if (j is! Map) throw const BadParameters('bad kdf');
    if (j['alg'] != 'argon2id') {
      throw UnsupportedAlgorithm('kdf "${j['alg']}"');
    }
    final m = j['memoryKiB'], i = j['iterations'], p = j['parallelism'];
    if (m is! int || i is! int || p is! int ||
        p < 1 || p > maxParallelism ||
        m < 8 * p || m > maxMemoryKiB ||
        i < 1 || i > maxIterations) {
      throw const BadParameters('KDF parameters out of format bounds');
    }
    return KdfParams(memoryKiB: m, iterations: i, parallelism: p);
  }
}

/// What this reader is willing to spend (SPEC.md §10).
class OkbLimits {
  const OkbLimits({
    this.maxMemoryKiB = 262144,
    this.maxIterations = 16,
    this.maxParallelism = 8,
    this.maxChunkSize = 16777216,
  });

  static const phone = OkbLimits();

  final int maxMemoryKiB;
  final int maxIterations;
  final int maxParallelism;
  final int maxChunkSize;

  void checkKdf(KdfParams k) {
    if (k.memoryKiB > maxMemoryKiB ||
        k.iterations > maxIterations ||
        k.parallelism > maxParallelism) {
      throw ExceedsLimits(
          'password hashing needs ${k.memoryKiB ~/ 1024} MiB / ${k.iterations} passes');
    }
  }

  void checkChunkSize(int size) {
    if (size > maxChunkSize) throw ExceedsLimits('chunk size $size');
  }
}
