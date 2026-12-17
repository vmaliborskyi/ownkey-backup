import 'errors.dart';

/// Argon2id parameters of a password slot (SPEC.md §5.3).
class KdfParams {
  const KdfParams({
    required this.memoryKiB,
    required this.iterations,
    required this.parallelism,
  });

  /// OWASP minimum: 19 MiB, 2 passes, 1 lane.
  static const standard = KdfParams(
    memoryKiB: 19456,
    iterations: 2,
    parallelism: 1,
  );

  /// Bounds for values read from a file.
  static const minMemoryKiB = 8;
  static const maxMemoryKiB = 65536;
  static const maxIterations = 10;
  static const maxParallelism = 4;

  final int memoryKiB;
  final int iterations;
  final int parallelism;

  Map<String, Object?> toJson() => {
    'alg': 'argon2id',
    'memoryKiB': memoryKiB,
    'iterations': iterations,
    'parallelism': parallelism,
  };

  /// Parses and checks bounds before any expensive work is done.
  factory KdfParams.fromJson(Object? j) {
    if (j is! Map || j['alg'] != 'argon2id') {
      throw const BadParameters('unknown KDF');
    }
    final m = j['memoryKiB'], i = j['iterations'], p = j['parallelism'];
    if (m is! int || i is! int || p is! int ||
        m < minMemoryKiB || m > maxMemoryKiB ||
        i < 1 || i > maxIterations ||
        p < 1 || p > maxParallelism || m < 8 * p) {
      throw const BadParameters('KDF parameters out of bounds');
    }
    return KdfParams(memoryKiB: m, iterations: i, parallelism: p);
  }
}
