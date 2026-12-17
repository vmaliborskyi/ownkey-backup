import 'dart:convert';

import 'errors.dart';

/// Decodes JSON and rejects duplicate object keys (SPEC.md §4), which
/// `jsonDecode` would silently resolve to the last value.
Object? strictJsonDecode(String s) {
  _DupScanner(s).scan();
  return jsonDecode(s);
}

class _DupScanner {
  _DupScanner(this.s);
  final String s;
  int i = 0;

  void scan() {
    _ws();
    _value(0);
    _ws();
    if (i != s.length) throw const BadParameters('trailing characters in header');
  }

  void _ws() {
    while (i < s.length && ' \t\n\r'.contains(s[i])) {
      i++;
    }
  }

  void _value(int depth) {
    if (depth > 32) throw const BadParameters('header nested too deeply');
    _ws();
    if (i >= s.length) throw const BadParameters('truncated header');
    final c = s[i];
    if (c == '{') {
      i++;
      final keys = <String>{};
      _ws();
      if (i < s.length && s[i] == '}') {
        i++;
        return;
      }
      while (true) {
        _ws();
        final k = _string();
        if (!keys.add(k)) throw BadParameters('duplicate key "$k" in header');
        _ws();
        _expect(':');
        _value(depth + 1);
        _ws();
        if (i < s.length && s[i] == ',') {
          i++;
          continue;
        }
        _expect('}');
        return;
      }
    } else if (c == '[') {
      i++;
      _ws();
      if (i < s.length && s[i] == ']') {
        i++;
        return;
      }
      while (true) {
        _value(depth + 1);
        _ws();
        if (i < s.length && s[i] == ',') {
          i++;
          continue;
        }
        _expect(']');
        return;
      }
    } else if (c == '"') {
      _string();
    } else {
      // number, true, false, null: skip to a delimiter; jsonDecode validates.
      while (i < s.length && !',]} \t\n\r'.contains(s[i])) {
        i++;
      }
    }
  }

  String _string() {
    _expect('"');
    final start = i;
    while (i < s.length && s[i] != '"') {
      if (s[i] == '\\') i++;
      i++;
    }
    if (i >= s.length) throw const BadParameters('truncated header');
    final raw = s.substring(start, i);
    i++;
    return jsonDecode('"$raw"') as String;
  }

  void _expect(String ch) {
    if (i >= s.length || s[i] != ch) {
      throw const BadParameters('malformed header JSON');
    }
    i++;
  }
}
