# Independent OKB1 verifier (Python)

A second reader written only from [spec/SPEC.md](../spec/SPEC.md), sharing no
code with the Dart library. It runs every case in `vectors/okb1.json` and
must agree on each result.

```
pip install -r requirements.txt
python okb1_verify.py ../vectors/okb1.json
```
