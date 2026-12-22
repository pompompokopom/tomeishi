# Tests

- `cargo test` runs the unit tests.
- `e2e/` calls the built program the way each agent does. It works only in temporary Git repositories and never runs the commands it passes to the hook. These scripts currently run on Windows only.
- `reference/` is the original Python version. The tests compare its decisions with the Rust version. It is not needed at run time.

```bash
cargo build --release
cd tests/e2e
python -B -X utf8 flow_rs.py rs
python -B -X utf8 clients_rs.py
python -B -X utf8 weaken_rs.py
python -B -X utf8 denials_rs.py
python -B -X utf8 lang_rs.py
python -B -X utf8 flow_fuzz.py 24 1
```

`flow_fuzz.py` runs random sequences of operations through both versions. Its arguments are the number of sequences and the random seed.
