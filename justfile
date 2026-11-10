project_root := justfile_directory()
home := env_var("HOME")
vectors_file := "bip375_test_vectors.json"
# The standard vectors plus every optional set (see INCLUDE_CHOICES in test_generator.py)
extended_file := "bip375_test_vectors_extended.json"
extended_includes := "workflows,experimental"
rust_vectors_file := "bip375.json"
out_dir := project_root + "/out"
# Generated, not committed: rebuilt by gen-extended before anything reads it
extended_path := out_dir + "/" + extended_file
bips_dir := home + "/src/bips/bip-0375"
rust_psbt_dir := home + "/src/rust-psbt"
spdk_dir := home + "/src/spdk/psbt/tests"
jade_dir := home + "/src/Jade/components/libwally-core/upstream/src/data"
jade_fixtures_dir := home + "/src/Jade/test_data"
convert_script := project_root + "/convert_to_rust_bip375_format.py"
# PSBT backend for every recipe: python (default) or spdk. Override with `just backend=spdk gen`.
backend := env_var_or_default("BIP375_PSBT_BACKEND", "py")
export BIP375_PSBT_BACKEND := backend

_default:
  @just --list

gen:
  @echo "Generating {{vectors_file}} (standard)"
  python {{project_root}}/test_generator.py

gen-extended:
  @mkdir -p {{out_dir}}
  @echo "Generating {{extended_path}} (standard plus {{extended_includes}})"
  python {{project_root}}/test_generator.py --include {{extended_includes}} --output {{extended_path}}

gen-all:
  @just gen
  @just gen-extended

# Jade's keys and the jade set, then one fixture file per case for Jade's device test.
gen-jade:
  @mkdir -p {{out_dir}}/jade
  rm -f {{out_dir}}/jade/psbt_sp_375_*.json
  python {{project_root}}/test_generator.py --key-profile jade --include jade --output {{out_dir}}/jade/bip375_test_vectors.json
  python {{project_root}}/convert_to_jade_fixtures.py {{out_dir}}/jade/bip375_test_vectors.json -o {{out_dir}}/jade

gen-rust: gen-extended
  @mkdir -p {{out_dir}}
  @if [ ! -f {{convert_script}} ]; then echo "Missing conversion script: {{convert_script}}" >&2; exit 1; fi
  @echo "Generating {{out_dir}}/{{rust_vectors_file}} from {{extended_path}}"
  python {{convert_script}} {{extended_path}} -o {{out_dir}}/{{rust_vectors_file}}

sync target:
  @case "{{target}}" in bip) just sync-bip ;; rust) just sync-rust ;; spdk) just sync-spdk ;; *) echo "Invalid sync target: {{target}}. Expected one of: bip, rust, spdk" >&2; exit 1 ;; esac

# The workflow PR in bips takes the extended file under the standard name.
sync-bip-extended: gen-extended
  @if [ ! -d {{bips_dir}} ]; then echo "Missing destination directory: {{bips_dir}}" >&2; exit 1; fi
  @echo "Copying {{extended_path}} -> {{bips_dir}}/{{vectors_file}}"
  cp {{extended_path}} {{bips_dir}}/{{vectors_file}}

sync-bip:
  @if [ ! -f {{project_root}}/{{vectors_file}} ]; then echo "Missing source file: {{project_root}}/{{vectors_file}}" >&2; exit 1; fi
  @if [ ! -d {{bips_dir}} ]; then echo "Missing destination directory: {{bips_dir}}" >&2; exit 1; fi
  @echo "Copying {{project_root}}/{{vectors_file}} -> {{bips_dir}}/{{vectors_file}}"
  cp {{project_root}}/{{vectors_file}} {{bips_dir}}/{{vectors_file}}

sync-rust: gen-extended
  @mkdir -p {{out_dir}}
  @if [ ! -f {{convert_script}} ]; then echo "Missing conversion script: {{convert_script}}" >&2; exit 1; fi
  @if [ ! -d {{rust_psbt_dir}}/tests/data ]; then echo "Missing destination directory: {{rust_psbt_dir}}/tests/data" >&2; exit 1; fi
  @echo "Generating {{out_dir}}/{{rust_vectors_file}} from {{extended_path}}"
  python {{convert_script}} {{extended_path}} -o {{out_dir}}/{{rust_vectors_file}}
  @if [ ! -f {{out_dir}}/{{rust_vectors_file}} ]; then echo "Missing generated file: {{out_dir}}/{{rust_vectors_file}}" >&2; exit 1; fi
  @echo "Copying {{out_dir}}/{{rust_vectors_file}} -> {{rust_psbt_dir}}/tests/data/{{rust_vectors_file}}"
  cp {{out_dir}}/{{rust_vectors_file}} {{rust_psbt_dir}}/tests/data/{{rust_vectors_file}}

sync-spdk: gen-extended
  @if [ ! -d {{spdk_dir}} ]; then echo "Missing destination directory: {{spdk_dir}}" >&2; exit 1; fi
  @echo "Copying {{extended_path}} -> {{spdk_dir}}/{{vectors_file}}"
  cp {{extended_path}} {{spdk_dir}}/{{vectors_file}}

sync-jade: gen-extended
  @if [ ! -d {{jade_dir}} ]; then echo "Missing destination directory: {{jade_dir}}" >&2; exit 1; fi
  @echo "Copying {{extended_path}} -> {{jade_dir}}/{{vectors_file}}"
  cp {{extended_path}} {{jade_dir}}/{{vectors_file}}

sync-jade-fixtures:
  @if [ ! -d {{jade_fixtures_dir}} ]; then echo "Missing destination directory: {{jade_fixtures_dir}}" >&2; exit 1; fi
  @just gen-jade
  @if [ ! -d {{out_dir}}/jade ]; then echo "Missing generated directory: {{out_dir}}/jade" >&2; exit 1; fi
  @echo "Removing stale psbt_sp_375_*.json in {{jade_fixtures_dir}}"
  rm -f {{jade_fixtures_dir}}/psbt_sp_375_*.json
  @echo "Copying {{out_dir}}/jade/psbt_sp_375_*.json -> {{jade_fixtures_dir}}/"
  cp {{out_dir}}/jade/psbt_sp_375_*.json {{jade_fixtures_dir}}/

sync-all:
  @just sync-bip
  @just sync-rust
  @just sync-spdk

# Regenerate the vectors in each mutable revision of revs, oldest first, overwriting any conflicted copy.
regen-stack revs="@::":
  #!/usr/bin/env bash
  set -euo pipefail
  start=$(jj log --no-graph -r @ -T change_id)
  for rev in $(jj log --no-graph --reversed -r 'mutable() & ({{revs}})' -T 'change_id ++ "\n"'); do
    jj edit "$rev"
    python {{project_root}}/test_generator.py
  done
  jj edit "$start"

# Report semantic PSBT field changes between two jj revisions.
diff-vectors from="@-" to="@" verbosity="":
  python {{project_root}}/psbt_diff.py {{verbosity}} --jj "{{from}}" "{{to}}"

# Regenerate the standard file and require the committed copy to match, generate the extended file, export it for rust-psbt, generate the jade fixtures, and check every PSBT.
test:
  mkdir -p {{out_dir}}/test
  python {{project_root}}/test_generator.py --output {{out_dir}}/test/{{vectors_file}}
  cmp {{out_dir}}/test/{{vectors_file}} {{project_root}}/{{vectors_file}}
  @echo "#### EXTENDED ####"
  @just gen-extended
  @echo "#### RUST ####"
  python {{convert_script}} {{extended_path}} -o {{out_dir}}/test/{{rust_vectors_file}}
  @echo "#### JADE ####"
  @just gen-jade
  @echo "#### UNIT TEST ####"
  python -m unittest discover -s {{project_root}}/tests

# Generate with the Python and Rust (spdk_psbt) backends into out/parity and require identical output.
test-parity:
  #!/usr/bin/env bash
  set -euo pipefail
  dir={{out_dir}}/parity
  for backend in spdk py; do
    echo "== $backend"
    mkdir -p "$dir/$backend"
    BIP375_PSBT_BACKEND=$backend python {{project_root}}/test_generator.py --output "$dir/$backend/{{vectors_file}}"
    BIP375_PSBT_BACKEND=$backend python {{project_root}}/test_generator.py --include {{extended_includes}} --output "$dir/$backend/{{extended_file}}"
    BIP375_PSBT_BACKEND=$backend python {{convert_script}} "$dir/$backend/{{extended_file}}" -o "$dir/$backend/{{rust_vectors_file}}"
  done
  diff -r "$dir/spdk" "$dir/py" && echo "parity OK: python and spdk backends match"
